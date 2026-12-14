use std::{
	collections::HashMap,
	future::{Future, poll_fn},
	net::IpAddr,
	pin::Pin,
	sync::{Arc, Mutex, OnceLock},
	task::{Context, Poll},
};

use async_trait::async_trait;
use tokio::{sync::oneshot, task::JoinHandle};
use tokio_util::sync::CancellationToken;

use crate::{Dispatcher, Router, flow::FlowContext, tcp::AbstractTcpStream, udp::UdpStream};

/// One-shot notification for an accept loop. The default value is a no-op
/// for direct callers of `listen`.
#[derive(Default)]
pub struct InboundReady(Option<oneshot::Sender<Readiness>>);

impl InboundReady {
	/// Signal only after the socket and protocol endpoint are usable.
	pub fn signal(self) {
		if let Some(tx) = self.0 {
			let _ = tx.send(Readiness::Ready);
		}
	}
}

enum Readiness {
	Ready,
	Unreported,
}

enum Startup {
	Waiting(oneshot::Receiver<Readiness>),
	Reported(Readiness),
	Failed,
}

/// Owns a listener, including transport dependencies started before App::run.
/// Dropping the owner during construction cancels the dedicated child scope.
pub struct RunningInbound {
	tag: String,
	scope: Option<CancellationToken>,
	startup: Startup,
	task: JoinHandle<eyre::Result<()>>,
}

impl RunningInbound {
	/// `ctx` must be a dedicated child scope shared by the listener and
	/// dispatcher. The scope is cancelled when the listener returns, fails
	/// or is dropped.
	pub fn start<R: Router>(ctx: Arc<crate::AppContext>, inbound: impl AbstractInbound<R>, dispatcher: Dispatcher<R>) -> Self {
		Self::spawn(&ctx, Box::new(inbound), dispatcher, Some(ctx.token.clone()))
	}

	pub(crate) fn spawn<R: Router>(
		ctx: &crate::AppContext,
		inbound: Box<dyn AbstractInbound<R>>,
		dispatcher: Dispatcher<R>,
		scope: Option<CancellationToken>,
	) -> Self {
		let tag = inbound.tag().to_owned();
		let (tx, rx) = oneshot::channel();
		let task_scope = scope.clone();
		let task = ctx.tasks.spawn(async move {
			let listen = inbound.listen_with_ready(&dispatcher, InboundReady(Some(tx)));
			// Ordinary listeners own their graceful drain. Only early transport
			// dependencies have a separate, independently cancellable scope.
			if let Some(token) = task_scope {
				let _guard = token.clone().drop_guard();
				tokio::select! {
					_ = token.cancelled() => Ok(()),
					result = listen => {
						// Standalone transport owners may never transfer the handle to an App.
						if let Err(error) = &result {
							tracing::warn!(tag = inbound.tag(), %error, "managed inbound stopped");
						}
						result
					},
				}
			} else {
				listen.await
			}
		});
		Self {
			tag,
			scope,
			startup: Startup::Waiting(rx),
			task,
		}
	}

	/// Keep watching earlier listeners while another one is binding.
	pub(crate) async fn wait_for_startup(all: &mut [Self]) -> eyre::Result<()> {
		poll_fn(|cx| {
			let mut started = true;
			for listener in &mut *all {
				listener.check_exit(cx)?;
				started &= matches!(listener.startup, Startup::Reported(_));
			}
			if started { Poll::Ready(Ok(())) } else { Poll::Pending }
		})
		.await
	}

	pub(crate) async fn wait_for_exit(all: &mut [Self]) -> eyre::Result<()> {
		poll_fn(|cx| {
			for listener in &mut *all {
				listener.check_exit(cx)?;
			}
			Poll::Pending
		})
		.await
	}

	pub(crate) fn is_ready(&self) -> bool {
		matches!(self.startup, Startup::Reported(Readiness::Ready))
	}

	fn check_exit(&mut self, cx: &mut Context<'_>) -> eyre::Result<()> {
		// Poll the task first, then consume any notification it sent before
		// exiting. A closed channel alone cannot tell us the cause of failure.
		let exit = Pin::new(&mut self.task).poll(cx);
		if let Startup::Waiting(rx) = &mut self.startup
			&& let Poll::Ready(result) = Pin::new(rx).poll(cx)
		{
			self.startup = match result {
				Ok(status) => Startup::Reported(status),
				Err(_) => Startup::Failed,
			};
		}
		let Poll::Ready(result) = exit else { return Ok(()) };
		let cause = match result {
			Ok(Err(error)) => error,
			Ok(Ok(())) => eyre::eyre!("listen returned without cancellation"),
			Err(error) => error.into(),
		};
		let phase = match self.startup {
			Startup::Reported(Readiness::Ready) => "exited unexpectedly",
			Startup::Reported(Readiness::Unreported) => "exited without reporting readiness",
			_ => "failed to start",
		};
		Err(cause.wrap_err(format!("inbound '{}' {phase}", self.tag)))
	}

	/// On a drain timeout, do not return while a listener still owns its port.
	pub(crate) async fn abort_and_wait(&mut self) {
		if !self.task.is_finished() {
			self.task.abort();
			let _ = (&mut self.task).await;
		}
	}
}

impl Drop for RunningInbound {
	fn drop(&mut self) {
		if let Some(token) = &self.scope {
			token.cancel();
		}
		self.task.abort();
	}
}

/// An inbound listener that hands every connection to the provided callback.
///
/// Implementations own the accept loop and must not return until the listener
/// is shut down. The callback is a concrete `&Dispatcher<R>` (never a trait
/// object), so the `R: Router` type parameter flows through from the App.
///
/// The trait stays object-safe via [`async_trait`] because an App stores a
/// heterogeneous collection of inbounds as `Box<dyn AbstractInbound<R>>`.
#[async_trait]
pub trait AbstractInbound<R: Router>: Send + Sync + 'static {
	/// Identifier used in startup and unexpected-exit errors.
	fn tag(&self) -> &str {
		std::any::type_name::<Self>()
	}

	/// Serve until cancelled.
	async fn listen(&self, cb: &Dispatcher<R>) -> eyre::Result<()>;

	/// Override to signal readiness after binding. Legacy implementations
	/// still run and are supervised, but cannot certify application readiness.
	async fn listen_with_ready(&self, cb: &Dispatcher<R>, ready: InboundReady) -> eyre::Result<()> {
		if let Some(tx) = ready.0 {
			let _ = tx.send(Readiness::Unreported);
		}
		self.listen(cb).await
	}
}

/// Callback handed to an [`AbstractInbound`] for every accepted connection.
///
/// Not object-safe — inbounds always talk to a concrete [`Dispatcher<R>`].
/// The TCP stream is passed by concrete type (no boxing), and `Clone` lets an
/// inbound hand the callback to spawned tasks. Return-position `impl Future`
/// with a `Send` bound keeps the futures spawnable without boxing.
pub trait InboundCallback: Send + Sync + Clone + 'static {
	fn handle_tcpstream(
		&self,
		ctx: FlowContext,
		stream: impl AbstractTcpStream + 'static,
	) -> impl Future<Output = eyre::Result<()>> + Send;
	fn handle_udpstream(&self, ctx: FlowContext, udp_stream: UdpStream) -> impl Future<Output = eyre::Result<()>> + Send;
}

/// Shared non-blocking admission for TCP listeners. Clone the same limit
/// across listeners to bound their combined load, including idle handshakes.
#[derive(Clone)]
pub struct TcpAdmission {
	counts: Arc<Mutex<Counts>>,
	max_sessions: usize,
	max_per_source: usize,
}

#[derive(Default)]
struct Counts {
	active: usize,
	sources: HashMap<IpAddr, usize>,
}

impl Default for TcpAdmission {
	fn default() -> Self {
		static GLOBAL: OnceLock<TcpAdmission> = OnceLock::new();
		GLOBAL.get_or_init(|| Self::new(4096, 512)).clone()
	}
}

impl TcpAdmission {
	/// A zero ceiling disables admission. No waiting task is allocated on
	/// overflow.
	pub fn new(max_sessions: usize, max_per_source: usize) -> Self {
		Self {
			counts: Arc::default(),
			max_sessions,
			max_per_source,
		}
	}

	pub fn try_admit(&self, source: IpAddr) -> Option<TcpPermit> {
		let source = source.to_canonical();
		let mut counts = self.counts.lock().ok()?;
		if counts.active >= self.max_sessions || counts.sources.get(&source).copied().unwrap_or_default() >= self.max_per_source
		{
			return None;
		}
		*counts.sources.entry(source).or_default() += 1;
		counts.active += 1;
		Some(TcpPermit {
			counts: self.counts.clone(),
			source,
		})
	}
}

/// Keep this permit until the session task exits, including on cancellation.
#[must_use]
pub struct TcpPermit {
	counts: Arc<Mutex<Counts>>,
	source: IpAddr,
}

impl Drop for TcpPermit {
	fn drop(&mut self) {
		let Ok(mut counts) = self.counts.lock() else { return };
		counts.active -= 1;
		if let Some(active) = counts.sources.get_mut(&self.source) {
			*active -= 1;
			if *active == 0 {
				counts.sources.remove(&self.source);
			}
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[tokio::test]
	async fn shared_admission_releases_source_and_global_capacity_on_abort() {
		let limits = TcpAdmission::new(2, 1);
		let first = "192.0.2.1".parse().unwrap();
		let permit = limits.try_admit(first).unwrap();
		assert!(limits.clone().try_admit("::ffff:192.0.2.1".parse().unwrap()).is_none());
		let other = limits.try_admit("192.0.2.2".parse().unwrap()).unwrap();
		assert!(limits.try_admit("192.0.2.3".parse().unwrap()).is_none());
		let task = tokio::spawn(async move {
			let _permit = permit;
			std::future::pending::<()>().await;
		});
		task.abort();
		assert!(task.await.unwrap_err().is_cancelled());
		assert!(limits.try_admit(first).is_some());
		drop(other);
		assert!(limits.counts.lock().unwrap().sources.is_empty());
	}
}
