use std::{
	collections::HashMap,
	future::{Future, poll_fn},
	net::IpAddr,
	pin::Pin,
	sync::{Arc, Mutex},
	task::{Context, Poll},
};

use tokio::{
	sync::oneshot,
	task::JoinHandle,
	time::{Instant, timeout_at},
};
use tokio_util::sync::DropGuard;

use crate::{SendFuture, SessionDispatch};

/// A listener gets its flow dispatcher once its endpoint is ready.
#[must_use = "call ready() after binding, or return the startup error"]
pub struct InboundStart<D> {
	dispatcher: D,
	tcp_admission: TcpAdmission,
	ready: Option<oneshot::Sender<()>>,
}

impl<D: SessionDispatch> InboundStart<D> {
	/// Start an independent listener without an application readiness observer.
	pub fn standalone(dispatcher: D) -> Self {
		Self {
			dispatcher,
			tcp_admission: TcpAdmission::default(),
			ready: None,
		}
	}

	/// Shared across the application's TCP listeners, or local to this
	/// standalone listener. Clone it once before calling [`Self::ready`].
	pub fn tcp_admission(&self) -> &TcpAdmission {
		&self.tcp_admission
	}

	/// Notify the supervisor once and take the cloneable flow dispatcher.
	pub fn ready(self) -> D {
		if let Some(tx) = self.ready {
			let _ = tx.send(());
		}
		self.dispatcher
	}
}

enum Startup {
	Waiting(oneshot::Receiver<()>),
	Ready,
	Failed,
}

/// Owned exclusively by the runtime, including during plugin startup.
pub(crate) struct RunningInbound {
	tag: String,
	startup: Startup,
	task: JoinHandle<eyre::Result<()>>,
}

impl RunningInbound {
	pub(crate) fn spawn<D: SessionDispatch>(
		ctx: &Arc<crate::AppContext>,
		inbound: impl AbstractInbound,
		dispatcher: D,
		tcp_admission: &TcpAdmission,
		scope: Option<DropGuard>,
	) -> Self {
		let tag = inbound.tag().to_owned();
		let (tx, rx) = oneshot::channel();
		let context = ctx.clone();
		let start = InboundStart {
			dispatcher,
			tcp_admission: tcp_admission.clone(),
			ready: Some(tx),
		};
		let task = ctx.spawn(async move {
			let listen = inbound.listen(start);
			// Ordinary listeners own their graceful drain. Only early transport
			// dependencies have a separate, independently cancellable scope.
			if let Some(_guard) = scope {
				tokio::select! {
					_ = context.cancelled() => Ok(()),
					result = listen => result,
				}
			} else {
				listen.await
			}
		});
		Self {
			tag,
			startup: Startup::Waiting(rx),
			task,
		}
	}

	/// Keep watching earlier listeners while another one is binding.
	pub(crate) async fn wait_for_startup(all: &mut [Self], deadline: Instant) -> eyre::Result<()> {
		let ready = poll_fn(|cx| {
			let mut started = true;
			for listener in &mut *all {
				listener.check_exit(cx)?;
				started &= matches!(listener.startup, Startup::Ready);
			}
			if started { Poll::Ready(Ok(())) } else { Poll::Pending }
		});
		timeout_at(deadline, ready)
			.await
			.map_err(|_| Self::startup_timeout(all, None))?
	}

	pub(crate) fn startup_timeout(all: &[Self], plugin: Option<&str>) -> eyre::Report {
		let mut message = String::from("startup timed out");
		if let Some(name) = plugin {
			message.push_str(&format!(" building plugin '{name}'"));
		}
		if let Some(listener) = all.iter().find(|l| matches!(l.startup, Startup::Waiting(_))) {
			message.push_str(&format!(" waiting for inbound '{}' to report readiness", listener.tag));
		}
		eyre::eyre!(message)
	}

	/// A listener stalled before ready cannot accept connections yet. Check
	/// for a queued notification before aborting so live sessions still drain.
	pub(crate) fn abort_unready(&mut self) {
		if let Startup::Waiting(rx) = &mut self.startup {
			if rx.try_recv().is_ok() {
				self.startup = Startup::Ready;
			} else {
				self.task.abort();
			}
		}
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

	fn check_exit(&mut self, cx: &mut Context<'_>) -> eyre::Result<()> {
		// Poll the task first, then consume any notification it sent before
		// exiting. A closed channel alone cannot tell us the cause of failure.
		let exit = Pin::new(&mut self.task).poll(cx);
		if let Startup::Waiting(rx) = &mut self.startup
			&& let Poll::Ready(result) = Pin::new(rx).poll(cx)
		{
			self.startup = match result {
				Ok(()) => Startup::Ready,
				Err(_) => {
					// A dropped start can no longer become ready. Stop a
					// listener that kept running, but join it to preserve any
					// bind error.
					if exit.is_pending() {
						self.task.abort();
					}
					Startup::Failed
				}
			};
		}
		let Poll::Ready(result) = exit else { return Ok(()) };
		let cause = match result {
			Ok(Err(error)) => error,
			Ok(Ok(())) => eyre::eyre!("listen returned without cancellation"),
			Err(error) if error.is_cancelled() && matches!(self.startup, Startup::Failed) => {
				eyre::eyre!("listener dropped its startup handle without reporting readiness")
			}
			Err(error) => error.into(),
		};
		let phase = match self.startup {
			Startup::Ready => "exited unexpectedly",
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
		self.task.abort();
	}
}

/// An inbound listener that hands every connection to the provided dispatcher.
///
/// Implementations own the accept loop and must not return until the listener
/// is shut down. Return setup errors directly. Once the endpoint is usable,
/// call [`InboundStart::ready`] and clone the dispatcher into connection tasks.
pub trait AbstractInbound: Send + Sync + 'static {
	/// Identifier used in startup and unexpected-exit errors.
	fn tag(&self) -> &str {
		std::any::type_name::<Self>()
	}

	/// Serve until cancelled.
	fn listen<D: SessionDispatch>(&self, start: InboundStart<D>) -> impl SendFuture<eyre::Result<()>>;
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
		Self::new(4096, 512)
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

	#[test]
	fn default_admission_is_independent_per_owner() {
		let first = TcpAdmission::default();
		let second = TcpAdmission::default();
		let source = "192.0.2.1".parse().unwrap();
		assert_eq!((first.max_sessions, first.max_per_source), (4096, 512));
		let _permits: Vec<_> = (0..512).map(|_| first.try_admit(source).unwrap()).collect();
		assert!(first.try_admit(source).is_none());
		assert!(second.try_admit(source).is_some());
	}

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
