use std::{
	collections::HashMap,
	future::Future,
	net::IpAddr,
	sync::{Arc, Mutex, OnceLock},
};

use async_trait::async_trait;

use crate::{Dispatcher, Router, flow::FlowContext, tcp::AbstractTcpStream, udp::UdpStream};

/// Owns a listener started before the main application (for transport
/// dependencies). Dropping it cancels its scope and releases its listener even
/// on startup failure.
pub struct RunningInbound {
	token: tokio_util::sync::CancellationToken,
	task: tokio::task::JoinHandle<()>,
}

impl RunningInbound {
	/// `ctx` must be a dedicated child scope shared by the listener and
	/// dispatcher. The scope is cancelled when the listener returns, fails
	/// or is dropped.
	pub fn start<R: Router>(
		ctx: std::sync::Arc<crate::AppContext>,
		inbound: impl AbstractInbound<R>,
		dispatcher: Dispatcher<R>,
	) -> Self {
		let token = ctx.token.clone();
		let task_token = token.clone();
		let task = ctx.tasks.spawn(async move {
			let _guard = task_token.clone().drop_guard();
			tokio::select! {
				_ = task_token.cancelled() => {},
				result = inbound.listen(&dispatcher) => {
					if let Err(error) = result { tracing::warn!(%error, "managed inbound stopped"); }
				},
			}
		});
		Self { token, task }
	}
}

impl Drop for RunningInbound {
	fn drop(&mut self) {
		self.token.cancel();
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
	/// Should not return!
	async fn listen(&self, cb: &Dispatcher<R>) -> eyre::Result<()>;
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
