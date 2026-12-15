//! Construction dials once in the caller. Only a successful start transfers
//! retries to a tracked task. Existing streams keep their original connection.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use arc_swap::ArcSwap;
use moka::future::Cache;
use tokio_util::sync::CancellationToken;
use tracing::{Instrument as _, info};
use wind_core::{AppContext, SendFuture};
use wind_quic::QuicConnection;

use super::{Demand, PeerResolver, SessionTransition, reconnect, redial, run_session};
use crate::proto::UdpStream;

// Keep both public ReconnectConfig types distinct for downstream trait impls.
pub(crate) const DEFAULT_INITIAL_BACKOFF: Duration = Duration::from_millis(500);
pub(crate) const DEFAULT_MAX_BACKOFF: Duration = Duration::from_secs(30);

pub(crate) fn validate_heartbeat(interval: Duration) -> eyre::Result<()> {
	eyre::ensure!(!interval.is_zero(), "TUIC heartbeat interval must be positive");
	Ok(())
}

pub(crate) fn validate_gc(interval: Duration, lifetime: Duration) -> eyre::Result<()> {
	eyre::ensure!(!interval.is_zero(), "TUIC GC interval must be positive");
	eyre::ensure!(!lifetime.is_zero(), "TUIC GC lifetime must be positive");
	Ok(())
}

/// Reject a zero delay even when reconnect is disabled. Doubling a zero
/// initial delay or clamping to a zero maximum would cause a busy loop.
pub(crate) fn validate_backoff(initial: Duration, max: Duration) -> eyre::Result<()> {
	eyre::ensure!(!initial.is_zero(), "TUIC reconnect initial backoff must be positive");
	eyre::ensure!(!max.is_zero(), "TUIC reconnect max backoff must be positive");
	Ok(())
}

pub(crate) trait Dialer<C>: Send + Sync + 'static {
	/// Rebind a persistent endpoint if the selected address changed family.
	fn prepare_reconnect(&self, _peer: SocketAddr) -> impl SendFuture<()> {
		std::future::ready(())
	}

	/// Return only after the handshake and TUIC Authenticate send.
	fn dial(&self, peer: SocketAddr) -> impl SendFuture<eyre::Result<C>>;

	fn before_publish(&self, _ctx: &Arc<AppContext>, _conn: &C, _shutdown: &CancellationToken) {}
}

pub(crate) struct Supervisor<C: QuicConnection> {
	pub connection: Arc<ArcSwap<C>>,
	pub udp_session: Cache<u16, Arc<UdpStream<C>>>,
	pub peer: SocketAddr,
	pub peer_resolver: Option<PeerResolver>,
	pub heartbeat: Duration,
	pub reconnect: bool,
	pub initial_backoff: Duration,
	pub max_backoff: Duration,
	/// A resumed handshake can have waiters even during eager reconnect.
	pub eager_wait: Option<Duration>,
}

impl<C: QuicConnection> Supervisor<C> {
	/// No retry or background supervisor until the caller explicitly starts
	/// one. In particular, a failed lazy construction belongs to its caller.
	pub(crate) async fn connect(
		ctx: &Arc<AppContext>,
		token: &CancellationToken,
		peer: SocketAddr,
		dialer: &impl Dialer<C>,
	) -> eyre::Result<Arc<ArcSwap<C>>> {
		let initial = tokio::select! {
			biased;
			_ = token.cancelled() => eyre::bail!("TUIC supervisor stopped"),
			result = dialer.dial(peer) => result?,
		};
		let ready = Self::prepare_publication(ctx, token, dialer, initial)?;
		Ok(Arc::new(ArcSwap::from(ready)))
	}

	fn prepare_publication(
		ctx: &Arc<AppContext>,
		shutdown: &CancellationToken,
		dialer: &impl Dialer<C>,
		conn: C,
	) -> eyre::Result<Arc<C>> {
		// Shutdown can race a successful last poll of the handshake.
		if shutdown.is_cancelled() {
			conn.close(0, b"client shutdown");
			eyre::bail!("TUIC supervisor stopped");
		}
		dialer.before_publish(ctx, &conn, shutdown);
		Ok(Arc::new(conn))
	}

	pub(crate) fn start(
		self,
		ctx: &Arc<AppContext>,
		token: &CancellationToken,
		demand: &Demand,
		on_demand: Option<Duration>,
		dialer: impl Dialer<C>,
	) -> eyre::Result<()> {
		let heartbeat = on_demand.is_none().then_some(self.heartbeat);
		if let Some(interval) = heartbeat {
			validate_heartbeat(interval)?;
		}
		let shutdown = token.child_token();
		let wait = on_demand.or(self.eager_wait).filter(|_| self.reconnect);
		let gate = demand.start(wait, shutdown.clone())?;
		let context = ctx.clone();
		let supervisor = async move {
			let _stop_waiters = shutdown.clone().drop_guard();
			// Only on-demand mode pauses dialing when the last waiter leaves.
			let requests = gate.as_deref().filter(|_| on_demand.is_some());
			let mut peer = self.peer;
			loop {
				let conn = self.connection.load_full().as_ref().clone();
				match run_session(&context, &conn, &self.udp_session, heartbeat, &shutdown, self.reconnect, peer).await {
					SessionTransition::Shutdown | SessionTransition::StopAfterLoss => return,
					SessionTransition::Reconnect => {}
				}

				let Some((next, next_peer)) = reconnect(requests, || {
					redial(
						peer,
						self.peer_resolver.as_ref(),
						&shutdown,
						self.initial_backoff,
						self.max_backoff,
						&dialer,
					)
				})
				.await
				else {
					return;
				};
				let Ok(ready) = Self::prepare_publication(&context, &shutdown, &dialer, next) else {
					return;
				};
				peer = next_peer;
				self.connection.store(ready);
				if let Some(gate) = &gate {
					gate.published();
				}
				info!(target: "tuic_out", %peer, "Reconnected");
			}
		};
		ctx.spawn(supervisor.in_current_span());
		Ok(())
	}
}

#[cfg(all(test, feature = "server"))]
mod tests {
	use tokio::{
		sync::{mpsc, oneshot},
		time::timeout,
	};
	use wind_core::AppHandle;

	use super::*;
	use crate::server::tests::DummyConn;

	const SECOND: Duration = Duration::from_secs(1);

	struct TestDialer(mpsc::UnboundedSender<oneshot::Sender<DummyConn>>);

	impl Dialer<DummyConn> for TestDialer {
		async fn dial(&self, _: SocketAddr) -> eyre::Result<DummyConn> {
			let (send, recv) = oneshot::channel();
			self.0.send(send).unwrap();
			Ok(recv.await.unwrap())
		}
	}

	fn supervisor() -> Supervisor<DummyConn> {
		Supervisor {
			connection: Arc::new(ArcSwap::from_pointee(DummyConn::already_closed())),
			udp_session: Cache::new(1),
			peer: SocketAddr::from(([127, 0, 0, 1], 443)),
			peer_resolver: None,
			heartbeat: SECOND,
			reconnect: true,
			initial_backoff: SECOND,
			max_backoff: 2 * SECOND,
			eager_wait: Some(30 * SECOND),
		}
	}

	#[tokio::test(start_paused = true)]
	async fn invalid_start_does_not_spawn_a_supervisor() {
		let app = AppHandle::new();
		let ctx = app.context();
		let token = ctx.child_token();
		let demand = Demand::default();
		let (send, _) = mpsc::unbounded_channel();
		let start = |on_demand| {
			Supervisor {
				heartbeat: Duration::ZERO,
				..supervisor()
			}
			.start(&ctx, &token, &demand, on_demand, TestDialer(send.clone()))
		};
		assert_eq!(
			start(None).unwrap_err().to_string(),
			"TUIC heartbeat interval must be positive"
		);
		assert_eq!(app.task_count(), 0);
		start(Some(SECOND)).unwrap();
		assert_eq!(
			start(Some(SECOND)).unwrap_err().to_string(),
			"TUIC supervisor already started"
		);
		assert_eq!(app.task_count(), 1);
		app.cancel();
		timeout(SECOND, app.wait()).await.unwrap();
	}

	#[tokio::test(start_paused = true)]
	async fn eager_dials_without_demand_and_both_modes_wake_waiters_after_publication() {
		for on_demand in [None, Some(5 * SECOND)] {
			let app = AppHandle::new();
			let demand = Demand::default();
			let mut supervisor = supervisor();
			if on_demand.is_some() {
				supervisor.heartbeat = Duration::ZERO;
			}
			let cell = supervisor.connection.clone();
			let old = cell.load_full();
			let (send, mut attempts) = mpsc::unbounded_channel();
			let ctx = app.context();
			supervisor
				.start(&ctx, &ctx.child_token(), &demand, on_demand, TestDialer(send))
				.unwrap();
			let first = timeout(SECOND, attempts.recv()).await;
			assert_eq!(first.is_err(), on_demand.is_some());
			let mut waiter = std::pin::pin!(demand.current(&cell));
			assert!(futures_util::poll!(&mut waiter).is_pending());
			let dial = match first {
				Ok(attempt) => attempt.unwrap(),
				Err(_) => timeout(SECOND, attempts.recv()).await.unwrap().unwrap(),
			};
			assert!(Arc::ptr_eq(&old, &cell.load_full()));
			assert!(dial.send(DummyConn::default()).is_ok());
			let ready = timeout(SECOND, waiter).await.unwrap().unwrap();
			assert!(!Arc::ptr_eq(&old, &ready));
			assert!(Arc::ptr_eq(&ready, &cell.load_full()));
			app.cancel();
			timeout(SECOND, app.wait()).await.unwrap();
		}
	}

	#[tokio::test(start_paused = true)]
	async fn shutdown_drops_dial_and_releases_waiters_without_publishing() {
		let app = AppHandle::new();
		let demand = Demand::default();
		let supervisor = supervisor();
		let cell = supervisor.connection.clone();
		let old = cell.load_full();
		let (send, mut attempts) = mpsc::unbounded_channel();
		let token = app.context().child_token();
		supervisor
			.start(&app.context(), &token, &demand, Some(5 * SECOND), TestDialer(send))
			.unwrap();
		let mut waiter = std::pin::pin!(demand.current(&cell));
		assert!(futures_util::poll!(&mut waiter).is_pending());
		let dial = timeout(SECOND, attempts.recv()).await.unwrap().unwrap();
		token.cancel();
		timeout(SECOND, app.wait()).await.unwrap();
		assert!(dial.is_closed());
		assert_eq!(waiter.await.err().unwrap().to_string(), "TUIC supervisor stopped");
		assert!(Arc::ptr_eq(&old, &cell.load_full()));
	}

	#[tokio::test(start_paused = true)]
	async fn disabled_reconnect_stops_after_loss_without_installing_a_gate() {
		let app = AppHandle::new();
		let demand = Demand::default();
		let (send, mut attempts) = mpsc::unbounded_channel();
		let ctx = app.context();
		let start = |on_demand| {
			Supervisor {
				reconnect: false,
				..supervisor()
			}
			.start(&ctx, &ctx.child_token(), &demand, on_demand, TestDialer(send.clone()))
		};
		start(Some(5 * SECOND)).unwrap();
		assert!(start(None).is_err());
		drop(send);
		timeout(SECOND, app.wait()).await.unwrap();
		assert!(matches!(demand.gate.get(), Some(None)));
		assert!(attempts.recv().await.is_none());
	}
}
