//! Session outcomes and heartbeat transitions shared by both QUIC backends.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use moka::future::Cache;
use tokio::io::AsyncReadExt as _;
use tokio_util::sync::CancellationToken;
use tracing::{Instrument as _, info, warn};
use wind_core::{AppContext, types::TargetAddr};
use wind_quic::QuicConnection;

use super::ClientTaskExt;
use crate::proto::{ClientProtoExt, UdpStream as TuicUdpStream};

mod policy;
pub(crate) use policy::SessionTransition;
use policy::{Heartbeat, SessionEnd};

/// Upper bound on a single TUIC UDP command frame read from a uni stream:
/// header (2) + command (8) + longest address (259) + max payload (`u16`).
const MAX_PACKET_FRAME: usize = crate::proto::MAX_PACKET_PREFIX + u16::MAX as usize;

/// The first replacement is dialed immediately. Each subsequent dial follows
/// the delay recorded for its preceding failure.
#[derive(Clone, Copy)]
enum ReconnectPhase {
	DialImmediately,
	Backoff(Duration),
}

pub(crate) fn next_backoff(current: Duration, max: Duration) -> Duration {
	current.saturating_mul(2).min(max)
}

pub(crate) async fn redial<C, F: Future<Output = Result<C, (SocketAddr, eyre::Report)>>>(
	mut peer: SocketAddr,
	shutdown: &CancellationToken,
	initial: Duration,
	max: Duration,
	mut attempt: impl FnMut(SocketAddr) -> F,
) -> Option<C> {
	let retry = async {
		let mut phase = ReconnectPhase::DialImmediately;
		loop {
			let delay_on_failure = match phase {
				ReconnectPhase::DialImmediately => initial,
				ReconnectPhase::Backoff(delay) => {
					tokio::time::sleep(delay).await;
					next_backoff(delay, max)
				}
			};
			match attempt(peer).await {
				Ok(connection) => return connection,
				Err((last_peer, error)) => {
					peer = last_peer;
					warn!(target: "tuic_out", %peer, "Reconnect failed: {error}; retrying in {delay_on_failure:?}");
					phase = ReconnectPhase::Backoff(delay_on_failure);
				}
			}
		}
	};
	tokio::select! {
		_ = shutdown.cancelled() => None,
		connection = retry => Some(connection),
	}
}

/// In heartbeat-free mode only pending TCP/UDP callers can request a
/// replacement. The existing supervisor owns every dial and ticket cache.
#[derive(Default)]
pub(crate) struct Demand {
	gate: std::sync::OnceLock<Arc<Gate>>,
}

pub(crate) struct Gate {
	request: tokio::sync::Notify,
	changed: tokio::sync::watch::Sender<()>,
	timeout: Duration,
	shutdown: CancellationToken,
}

impl Demand {
	pub(crate) fn enable(&self, timeout: Duration, shutdown: CancellationToken) -> eyre::Result<Arc<Gate>> {
		let gate = Arc::new(Gate {
			request: tokio::sync::Notify::new(),
			changed: tokio::sync::watch::channel(()).0,
			timeout,
			shutdown,
		});
		eyre::ensure!(self.gate.set(gate.clone()).is_ok(), "on-demand supervisor already started");
		Ok(gate)
	}

	pub(crate) async fn current<C: QuicConnection>(&self, cell: &arc_swap::ArcSwap<C>) -> eyre::Result<Arc<C>> {
		let Some(gate) = self.gate.get() else {
			return Ok(cell.load_full());
		};
		let get = async {
			loop {
				let conn = cell.load_full();
				// Keep using a live connection, including across path
				// migration.
				tokio::select! {
					biased;
					_ = conn.closed() => {}
					_ = std::future::ready(()) => return Ok(conn),
				}
				// Subscribe before rechecking the generation so publication
				// between the closed check and the wait cannot be missed.
				let mut changed = gate.changed.subscribe();
				if !Arc::ptr_eq(&conn, &cell.load_full()) {
					continue;
				}
				gate.request.notify_one();
				changed.changed().await?;
			}
		};
		tokio::select! {
			biased;
			_ = gate.shutdown.cancelled() => eyre::bail!("TUIC supervisor stopped"),
			result = tokio::time::timeout(gate.timeout, get) => result.map_err(|_| eyre::eyre!("TUIC reconnect timed out"))?,
		}
	}
}

/// Only one supervisor polls this future. Drop an in-progress backoff or
/// dial when its last caller cancels, then go back to sleep.
pub(crate) async fn reconnect<C, F: Future<Output = Option<C>>>(gate: Option<&Gate>, mut dial: impl FnMut() -> F) -> Option<C> {
	let Some(gate) = gate else { return dial().await };
	loop {
		while gate.changed.receiver_count() == 0 {
			tokio::select! {
				_ = gate.shutdown.cancelled() => return None,
				_ = gate.request.notified() => {}
			}
		}
		tokio::select! {
			biased;
			_ = gate.shutdown.cancelled() => return None,
			_ = gate.changed.closed() => continue,
			conn = dial() => return conn,
		}
	}
}

impl Gate {
	pub(crate) fn published(&self) {
		self.changed.send_replace(());
	}
}

/// Run the accept loops and stop all session children before allowing a
/// reconnect.
pub(crate) async fn run_session<C: QuicConnection>(
	ctx: &Arc<AppContext>,
	conn: &C,
	udp_session: &Cache<u16, Arc<TuicUdpStream<C>>>,
	heartbeat: Option<Duration>,
	shutdown: &CancellationToken,
	reconnect: bool,
	peer: SocketAddr,
) -> SessionTransition {
	let end = {
		let session = shutdown.child_token();
		let _stop_children = session.clone().drop_guard();
		poll_session(ctx, conn, udp_session, heartbeat, session, shutdown).await
	};
	let end = match end {
		Ok(end) => end,
		Err(error) => {
			warn!(target: "tuic_out", %peer, "Session ended with error: {error:?}");
			SessionEnd::Lost
		}
	};
	let transition = SessionTransition::decide(end, shutdown.is_cancelled(), reconnect);
	let reason: &[u8] = match transition {
		SessionTransition::Shutdown => b"client shutdown",
		SessionTransition::StopAfterLoss => {
			warn!(target: "tuic_out", %peer, "Reconnect disabled; connection will not be re-established");
			b"client connection lost"
		}
		SessionTransition::Reconnect => {
			if heartbeat.is_some() {
				warn!(target: "tuic_out", %peer, "Connection lost, attempting to reconnect");
			} else {
				info!(target: "tuic_out", %peer, "Connection closed, waiting for demand");
			}
			b"reconnecting"
		}
	};
	// The supervisor closes the old connection before it may publish a
	// replacement.
	conn.close(0, reason);
	transition
}

impl Heartbeat {
	fn observe(self, result: eyre::Result<()>) -> Self {
		let next = self.advance(result.is_ok());
		match (self, result) {
			(Self::Retrying(previous), Ok(())) if previous > 0 => {
				info!(target: "tuic_out", "Heartbeat succeeded after {previous} failures");
			}
			(Self::Healthy | Self::Retrying(_), Err(error)) => {
				let failures = next.failures();
				info!(target: "tuic_out", "Heartbeat failed ({failures}/{}): {error}", policy::FAILURE_LIMIT);
			}
			_ => {}
		}
		next
	}
}

// No timer or periodic wakeup when heartbeats are disabled. The session
// still drives incoming streams, loss detection and cancellation.
async fn heartbeat_tick(timer: &mut Option<tokio::time::Interval>) {
	match timer {
		Some(timer) => {
			timer.tick().await;
		}
		None => std::future::pending().await,
	}
}

/// Drive one connection's heartbeat and incoming-stream handling until the
/// connection drops, heartbeats fail repeatedly, or shutdown fires.
async fn poll_session<C: QuicConnection>(
	ctx: &Arc<AppContext>,
	conn: &C,
	udp_session: &Cache<u16, Arc<TuicUdpStream<C>>>,
	heartbeat_interval: Option<Duration>,
	session_cancel: CancellationToken,
	shutdown: &CancellationToken,
) -> eyre::Result<SessionEnd> {
	let (mut datagram_rx, mut bi_rx, mut uni_rx) = conn.handle_incoming(ctx.clone(), session_cancel.clone()).await?;

	let mut hb_interval = heartbeat_interval.map(tokio::time::interval);
	let mut heartbeat = Heartbeat::initial();
	if let Some(timer) = &mut hb_interval {
		timer.tick().await;
	}

	loop {
		tokio::select! {
			_ = shutdown.cancelled() => {
				info!(target: "tuic_out", "Session poll cancelled");
				return Ok(SessionEnd::Shutdown);
			}
			_ = conn.closed() => {
				info!(target: "tuic_out", "Connection closed");
				return Ok(SessionEnd::Lost);
			}
			_ = heartbeat_tick(&mut hb_interval) => {
				heartbeat = heartbeat.observe(conn.send_heartbeat().await);
				if heartbeat == Heartbeat::Lost {
					return Ok(SessionEnd::Lost);
				}
			}
			Some(_) = bi_rx.recv() => {
				warn!(target: "tuic_out", "Received bi-directional stream on Outbound");
			}
			Some(buf) = datagram_rx.recv() => {
				info!(target: "tuic_out", "Received datagram: {} bytes", buf.len());
				dispatch_incoming_udp(udp_session, buf).await;
			}
			Some(mut recv) = uni_rx.recv() => {
				// QUIC relay mode delivers UDP responses on uni streams; read
				// (bounded) and feed the matching association, mirroring the
				// datagram path above.
				let udp_session = udp_session.clone();
				let read_cancel = session_cancel.clone();
				ctx.tasks.spawn(
					async move {
						let mut data = Vec::new();
						let mut limited = (&mut recv).take(MAX_PACKET_FRAME as u64);
						tokio::select! {
							_ = read_cancel.cancelled() => {}
							result = limited.read_to_end(&mut data) => match result {
								Ok(_) => dispatch_incoming_udp(&udp_session, bytes::Bytes::from(data)).await,
								Err(e) => warn!(target: "tuic_out", "Failed to read UDP stream: {e}"),
							}
						}
					}
					.in_current_span(),
				);
			}
		}
	}
}

/// Decode one incoming `Packet` command (from a datagram or a uni stream) and
/// deliver the reassembled packet to the matching UDP association.
pub(crate) async fn dispatch_incoming_udp<C: QuicConnection>(
	udp_session: &Cache<u16, Arc<TuicUdpStream<C>>>,
	mut buf: bytes::Bytes,
) {
	let header = match crate::proto::decode_header(&mut buf, "datagram") {
		Ok(h) => h,
		Err(e) => {
			warn!(target: "tuic_out", "Failed to decode header: {e}");
			return;
		}
	};

	if header != crate::wire::CommandTag::Packet {
		warn!(target: "tuic_out", "Received non-Packet command in datagram: {header:?}");
		return;
	}
	let (
		crate::wire::Packet {
			assoc_id,
			pkt_id,
			frag_total,
			frag_id,
			size,
		},
		addr,
		payload,
	) = match crate::proto::decode_packet(&mut buf) {
		Ok(packet) => packet,
		Err(e) => {
			warn!(target: "tuic_out", "Failed to decode UDP packet: {e}");
			return;
		}
	};
	let has_address = addr.is_some();
	let target = addr.unwrap_or(TargetAddr::IPv4(std::net::Ipv4Addr::UNSPECIFIED, 0));

	// `frag_id` is a raw wire byte, so widen it before the 1-based display:
	// `frag_id + 1` overflows `u8` for a peer-sent `0xFF` (panic under
	// `overflow-checks`, silent wrap to `0` in release).
	if has_address {
		info!(target: "tuic_out", "Received UDP packet: assoc={assoc_id:#06x}, pkt={pkt_id}, frag={}/{frag_total}, size={size}, target={target}",
			u16::from(frag_id) + 1);
	} else {
		info!(target: "tuic_out", "Received UDP fragment: assoc={assoc_id:#06x}, pkt={pkt_id}, frag={}/{frag_total}, size={size} (no address - non-first fragment)",
			u16::from(frag_id) + 1);
	}

	if let Some(tuic_udp_stream) = udp_session.get(&assoc_id).await {
		let complete_packet = if frag_total > 1 {
			tuic_udp_stream
				.process_fragment(assoc_id, pkt_id, frag_total, frag_id, payload, None, target)
				.await
		} else {
			Some(wind_core::udp::UdpPacket {
				source: None,
				target,
				payload,
			})
		};

		if let Some(packet) = complete_packet
			&& let Err(e) = tuic_udp_stream.receive_packet(packet).await
		{
			warn!(target: "tuic_out", "Failed to send packet to UDP session {assoc_id:#06x}: {e}");
		}
	} else {
		warn!(target: "tuic_out", "Received UDP packet for unknown association {assoc_id:#06x}");
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[tokio::test(start_paused = true)]
	async fn redial_is_immediate_then_backs_off_and_reuses_the_resolved_peer() {
		let start = tokio::time::Instant::now();
		let original = SocketAddr::from(([127, 0, 0, 1], 1));
		let resolved = SocketAddr::from(([127, 0, 0, 1], 2));
		let mut calls = Vec::new();
		let result = redial(
			original,
			&CancellationToken::new(),
			Duration::from_secs(2),
			Duration::from_secs(3),
			|peer| {
				calls.push((start.elapsed().as_secs(), peer));
				std::future::ready(if calls.len() == 4 {
					Ok(42)
				} else {
					Err((resolved, eyre::eyre!("dial failed")))
				})
			},
		)
		.await;
		assert_eq!(result, Some(42));
		assert_eq!(calls, [(0, original), (2, resolved), (5, resolved), (8, resolved)]);
	}

	#[tokio::test]
	async fn shutdown_drops_a_pending_redial() {
		let token = CancellationToken::new();
		let (started, wait) = tokio::sync::oneshot::channel();
		let mut started = Some(started);
		let dial = redial(
			SocketAddr::from(([127, 0, 0, 1], 1)),
			&token,
			Duration::from_secs(1),
			Duration::from_secs(2),
			|_| {
				started.take().unwrap().send(()).unwrap();
				std::future::pending::<Result<(), _>>()
			},
		);
		let cancel = async {
			wait.await.unwrap();
			token.cancel();
		};
		let (result, ()) = tokio::join!(dial, cancel);
		assert!(result.is_none());
	}

	#[test]
	fn shutdown_wins_over_reconnect_after_loss() {
		use SessionTransition::*;
		for enabled in [true, false] {
			assert_eq!(SessionTransition::decide(SessionEnd::Shutdown, false, enabled), Shutdown);
			assert_eq!(SessionTransition::decide(SessionEnd::Lost, true, enabled), Shutdown);
		}
		assert_eq!(SessionTransition::decide(SessionEnd::Lost, false, false), StopAfterLoss);
		assert_eq!(SessionTransition::decide(SessionEnd::Lost, false, true), Reconnect);
	}

	#[tokio::test(start_paused = true)]
	async fn cancelled_demand_stops_redial_until_the_next_request() {
		let demand = Demand::default();
		let shutdown = CancellationToken::new();
		let gate = demand.enable(Duration::from_secs(1), shutdown.clone()).unwrap();
		let (started, mut attempts) = tokio::sync::mpsc::unbounded_channel();
		let task = tokio::spawn({
			let gate = gate.clone();
			async move {
				reconnect(Some(&gate), || {
					let (drop_sender, dropped) = tokio::sync::oneshot::channel::<()>();
					started.send(dropped).unwrap();
					async move {
						let _guard = drop_sender;
						std::future::pending::<Option<()>>().await
					}
				})
				.await
			}
		});
		let first = gate.changed.subscribe();
		let second = gate.changed.subscribe();
		gate.request.notify_one();
		let mut dropped = attempts.recv().await.unwrap();
		drop(first);
		tokio::task::yield_now().await;
		assert!(matches!(
			dropped.try_recv(),
			Err(tokio::sync::oneshot::error::TryRecvError::Empty)
		));
		drop(second);
		assert!(dropped.await.is_err());
		gate.request.notify_one();
		assert!(tokio::time::timeout(Duration::from_secs(2), attempts.recv()).await.is_err());
		let _next = gate.changed.subscribe();
		gate.request.notify_one();
		let dropped = attempts.recv().await.unwrap();
		shutdown.cancel();
		assert!(task.await.unwrap().is_none());
		assert!(dropped.await.is_err());
	}

	#[tokio::test(start_paused = true)]
	async fn disabled_heartbeat_never_ticks() {
		let period = Duration::from_secs(3);
		let mut enabled = Some(tokio::time::interval(period));
		heartbeat_tick(&mut enabled).await;
		let start = tokio::time::Instant::now();
		heartbeat_tick(&mut enabled).await;
		assert_eq!(start.elapsed(), period);
		assert!(tokio::time::timeout(10 * period, heartbeat_tick(&mut None)).await.is_err());
	}

	#[test]
	fn heartbeat_send_outcomes_match_the_failure_history() {
		for mask in 0..=u8::MAX {
			let outcomes: [bool; 8] = std::array::from_fn(|i| mask & (1 << i) != 0);
			let mut state = Heartbeat::initial();
			for (i, &ok) in outcomes.iter().enumerate() {
				state = state.observe(if ok { Ok(()) } else { Err(eyre::eyre!("send failed")) });
				let history = &outcomes[..=i];
				let expected = if history.windows(3).any(|window| window == [false; 3]) {
					Heartbeat::Lost
				} else if ok {
					Heartbeat::Healthy
				} else {
					Heartbeat::Retrying(history.iter().rev().take_while(|&&success| !success).count() as u8)
				};
				assert_eq!(state, expected, "{history:?}");
			}
		}
	}
}
