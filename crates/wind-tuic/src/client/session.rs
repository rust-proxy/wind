//! Session outcomes and heartbeat transitions shared by both QUIC backends.

use std::{net::SocketAddr, pin::Pin, sync::Arc, time::Duration};

use moka::future::Cache;
use tokio::io::AsyncReadExt as _;
use tokio_util::sync::CancellationToken;
use tracing::{Instrument as _, info, warn};
use wind_core::{AppContext, SendFuture, types::TargetAddr};
use wind_quic::QuicConnection;

use super::ClientTaskExt;
use crate::proto::{ClientProtoExt, UdpRelayMode, UdpStream as TuicUdpStream};

mod policy;
pub(crate) mod supervisor;
use policy::{Heartbeat, SessionEnd, SessionTransition};

/// Upper bound on a single TUIC UDP command frame read from a uni stream:
/// header (2) + command (8) + longest address (259) + max payload (`u16`).
const MAX_PACKET_FRAME: usize = crate::proto::MAX_PACKET_PREFIX + u16::MAX as usize;

/// Resolve the server address before each reconnect attempt. The first dial
/// uses the supplied peer. On lookup failure the supervisor keeps the last
/// resolved address, even across successful reconnects.
pub type PeerResolver = Arc<dyn Fn() -> Pin<Box<dyn SendFuture<Result<SocketAddr, String>>>> + Send + Sync + 'static>;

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

async fn redial<C>(
	mut peer: SocketAddr,
	resolver: Option<&PeerResolver>,
	shutdown: &CancellationToken,
	initial: Duration,
	max: Duration,
	dialer: &impl supervisor::Dialer<C>,
) -> Option<(C, SocketAddr)> {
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
			if let Some(resolve) = resolver {
				match resolve().await {
					Ok(addr) => peer = addr,
					Err(error) => warn!(target: "tuic_out", "Peer re-resolution failed: {error}; reusing {peer}"),
				}
			}
			dialer.prepare_reconnect(peer).await;
			match dialer.dial(peer).await {
				Ok(connection) => return (connection, peer),
				Err(error) => {
					warn!(target: "tuic_out", %peer, "Reconnect failed: {error}; retrying in {delay_on_failure:?}");
					phase = ReconnectPhase::Backoff(delay_on_failure);
				}
			}
		}
	};
	tokio::select! {
		biased;
		_ = shutdown.cancelled() => None,
		connection = retry => Some(connection),
	}
}

/// In heartbeat-free mode only pending TCP/UDP callers can request a
/// replacement. The existing supervisor owns every dial and ticket cache.
#[derive(Default)]
pub(crate) struct Demand {
	// Unset before start. Even a supervisor without waiters must claim
	// the connection's accept loops exactly once.
	gate: std::sync::OnceLock<Option<Arc<Gate>>>,
}

struct Gate {
	request: tokio::sync::Notify,
	changed: tokio::sync::watch::Sender<()>,
	timeout: Duration,
	shutdown: CancellationToken,
}

impl Demand {
	fn start(&self, timeout: Option<Duration>, shutdown: CancellationToken) -> eyre::Result<Option<Arc<Gate>>> {
		let gate = timeout.map(|timeout| {
			Arc::new(Gate {
				request: tokio::sync::Notify::new(),
				changed: tokio::sync::watch::channel(()).0,
				timeout,
				shutdown,
			})
		});
		eyre::ensure!(self.gate.set(gate.clone()).is_ok(), "TUIC supervisor already started");
		Ok(gate)
	}

	pub(crate) async fn current<C: QuicConnection>(&self, cell: &arc_swap::ArcSwap<C>) -> eyre::Result<Arc<C>> {
		let Some(Some(gate)) = self.gate.get() else {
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
async fn reconnect<C, F: Future<Output = Option<C>>>(gate: Option<&Gate>, mut dial: impl FnMut() -> F) -> Option<C> {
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
	fn published(&self) {
		self.changed.send_replace(());
	}
}

/// Run the accept loops and stop all session children before allowing a
/// reconnect.
async fn run_session<C: QuicConnection>(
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

async fn drive_heartbeats<C: QuicConnection>(conn: &C, interval: Option<Duration>) {
	let mut timer = interval.map(tokio::time::interval);
	if let Some(timer) = &mut timer {
		timer.tick().await;
		// A stream heartbeat can wait for credit across several ticks.
		timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
	}
	let mut heartbeat = Heartbeat::initial();
	loop {
		heartbeat_tick(&mut timer).await;
		heartbeat = heartbeat.observe(conn.send_heartbeat().await);
		if heartbeat == Heartbeat::Lost {
			return;
		}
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

	// Keep one in-flight heartbeat across incoming replies. Dropping the
	// session cancels a pending stream open or write along with the timer.
	let mut heartbeats = std::pin::pin!(drive_heartbeats(conn, heartbeat_interval));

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
			_ = &mut heartbeats => return Ok(SessionEnd::Lost),
			Some(_) = bi_rx.recv() => {
				warn!(target: "tuic_out", "Received bi-directional stream on Outbound");
			}
			Some(buf) = datagram_rx.recv() => {
				info!(target: "tuic_out", "Received datagram: {} bytes", buf.len());
				dispatch_incoming_udp(udp_session, buf, UdpRelayMode::Native).await;
			}
			Some(mut recv) = uni_rx.recv() => {
				// QUIC relay mode delivers UDP responses on uni streams; read
				// (bounded) and feed the matching association, mirroring the
				// datagram path above.
				let udp_session = udp_session.clone();
				let read_cancel = session_cancel.clone();
				ctx.spawn(
					async move {
						let mut data = Vec::new();
						let mut limited = (&mut recv).take(MAX_PACKET_FRAME as u64);
						tokio::select! {
							_ = read_cancel.cancelled() => {}
							result = limited.read_to_end(&mut data) => match result {
								Ok(_) => dispatch_incoming_udp(&udp_session, bytes::Bytes::from(data), UdpRelayMode::Quic).await,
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
	transport: UdpRelayMode,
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

		let Some(packet) = complete_packet else { return };
		// DATAGRAMs run on the session loop. Only a dedicated uni-stream
		// reader can wait for this association without stalling all others.
		let result = match transport {
			UdpRelayMode::Native => tuic_udp_stream.try_receive_datagram(packet),
			UdpRelayMode::Quic => tuic_udp_stream.receive_packet(packet).await,
		};
		if let Err(e) = result {
			warn!(target: "tuic_out", "Failed to send packet to UDP session {assoc_id:#06x}: {e}");
		}
	} else {
		warn!(target: "tuic_out", "Received UDP packet for unknown association {assoc_id:#06x}");
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	#[cfg(feature = "server")]
	use crate::server::tests::DummyConn;

	#[cfg(feature = "server")]
	fn frame(assoc_id: u16, pkt_id: u16, frag_total: u8, frag_id: u8, value: u8) -> bytes::Bytes {
		crate::proto::packet_datagram(
			crate::wire::Packet {
				assoc_id,
				pkt_id,
				frag_total,
				frag_id,
				size: 1,
			},
			(frag_id == 0).then_some(&TargetAddr::IPv4(std::net::Ipv4Addr::LOCALHOST, 53)),
			&[value],
		)
		.unwrap()
	}

	#[cfg(feature = "server")]
	#[tokio::test]
	async fn uni_stream_waits_for_association_capacity() {
		let sessions = Cache::new(1);
		let (tx, mut rx) = tokio::sync::mpsc::channel(1);
		sessions
			.insert(1, Arc::new(TuicUdpStream::new(DummyConn::default(), 1, tx)))
			.await;
		dispatch_incoming_udp(&sessions, frame(1, 0, 1, 0, 0), UdpRelayMode::Native).await;
		let mut pending = std::pin::pin!(dispatch_incoming_udp(&sessions, frame(1, 1, 1, 0, 1), UdpRelayMode::Quic));
		assert!(futures_util::poll!(&mut pending).is_pending());
		assert_eq!(rx.try_recv().unwrap().payload.as_ref(), &[0]);
		pending.await;
		assert_eq!(rx.try_recv().unwrap().payload.as_ref(), &[1]);
	}

	#[cfg(feature = "server")]
	#[tokio::test(start_paused = true)]
	async fn pending_stream_heartbeat_does_not_block_replies_or_shutdown() {
		let app = wind_core::AppHandle::new();
		let ctx = app.context();
		let shutdown = CancellationToken::new();
		let started = CancellationToken::new();
		let dropped = CancellationToken::new();
		let (input, datagrams) = tokio::sync::mpsc::unbounded_channel();
		let conn = DummyConn::with_blocked_heartbeat(datagrams, started.clone(), dropped.clone());
		let sessions = Cache::new(1);
		let (tx, mut rx) = tokio::sync::mpsc::channel(1);
		sessions.insert(1, Arc::new(TuicUdpStream::new(conn.clone(), 1, tx))).await;
		let peer = SocketAddr::from(([127, 0, 0, 1], 443));
		let session = run_session(&ctx, &conn, &sessions, Some(Duration::from_millis(50)), &shutdown, true, peer);
		let drive = async {
			started.cancelled().await;
			input.send(frame(1, 0, 1, 0, 42)).unwrap();
			assert_eq!(rx.recv().await.unwrap().payload.as_ref(), &[42]);
			assert!(!dropped.is_cancelled());
			shutdown.cancel();
		};
		let (transition, ()) = tokio::time::timeout(Duration::from_secs(1), async { tokio::join!(session, drive) })
			.await
			.expect("stream credit blocked the session");
		assert_eq!(transition, SessionTransition::Shutdown);
		assert!(dropped.is_cancelled());
		tokio::time::timeout(Duration::from_secs(1), app.wait()).await.unwrap();
	}

	#[cfg(feature = "server")]
	#[tokio::test(start_paused = true)]
	async fn full_association_does_not_block_datagrams_heartbeats_or_shutdown() {
		use tokio::sync::mpsc;

		let app = wind_core::AppHandle::new();
		let ctx = app.context();
		let shutdown = CancellationToken::new();
		let (input, datagrams) = mpsc::unbounded_channel();
		let conn = DummyConn::with_datagrams(datagrams);
		let sessions = Cache::new(2);
		let (slow_tx, mut slow) = mpsc::channel(1);
		let (fast_tx, mut fast) = mpsc::channel(1);
		// A client using uni streams can still receive DATAGRAM replies.
		let stream = TuicUdpStream::new(conn.clone(), 1, slow_tx).with_relay_mode(UdpRelayMode::Quic);
		sessions.insert(1, Arc::new(stream)).await;
		sessions
			.insert(2, Arc::new(TuicUdpStream::new(conn.clone(), 2, fast_tx)))
			.await;
		let send = |assoc_id, pkt_id, frag_total, frag_id, value| {
			input.send(frame(assoc_id, pkt_id, frag_total, frag_id, value)).unwrap();
		};
		let peer = SocketAddr::from(([127, 0, 0, 1], 443));
		let heartbeat = Some(Duration::from_millis(50));
		let session = run_session(&ctx, &conn, &sessions, heartbeat, &shutdown, true, peer);
		let drive = async {
			send(1, 0, 1, 0, 0);
			send(1, 1, 1, 0, 1);
			send(1, 2, 2, 0, 2);
			send(1, 2, 2, 1, 3);
			// The loop sees both overflow cases before this packet.
			send(2, 0, 1, 0, 4);
			assert_eq!(fast.recv().await.unwrap().payload.as_ref(), &[4]);
			conn.heartbeat_sent.notified().await;
			assert_eq!(slow.try_recv().unwrap().payload.as_ref(), &[0]);

			send(1, 3, 2, 0, 5);
			send(1, 3, 2, 1, 6);
			send(1, 4, 1, 0, 7);
			send(2, 1, 1, 0, 8);
			assert_eq!(fast.recv().await.unwrap().payload.as_ref(), &[8]);
			shutdown.cancel();
		};
		let (transition, ()) = tokio::time::timeout(Duration::from_secs(1), async { tokio::join!(session, drive) })
			.await
			.expect("a full UDP association stalled the session");
		assert_eq!(transition, SessionTransition::Shutdown);
		assert_eq!(slow.try_recv().unwrap().payload.as_ref(), &[5, 6]);
		tokio::time::timeout(Duration::from_secs(1), app.wait()).await.unwrap();
	}

	#[tokio::test(start_paused = true)]
	async fn redial_is_immediate_then_backs_off_and_reuses_the_resolved_peer() {
		use std::sync::atomic::{AtomicUsize, Ordering};

		struct Retry {
			start: tokio::time::Instant,
			calls: std::sync::Mutex<Vec<(u64, SocketAddr)>>,
		}
		impl supervisor::Dialer<u8> for Retry {
			async fn dial(&self, peer: SocketAddr) -> eyre::Result<u8> {
				let mut calls = self.calls.lock().unwrap();
				calls.push((self.start.elapsed().as_secs(), peer));
				eyre::ensure!(calls.len() == 4, "dial failed");
				Ok(42)
			}
		}
		let peer = SocketAddr::from(([127, 0, 0, 1], 1));
		let resolved = SocketAddr::from(([127, 0, 0, 1], 2));
		let lookups = Arc::new(AtomicUsize::new(0));
		let resolver: PeerResolver = {
			let lookups = lookups.clone();
			Arc::new(move || {
				let first = lookups.fetch_add(1, Ordering::Relaxed) == 0;
				Box::pin(async move { if first { Ok(resolved) } else { Err("lookup failed".into()) } })
			})
		};
		let retry = Retry {
			start: tokio::time::Instant::now(),
			calls: Default::default(),
		};
		let result = redial(
			peer,
			Some(&resolver),
			&CancellationToken::new(),
			Duration::from_secs(2),
			Duration::from_secs(3),
			&retry,
		)
		.await;
		assert_eq!(result, Some((42, resolved)));
		assert_eq!(lookups.load(Ordering::Relaxed), 4);
		assert_eq!(
			retry.calls.into_inner().unwrap(),
			[(0, resolved), (2, resolved), (5, resolved), (8, resolved)]
		);
	}

	#[tokio::test]
	async fn shutdown_drops_a_pending_redial() {
		struct Pending(tokio::sync::Notify);
		impl supervisor::Dialer<()> for Pending {
			async fn dial(&self, _: SocketAddr) -> eyre::Result<()> {
				self.0.notify_one();
				std::future::pending().await
			}
		}
		let token = CancellationToken::new();
		let pending = Pending(tokio::sync::Notify::new());
		let dial = redial(
			SocketAddr::from(([127, 0, 0, 1], 1)),
			None,
			&token,
			Duration::from_secs(1),
			Duration::from_secs(2),
			&pending,
		);
		let cancel = async {
			pending.0.notified().await;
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
		let gate = demand.start(Some(Duration::from_secs(1)), shutdown.clone()).unwrap().unwrap();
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
