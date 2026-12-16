//! quiche / tokio-quiche backend.
//!
//! tokio-quiche is sans-IO and callback-driven, so this backend runs a generic
//! [`BridgeDriver`] in the per-connection worker and exposes the handle-based
//! [`QuicConnection`](crate::traits::QuicConnection) surface via channels. See
//! [`driver`] for the bridge mechanics.

pub mod conn;
pub mod driver;
pub mod stream;
pub mod tls;

use std::{
	net::{Ipv4Addr, Ipv6Addr, SocketAddr},
	sync::Arc,
};

pub use conn::QuicheConnection;
use futures_util::StreamExt as _;
pub use stream::{QuicheRecv, QuicheSend};
pub use tls::CertStore;
use tokio::{net::UdpSocket, sync::mpsc};
use tokio_quiche::{
	ConnectionParams,
	metrics::DefaultMetrics,
	quic::connect_with_config,
	settings::{BbrParamsField, CertificateKind, Hooks, QuicSettings, TlsCertificatePaths},
	socket::Socket,
};
use tracing::warn;

use crate::{
	config::{CertSource, ClientTlsConfig, QuicheTransport, ServerTlsConfig, TransportConfig},
	error::QuicError,
	quiche::driver::BridgeDriver,
};

/// Map the shared congestion-control selector onto a quiche cc-algorithm name.
fn cc_name(cc: crate::QuicCongestionControl) -> &'static str {
	use crate::QuicCongestionControl::*;
	match cc {
		Default | Cubic => "cubic",
		Bbr => "bbr",
		BbrV2 => "bbr2",
		Reno => "reno",
	}
}

/// Convert the backend-neutral [`Bbr2gcConfig`](crate::config::Bbr2gcConfig)
/// onto quiche's native experimental `BbrParams`.
pub fn quiche_bbr_params(c: &crate::config::Bbr2gcConfig) -> tokio_quiche::quiche::BbrParams {
	use tokio_quiche::quiche::BbrBwLoReductionStrategy as QuicheStrategy;

	use crate::config::BbrBwLoReductionStrategy as Strategy;
	tokio_quiche::quiche::BbrParams {
		startup_cwnd_gain: c.startup_cwnd_gain,
		startup_pacing_gain: c.startup_pacing_gain,
		full_bw_threshold: c.full_bw_threshold,
		startup_full_bw_rounds: c.startup_full_bw_rounds,
		startup_full_loss_count: c.startup_full_loss_count,
		drain_cwnd_gain: c.drain_cwnd_gain,
		drain_pacing_gain: c.drain_pacing_gain,
		enable_reno_coexistence: c.enable_reno_coexistence,
		enable_overestimate_avoidance: c.enable_overestimate_avoidance,
		choose_a0_point_fix: c.choose_a0_point_fix,
		probe_bw_probe_up_pacing_gain: c.probe_bw_probe_up_pacing_gain,
		probe_bw_probe_down_pacing_gain: c.probe_bw_probe_down_pacing_gain,
		probe_bw_cwnd_gain: c.probe_bw_cwnd_gain,
		probe_bw_up_cwnd_gain: c.probe_bw_up_cwnd_gain,
		probe_rtt_pacing_gain: c.probe_rtt_pacing_gain,
		probe_rtt_cwnd_gain: c.probe_rtt_cwnd_gain,
		max_probe_up_queue_rounds: c.max_probe_up_queue_rounds,
		loss_threshold: c.loss_threshold,
		use_bytes_delivered_for_inflight_hi: c.use_bytes_delivered_for_inflight_hi,
		decrease_startup_pacing_at_end_of_round: c.decrease_startup_pacing_at_end_of_round,
		bw_lo_reduction_strategy: c.bw_lo_reduction_strategy.map(|s| match s {
			Strategy::Default => QuicheStrategy::Default,
			Strategy::MinRtt => QuicheStrategy::MinRttReduction,
			Strategy::Inflight => QuicheStrategy::InflightReduction,
			Strategy::Cwnd => QuicheStrategy::CwndReduction,
		}),
		ignore_app_limited_for_no_bandwidth_growth: c.ignore_app_limited_for_no_bandwidth_growth,
		initial_pacing_rate_bytes_per_second: c.initial_pacing_rate_bytes_per_second.map(|b| b.0),
		scale_pacing_rate_by_mss: c.scale_pacing_rate_by_mss,
		disable_probe_down_early_exit: c.disable_probe_down_early_exit,
		time_sent_set_to_now: c.time_sent_set_to_now,
		min_cwnd_packets: None,
		rtt_jump_detector: None,
	}
}

fn quic_settings(t: QuicheTransport<'_>) -> QuicSettings {
	let mut s = QuicSettings::default();
	s.max_idle_timeout = t.common.max_idle_timeout;
	s.initial_max_streams_bidi = t.common.max_concurrent_bidi_streams;
	s.initial_max_streams_uni = t.common.max_concurrent_uni_streams;
	s.cc_algorithm = cc_name(t.common.congestion).to_string();
	s.send_window = Some(t.send_window);
	s.initial_max_data = t.init_conn_receive_window;
	s.initial_max_stream_data_bidi_local = t.init_stream_receive_window;
	s.initial_max_stream_data_bidi_remote = t.init_stream_receive_window;
	s.initial_max_stream_data_uni = t.init_stream_receive_window;
	if let Some(max_conn) = t.max_conn_receive_window {
		s.max_connection_window = max_conn;
	}
	if let Some(max_stream) = t.max_stream_receive_window {
		s.max_stream_window = max_stream;
	}
	// Sending remains possible when only the peer advertises DATAGRAM.
	s.enable_dgram = t.common.enable_datagram;
	s.enable_early_data = t.enable_0rtt;
	s.alpn = t.alpn.to_vec();
	if let Some(verify) = t.verify_peer {
		s.verify_peer = verify;
	}

	// Per-algorithm congestion-control tuning. `None` leaves quiche's default.
	let cc = t.cc;
	if let Some(limit) = cc.max_outstanding_sent_packets {
		s.max_outstanding_sent_packets = Some(limit.get());
	}
	if let Some(packets) = cc.initial_cwnd_packets {
		s.initial_congestion_window_packets = packets;
	} else if let Some(bytes) = cc.initial_cwnd_bytes {
		// Quiche multiplies the packet count by its send payload size in usize.
		// Keep byte-based windows within the BBR2 backend's 20,000-packet
		// ceiling.
		let packets = bytes / s.max_send_udp_payload_size as u64;
		s.initial_congestion_window_packets = packets.clamp(1, 20_000) as usize;
	}
	if let Some(pacing) = cc.pacing {
		s.enable_pacing = pacing;
	}
	if let Some(rate) = cc.max_pacing_rate {
		s.max_pacing_rate = Some(rate);
	}
	if let Some(hystart) = cc.hystart {
		s.enable_hystart = hystart;
	}
	if let Some(fix) = cc.cubic_idle_restart_fix {
		s.enable_cubic_idle_restart_fix = fix;
	}
	if let Some(bbr) = &cc.bbr {
		s.custom_bbr_params = BbrParamsField(Some(quiche_bbr_params(bbr)));
	}
	s
}

// A 64 KiB UDP buffer fills in under 1 ms at 700 Mbit/s. Leave room for
// bursts while the reader is off CPU, before quiche can see the packets.
fn tune_datagram_receive_buffer(socket: &UdpSocket, transport: &TransportConfig) {
	const TARGET: usize = 2 * 1024 * 1024;
	if !transport.enable_datagram {
		return;
	}
	let socket = socket2::SockRef::from(socket);
	if socket.recv_buffer_size().is_ok_and(|size| size < TARGET)
		&& let Err(error) = socket.set_recv_buffer_size(TARGET)
	{
		tracing::debug!(%error, "could not increase quiche UDP receive buffer");
	}
}

/// A quiche server acceptor yielding established [`QuicheConnection`]s.
///
/// The listener loop runs in a background task; handshakes complete off-loop
/// and established handles arrive on this channel.
pub struct QuicheAcceptor {
	rx: mpsc::UnboundedReceiver<QuicheConnection>,
	local_addr: SocketAddr,
}

impl QuicheAcceptor {
	/// The local address the listener is bound to.
	pub fn local_addr(&self) -> SocketAddr {
		self.local_addr
	}

	/// Accept the next established connection. Returns `None` once the listener
	/// has stopped.
	pub async fn accept(&mut self) -> Option<QuicheConnection> {
		self.rx.recv().await
	}
}

/// Take the connection stream `tokio_quiche::listen` produced for a listening
/// socket.
///
/// `listen` yields one stream per input socket and [`bind_server`] passes
/// exactly one, so this cannot fail today; returning an error instead of
/// indexing the list keeps a future zero-socket call from panicking.
fn take_listener<M: tokio_quiche::metrics::Metrics>(
	mut listeners: Vec<tokio_quiche::QuicConnectionStream<M>>,
) -> Result<tokio_quiche::QuicConnectionStream<M>, QuicError> {
	listeners
		.pop()
		.ok_or_else(|| QuicError::Endpoint("tokio-quiche listen returned no connection stream".into()))
}

/// Bind a quiche server listener on `addr`.
///
/// The quiche backend loads TLS credentials from file paths, so `tls_cfg` must
/// use [`CertSource::PemPaths`].
///
/// When `cert_store` is `Some`, a per-handshake [`ConnectionHook`] serves the
/// store's *current* certificate, enabling live rotation (e.g. ACME renewal)
/// without restarting the listener. The certificate files in `tls_cfg` are
/// still required by tokio-quiche's API, but the hook supersedes them for the
/// actual TLS context.
///
/// [`ConnectionHook`]: tokio_quiche::quic::ConnectionHook
pub async fn bind_server(
	addr: SocketAddr,
	tls_cfg: &ServerTlsConfig,
	transport: &TransportConfig,
	cert_store: Option<&CertStore>,
) -> Result<QuicheAcceptor, QuicError> {
	let socket = UdpSocket::bind(addr)
		.await
		.map_err(|e| QuicError::Endpoint(format!("bind {addr}: {e}")))?;
	bind_server_with_socket(socket, tls_cfg, transport, cert_store).await
}

/// Bind a server using an already configured UDP socket.
///
/// When DATAGRAM reception is enabled, Wind requests a 2 MiB UDP receive
/// buffer if the existing buffer is smaller. The OS may limit this request.
pub async fn bind_server_with_socket(
	socket: UdpSocket,
	tls_cfg: &ServerTlsConfig,
	transport: &TransportConfig,
	cert_store: Option<&CertStore>,
) -> Result<QuicheAcceptor, QuicError> {
	let (cert, key) = match &tls_cfg.cert {
		CertSource::PemPaths { cert, key } => (cert.clone(), key.clone()),
		CertSource::PemBytes { .. } => {
			return Err(QuicError::Tls(
				"quiche backend requires certificate file paths (CertSource::PemPaths)".into(),
			));
		}
	};

	let local_addr = socket
		.local_addr()
		.map_err(|e| QuicError::Endpoint(format!("local_addr: {e}")))?;

	let hooks = cert_store.map(CertStore::server_hooks).unwrap_or_default();

	let params = ConnectionParams::new_server(
		quic_settings(transport.quiche(None)),
		TlsCertificatePaths {
			cert: &cert,
			private_key: &key,
			kind: CertificateKind::X509,
		},
		hooks,
	);

	tune_datagram_receive_buffer(&socket, transport);
	let listeners = tokio_quiche::listen([socket], params, DefaultMetrics)
		.map_err(|e| QuicError::Endpoint(format!("tokio-quiche listen: {e}")))?;
	let mut stream = take_listener(listeners)?;

	let (conn_tx, conn_rx) = mpsc::unbounded_channel();

	tokio::spawn(async move {
		loop {
			let item = tokio::select! {
				// All `QuicheAcceptor`s dropped — stop accepting and drop the
				// listener stream so the underlying socket/router shut down
				// instead of accepting connections nobody will ever serve.
				_ = conn_tx.closed() => break,
				item = stream.next() => match item {
					Some(item) => item,
					None => break,
				},
			};
			match item {
				Ok(conn) => {
					let peer = conn.peer_addr();
					let span = tracing::info_span!("quiche-conn", peer = %peer);
					let (driver, est_rx) = BridgeDriver::new(true, peer, span);
					conn.start(driver);
					let conn_tx = conn_tx.clone();
					// Forward the handle once the handshake completes, without
					// blocking the accept loop.
					tokio::spawn(async move {
						if let Ok(handle) = est_rx.await {
							let _ = conn_tx.send(handle);
						}
					});
				}
				Err(e) => warn!("wind-quic quiche listener error: {e}"),
			}
		}
	});

	Ok(QuicheAcceptor { rx: conn_rx, local_addr })
}

/// Connect to `peer` as a client, returning an established
/// [`QuicheConnection`].
///
/// This is [`connect_with_session`] without a resumption ticket (always a
/// fresh 1-RTT handshake).
pub async fn connect(
	peer: SocketAddr,
	tls_cfg: &ClientTlsConfig,
	transport: &TransportConfig,
) -> Result<QuicheConnection, QuicError> {
	connect_with_session(peer, tls_cfg, transport, None).await
}

/// The local address a client socket binds before dialing `peer`.
///
/// The family must match `peer`: a socket bound to `0.0.0.0` cannot dial an
/// IPv6 peer (and vice versa), so the dial fails before the handshake starts.
pub fn client_bind_addr(peer: SocketAddr) -> SocketAddr {
	if peer.is_ipv6() {
		SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
	} else {
		SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
	}
}

/// Connect to `peer` as a client, optionally resuming a previous TLS session.
///
/// Pass the ticket previously returned by
/// [`QuicheConnection::session`](crate::quiche::conn::QuicheConnection::session)
/// (from an earlier handshake to the same server) to attempt TLS session
/// resumption and, when both sides have 0-RTT enabled (`enable_0rtt`), replay
/// early data on the resumed handshake.
pub async fn connect_with_session(
	peer: SocketAddr,
	tls_cfg: &ClientTlsConfig,
	transport: &TransportConfig,
	session: Option<Vec<u8>>,
) -> Result<QuicheConnection, QuicError> {
	connect_with_session_and_socket(peer, tls_cfg, transport, session, None).await
}

/// Optional caller-owned UDP socket factory, also used for reconnects.
///
/// Sockets receive the same best-effort DATAGRAM buffer tuning as
/// [`bind_server_with_socket`].
pub type UdpSocketFactory = Arc<dyn Fn(SocketAddr) -> std::io::Result<std::net::UdpSocket> + Send + Sync + 'static>;

pub async fn connect_with_session_and_socket(
	peer: SocketAddr,
	tls_cfg: &ClientTlsConfig,
	transport: &TransportConfig,
	session: Option<Vec<u8>>,
	factory: Option<&UdpSocketFactory>,
) -> Result<QuicheConnection, QuicError> {
	connect_with_session_and_socket_and_pq(peer, tls_cfg, transport, session, factory, false).await
}

/// Connect with an optional hybrid-first key exchange preference.
pub async fn connect_with_session_and_socket_and_pq(
	peer: SocketAddr,
	tls_cfg: &ClientTlsConfig,
	transport: &TransportConfig,
	session: Option<Vec<u8>>,
	factory: Option<&UdpSocketFactory>,
	prefer_post_quantum: bool,
) -> Result<QuicheConnection, QuicError> {
	let udp = if let Some(factory) = factory {
		let socket = factory(peer).map_err(|e| QuicError::Endpoint(format!("client socket: {e}")))?;
		socket
			.set_nonblocking(true)
			.map_err(|e| QuicError::Endpoint(format!("nonblocking client socket: {e}")))?;
		UdpSocket::from_std(socket).map_err(|e| QuicError::Endpoint(format!("client socket: {e}")))?
	} else {
		let bind_addr = client_bind_addr(peer);
		UdpSocket::bind(bind_addr)
			.await
			.map_err(|e| QuicError::Endpoint(format!("bind client {bind_addr}: {e}")))?
	};
	tune_datagram_receive_buffer(&udp, transport);
	udp.connect(peer)
		.await
		.map_err(|e| QuicError::Endpoint(format!("connect socket {peer}: {e}")))?;
	let socket: Socket<_, _> = udp
		.try_into()
		.map_err(|e: std::io::Error| QuicError::Endpoint(format!("socket: {e}")))?;

	let settings = quic_settings(transport.quiche(Some(tls_cfg)));
	let hooks = Hooks {
		connection_hook: (prefer_post_quantum || tls_cfg.ech_config_list.is_some()).then(|| {
			Arc::new(tls::ClientTlsHook {
				ech_config_list: tls_cfg.ech_config_list.clone(),
				prefer_post_quantum,
			}) as _
		}),
	};
	let mut params = ConnectionParams::new_client(settings, None, hooks);
	params.session = session;

	let span = tracing::info_span!("quiche-conn", peer = %peer);
	let (mut driver, est_rx) = BridgeDriver::new(false, peer, span);
	driver.require_ech = tls_cfg.ech_config_list.is_some();

	// `connect_with_config` resolves once the handshake completes; the driver's
	// `on_conn_established` delivers the handle through `est_rx`.
	let _qconn = connect_with_config(socket, Some(&tls_cfg.server_name), &params, driver)
		.await
		.map_err(|e| QuicError::ConnectionLost(format!("quiche connect: {e}")))?;

	est_rx
		.await
		.map_err(|_| QuicError::ConnectionLost("handshake aborted before handle delivery".into()))
}

#[cfg(test)]
mod tests {
	use super::*;

	const MIB: u64 = 1024 * 1024;

	#[tokio::test]
	async fn datagram_receive_buffer_respects_host_limits_and_existing_capacity() {
		let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
		let options = socket2::SockRef::from(&socket);
		let mut transport = TransportConfig {
			enable_datagram: false,
			..Default::default()
		};

		// Measure the target since the OS may cap or double SO_RCVBUF.
		let target = options
			.set_recv_buffer_size(2 * 1024 * 1024)
			.map(|()| options.recv_buffer_size().unwrap());
		options.set_recv_buffer_size(64 * 1024).unwrap();
		let small = options.recv_buffer_size().unwrap();
		tune_datagram_receive_buffer(&socket, &transport);
		assert_eq!(options.recv_buffer_size().unwrap(), small);

		transport.enable_datagram = true;
		tune_datagram_receive_buffer(&socket, &transport);
		assert_eq!(options.recv_buffer_size().unwrap(), target.unwrap_or(small));

		if options.set_recv_buffer_size(4 * 1024 * 1024).is_ok() {
			let large = options.recv_buffer_size().unwrap();
			tune_datagram_receive_buffer(&socket, &transport);
			assert_eq!(options.recv_buffer_size().unwrap(), large);
		}
	}

	#[test]
	fn quiche_client_takes_alpn_and_verification_from_tls_but_early_data_from_transport() {
		let t = TransportConfig {
			alpn: vec![b"server".to_vec()],
			send_window: (1 << 32) + 7,
			enable_0rtt: true,
			..Default::default()
		};
		let server = quic_settings(t.quiche(None));
		assert_eq!(server.send_window, Some(t.send_window));
		assert_eq!(server.alpn, t.alpn);
		assert!(server.enable_early_data);
		assert_eq!(server.verify_peer, QuicSettings::default().verify_peer);

		let mut tls = ClientTlsConfig::new("localhost");
		for verify in [true, false] {
			tls.verify_certificate = verify;
			let client = quic_settings(t.quiche(Some(&tls)));
			assert_eq!(client.send_window, Some(t.send_window));
			assert_eq!(client.alpn, tls.alpn);
			assert_eq!(client.verify_peer, verify);
			assert!(client.enable_early_data);
		}
	}

	#[test]
	fn maps_quiche_transport_without_quinn_tuning() {
		let t = TransportConfig {
			max_concurrent_bidi_streams: 7,
			max_concurrent_uni_streams: 13,
			max_idle_timeout: None,
			enable_datagram: false,
			initial_mtu: 1500,
			min_mtu: 1450,
			initial_window: Some(36_000),
			cc: crate::CongestionTuning {
				initial_cwnd_bytes: Some(40_500),
				pacing: Some(false),
				max_pacing_rate: Some(123_456),
				hystart: Some(false),
				cubic_idle_restart_fix: Some(true),
				bbr: Some(crate::Bbr2gcConfig {
					startup_cwnd_gain: Some(1.5),
					..Default::default()
				}),
				..Default::default()
			},
			..Default::default()
		};
		let s = quic_settings(t.quiche(None));
		assert_eq!((s.initial_max_streams_bidi, s.initial_max_streams_uni), (7, 13));
		assert_eq!(s.max_idle_timeout, None);
		assert!(!s.enable_dgram);
		assert_eq!(s.max_send_udp_payload_size, QuicSettings::default().max_send_udp_payload_size);
		assert_eq!(s.initial_congestion_window_packets, 30);
		assert!(!s.enable_pacing);
		assert_eq!(s.max_pacing_rate, Some(123_456));
		assert!(!s.enable_hystart);
		assert!(s.enable_cubic_idle_restart_fix);
		assert_eq!(s.custom_bbr_params.0.unwrap().startup_cwnd_gain, Some(1.5));
		use crate::QuicCongestionControl::{Bbr, BbrV2, Cubic, Reno};
		assert_eq!(s.cc_algorithm, "cubic");
		for (congestion, expected) in [(Bbr, "bbr"), (BbrV2, "bbr2"), (Cubic, "cubic"), (Reno, "reno")] {
			let config = TransportConfig { congestion, ..t.clone() };
			assert_eq!(quic_settings(config.quiche(None)).cc_algorithm, expected);
		}
	}

	#[test]
	fn quiche_outstanding_packet_limit() {
		let mut t = TransportConfig::default();
		assert_eq!(
			quic_settings(t.quiche(None)).max_outstanding_sent_packets,
			QuicSettings::default().max_outstanding_sent_packets
		);
		t.cc.max_outstanding_sent_packets = std::num::NonZeroUsize::new(100_000);
		assert_eq!(quic_settings(t.quiche(None)).max_outstanding_sent_packets, Some(100_000));
	}

	#[test]
	fn quiche_initial_window_in_bytes() {
		let mut t = TransportConfig::default();
		assert_eq!(
			quic_settings(t.quiche(None)).initial_congestion_window_packets,
			QuicSettings::default().initial_congestion_window_packets
		);
		t.cc.initial_cwnd_bytes = Some(40_500);
		assert_eq!(quic_settings(t.quiche(None)).initial_congestion_window_packets, 30);
		t.cc.initial_cwnd_bytes = Some(u64::MAX);
		assert_eq!(quic_settings(t.quiche(None)).initial_congestion_window_packets, 20_000);
		t.cc.initial_cwnd_bytes = Some(1);
		assert_eq!(quic_settings(t.quiche(None)).initial_congestion_window_packets, 1);
		t.cc.initial_cwnd_packets = Some(12);
		assert_eq!(quic_settings(t.quiche(None)).initial_congestion_window_packets, 12);
	}

	#[test]
	fn quic_settings_window_overrides() {
		let t = TransportConfig {
			receive_window: 8 * MIB,
			init_stream_receive_window: Some(3 * MIB),
			max_stream_receive_window: Some(8 * MIB),
			init_conn_receive_window: Some(11 * MIB),
			max_conn_receive_window: Some(20 * MIB),
			..Default::default()
		};
		let s = quic_settings(t.quiche(None));
		// Connection window from the conn overrides; stream windows from the
		// stream overrides — independently.
		assert_eq!(s.initial_max_data, 11 * MIB);
		assert_eq!(s.initial_max_stream_data_bidi_local, 3 * MIB);
		assert_eq!(s.initial_max_stream_data_bidi_remote, 3 * MIB);
		assert_eq!(s.initial_max_stream_data_uni, 3 * MIB);
		assert_eq!(s.max_connection_window, 20 * MIB);
		assert_eq!(s.max_stream_window, 8 * MIB);
	}

	#[test]
	fn quic_settings_window_fallback_to_receive_window() {
		// No per-direction override: init windows fall back to
		// `receive_window`; the auto-tuning ceilings stay at quiche's
		// built-in defaults.
		let defaults = QuicSettings::default();
		let t = TransportConfig {
			receive_window: 5 * MIB,
			..Default::default()
		};
		let s = quic_settings(t.quiche(None));
		assert_eq!(s.initial_max_data, 5 * MIB);
		assert_eq!(s.initial_max_stream_data_bidi_local, 5 * MIB);
		assert_eq!(s.initial_max_stream_data_uni, 5 * MIB);
		assert_eq!(s.max_connection_window, defaults.max_connection_window);
		assert_eq!(s.max_stream_window, defaults.max_stream_window);
	}

	#[test]
	fn an_empty_listener_list_is_an_error_instead_of_a_panic() {
		// `bind_server` binds one socket, so `listen` always yields one
		// stream; this pins the guard that turns a future zero-socket call
		// into an `Err` rather than a panic on the empty listener list.
		let empty: Vec<tokio_quiche::QuicConnectionStream<DefaultMetrics>> = Vec::new();
		assert!(matches!(take_listener(empty), Err(QuicError::Endpoint(_))));
	}
}
