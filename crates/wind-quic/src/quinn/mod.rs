//! quinn backend.
//!
//! quinn already exposes a handle-based async API that lines up 1:1 with the
//! [`crate::traits`] surface, so the adapter is a set of thin newtype wrappers
//! plus endpoint/connect construction (mapping the backend-neutral
//! [`TransportConfig`] / TLS configs onto quinn + rustls).

mod tls;
mod udp;
#[cfg(test)]
mod udp_tests;

use std::{
	io,
	net::{Ipv4Addr, Ipv6Addr, SocketAddr},
	pin::Pin,
	sync::Arc,
	task::{Context, Poll},
};

use bytes::Bytes;
use quinn::{ClientConfig, Endpoint, EndpointConfig, IdleTimeout, ServerConfig, TokioRuntime, VarInt};
pub use tls::provider_with_pq_preference;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
pub use udp::wrap_server_socket;

use crate::{
	config::{ClientTlsConfig, QuinnTransport, ServerTlsConfig, TransportConfig},
	error::QuicError,
	traits::{QuicConnection, QuicRecvStream, QuicSendStream, send_error},
};

/// Quinn send half. Use `tokio::io::join(recv, send)` with [`QuinnRecv`]
/// for a bidirectional Tokio stream.
pub struct QuinnSend {
	inner: quinn::SendStream,
	state: SendState,
}

enum SendState {
	// A standalone SendStream does not expose whether it used 0-RTT.
	EarlyOrUnknown,
	Established,
	Finished,
	Failed(Box<QuicError>),
}

/// quinn recv half.
pub struct QuinnRecv(quinn::RecvStream);

impl From<quinn::SendStream> for QuinnSend {
	fn from(inner: quinn::SendStream) -> Self {
		Self {
			inner,
			state: SendState::EarlyOrUnknown,
		}
	}
}

impl From<quinn::RecvStream> for QuinnRecv {
	fn from(stream: quinn::RecvStream) -> Self {
		Self(stream)
	}
}

impl QuinnSend {
	fn pair(inner: quinn::SendStream, recv: quinn::RecvStream) -> (Self, QuinnRecv) {
		// Quinn constructs both halves with the same 0-RTT flag.
		let state = if recv.is_0rtt() {
			SendState::EarlyOrUnknown
		} else {
			SendState::Established
		};
		(Self { inner, state }, QuinnRecv(recv))
	}

	fn fail(&mut self, cause: QuicError) -> QuicError {
		self.state = SendState::Failed(Box::new(cause.clone()));
		cause
	}

	fn check(&mut self, fin_submitted: bool) -> crate::Result<()> {
		match &self.state {
			SendState::Finished => return Ok(()),
			SendState::Failed(err) => return Err((**err).clone()),
			SendState::EarlyOrUnknown | SendState::Established => {}
		}
		// Native finish treats STOP_SENDING as success. Poll once for the
		// exact cause, without waiting for the peer to acknowledge the FIN.
		let cause = match std::pin::pin!(self.inner.stopped())
			.as_mut()
			.poll(&mut Context::from_waker(std::task::Waker::noop()))
		{
			Poll::Pending => return Ok(()),
			Poll::Ready(Ok(Some(code))) => QuicError::Reset(code.into_inner()),
			// A fast peer may have already acknowledged our FIN.
			Poll::Ready(Ok(None)) if fin_submitted => return Ok(()),
			Poll::Ready(Ok(None)) => QuicError::Other("QUIC send stream already closed".into()),
			Poll::Ready(Err(err)) => quinn::WriteError::from(err).into(),
		};
		Err(self.fail(cause))
	}
}

impl AsyncWrite for QuinnSend {
	fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
		match &self.state {
			SendState::EarlyOrUnknown | SendState::Established => {}
			SendState::Finished => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
			SendState::Failed(err) => return Poll::Ready(Err(send_error((**err).clone()))),
		}
		Pin::new(&mut self.inner).poll_write(cx, buf).map_err(|err| {
			self.state = SendState::Failed(Box::new(err.clone().into()));
			io::Error::from(err)
		})
	}

	fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
		// Quinn writes directly into its local transport buffer.
		Poll::Ready(self.check(false).map_err(send_error))
	}

	fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
		Poll::Ready(self.finish().map_err(send_error))
	}
}

impl QuicSendStream for QuinnSend {
	fn finish(&mut self) -> Result<(), QuicError> {
		let result = match self.state {
			SendState::Established => {
				// Keep the last write and FIN adjacent. Registering and
				// dropping a stopped() waiter in between can split them across
				// packets.
				let result = self.inner.finish();
				self.check(result.is_ok())?;
				result
			}
			SendState::EarlyOrUnknown => {
				// Native finish does not check for rejected 0-RTT stream IDs.
				self.check(false)?;
				self.inner.finish()
			}
			SendState::Finished => return Ok(()),
			SendState::Failed(ref err) => return Err((**err).clone()),
		};
		result.map_err(|err| self.fail(QuicError::Other(err.to_string())))?;
		self.state = SendState::Finished;
		Ok(())
	}

	fn reset(&mut self, code: u64) {
		if self.check(false).is_ok() {
			let _ = self.inner.reset(VarInt::from_u64(code).unwrap_or(VarInt::MAX));
			self.state = SendState::Failed(Box::new(QuicError::Other("QUIC send stream reset locally".into())));
		}
	}

	fn id(&self) -> u64 {
		self.inner.id().into()
	}
}

impl AsyncRead for QuinnRecv {
	fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
		Pin::new(&mut self.0).poll_read(cx, buf)
	}
}

impl QuicRecvStream for QuinnRecv {
	fn stop(&mut self, code: u64) {
		let _ = self.0.stop(VarInt::from_u64(code).unwrap_or(VarInt::MAX));
	}

	fn id(&self) -> u64 {
		self.0.id().into()
	}
}

/// A [`QuicConnection`] backed by quinn.
///
/// For client connections an `Arc<Endpoint>` is kept alive alongside the
/// connection: quinn drives connection I/O from the endpoint's task, so the
/// endpoint must outlive every connection it owns.
#[derive(Clone)]
pub struct QuinnConnection {
	conn: quinn::Connection,
	_endpoint: Option<Arc<Endpoint>>,
	early_exporter: bool,
	datagrams_enabled: bool,
}

impl QuinnConnection {
	/// Wrap an existing quinn connection (its endpoint is kept alive elsewhere,
	/// e.g. by a [`QuinnAcceptor`]).
	pub fn new(conn: quinn::Connection) -> Self {
		Self::configured(conn, None, true)
	}

	fn configured(conn: quinn::Connection, endpoint: Option<Endpoint>, datagrams_enabled: bool) -> Self {
		Self {
			conn,
			_endpoint: endpoint.map(Arc::new),
			early_exporter: true,
			datagrams_enabled,
		}
	}

	/// Let a protocol opt out of early tokens while keeping TLS resumption.
	pub fn with_early_exporter(mut self, enabled: bool) -> Self {
		self.early_exporter = enabled;
		self
	}

	/// Wrap a client connection and retain its dialing endpoint.
	pub fn with_endpoint(conn: quinn::Connection, endpoint: Endpoint) -> Self {
		Self::configured(conn, Some(endpoint), true)
	}

	/// The underlying quinn connection.
	pub fn inner(&self) -> &quinn::Connection {
		&self.conn
	}
}

impl QuicConnection for QuinnConnection {
	type RecvStream = QuinnRecv;
	type SendStream = QuinnSend;

	async fn open_bi(&self) -> Result<(QuinnSend, QuinnRecv), QuicError> {
		let (s, r) = self.conn.open_bi().await?;
		Ok(QuinnSend::pair(s, r))
	}

	async fn accept_bi(&self) -> Result<(QuinnSend, QuinnRecv), QuicError> {
		let (s, r) = self.conn.accept_bi().await?;
		Ok(QuinnSend::pair(s, r))
	}

	async fn open_uni(&self) -> Result<QuinnSend, QuicError> {
		let s = self.conn.open_uni().await?;
		Ok(s.into())
	}

	async fn accept_uni(&self) -> Result<QuinnRecv, QuicError> {
		let r = self.conn.accept_uni().await?;
		Ok(QuinnRecv(r))
	}

	fn send_datagram(&self, data: Bytes) -> Result<(), QuicError> {
		self.conn.send_datagram(data).map_err(Into::into)
	}

	async fn read_datagram(&self) -> Result<Bytes, QuicError> {
		self.conn.read_datagram().await.map_err(Into::into)
	}

	fn max_datagram_size(&self) -> Option<usize> {
		// Quinn's size query only checks the peer, but send also checks
		// whether the local datagram receive buffer is enabled.
		if self.datagrams_enabled {
			self.conn.max_datagram_size()
		} else {
			None
		}
	}

	fn early_keying_material<const N: usize>(&self, label: &[u8], context: &[u8]) -> Result<Option<[u8; N]>, QuicError> {
		use quinn::crypto::ExportEarlyKeyingMaterialError;

		if !self.early_exporter {
			return Ok(None);
		}
		let mut out = [0; N];
		match self.conn.export_early_keying_material(&mut out, label, context) {
			Ok(()) => Ok(Some(out)),
			Err(ExportEarlyKeyingMaterialError::Unavailable) => Ok(None),
			Err(e) => Err(QuicError::Tls(e.to_string())),
		}
	}

	async fn export_keying_material<'a>(
		&'a self,
		out: &'a mut [u8],
		label: &'a [u8],
		context: &'a [u8],
	) -> Result<(), QuicError> {
		self.conn
			.export_keying_material(out, label, context)
			.map_err(|_| QuicError::Tls("export_keying_material: output length too large".into()))
	}

	fn close(&self, code: u32, reason: &[u8]) {
		self.conn.close(VarInt::from_u32(code), reason);
	}

	fn close_reason(&self) -> Option<QuicError> {
		self.conn.close_reason().map(Into::into)
	}

	async fn closed(&self) {
		self.conn.closed().await;
	}

	async fn authenticated(&self) -> Result<(), QuicError> {
		self.conn.authenticated().await.map_err(Into::into)
	}

	fn peer_addr(&self) -> Option<SocketAddr> {
		Some(self.conn.remote_address())
	}

	async fn byte_stats(&self) -> Option<(u64, u64)> {
		let stats = self.conn.stats();
		Some((stats.udp_tx.bytes, stats.udp_rx.bytes))
	}
}

/// A quinn server endpoint that yields [`QuinnConnection`]s.
pub struct QuinnAcceptor {
	endpoint: Endpoint,
	datagrams_enabled: bool,
}

impl QuinnAcceptor {
	/// The local address the endpoint is bound to.
	pub fn local_addr(&self) -> io::Result<SocketAddr> {
		self.endpoint.local_addr()
	}

	/// Accept the next inbound connection (after its handshake completes).
	///
	/// Returns `None` once the endpoint is shut down.
	pub async fn accept(&self) -> Option<Result<QuinnConnection, QuicError>> {
		let incoming = self.endpoint.accept().await?;
		Some(match incoming.accept() {
			Ok(connecting) => connecting
				.await
				.map(|conn| QuinnConnection::configured(conn, None, self.datagrams_enabled))
				.map_err(Into::into),
			Err(e) => Err(e.into()),
		})
	}
}

/// Bind a quinn server endpoint on `addr` with the given TLS + transport
/// config.
pub fn bind_server(
	addr: SocketAddr,
	tls_cfg: &ServerTlsConfig,
	transport: &TransportConfig,
) -> Result<QuinnAcceptor, QuicError> {
	tls::ensure_provider();
	let crypto = tls::server_crypto(tls_cfg, &transport.alpn, transport.enable_0rtt)?;
	let mut server_config = ServerConfig::with_crypto(Arc::new(
		quinn::crypto::rustls::QuicServerConfig::try_from(crypto)
			.map_err(|e| QuicError::Tls(format!("quinn server config: {e}")))?,
	));
	let transport = transport.quinn();
	server_config.transport_config(Arc::new(build_transport(&transport, None)?));

	let socket = std::net::UdpSocket::bind(addr).map_err(|e| QuicError::Endpoint(format!("bind {addr}: {e}")))?;
	let socket = wrap_server_socket(socket).map_err(|e| QuicError::Endpoint(format!("wrap server socket: {e}")))?;
	let endpoint =
		Endpoint::new_with_abstract_socket(EndpointConfig::default(), Some(server_config), socket, Arc::new(TokioRuntime))
			.map_err(|e| QuicError::Endpoint(format!("create endpoint: {e}")))?;
	Ok(QuinnAcceptor {
		endpoint,
		datagrams_enabled: transport.common.enable_datagram,
	})
}

/// The local address a client socket binds before dialing `peer`.
///
/// The family must match `peer`: a socket bound to `0.0.0.0` cannot dial an
/// IPv6 peer (and vice versa), so the dial fails before the handshake starts.
///
/// A single wildcard socket is *not* a portable substitute. The unspecified
/// IPv6 address is IPv6-only on Windows — an IPv4 dial on it fails with
/// `WSAEADDRNOTAVAIL` even when `IPV6_V6ONLY` is clear — so an endpoint meant
/// for both families must still be rebuilt per peer family.
pub fn client_bind_addr(peer: SocketAddr) -> SocketAddr {
	if peer.is_ipv6() {
		SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
	} else {
		SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
	}
}

/// Connect to `peer` as a client, returning an established [`QuinnConnection`].
pub async fn connect(
	peer: SocketAddr,
	tls_cfg: &ClientTlsConfig,
	transport: &TransportConfig,
) -> Result<QuinnConnection, QuicError> {
	QuinnClient::new_bound(tls_cfg, transport, client_bind_addr(peer))
		.await?
		.connect(peer)
		.await
}

/// A quinn client endpoint that reuses the same TLS [`ClientConfig`] across
/// multiple connections.
///
/// Unlike [`connect`] — which builds a fresh endpoint *and* client config per
/// call, discarding the in-memory session-ticket store — this struct keeps the
/// config alive, so a second `connect` can resume the TLS session established
/// by the first and replay 0-RTT early data (observable via
/// `Connecting::into_0rtt` / `ZeroRttAccepted`).
///
/// The endpoint binds once, when the struct is built, so it cannot pick a
/// socket family from the peer the way [`connect`] does. The default is
/// `0.0.0.0:0` (IPv4-only, the historical behavior); call
/// [`QuinnClient::new_bound`] to reach IPv6 peers. See
/// [`client_bind_addr`] for why one wildcard socket cannot serve both
/// families.
pub struct QuinnClient {
	endpoint: Endpoint,
	client_config: ClientConfig,
	server_name: String,
	datagrams_enabled: bool,
}

impl QuinnClient {
	/// Create a client endpoint bound to an ephemeral IPv4 local socket.
	pub async fn new(tls_cfg: &ClientTlsConfig, transport: &TransportConfig) -> Result<Self, QuicError> {
		Self::new_bound(tls_cfg, transport, SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))).await
	}

	/// Create a client endpoint bound to an ephemeral local socket on
	/// `bind_addr`.
	///
	/// Pass [`client_bind_addr`]`(peer)` to dial a specific peer, or the
	/// unspecified address of the family you need. The address family cannot be
	/// changed later: [`QuinnClient::connect`] fails with
	/// [`QuicError::Endpoint`] when `peer` belongs to the other family.
	pub async fn new_bound(
		tls_cfg: &ClientTlsConfig,
		transport: &TransportConfig,
		bind_addr: SocketAddr,
	) -> Result<Self, QuicError> {
		Self::new_bound_with_controller(tls_cfg, transport, bind_addr, None).await
	}

	/// Bind a client with an optional per-connection congestion controller
	/// factory. When supplied, it overrides the configured algorithm and
	/// initial congestion window.
	pub async fn new_bound_with_controller(
		tls_cfg: &ClientTlsConfig,
		transport: &TransportConfig,
		bind_addr: SocketAddr,
		controller: Option<Arc<dyn quinn::congestion::ControllerFactory + Send + Sync>>,
	) -> Result<Self, QuicError> {
		tls::ensure_provider();
		let crypto = tls::client_crypto(tls_cfg)?;
		let mut client_config = ClientConfig::new(Arc::new(
			quinn::crypto::rustls::QuicClientConfig::try_from(crypto)
				.map_err(|e| QuicError::Tls(format!("quinn client config: {e}")))?,
		));
		let transport = transport.quinn();
		client_config.transport_config(Arc::new(build_transport(&transport, controller)?));

		let socket =
			std::net::UdpSocket::bind(bind_addr).map_err(|e| QuicError::Endpoint(format!("bind client {bind_addr}: {e}")))?;
		let endpoint = Endpoint::new(EndpointConfig::default(), None, socket, Arc::new(TokioRuntime))
			.map_err(|e| QuicError::Endpoint(format!("create client endpoint: {e}")))?;

		Ok(Self {
			endpoint,
			client_config,
			server_name: tls_cfg.server_name.clone(),
			datagrams_enabled: transport.common.enable_datagram,
		})
	}

	/// The local socket address this endpoint is bound to.
	pub fn local_addr(&self) -> Result<SocketAddr, QuicError> {
		self.endpoint.local_addr().map_err(|e| QuicError::Endpoint(e.to_string()))
	}

	/// Begin connecting to `peer`, returning the raw quinn `Connecting` so
	/// callers can observe 0-RTT via `into_0rtt` / `ZeroRttAccepted`.
	pub fn connecting(&self, peer: SocketAddr) -> Result<quinn::Connecting, QuicError> {
		// quinn reports a cross-family dial as a generic UDP send error; name
		// the real cause here instead.
		if let Ok(local) = self.endpoint.local_addr()
			&& local.is_ipv6() != peer.is_ipv6()
		{
			return Err(QuicError::Endpoint(format!(
				"endpoint is bound to {local}, which cannot dial the {} peer {peer}",
				if peer.is_ipv6() { "IPv6" } else { "IPv4" }
			)));
		}
		self.endpoint
			.connect_with(self.client_config.clone(), peer, &self.server_name)
			.map_err(|e| QuicError::ConnectionLost(format!("connect {peer}: {e}")))
	}

	/// Connect to `peer` and wait for the handshake to complete.
	pub async fn connect(&self, peer: SocketAddr) -> Result<QuinnConnection, QuicError> {
		let conn = self.connecting(peer)?.await?;
		Ok(QuinnConnection::configured(
			conn,
			Some(self.endpoint.clone()),
			self.datagrams_enabled,
		))
	}

	/// The underlying quinn endpoint.
	pub fn endpoint(&self) -> &Endpoint {
		&self.endpoint
	}
}

fn build_transport(
	t: &QuinnTransport,
	controller: Option<Arc<dyn quinn::congestion::ControllerFactory + Send + Sync>>,
) -> Result<quinn::TransportConfig, QuicError> {
	let mut tr = quinn::TransportConfig::default();
	let bidi = VarInt::from_u64(t.common.max_concurrent_bidi_streams)
		.map_err(|_| QuicError::Other("max_concurrent_bidi_streams out of range".into()))?;
	let uni = VarInt::from_u64(t.common.max_concurrent_uni_streams)
		.map_err(|_| QuicError::Other("max_concurrent_uni_streams out of range".into()))?;
	let stream_window =
		VarInt::from_u64(t.stream_receive_window).map_err(|_| QuicError::Other("stream receive window out of range".into()))?;

	tr.max_concurrent_bidi_streams(bidi)
		.max_concurrent_uni_streams(uni)
		.send_window(t.send_window)
		.stream_receive_window(stream_window)
		.initial_mtu(t.initial_mtu)
		.min_mtu(t.min_mtu)
		.enable_segmentation_offload(t.gso);

	// Connection-level receive window. Only set when explicitly configured, so
	// the default keeps quinn's built-in ceiling in place.
	if let Some(max_conn) = t.conn_receive_window {
		let conn_window =
			VarInt::from_u64(max_conn).map_err(|_| QuicError::Other("connection receive window out of range".into()))?;
		tr.receive_window(conn_window);
	}

	let idle = t
		.common
		.max_idle_timeout
		.map(IdleTimeout::try_from)
		.transpose()
		.map_err(|_| QuicError::Other("max_idle_timeout out of range".into()))?;
	tr.max_idle_timeout(idle);
	if !t.common.enable_datagram {
		tr.datagram_receive_buffer_size(None);
	}

	if let Some(factory) = controller.or_else(|| congestion_factory(t)) {
		tr.congestion_controller_factory(factory);
	}

	Ok(tr)
}

fn congestion_factory(t: &QuinnTransport) -> Option<Arc<dyn quinn::congestion::ControllerFactory + Send + Sync + 'static>> {
	use crate::QuicCongestionControl::*;
	let iw = t.initial_window;
	match t.common.congestion {
		// Use quinn's built-in default controller.
		Default => None,
		// `quinn-congestions` ships a single BBR implementation shared by both
		// the bbr and bbrv2 selectors.
		Bbr | BbrV2 => {
			let mut cfg = quinn_congestions::bbr::BbrConfig::default();
			if let Some(w) = iw {
				cfg.initial_window(w);
			}
			Some(Arc::new(cfg))
		}
		Cubic => {
			let mut cfg = quinn::congestion::CubicConfig::default();
			if let Some(w) = iw {
				cfg.initial_window(w);
			}
			Some(Arc::new(cfg))
		}
		Reno => {
			let mut cfg = quinn::congestion::NewRenoConfig::default();
			if let Some(w) = iw {
				cfg.initial_window(w);
			}
			Some(Arc::new(cfg))
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	const MIB: u64 = 1024 * 1024;

	#[test]
	fn maps_quinn_transport_without_quiche_tuning() {
		let t = TransportConfig {
			max_concurrent_bidi_streams: 7,
			max_concurrent_uni_streams: 13,
			send_window: 3 * MIB,
			init_conn_receive_window: Some(u64::MAX),
			init_stream_receive_window: Some(u64::MAX),
			initial_mtu: 1400,
			min_mtu: 1250,
			gso: false,
			enable_datagram: false,
			cc: crate::CongestionTuning {
				initial_cwnd_packets: Some(91),
				..Default::default()
			},
			initial_window: Some(36_000),
			..Default::default()
		};
		let tr = build_transport(&t.quinn(), None).unwrap();
		assert_eq!(window_field(&tr, "max_concurrent_bidi_streams"), 7);
		assert_eq!(window_field(&tr, "max_concurrent_uni_streams"), 13);
		assert_eq!(window_field(&tr, "send_window"), 3 * MIB);
		assert_eq!(window_field(&tr, "initial_mtu"), 1400);
		assert_eq!(window_field(&tr, "min_mtu"), 1250);
		assert!(format!("{tr:?}").contains("enable_segmentation_offload: false"));
		assert!(format!("{tr:?}").contains("datagram_receive_buffer_size: None"));
		assert!(congestion_factory(&t.quinn()).is_none());
		use crate::QuicCongestionControl::{Bbr, BbrV2, Cubic, Reno};
		for congestion in [Bbr, BbrV2, Cubic, Reno] {
			let config = TransportConfig { congestion, ..t.clone() };
			let factory = congestion_factory(&config.quinn()).unwrap();
			assert_eq!(
				factory.build(std::time::Instant::now(), t.initial_mtu).initial_window(),
				36_000
			);
		}
	}

	#[test]
	fn disables_the_default_idle_timeout() {
		let t = TransportConfig {
			max_idle_timeout: None,
			..Default::default()
		};
		let tr = build_transport(&t.quinn(), None).unwrap();
		assert!(format!("{tr:?}").contains(" max_idle_timeout: None,"), "{tr:?}");
	}

	/// Read one numeric field out of quinn's `TransportConfig` debug rendering.
	///
	/// quinn keeps every transport field private and exposes only setters, but
	/// its `Debug` impl deliberately lists `stream_receive_window` and
	/// `receive_window` for diagnostics, so that rendering is the only way to
	/// observe what `build_transport` actually applied. The leading space in
	/// the key keeps the lookup for `receive_window` from matching the tail of
	/// `stream_receive_window`.
	fn window_field(tr: &quinn::TransportConfig, field: &str) -> u64 {
		let rendered = format!("{tr:?}");
		let key = format!(" {field}: ");
		let start = rendered
			.find(&key)
			.unwrap_or_else(|| panic!("quinn's TransportConfig debug output has no `{field}` field: {rendered}"))
			+ key.len();
		let rest = &rendered[start..];
		let end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
		rest[..end]
			.parse()
			.unwrap_or_else(|e| panic!("`{field}` is not a plain integer in quinn's TransportConfig ({e}): {rendered}"))
	}

	/// `max_conn_receive_window` is documented as quinn's fixed
	/// connection-level `receive_window`, so configuring it must reach
	/// quinn.
	#[test]
	fn configures_the_connection_receive_window() {
		let conn_window = 20 * MIB;
		let t = TransportConfig {
			max_conn_receive_window: Some(conn_window),
			..Default::default()
		};
		let tr = build_transport(&t.quinn(), None).expect("transport config");
		assert_eq!(
			window_field(&tr, "receive_window"),
			conn_window,
			"max_conn_receive_window must reach quinn's connection receive_window"
		);
	}

	/// `max_stream_receive_window` is documented as quinn's fixed
	/// `stream_receive_window` and must win over the legacy single knob.
	#[test]
	fn configures_the_per_stream_receive_window() {
		let t = TransportConfig {
			receive_window: 5 * MIB,
			max_stream_receive_window: Some(9 * MIB),
			..Default::default()
		};
		let tr = build_transport(&t.quinn(), None).expect("transport config");
		assert_eq!(
			window_field(&tr, "stream_receive_window"),
			9 * MIB,
			"max_stream_receive_window must win over the legacy receive_window"
		);
	}

	/// Without the per-direction overrides the legacy knob keeps sizing the
	/// per-stream window and quinn's own connection ceiling stays untouched —
	/// the documented fallback, and no change to existing defaults.
	#[test]
	fn leaves_unset_windows_at_their_quinn_defaults() {
		let t = TransportConfig {
			receive_window: 5 * MIB,
			..Default::default()
		};
		let tr = build_transport(&t.quinn(), None).expect("transport config");
		let default_conn = window_field(&quinn::TransportConfig::default(), "receive_window");
		assert_eq!(window_field(&tr, "receive_window"), default_conn);
		assert_eq!(window_field(&tr, "stream_receive_window"), 5 * MIB);
	}

	/// A window that cannot be represented as a QUIC varint must fail loudly
	/// instead of being dropped on the floor.
	#[test]
	fn rejects_windows_outside_the_varint_range() {
		let conn = TransportConfig {
			max_conn_receive_window: Some(u64::MAX),
			..Default::default()
		};
		assert!(
			build_transport(&conn.quinn(), None).is_err(),
			"an out-of-range connection receive window must be rejected"
		);

		let stream = TransportConfig {
			max_stream_receive_window: Some(u64::MAX),
			..Default::default()
		};
		assert!(
			build_transport(&stream.quinn(), None).is_err(),
			"an out-of-range stream receive window must be rejected"
		);
	}
}
