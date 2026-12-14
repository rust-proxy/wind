use std::{
	future::Future,
	net::{Ipv4Addr, Ipv6Addr, SocketAddr},
	pin::Pin,
	sync::{Arc, atomic::AtomicU16},
	time::Duration,
};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use moka::future::Cache;
use quinn::TokioRuntime;
use tokio::{io::AsyncWriteExt as _, net::UdpSocket};
use tokio_util::sync::CancellationToken;
use tracing::{Instrument as _, info, warn};
use uuid::Uuid;
use wind_core::{
	AppContext, ConnectMode, ConnectRequest, Outbound, RoutedFlow, TcpConnector, connector, tcp::AbstractTcpStream,
	types::TargetAddr,
};
use wind_quic::quinn::{QuinnConnection, QuinnRecv, QuinnSend};

use super::early_stream::{ConnectorStream, EARLY_LIMIT, Opening, read_initial};
use crate::{
	Error,
	client::{
		association::{self, AssociationOptions},
		session::{Demand, SessionTransition, reconnect as on_reconnect, redial, run_session},
	},
	proto::{ClientProtoExt, UdpRelayMode, UdpStream as TuicUdpStream},
	quinn::utils::{CongestionControl, congestion_controller_factory},
};

/// Creates the local UDP socket the QUIC endpoint binds to.
///
/// Wind calls the factory with the peer address the endpoint will dial, so
/// the caller can select the matching address family and skip interface
/// binding for loopback peers. This lets a consumer apply platform socket
/// options (for example Linux `SO_MARK` or bind-to-device) or bind a chosen
/// interface before quinn takes ownership of the socket.
pub type UdpSocketFactory = Arc<dyn Fn(SocketAddr) -> std::io::Result<std::net::UdpSocket> + Send + Sync + 'static>;

/// Resolves the server's current socket address before a reconnect attempt.
///
/// Supplied by a consumer that owns DNS resolution (e.g. clash-rs) so a
/// domain-configured peer follows DNS rotation, failover, or record changes
/// instead of pinning the address resolved when the outbound was built. It is
/// only consulted on reconnect; the initial connection uses `peer_addr`. The
/// error is only logged, so it is intentionally dependency-free.
/// Wraps the endpoint's UDP socket before quinn takes it.
///
/// Wind calls this with the socket it (or the [`UdpSocketFactory`]) created,
/// both for the initial endpoint and when the endpoint is rebound. It lets a
/// consumer interpose on the datagram path, for example to perform sends on a
/// dedicated thread so the connection driver is not blocked in `sendmsg`.
pub type SocketWrapper =
	Arc<dyn Fn(Box<dyn quinn::AsyncUdpSocket>) -> std::io::Result<Box<dyn quinn::AsyncUdpSocket>> + Send + Sync + 'static>;

/// Wraps the QUIC client crypto config before it is handed to quinn.
///
/// Lets a consumer interpose on packet protection, for example to defer
/// 1-RTT encryption to the thread that sends the datagrams.
/// The wrapper must delegate TLS handshakes to the supplied config so that
/// initial connections and reconnects preserve its key exchange preferences,
/// including offering X25519MLKEM768 first when post-quantum preference is
/// enabled.
pub type CryptoWrapper =
	Arc<dyn Fn(Arc<dyn quinn::crypto::ClientConfig>) -> Arc<dyn quinn::crypto::ClientConfig> + Send + Sync + 'static>;

pub type PeerResolver =
	Arc<dyn Fn() -> Pin<Box<dyn Future<Output = Result<SocketAddr, String>> + Send>> + Send + Sync + 'static>;

#[derive(Clone)]
pub struct TuicOutboundOpts {
	pub peer_addr: SocketAddr,
	/// Optional resolver consulted before each reconnect attempt so a
	/// domain-configured peer can follow DNS changes / address rotation.
	///
	/// When `None` (or when it returns an error), the last known peer address
	/// is reused. The initial connection always uses `peer_addr`.
	pub peer_resolver: Option<PeerResolver>,
	pub sni: String,
	pub auth: (Uuid, Arc<[u8]>),
	/// Attempt session resumption and allow early CONNECT headers. With
	/// `new_with_transport_and_auth`, also allow replayable early TCP/UDP data.
	/// Only enable this combination with a compatible server.
	pub zero_rtt_handshake: bool,
	pub heartbeat: Duration,
	pub gc_interval: Duration,
	pub gc_lifetime: Duration,
	pub skip_cert_verify: bool,
	pub alpn: Vec<String>,
	/// Automatic reconnect behaviour for the outbound connection.
	pub reconnect: ReconnectConfig,
	/// Prebuilt rustls client configuration. When `Some` it is used verbatim
	/// instead of the built-in [`super::tls::tls_config`], so a consumer can
	/// keep its own certificate verifier, mTLS client certificate, ALPN list,
	/// and SNI policy.
	pub client_config: Option<Arc<rustls::ClientConfig>>,
	/// QUIC congestion controller.
	pub congestion_control: CongestionControl,
	/// Maximum concurrent bidirectional streams; `None` keeps quinn's default.
	pub max_concurrent_bi_streams: Option<u32>,
	/// Maximum concurrent unidirectional streams; `None` keeps quinn's
	/// default.
	pub max_concurrent_uni_streams: Option<u32>,
	/// Transport send window (bytes); `None` keeps quinn's default.
	pub send_window: Option<u64>,
	/// Per-stream receive window (bytes); `None` keeps quinn's default.
	pub stream_receive_window: Option<u64>,
	/// Maximum idle time before the connection is closed; `None` keeps quinn's
	/// default.
	pub max_idle_time: Option<Duration>,
	/// How outgoing `Packet` commands are relayed (datagram vs uni stream).
	pub udp_relay_mode: UdpRelayMode,
	/// Optional factory for the local UDP socket used by the QUIC endpoint.
	///
	/// When `Some`, Wind hands the returned socket to quinn instead of binding
	/// its own, letting the caller pre-apply platform socket options or bind a
	/// specific interface. When `None`, Wind binds an ephemeral socket on the
	/// unspecified address matching the peer's address family.
	pub socket_factory: Option<UdpSocketFactory>,
	/// Optional wrapper for the endpoint's socket; see [`SocketWrapper`].
	pub socket_wrapper: Option<SocketWrapper>,
	/// Optional wrapper for the QUIC client crypto config; see
	/// [`CryptoWrapper`].
	pub crypto_wrapper: Option<CryptoWrapper>,
}

/// Optional Quinn packetization tuning. None preserves backend defaults.
#[derive(Clone, Debug, Default)]
pub struct QuinnTransportOptions {
	pub initial_mtu: Option<u16>,
	pub min_mtu: Option<u16>,
	pub gso: Option<bool>,
	pub pmtu: Option<bool>,
	/// Pad only the first 1-RTT application datagram after this period of
	/// silence.
	pub idle_padding_threshold: Option<Duration>,
	pub handshake_buffer: Option<bool>,
	pub fast_handshake_recovery: Option<bool>,
}
impl QuinnTransportOptions {
	fn apply(&self, transport: &mut quinn::TransportConfig) -> eyre::Result<()> {
		if self.initial_mtu.is_some_and(|v| v < 1200) || self.min_mtu.is_some_and(|v| v < 1200) {
			return Err(eyre::eyre!("QUIC MTU must be at least 1200"));
		}
		{
			transport.idle_padding_interval(self.idle_padding_threshold);
			if let Some(enabled) = self.handshake_buffer {
				transport.handshake_buffer(enabled);
			}
			if let Some(enabled) = self.fast_handshake_recovery {
				transport.fast_handshake_recovery(enabled);
			}
		}
		if let Some(v) = self.initial_mtu {
			transport.initial_mtu(v);
		}
		if let Some(v) = self.min_mtu {
			transport.min_mtu(v);
		}
		if let Some(v) = self.gso {
			transport.enable_segmentation_offload(v);
		}
		if let Some(v) = self.pmtu {
			transport.mtu_discovery_config(v.then(Default::default));
		}
		Ok(())
	}
}

/// Controls how the outbound supervisor re-establishes the QUIC connection
/// after it drops.
#[derive(Clone, Debug)]
pub struct ReconnectConfig {
	/// When `false`, a dropped connection is not re-established — the
	/// supervisor closes it and exits (the pre-reconnect behaviour). When
	/// `true`, it retries with exponential backoff until it succeeds or the
	/// client shuts down.
	pub enabled: bool,
	/// Delay before the first reconnect attempt; doubled after each failure.
	/// Must be positive: a zero delay never grows and would turn the reconnect
	/// supervisor into a busy loop.
	pub initial_backoff: Duration,
	/// Upper bound on the backoff delay. Must be positive, otherwise every
	/// delay is clamped to zero.
	pub max_backoff: Duration,
}

impl Default for ReconnectConfig {
	fn default() -> Self {
		Self {
			enabled: true,
			initial_backoff: Duration::from_millis(500),
			max_backoff: Duration::from_secs(30),
		}
	}
}

pub struct TuicOutbound {
	pub ctx: Arc<AppContext>,
	pub endpoint: quinn::Endpoint,
	pub peer_addr: SocketAddr,
	pub sni: String,
	pub opts: TuicOutboundOpts,
	/// The live QUIC connection, swappable so the reconnect supervisor can
	/// replace it after a drop without callers holding a stale handle. Read
	/// sites `load_full()` the current connection per operation.
	pub connection: Arc<ArcSwap<QuinnConnection>>,
	demand: Arc<Demand>,
	resumption: Resumption,
	pub udp_assoc_counter: AtomicU16,
	pub token: CancellationToken,
	pub udp_session: Cache<u16, Arc<TuicUdpStream<QuinnConnection>>>,
}

impl TuicOutbound {
	pub async fn new(ctx: Arc<AppContext>, opts: TuicOutboundOpts) -> Result<Self, Error> {
		Self::new_with_transport(ctx, opts, QuinnTransportOptions::default()).await
	}

	/// Like [`Self::new`], with an endpoint-local hybrid key exchange
	/// preference.
	pub async fn new_with_pq(ctx: Arc<AppContext>, opts: TuicOutboundOpts, prefer_post_quantum: bool) -> Result<Self, Error> {
		Self::new_with_transport_and_pq(ctx, opts, QuinnTransportOptions::default(), prefer_post_quantum, false).await
	}

	/// Create an outbound with explicit packetization settings, preserved
	/// across reconnects.
	pub async fn new_with_transport(
		ctx: Arc<AppContext>,
		opts: TuicOutboundOpts,
		transport: QuinnTransportOptions,
	) -> Result<Self, Error> {
		Self::new_with_transport_and_pq(ctx, opts, transport, false, false).await
	}

	/// Choose early Authenticate independently of 0-RTT CONNECT. Apply the
	/// choice even to an initial dial with a pre-warmed TLS configuration.
	pub async fn new_with_transport_and_auth(
		ctx: Arc<AppContext>,
		opts: TuicOutboundOpts,
		transport: QuinnTransportOptions,
		early_auth: bool,
	) -> Result<Self, Error> {
		Self::new_with_transport_and_pq(ctx, opts, transport, false, early_auth).await
	}

	async fn new_with_transport_and_pq(
		ctx: Arc<AppContext>,
		opts: TuicOutboundOpts,
		transport: QuinnTransportOptions,
		prefer_post_quantum: bool,
		early_auth: bool,
	) -> Result<Self, Error> {
		let peer_addr = opts.peer_addr;
		let server_name = opts.sni.clone();

		info!(target: "tuic_out", "Creating a new outbound");
		// `gc_interval`/`gc_lifetime` feed `tokio::time::interval` and the
		// fragment buffer's per-group lifetime. A zero interval would panic on
		// construction and a zero lifetime would expire every incomplete group
		// before it can be reassembled, so both are rejected up front.
		if opts.gc_interval.is_zero() {
			return Err(eyre::eyre!("TUIC GC interval must be positive"));
		}
		if opts.gc_lifetime.is_zero() {
			return Err(eyre::eyre!("TUIC GC lifetime must be positive"));
		}
		// Reject a zero backoff before binding a socket or dialing: the
		// supervisor would otherwise re-dial in a hot loop instead of waiting.
		validate_reconnect(&opts.reconnect)?;
		let client_config = {
			// Validate transport options before TLS can install a process
			// default.
			let mut transport_config = quinn::TransportConfig::default();
			transport.apply(&mut transport_config)?;
			transport_config
				.congestion_controller_factory(congestion_controller_factory(opts.congestion_control))
				.keep_alive_interval(None);
			if let Some(v) = opts.max_concurrent_bi_streams {
				transport_config.max_concurrent_bidi_streams(v.into());
			}
			if let Some(v) = opts.max_concurrent_uni_streams {
				transport_config.max_concurrent_uni_streams(v.into());
			}
			if let Some(v) = opts.send_window {
				transport_config.send_window(v);
			}
			if let Some(v) = opts.stream_receive_window {
				transport_config.stream_receive_window(
					quinn::VarInt::from_u64(v)
						.map_err(|_| eyre::eyre!("stream_receive_window {v} exceeds the QUIC VarInt range"))?,
				);
			}
			if let Some(v) = opts.max_idle_time {
				transport_config.max_idle_timeout(Some(
					quinn::IdleTimeout::try_from(v).map_err(|_| eyre::eyre!("invalid max_idle_time {v:?}"))?,
				));
			}

			// A caller-supplied config wins: it may carry a custom verifier,
			// mTLS material, ALPN list, or SNI policy the built-in config
			// cannot express.
			let tls_config = match &opts.client_config {
				Some(cfg)
					if prefer_post_quantum
						&& !cfg
							.crypto_provider()
							.kx_groups
							.first()
							.is_some_and(|g| g.name() == rustls::NamedGroup::X25519MLKEM768) =>
				{
					return Err(eyre::eyre!(
						"prebuilt TUIC client config must prefer X25519MLKEM768 when prefer-post-quantum is enabled"
					));
				}
				Some(cfg) => (**cfg).clone(),
				None => super::tls::tls_config(&opts, prefer_post_quantum)?,
			};

			let crypto: Arc<dyn quinn::crypto::ClientConfig> = Arc::new(
				quinn::crypto::rustls::QuicClientConfig::try_from(tls_config)
					.map_err(|e| eyre::eyre!("Failed to build QUIC client config: {e}"))?,
			);
			let crypto = match &opts.crypto_wrapper {
				Some(wrap) => wrap(crypto),
				None => crypto,
			};
			let mut client_config = quinn::ClientConfig::new(crypto);

			client_config.transport_config(Arc::new(transport_config));
			client_config
		};
		// The caller may supply the socket (e.g. to set Linux `SO_MARK` or bind
		// an interface) so policy routing and TUN setups keep working.
		// Otherwise bind the local socket in the same address family as the
		// peer: a quinn endpoint bound to 0.0.0.0 cannot dial an IPv6 peer --
		// `connect` returns `InvalidRemoteAddress` -- so an IPv6 server
		// (`[::1]:8444`) was unreachable when we always bound IPv4.
		let socket = bind_endpoint_socket(peer_addr, opts.socket_factory.as_ref())
			.await
			.map_err(|e| eyre::eyre!("Failed to create UDP socket for {}: {}", peer_addr, e))?;

		let endpoint = quinn::Endpoint::new_with_abstract_socket(
			quinn::EndpointConfig::default(),
			None,
			wrap_socket(socket, opts.socket_wrapper.as_ref())?,
			Arc::new(TokioRuntime),
		)?;
		endpoint.set_default_client_config(client_config);

		// Establish and authenticate the initial connection. The reconnect
		// supervisor reuses the same configured endpoint via
		// `connect_and_auth`.
		let resumption = Resumption::new(opts.zero_rtt_handshake, early_auth && opts.zero_rtt_handshake);
		let connection = connect_and_auth(&endpoint, peer_addr, &server_name, &opts.auth, &resumption).await?;

		Ok(Self {
			token: ctx.child_token(),
			ctx,
			endpoint,
			peer_addr,
			sni: server_name,
			opts,
			connection: Arc::new(ArcSwap::from_pointee(connection)),
			demand: Arc::default(),
			resumption,
			udp_assoc_counter: AtomicU16::new(0),
			udp_session: Cache::new(u64::from(u16::MAX) + 1),
		})
	}

	pub async fn start_poll(&self) -> eyre::Result<()> {
		self.start_supervisor(None)
	}

	/// Suppress periodic heartbeats. Once closed, dial only for a new
	/// TCP stream or UDP association, subject to reconnect policy.
	pub fn start_on_demand(&self, timeout: Duration) -> eyre::Result<()> {
		self.start_supervisor(Some(timeout))
	}

	fn start_supervisor(&self, on_demand: Option<Duration>) -> eyre::Result<()> {
		let heartbeat = on_demand.is_none().then_some(self.opts.heartbeat);
		eyre::ensure!(
			!heartbeat.is_some_and(|d| d.is_zero()),
			"TUIC heartbeat interval must be positive"
		);
		let shutdown = self.token.child_token();
		// An eager reconnect also has to wake requests that arrived
		// during a resumed handshake. Only on-demand mode waits for callers.
		let gate = on_demand
			.or_else(|| self.opts.zero_rtt_handshake.then_some(Duration::from_secs(30)))
			.filter(|_| self.opts.reconnect.enabled)
			.map(|timeout| self.demand.enable(timeout, shutdown.clone()))
			.transpose()?;
		let connection_cell = self.connection.clone();
		let endpoint = self.endpoint.clone();
		let peer_addr = self.peer_addr;
		let sni = self.sni.clone();
		let auth = self.opts.auth.clone();
		let resumption = self.resumption.clone();
		let reconnect = self.opts.reconnect.clone();
		let peer_resolver = self.opts.peer_resolver.clone();
		let socket_factory = self.opts.socket_factory.clone();
		let socket_wrapper = self.opts.socket_wrapper.clone();
		let ctx = self.ctx.clone();
		let udp_session = self.udp_session.clone();

		// Connection supervisor: run one session (heartbeat + incoming
		// handling) over the live connection until it drops or we shut down.
		// On an unexpected drop, reconnect with backoff and swap the fresh
		// connection into `connection_cell` so `handle_tcp` / `handle_udp`
		// transparently use it. In-flight streams on the old connection are
		// NOT resurrected — callers see them close and retry, getting new
		// streams on the new connection.
		let supervisor = async move {
			let _stop_waiters = shutdown.clone().drop_guard();
			loop {
				let conn = connection_cell.load_full().as_ref().clone();

				match run_session(&ctx, &conn, &udp_session, heartbeat, &shutdown, reconnect.enabled, peer_addr).await {
					SessionTransition::Shutdown | SessionTransition::StopAfterLoss => return eyre::Ok(()),
					SessionTransition::Reconnect => {}
				}

				match on_reconnect(gate.as_deref().filter(|_| on_demand.is_some()), || {
					reconnect_loop(
						&endpoint,
						peer_addr,
						peer_resolver.as_ref(),
						&sni,
						&auth,
						&resumption,
						socket_factory.as_ref(),
						socket_wrapper.as_ref(),
						&reconnect,
						&shutdown,
					)
				})
				.await
				{
					Some(new_conn) => {
						connection_cell.store(Arc::new(new_conn));
						if let Some(gate) = &gate {
							gate.published();
						}
						info!(target: "tuic_out", "Reconnected to {}", peer_addr);
					}
					// Cancelled while backing off.
					None => return eyre::Ok(()),
				}
			}
		};
		self.ctx.spawn(supervisor.in_current_span());

		Ok(())
	}

	/// Open a TUIC TCP stream to `target`.
	///
	/// Opens a bidirectional QUIC stream, writes the `Connect` command header,
	/// and returns the joined stream for the caller to relay. This is the raw
	/// half of [`Outbound::handle_tcp`]. This method always waits for transport
	/// setup. For an owned stream that permits replayable early writes, call
	/// [`TcpConnector::connect_tcp`] with [`ConnectMode::AllowEarlyData`] on a
	/// client configured via [`Self::new_with_transport_and_auth`].
	pub async fn connect_tcp(&self, target: &TargetAddr) -> Result<tokio::io::Join<QuinnRecv, QuinnSend>, Error> {
		self.resumption
			.open(&ConnectRequest::new(target), self.demand.current(&self.connection))
			.await?
			.established()
			.await
	}
}


/// Bind the local UDP socket the QUIC endpoint uses to reach `peer`.
///
/// Prefers the caller's [`UdpSocketFactory`] so platform socket options
/// (interface binding, Linux `SO_MARK`) are applied. Otherwise binds an
/// ephemeral socket on the unspecified address matching the peer's family:
/// a quinn endpoint bound to `0.0.0.0` cannot dial an IPv6 peer.
/// Hands `socket` to quinn's runtime and applies the consumer's wrapper.
fn wrap_socket(
	socket: std::net::UdpSocket,
	wrapper: Option<&SocketWrapper>,
) -> std::io::Result<Box<dyn quinn::AsyncUdpSocket>> {
	use quinn::Runtime as _;
	let socket = TokioRuntime.wrap_udp_socket(socket)?;
	match wrapper {
		Some(wrap) => wrap(socket),
		None => Ok(socket),
	}
}

async fn bind_endpoint_socket(peer: SocketAddr, factory: Option<&UdpSocketFactory>) -> std::io::Result<std::net::UdpSocket> {
	match factory {
		Some(factory) => factory(peer),
		None => {
			let socket_addr = if peer.is_ipv6() {
				SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
			} else {
				SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
			};
			Ok(UdpSocket::bind(socket_addr).await?.into_std()?)
		}
	}
}

/// Whether `peer`'s address family differs from the endpoint's local socket,
/// meaning the endpoint must be rebound before dialing `peer` (quinn rejects
/// an IPv6 peer on an IPv4 socket).
fn peer_family_differs(local: SocketAddr, peer: SocketAddr) -> bool {
	local.is_ipv6() != peer.is_ipv6()
}

/// Only pending requests can borrow the in-progress connection. Dropping a
/// failed or cancelled attempt revokes its offer, even during backoff.
#[derive(Clone)]
pub(super) struct Resumption {
	early_auth: bool,
	offer: Option<tokio::sync::watch::Sender<Option<QuinnConnection>>>,
}

struct Offer<'a>(&'a tokio::sync::watch::Sender<Option<QuinnConnection>>);

impl Drop for Offer<'_> {
	fn drop(&mut self) {
		self.0.send_replace(None);
	}
}

impl Resumption {
	pub(super) fn new(early_connect: bool, early_auth: bool) -> Self {
		Self {
			early_auth,
			offer: early_connect.then(|| tokio::sync::watch::channel(None).0),
		}
	}

	fn offer(&self, conn: &QuinnConnection) -> Option<Offer<'_>> {
		let tx = self.offer.as_ref()?;
		tx.send_replace(Some(conn.clone()));
		Some(Offer(tx))
	}

	/// The flag indicates a provisional handle. A provisional
	/// connection must be matched against the final connection before reuse.
	async fn provisional(
		&self,
		mut ready: Pin<&mut impl Future<Output = eyre::Result<Arc<QuinnConnection>>>>,
	) -> eyre::Result<(QuinnConnection, bool)> {
		if let Some(tx) = &self.offer {
			let mut rx = tx.subscribe();
			if let Some(conn) = tokio::select! {
				biased;
				// Subscribe to demand even when another caller already has a provisional
				// connection. Otherwise cancelling that caller can cancel our dial too.
				conn = &mut ready => return Ok((conn?.as_ref().clone(), false)),
				result = async { rx.wait_for(Option::is_some).await.map(|r| r.clone()) } => result?,
			} {
				return Ok((conn, true));
			}
		}
		Ok((ready.await?.as_ref().clone(), false))
	}

	async fn open<'a>(
		&self,
		request: &ConnectRequest<'_>,
		ready: impl Future<Output = eyre::Result<Arc<QuinnConnection>>> + Send + 'a,
	) -> eyre::Result<Opening<'a>> {
		let target = request.target();
		if self.offer.is_none() {
			let conn = ready.await?;
			return Opening::connected(&conn, target, request.initial_data).await;
		}
		// Move the same pinned waiter into the stream. Dropping and
		// resubscribing would briefly release the last on-demand reconnect
		// request.
		let mut ready = Box::pin(ready);
		let (pending, provisional) = self.provisional(ready.as_mut()).await?;
		if !provisional {
			return Opening::connected(&pending, target, request.initial_data).await;
		}
		let early = self.early_auth && request.mode == ConnectMode::AllowEarlyData;
		let limit = if early { EARLY_LIMIT } else { 0 };
		let (prefix, tail) = request.initial_data.split_at(request.initial_data.len().min(limit));
		let opening = Opening::resume(pending, target, ready, prefix).await?;
		if early && tail.is_empty() {
			return Ok(opening);
		}
		// A non-replayable request may still send CONNECT early. Its bytes,
		// and any suffix beyond the early limit, must wait for confirmation.
		let mut stream = opening.established().await?;
		stream.write_all(tail).await?;
		Ok(Opening::Established(stream))
	}

	pub(super) async fn connect<'a>(
		&self,
		request: &ConnectRequest<'_>,
		ready: impl Future<Output = eyre::Result<Arc<QuinnConnection>>> + Send + 'a,
	) -> eyre::Result<ConnectorStream<'a>> {
		Ok(self.open(request, ready).await?.into_stream())
	}
}

/// Open a fresh QUIC connection on `endpoint` and complete the TUIC auth
/// handshake. Shared by initial connect ([`TuicOutbound::new`]) and reconnect.
pub(super) async fn connect_and_auth(
	endpoint: &quinn::Endpoint,
	peer_addr: SocketAddr,
	sni: &str,
	auth: &(Uuid, Arc<[u8]>),
	resumption: &Resumption,
) -> Result<QuinnConnection, Error> {
	let connecting = endpoint
		.connect(peer_addr, sni)
		.map_err(|e| eyre::eyre!("Failed to connect to {} ({}): {}", peer_addr, sni, e))?;

	let connecting = if resumption.offer.is_some() || resumption.early_auth {
		match connecting.into_0rtt() {
			Ok(conn) => return authenticate_resuming(conn, auth, resumption).await,
			Err(connecting) => connecting,
		}
	} else {
		connecting
	};
	let connection = QuinnConnection::new(connecting.await?);
	connection.send_auth(&auth.0, &auth.1).await?;
	Ok(connection)
}

pub(super) async fn authenticate_resuming(
	conn: quinn::Connection,
	auth: &(Uuid, Arc<[u8]>),
	resumption: &Resumption,
) -> Result<QuinnConnection, Error> {
	if !resumption.early_auth {
		info!(target: "tuic_out", "0-RTT resumption accepted locally by Quinn, awaiting peer decision");
	}
	let connection = QuinnConnection::new(conn);
	let sent_early = resumption.early_auth && send_early_auth(&connection, auth).await?;
	// Never offer payload access without a queued early Authenticate.
	let _offer = if !resumption.early_auth || sent_early {
		resumption.offer(&connection)
	} else {
		None
	};
	connection.inner().authenticated().await?;
	if sent_early && connection.inner().accepted_0rtt() {
		info!(target: "tuic_out", "0-RTT resumption accepted, sent early Authenticate");
		return Ok(connection);
	}
	connection.send_auth(&auth.0, &auth.1).await?;
	Ok(connection)
}

/// Queue Authenticate independently of the optional early CONNECT header.
async fn send_early_auth(connection: &QuinnConnection, auth: &(Uuid, Arc<[u8]>)) -> Result<bool, Error> {
	use wind_quic::QuicConnection as _;

	// Opening a stream can wait for credit. Derive the token afterwards so a
	// rejection while waiting cannot put a stale early token on a 1-RTT stream.
	let conn = connection.inner();
	let mut send = conn.open_uni().await?;
	let Some(token) = connection.early_keying_material(auth.0.as_bytes(), &auth.1)? else {
		return Ok(false);
	};
	let mut scratch = [0; 50];
	let frame = crate::proto::encode_auth(&auth.0, &token, &mut scratch)?;
	match send.write_all(frame).await {
		Ok(()) => {
			// A rejection can also race FIN. Only ignore that error on
			// confirmed rejection.
			if let Err(err) = send.finish() {
				conn.authenticated().await?;
				if conn.accepted_0rtt() {
					return Err(err.into());
				}
				return Ok(false);
			}
			Ok(true)
		}
		Err(quinn::WriteError::ZeroRttRejected) => Ok(false),
		Err(e) => Err(e.into()),
	}
}

/// Reject a [`ReconnectConfig`] whose backoff could never grow.
///
/// The shared retry schedule doubles the current delay, so `initial_backoff ==
/// 0` stays `0` forever: `tokio::time::sleep(ZERO)` returns immediately and
/// [`reconnect_loop`] becomes a busy loop that re-dials as fast as the OS
/// allows until shutdown. `max_backoff == 0` is rejected for the same reason —
/// it would clamp every delay, including a non-zero `initial_backoff`, to
/// zero. The default config (500 ms → 30 s) is unaffected.
///
/// Checked regardless of `enabled`: a zero delay is invalid configuration
/// either way, and failing at construction is cheaper to diagnose than a busy
/// loop after the first drop.
fn validate_reconnect(reconnect: &ReconnectConfig) -> Result<(), Error> {
	if reconnect.initial_backoff.is_zero() {
		return Err(eyre::eyre!("TUIC reconnect initial backoff must be positive"));
	}
	if reconnect.max_backoff.is_zero() {
		return Err(eyre::eyre!("TUIC reconnect max backoff must be positive"));
	}
	Ok(())
}

/// Retry [`connect_and_auth`] with exponential backoff until it succeeds or
/// `shutdown` fires. Returns `None` if cancelled before a connection is made.
///
/// When a [`PeerResolver`] is supplied it is consulted before every attempt so
/// DNS rotation / failover is followed; a resolution error reuses the last
/// known address. If the peer's address family no longer matches the
/// endpoint's local socket, the endpoint is rebound (via the caller's socket
/// factory when present) so the new family is reachable.
#[allow(clippy::too_many_arguments)]
async fn reconnect_loop(
	endpoint: &quinn::Endpoint,
	peer_addr: SocketAddr,
	peer_resolver: Option<&PeerResolver>,
	sni: &str,
	auth: &(Uuid, Arc<[u8]>),
	resumption: &Resumption,
	socket_factory: Option<&UdpSocketFactory>,
	socket_wrapper: Option<&SocketWrapper>,
	reconnect: &ReconnectConfig,
	shutdown: &CancellationToken,
) -> Option<QuinnConnection> {
	redial(
		peer_addr,
		shutdown,
		reconnect.initial_backoff,
		reconnect.max_backoff,
		|mut current_peer| async move {
			if let Some(resolver) = peer_resolver {
				match resolver().await {
					Ok(addr) => current_peer = addr,
					Err(e) => {
						warn!(target: "tuic_out", "Peer re-resolution for {sni} failed: {e}; reusing {current_peer}");
					}
				}
			}

			// A peer that changed address family cannot be reached from the
			// endpoint's current local socket (quinn rejects an IPv6 peer on an
			// IPv4 socket). Rebind before dialing so the new family is
			// reachable.
			let family_changed = endpoint
				.local_addr()
				.map(|local| peer_family_differs(local, current_peer))
				.unwrap_or(false);
			if family_changed {
				match bind_endpoint_socket(current_peer, socket_factory).await {
					Ok(socket) => {
						let rebound = wrap_socket(socket, socket_wrapper).and_then(|socket| endpoint.rebind_abstract(socket));
						if let Err(e) = rebound {
							warn!(target: "tuic_out", "Failed to rebind endpoint socket for {current_peer}: {e}");
						}
					}
					Err(e) => {
						warn!(target: "tuic_out", "Failed to create endpoint socket for {current_peer}: {e}");
					}
				}
			}

			connect_and_auth(endpoint, current_peer, sni, auth, resumption)
				.await
				.map_err(|error| (current_peer, error))
		},
	)
	.await
}


/// Owned Quinn stream returned by the TUIC connector. A pending 0-RTT stream
/// drives authentication and any required replay on subsequent I/O.
pub type TuicTcpStream = ConnectorStream<'static>;

impl TcpConnector for TuicOutbound {
	type Stream = TuicTcpStream;

	async fn connect_tcp(&self, request: &ConnectRequest<'_>) -> eyre::Result<Self::Stream> {
		let demand = self.demand.clone();
		let connection = self.connection.clone();
		self.resumption
			.connect(request, async move { demand.current(&connection).await })
			.await
	}
}

async fn relay_tcp<S: AbstractTcpStream + ?Sized>(stream: &mut S, opening: Opening<'_>) -> eyre::Result<()> {
	// Select once so the established relay polls the joined Quinn halves
	// directly.
	let (_, _, err) = match opening {
		Opening::Established(mut tcp) => wind_core::io::copy_io(stream, &mut tcp).await,
		Opening::Pending(pending) => wind_core::io::copy_io(stream, &mut pending.into_stream()).await,
	};
	if let Some(e) = err {
		return Err(e.into());
	}
	Ok(())
}

#[async_trait]
impl Outbound for TuicOutbound {
	async fn probe_tcp(&self, request: &ConnectRequest<'_>, response: &mut [u8]) -> Option<eyre::Result<usize>> {
		Some(connector::probe_tcp(self, request, response).await)
	}

	async fn handle_tcp(&self, ctx: RoutedFlow, mut stream: Box<dyn AbstractTcpStream + 'static>) -> eyre::Result<()> {
		let (opening, eof) = {
			let initial = read_initial(stream.as_mut()).await?;
			let request = ConnectRequest {
				destination: wind_core::ConnectTarget::Routed(&ctx),
				mode: ConnectMode::AllowEarlyData,
				initial_data: initial.as_deref().unwrap_or_default(),
			};
			let opening = self.resumption.open(&request, self.demand.current(&self.connection)).await?;
			(opening, initial.is_none())
		};
		if eof {
			// Preserve the downstream write half without polling past EOF.
			relay_tcp(&mut tokio::io::join(tokio::io::empty(), stream), opening).await
		} else {
			relay_tcp(stream.as_mut(), opening).await
		}
	}

	async fn handle_udp(&self, _ctx: RoutedFlow, client_stream: wind_core::udp::UdpStream) -> eyre::Result<()> {
		let ready = self.demand.current(&self.connection);
		tokio::pin!(ready);
		let (conn, provisional) = if self.resumption.early_auth {
			self.resumption.provisional(ready.as_mut()).await?
		} else {
			(ready.as_mut().await?.as_ref().clone(), false)
		};
		let relay = association::run(
			&self.ctx,
			&self.token,
			&self.udp_session,
			&self.udp_assoc_counter,
			conn.clone(),
			AssociationOptions {
				mode: self.opts.udp_relay_mode,
				gc_interval: self.opts.gc_interval,
				gc_lifetime: self.opts.gc_lifetime,
			},
			client_stream,
		);
		tokio::pin!(relay);
		if provisional {
			// Do not requeue early packets on rejection. The association stays
			// bound to this connection, even if the supervisor later redials.
			tokio::select! {
				result = &mut relay => return result,
				result = &mut ready => eyre::ensure!(
					result?.inner().stable_id() == conn.inner().stable_id(),
					"resumed UDP connection was replaced"
				),
			}
		}
		relay.await
	}
}

#[cfg(test)]
mod tests {
	use std::{
		net::{Ipv4Addr, SocketAddr},
		sync::Arc,
		time::Duration,
	};

	use bytes::BufMut as _;
	use moka::future::Cache;

	use super::{QuinnConnection, ReconnectConfig, TuicOutbound, TuicOutboundOpts, peer_family_differs, validate_reconnect};
	use crate::{
		client::session::{dispatch_incoming_udp, next_backoff},
		proto::{UdpRelayMode, UdpStream as TuicUdpStream, VER},
		quinn::CongestionControl,
	};

	#[test]
	fn next_backoff_doubles_until_capped() {
		let max = Duration::from_secs(30);
		assert_eq!(next_backoff(Duration::from_millis(500), max), Duration::from_secs(1));
		assert_eq!(next_backoff(Duration::from_secs(1), max), Duration::from_secs(2));
		assert_eq!(next_backoff(Duration::from_secs(16), max), max);
		// Already at/over the cap stays capped.
		assert_eq!(next_backoff(max, max), max);
		assert_eq!(next_backoff(Duration::from_secs(60), max), max);
	}

	#[test]
	fn next_backoff_does_not_overflow() {
		// Doubling near Duration::MAX must saturate, not panic.
		let huge = Duration::from_secs(u64::MAX / 2 + 1);
		let max = Duration::from_secs(u64::MAX);
		assert_eq!(next_backoff(huge, max), max);
	}

	/// A zero `initial_backoff` is the hot-spin input: `next_backoff` returns
	/// zero for every failure, so the supervisor re-dials without ever
	/// sleeping. It must be rejected instead of silently accepted.
	#[test]
	fn zero_initial_backoff_is_rejected() {
		let cfg = ReconnectConfig {
			initial_backoff: Duration::ZERO,
			..Default::default()
		};
		// Precondition of the bug this guards: doubling zero never grows it.
		assert_eq!(next_backoff(Duration::ZERO, cfg.max_backoff), Duration::ZERO);

		let err = validate_reconnect(&cfg).expect_err("a zero initial backoff must be rejected");
		assert!(
			format!("{err}").contains("reconnect initial backoff"),
			"unexpected error: {err}"
		);
	}

	/// A zero `max_backoff` clamps every delay — including a positive
	/// `initial_backoff` — to zero, so it is rejected too.
	#[test]
	fn zero_max_backoff_is_rejected() {
		let cfg = ReconnectConfig {
			max_backoff: Duration::ZERO,
			..Default::default()
		};
		assert_eq!(next_backoff(cfg.initial_backoff, Duration::ZERO), Duration::ZERO);

		let err = validate_reconnect(&cfg).expect_err("a zero max backoff must be rejected");
		assert!(format!("{err}").contains("reconnect max backoff"), "unexpected error: {err}");
	}

	#[test]
	fn default_reconnect_backoff_is_accepted() {
		let cfg = ReconnectConfig::default();
		assert!(validate_reconnect(&cfg).is_ok());
		// A disabled reconnect with sane delays stays acceptable.
		let disabled = ReconnectConfig { enabled: false, ..cfg };
		assert!(validate_reconnect(&disabled).is_ok());
	}

	#[test]
	fn peer_family_differs_only_across_families() {
		let v4: SocketAddr = "127.0.0.1:1".parse().unwrap();
		let v6: SocketAddr = "[::1]:1".parse().unwrap();
		assert!(!peer_family_differs(v4, v4));
		assert!(!peer_family_differs(v6, v6));
		assert!(peer_family_differs(v4, v6));
		assert!(peer_family_differs(v6, v4));
	}

	#[test]
	fn reconnect_config_default_is_enabled_with_sane_bounds() {
		let cfg = ReconnectConfig::default();
		assert!(cfg.enabled);
		assert_eq!(cfg.initial_backoff, Duration::from_millis(500));
		assert_eq!(cfg.max_backoff, Duration::from_secs(30));
		assert!(cfg.initial_backoff <= cfg.max_backoff);
	}

	/// The guard must run on the real construction path, before any socket is
	/// bound or connection attempted: a peer that nothing listens on would
	/// otherwise fail with a connect error instead of the config error (or, if
	/// it did connect, the supervisor would hot-spin on the zero delay).
	#[test_log::test(tokio::test)]
	async fn outbound_construction_rejects_a_zero_initial_backoff() {
		let opts = TuicOutboundOpts {
			peer_addr: "127.0.0.1:9443".parse().unwrap(),
			peer_resolver: None,
			sni: "localhost".into(),
			auth: (uuid::Uuid::nil(), Arc::<[u8]>::from(&[][..])),
			zero_rtt_handshake: false,
			heartbeat: Duration::from_secs(10),
			gc_interval: Duration::from_secs(10),
			gc_lifetime: Duration::from_secs(10),
			// The guard is a pure config check, so the TLS/verification choices
			// must not matter for reaching it.
			skip_cert_verify: true,
			alpn: vec!["h3".into()],
			reconnect: ReconnectConfig {
				initial_backoff: Duration::ZERO,
				..Default::default()
			},
			client_config: None,
			congestion_control: CongestionControl::Bbr,
			max_concurrent_bi_streams: None,
			max_concurrent_uni_streams: None,
			send_window: None,
			stream_receive_window: None,
			max_idle_time: None,
			udp_relay_mode: UdpRelayMode::Native,
			socket_factory: None,
			socket_wrapper: None,
			crypto_wrapper: None,
		};

		let err = match tokio::time::timeout(
			Duration::from_secs(5),
			TuicOutbound::new(wind_core::AppHandle::new().context(), opts),
		)
		.await
		{
			Err(_) => panic!("the zero-backoff guard must reject before dialing, but construction hung"),
			Ok(Ok(_)) => panic!("a zero initial backoff must be rejected before dialing"),
			Ok(Err(err)) => err,
		};
		assert!(
			format!("{err}").contains("reconnect initial backoff"),
			"the zero-backoff guard must run before the connect attempt, got: {err}"
		);
	}

	/// One wire `Packet` frame exactly as [`dispatch_incoming_udp`] consumes
	/// it.
	///
	/// `address = None` selects the address-less (`0xff`) form,
	/// which logs through the second, otherwise identical, `info!` call.
	fn packet_frame(frag_id: u8, frag_total: u8, address: Option<(Ipv4Addr, u16)>) -> bytes::Bytes {
		const PAYLOAD: &[u8] = b"pong";
		let mut frame = bytes::BytesMut::new();
		frame.put_u8(VER);
		frame.put_u8(2);
		frame.put_u16(0x1234); // assoc_id
		frame.put_u16(7); // pkt_id
		frame.put_u8(frag_total);
		frame.put_u8(frag_id);
		frame.put_u16(PAYLOAD.len() as u16);
		match address {
			Some((ip, port)) => {
				frame.put_u8(1);
				frame.put_slice(&ip.octets());
				frame.put_u16(port);
			}
			None => frame.put_u8(0xff),
		}
		frame.put_slice(PAYLOAD);
		frame.freeze()
	}

	/// `frag_id` is a raw wire `u8`, so the 1-based fragment number in the log
	/// must be computed after widening: `frag_id + 1` overflows for `0xFF`
	/// (panic under `overflow-checks`, silent wrap to `0` in release).
	#[test_log::test(tokio::test)]
	async fn frag_id_255_does_not_overflow_the_log_path() {
		let sessions: Cache<u16, Arc<TuicUdpStream<QuinnConnection>>> = Cache::new(u64::from(u16::MAX));
		for address in [Some((Ipv4Addr::LOCALHOST, 8080)), None] {
			dispatch_incoming_udp(&sessions, packet_frame(0xFF, 2, address)).await;
		}
	}
}

#[cfg(test)]
mod transport_option_tests {
	use super::*;
	#[test]
	fn packetization_rejects_invalid_mtu_without_panicking() {
		for (initial, minimum) in [(1199, 1200), (1200, 1199)] {
			let opts = QuinnTransportOptions {
				initial_mtu: Some(initial),
				min_mtu: Some(minimum),
				..Default::default()
			};
			assert!(opts.apply(&mut quinn::TransportConfig::default()).is_err());
		}
	}
	#[test]
	fn packetization_applies_all_flags() {
		let opts = QuinnTransportOptions {
			initial_mtu: Some(1400),
			min_mtu: Some(1280),
			gso: Some(false),
			pmtu: Some(false),
			idle_padding_threshold: None,
			handshake_buffer: Some(false),
			fast_handshake_recovery: Some(true),
		};
		let mut transport = quinn::TransportConfig::default();
		opts.apply(&mut transport).unwrap();
		let debug = format!("{transport:?}");
		{
			assert!(debug.contains("handshake_buffer: false"), "{debug}");
			assert!(debug.contains("fast_handshake_recovery: true"), "{debug}");
		}
		assert!(debug.contains("initial_mtu: 1400"), "{debug}");
		assert!(debug.contains("min_mtu: 1280"), "{debug}");
		assert!(debug.contains("enable_segmentation_offload: false"), "{debug}");
		assert!(debug.contains("mtu_discovery_config: None"), "{debug}");
	}
}
