//! TUIC inbound server — quinn backend.
//!
//! This is a thin wrapper: it builds the quinn endpoint (TLS, transport, and
//! congestion config), accepts/handshakes connections, then hands each
//! established connection to the backend-agnostic
//! [`crate::server::serve_connection`] (wrapped as a
//! [`wind_quic::quinn::QuinnConnection`]). All TUIC protocol logic lives in the
//! shared server core.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use eyre::Context;
use quinn::{Endpoint, EndpointConfig, IdleTimeout, ServerConfig, TokioRuntime, TransportConfig, VarInt};
use rustls::{
	ServerConfig as RustlsServerConfig,
	pki_types::{CertificateDer, PrivateKeyDer},
};
use socket2::{Domain, Socket, Type};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tracing::{Instrument, error, info, warn};
use wind_core::{AbstractInbound, AppContext, InboundHooks, InboundStart, SessionDispatch};
use wind_quic::quinn::{QuinnConnection, wrap_server_socket};

use crate::{StaticTuicAuth, TuicAuthenticator, quinn::CongestionControl};

async fn spawn_logged(label: &str, fut: impl std::future::Future<Output = eyre::Result<()>>) {
	if let Err(err) = fut.await {
		error!("{label} error: {err:?}");
	}
}

/// TLS material for the Quinn inbound — an enum that enforces the mutually
/// exclusive choice between file-based certificates and a live cert resolver
/// (e.g. from ACME).
///
/// When using `Resolver`, the background resolver manages certificate
/// provisioning and renewal; the `Files` variant is used when cert/key are
/// loaded directly from disk/memory.
pub enum TlsProvider {
	/// Certificate chain and private key loaded from files (or generated
	/// in-memory, e.g. self-signed).
	Files {
		certificate: Vec<CertificateDer<'static>>,
		private_key: PrivateKeyDer<'static>,
	},
	/// A live cert resolver (e.g. `rustls-acme` background renewal state
	/// machine).
	Resolver(Arc<dyn rustls::server::ResolvesServerCert>),
}

// PrivateKeyDer is not Clone, so we implement Clone manually via clone_key().
impl Clone for TlsProvider {
	fn clone(&self) -> Self {
		match self {
			Self::Files {
				certificate,
				private_key,
			} => Self::Files {
				certificate: certificate.clone(),
				private_key: private_key.clone_key(),
			},
			Self::Resolver(r) => Self::Resolver(Arc::clone(r)),
		}
	}
}

impl Default for TlsProvider {
	fn default() -> Self {
		TlsProvider::Files {
			certificate: Vec::new(),
			private_key: PrivateKeyDer::Pkcs8(vec![].into()),
		}
	}
}

pub struct TuicInboundOpts {
	pub listen_addr: SocketAddr,

	pub tls: TlsProvider,

	pub alpn: Vec<String>,

	/// Credential lookup for this listener. Defaults to an empty static user
	/// map.
	pub authenticator: Arc<dyn TuicAuthenticator>,

	pub auth_timeout: Duration = Duration::from_secs(3),

	pub max_idle_time: Duration = Duration::from_secs(15),

	pub max_concurrent_bi_streams: u32 = 32,

	pub max_concurrent_uni_streams: u32 = 32,

	pub send_window: u64 = 8 * 1024 * 1024,

	/// Legacy single receive window; `max_stream_receive_window` /
	/// `max_conn_receive_window` take precedence when set.
	pub receive_window: u32 = 8 * 1024 * 1024,

	/// Per-stream receive window (bytes) → quinn's fixed
	/// `stream_receive_window`. `None` falls back to `receive_window`. (quinn
	/// has no separate "initial" flow-control window, so init overrides do not
	/// apply here.)
	pub max_stream_receive_window: Option<u64> = None,

	/// Connection receive window (bytes) → quinn's fixed connection
	/// `receive_window`. `None` leaves quinn's default.
	pub max_conn_receive_window: Option<u64> = None,

	pub zero_rtt: bool = false,
	/// Allow replayable TCP/UDP relay before Finished after early token
	/// validation.
	pub early_auth: bool = false,
	/// None inherits the Quinn's default.
	pub handshake_buffer: Option<bool> = None,
	pub fast_handshake_recovery: Option<bool> = None,
	/// None allows the legacy environment override. Explicit false disables it.
	pub handshake_copy: Option<bool> = None,
	pub handshake_copy_delay: Duration = Duration::from_millis(10),

	pub initial_mtu: u16 = 1200,

	pub min_mtu: u16 = 1200,

	pub gso: bool = true,

	/// Congestion control algorithm for the QUIC transport.
	pub congestion_control: CongestionControl = CongestionControl::Bbr,

	/// Initial congestion window, in bytes. A larger value lets short-lived
	/// connections (e.g. one TCP-over-QUIC stream per browser request) ramp out
	/// of slow-start faster instead of trickling the first few round trips.
	/// Vivace derives its own initial window from the path MTU.
	pub initial_window: u64 = 1024 * 1024,

	/// NewReno loss-reduction factor (β). Only applies to the `newreno`
	/// controller; `None` keeps quinn's default. Other controllers ignore it.
	pub newreno_loss_reduction_factor: Option<f32> = None,

	/// HTTP/3 masquerade. When `Some`, connections that aren't TUIC (their
	/// first stream byte isn't `0x05`) are served as a reverse-proxy HTTP/3
	/// web server instead of being dropped.
	pub masquerade: Option<crate::server::MasqueradeConfig> = None,

	/// Shared connection hooks and traffic accounting.
	pub hooks: InboundHooks,

	/// Stable per-inbound identifier used by `IN-NAME` routing rules.
	/// Defaults to `"tuic"`.
	pub inbound_tag: Arc<str>,

	/// Live-connection registry for per-user connection limits + active kick.
	/// Defaults to `None` (no registration). When set, each authenticated
	/// connection registers itself and `kick_user` can drop it.
	pub active: Option<crate::active::ActiveConnections> = None,

	/// Optional channel for reporting the actually-bound address back to the
	/// caller (e.g. a test that binds to `0.0.0.0:0` and needs the OS-assigned
	/// port). `None` disables reporting.
	pub bound_addr: Option<watch::Sender<Option<SocketAddr>>> = None,
}

impl Default for TuicInboundOpts {
	fn default() -> Self {
		Self {
			listen_addr: "0.0.0.0:443".parse().unwrap(),
			tls: TlsProvider::default(),
			alpn: vec!["h3".to_string()],
			authenticator: Arc::new(StaticTuicAuth::default()),
			hooks: InboundHooks::default(),
			inbound_tag: Arc::from("tuic"),
			..
		}
	}
}

pub struct TuicInbound {
	dual_stack: bool,
	udp_settings: crate::server::UdpSettings,
	pmtu: bool,
	prefer_post_quantum: bool,
	pub ctx: Arc<AppContext>,
	opts: TuicInboundOpts,
	cancel: CancellationToken,
}

impl TuicInbound {
	pub fn new(ctx: Arc<AppContext>, opts: TuicInboundOpts) -> Self {
		Self {
			dual_stack: true,
			udp_settings: Default::default(),
			pmtu: true,
			prefer_post_quantum: false,
			opts,
			cancel: ctx.child_token(),
			ctx,
		}
	}

	/// Expire UDP associations idle in both directions (default 60 seconds).
	/// Zero disables idle expiry. Explicit dissociation still applies.
	pub fn with_udp_idle_timeout(mut self, timeout: Duration) -> Self {
		self.udp_settings.idle = timeout;
		self
	}

	/// Configure listener address families and fragment collection. Zero
	/// durations fail before binding.
	pub fn with_runtime_options(mut self, dual_stack: bool, gc_interval: Duration, gc_lifetime: Duration) -> Self {
		self.dual_stack = dual_stack;
		self.udp_settings.fragments = crate::server::FragmentGc {
			interval: gc_interval,
			lifetime: gc_lifetime,
		};
		self
	}

	/// Enable or disable path MTU discovery.
	pub fn with_pmtu(mut self, enabled: bool) -> Self {
		self.pmtu = enabled;
		self
	}

	/// Prefer hybrid key exchange locally; rustls servers respect the order
	/// of supported groups offered by the client when negotiating TLS 1.3.
	pub fn with_prefer_post_quantum(mut self, prefer: bool) -> Self {
		self.prefer_post_quantum = prefer;
		self
	}

	fn create_server_config(&self) -> eyre::Result<ServerConfig> {
		let builder = RustlsServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13]);
		let builder = if self.prefer_post_quantum {
			let provider = super::provider_with_pq_preference(builder.crypto_provider().clone(), true)?;
			info!("X25519MLKEM768 is available; Quinn negotiates the first mutually supported group in the client's order");
			RustlsServerConfig::builder_with_provider(provider).with_protocol_versions(&[&rustls::version::TLS13])?
		} else {
			builder
		}
		.with_no_client_auth();

		let mut crypto = match &self.opts.tls {
			TlsProvider::Resolver(resolver) => builder.with_cert_resolver(resolver.clone()),
			TlsProvider::Files {
				certificate,
				private_key,
			} => builder
				.with_single_cert(certificate.clone(), private_key.clone_key())
				.wrap_err("Failed to configure TLS certificate")?,
		};

		crypto.alpn_protocols = self.opts.alpn.iter().map(|alpn| alpn.as_bytes().to_vec()).collect();

		if self.opts.zero_rtt {
			// Operators wanting strict replay resistance should leave
			// `zero_rtt` disabled until application-layer nonce/anti-replay
			// is implemented.
			warn!(
				"zero_rtt=true: 0-RTT early data is accepted. TUIC has no application-layer replay protection — \
				 Connect/Packet commands sent as 0-RTT can be replayed."
			);
			crypto.max_early_data_size = u32::MAX;
			crypto.send_half_rtt_data = false;
		} else {
			crypto.max_early_data_size = 0;
			crypto.send_half_rtt_data = false;
		}

		let mut config = ServerConfig::with_crypto(Arc::new(
			quinn::crypto::rustls::QuicServerConfig::try_from(crypto)
				.map_err(|e| eyre::eyre!("Failed to create QUIC server config: {}", e))?,
		));

		// Per-stream receive window: prefer the override, else the legacy
		// single window. quinn's windows are fixed (no init/max auto-tuning),
		// so the `max_*` values map straight onto them.
		let stream_window = self.opts.max_stream_receive_window.unwrap_or(self.opts.receive_window as u64);
		let stream_window = VarInt::from_u64(stream_window).map_err(|_| eyre::eyre!("stream receive window out of range"))?;

		let mut transport = TransportConfig::default();
		{
			if let Some(enabled) = self.opts.handshake_buffer {
				transport.handshake_buffer(enabled);
			}
			if let Some(enabled) = self.opts.fast_handshake_recovery {
				transport.fast_handshake_recovery(enabled);
			}
			if self.opts.early_auth && self.opts.zero_rtt {
				let delay = match self.opts.handshake_copy {
					Some(true) => Some(self.opts.handshake_copy_delay),
					Some(false) => None,
					None => std::env::var_os("WIND_TUIC_HANDSHAKE_COPY_MS")
						.map(|delay| {
							let ms = delay
								.to_str()
								.and_then(|s| s.parse::<u16>().ok())
								.ok_or_else(|| eyre::eyre!("WIND_TUIC_HANDSHAKE_COPY_MS must be an unsigned 16-bit integer"))?;
							Ok::<_, eyre::Report>(Duration::from_millis(u64::from(ms)))
						})
						.transpose()?,
				};
				transport.handshake_copy_delay(delay);
			}
		}
		transport
			.max_concurrent_bidi_streams(VarInt::from(self.opts.max_concurrent_bi_streams))
			.max_concurrent_uni_streams(VarInt::from(self.opts.max_concurrent_uni_streams))
			.send_window(self.opts.send_window)
			.stream_receive_window(stream_window)
			.max_idle_timeout(Some(
				IdleTimeout::try_from(self.opts.max_idle_time).map_err(|_| eyre::eyre!("Invalid max idle time"))?,
			))
			.initial_mtu(self.opts.initial_mtu)
			.min_mtu(self.opts.min_mtu)
			.enable_segmentation_offload(self.opts.gso)
			.mtu_discovery_config(self.pmtu.then(Default::default))
			.congestion_controller_factory(self.congestion_controller_factory());

		// Connection-level receive window (quinn leaves its default unless
		// set).
		if let Some(conn_window) = self.opts.max_conn_receive_window {
			let conn_window =
				VarInt::from_u64(conn_window).map_err(|_| eyre::eyre!("connection receive window out of range"))?;
			transport.receive_window(conn_window);
		}

		config.transport_config(Arc::new(transport));

		Ok(config)
	}

	/// Build the QUIC congestion-controller factory selected by
	/// [`TuicInboundOpts::congestion_control`], applying the configured initial
	/// window.
	fn congestion_controller_factory(&self) -> Arc<dyn quinn::congestion::ControllerFactory + Send + Sync + 'static> {
		let iw = self.opts.initial_window;
		match self.opts.congestion_control {
			CongestionControl::Bbr => {
				let mut cfg = quinn_congestions::bbr::BbrConfig::default();
				cfg.initial_window(iw);
				Arc::new(cfg)
			}
			CongestionControl::Bbr3 => {
				let mut cfg = quinn::congestion::Bbr3Config::default();
				cfg.initial_window(iw);
				Arc::new(cfg)
			}
			CongestionControl::Bbr3Lfn => {
				let mut cfg = quinn_congestions::bbr3::Bbr3LfnConfig::default();
				cfg.initial_window(iw);
				Arc::new(cfg)
			}
			cc @ (CongestionControl::VivaceLoss | CongestionControl::VivaceLatency) => {
				super::utils::congestion_controller_factory(cc)
			}
			CongestionControl::Cubic => {
				let mut cfg = quinn::congestion::CubicConfig::default();
				cfg.initial_window(iw);
				Arc::new(cfg)
			}
			CongestionControl::NewReno => {
				let mut cfg = quinn::congestion::NewRenoConfig::default();
				cfg.initial_window(iw);
				if let Some(factor) = self.opts.newreno_loss_reduction_factor {
					cfg.loss_reduction_factor(factor);
				}
				Arc::new(cfg)
			}
		}
	}
}

impl AbstractInbound for TuicInbound {
	fn tag(&self) -> &str {
		&self.opts.inbound_tag
	}

	async fn listen<D: SessionDispatch>(&self, start: InboundStart<D>) -> eyre::Result<()> {
		self.udp_settings.fragments.validate()?;
		let config = self.create_server_config()?;

		let socket = bind_listener_socket_with_mode(self.opts.listen_addr, self.dual_stack)
			.with_context(|| format!("Failed to bind socket on {}", self.opts.listen_addr))?;

		let socket = wrap_server_socket(socket).wrap_err("Failed to wrap QUIC server socket")?;
		let endpoint =
			Endpoint::new_with_abstract_socket(EndpointConfig::default(), Some(config), socket, Arc::new(TokioRuntime))
				.wrap_err("Failed to create QUIC endpoint")?;

		// `Endpoint::local_addr` is fallible: it reports `io::Error` from the
		// underlying socket. A failed lookup must abort startup with context
		// instead of panicking in the listener path, and the value is read once
		// so the log line and the `bound_addr` report cannot disagree.
		let local_addr = endpoint
			.local_addr()
			.wrap_err("Failed to read the bound address of the TUIC endpoint")?;
		info!("TUIC server listening on {}", local_addr);
		if let Some(tx) = &self.opts.bound_addr {
			let _ = tx.send_replace(Some(local_addr));
		}

		let cb = start.ready();

		while let Some(incoming) = accept_incoming(&endpoint, &self.cancel).await? {
			let opts = &self.opts;
			let auth_timeout = opts.auth_timeout;
			let zero_rtt = opts.zero_rtt;
			let masquerade = opts.masquerade.clone();
			let hooks = opts.hooks.clone();
			let active = opts.active.clone();
			let inbound_tag = opts.inbound_tag.clone();
			let cb = cb.clone();
			let conn_cancel = self.cancel.child_token();
			let remote = incoming.remote_address();
			let span = tracing::info_span!(
				"conn",
				peer = %remote,
				id = tracing::field::Empty,
				user = tracing::field::Empty,
			);

			// Spawn into the shared TaskTracker so the context owner can
			// drain connection handlers on shutdown (e.g. wind's
			// `tasks.close()` + `tasks.wait()` after cancelling).
			self.ctx.spawn(
				spawn_logged(
					"Connection handler",
					handle_connection(
						incoming,
						opts.authenticator.clone(),
						auth_timeout,
						zero_rtt,
						opts.early_auth,
						masquerade,
						cb,
						conn_cancel,
						hooks,
						active,
						inbound_tag,
						self.udp_settings,
					),
				)
				.instrument(span),
			);
		}
		info!("TUIC server shutting down");

		// Close every remaining connection (CONNECTION_CLOSE, code 0) and wait
		// for the close packets to flush. Without this, returning here lets the
		// caller drop the runtime while close frames are still queued, so peers
		// only learn about the shutdown via idle timeout.
		endpoint.close(VarInt::from_u32(0), b"server shutdown");
		endpoint.wait_idle().await;

		Ok(())
	}
}

/// Bind the listener's UDP socket.
///
/// A wildcard IPv6 address is bound in dual-stack mode (`IPV6_V6ONLY=false`):
/// Windows defaults that option to 1, so a plain `[::]` bind silently refuses
/// IPv4-mapped peers there while Linux and macOS accept them — a client that
/// resolved this server to an IPv4 address would then handshake into the void
/// until it gave up. Any other address names a family explicitly and is bound
/// as given.
#[cfg(test)]
fn bind_listener_socket(addr: SocketAddr) -> std::io::Result<std::net::UdpSocket> {
	bind_listener_socket_with_mode(addr, true)
}

pub(crate) fn bind_listener_socket_with_mode(addr: SocketAddr, dual_stack: bool) -> std::io::Result<std::net::UdpSocket> {
	match addr {
		SocketAddr::V6(v6) if v6.ip().is_unspecified() => Socket::new(Domain::IPV6, Type::DGRAM, None)
			.and_then(|socket| socket.set_only_v6(!dual_stack).map(|_| socket))
			.and_then(|socket| socket.bind(&addr.into()).map(|_| socket))
			.map(std::net::UdpSocket::from),
		other => std::net::UdpSocket::bind(other),
	}
}

// Keep endpoint failure observable even while the cancellation token is
// pending.
async fn accept_incoming(endpoint: &Endpoint, cancel: &CancellationToken) -> eyre::Result<Option<quinn::Incoming>> {
	tokio::select! {
		biased;
		_ = cancel.cancelled() => Ok(None),
		// A `Some(...)` pattern here disables this branch when the driver exits;
		// `else` cannot run because cancellation is still enabled.
		incoming = endpoint.accept() => {
			incoming.map(Some).ok_or_else(|| eyre::eyre!("TUIC endpoint closed unexpectedly"))
		}
	}
}

/// Complete the quinn handshake (incl. optional 0-RTT) for one incoming
/// connection, then drive it through the backend-agnostic server core.
#[allow(clippy::too_many_arguments)]
async fn handle_connection(
	incoming: quinn::Incoming,
	authenticator: Arc<dyn TuicAuthenticator>,
	auth_timeout: Duration,
	zero_rtt: bool,
	early_auth: bool,
	masquerade: Option<crate::server::MasqueradeConfig>,
	callback: impl SessionDispatch,
	cancel: CancellationToken,
	hooks: InboundHooks,
	active: Option<crate::active::ActiveConnections>,
	inbound_tag: Arc<str>,
	udp_settings: crate::server::UdpSettings,
) -> eyre::Result<()> {
	let remote_addr = incoming.remote_address();

	let connecting = match incoming.accept() {
		Err(e) => {
			error!("Failed to accept connection: {:?}", e);
			return Ok(());
		}
		Ok(conn) => conn,
	};

	let handshake_timeout = auth_timeout.saturating_mul(2);

	let conn = if zero_rtt {
		match connecting.into_0rtt() {
			// This quinn rev's `into_0rtt` yields a single `Connection` (the
			// newer API form); we just proceed with the connection.
			Ok(conn) => {
				info!("accepted 0-RTT connection");
				conn
			}
			Err(connecting) => {
				let conn = tokio::time::timeout(handshake_timeout, connecting)
					.await
					.map_err(|_| eyre::eyre!("QUIC handshake timed out after {:?}", handshake_timeout))?
					.wrap_err("Failed to establish QUIC connection")?;
				info!("accepted 1-RTT connection");
				conn
			}
		}
	} else {
		let conn = tokio::time::timeout(handshake_timeout, connecting)
			.await
			.map_err(|_| eyre::eyre!("QUIC handshake timed out after {:?}", handshake_timeout))?
			.wrap_err("Failed to establish QUIC connection")?;
		info!("accepted connection");
		conn
	};

	let conn = QuinnConnection::new(conn);
	let conn = conn.with_early_exporter(early_auth);
	crate::server::serve_connection_with_udp(
		conn,
		remote_addr,
		authenticator,
		auth_timeout,
		callback,
		cancel,
		masquerade,
		hooks,
		active,
		inbound_tag,
		udp_settings,
	)
	.await;

	Ok(())
}

#[cfg(test)]
mod tests {
	use wind_core::{Dispatcher, RouteDecision, RouteRequest, Router};

	use super::*;

	struct TestRouter;

	#[test]
	fn inbound_defaults_keep_early_data_opt_in() {
		let opts = TuicInboundOpts::default();
		assert!(!opts.zero_rtt);
		assert!(!opts.early_auth);
		assert_eq!(opts.auth_timeout, Duration::from_secs(3));
		assert_eq!(opts.max_idle_time, Duration::from_secs(15));
		assert_eq!(opts.handshake_copy_delay, Duration::from_millis(10));
		assert_eq!(opts.alpn, ["h3"]);
		assert_eq!(opts.inbound_tag.as_ref(), "tuic");
	}

	#[cfg(feature = "client")]
	mod early_auth {
		include!("early_auth_tests.rs");
	}

	impl Router for TestRouter {
		async fn route(&self, _: RouteRequest<'_>) -> eyre::Result<RouteDecision<'_>> {
			Ok(RouteDecision::forward_default())
		}
	}

	/// Self-signed material for local listener tests.
	fn self_signed_tls() -> TlsProvider {
		let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
		TlsProvider::Files {
			certificate: vec![rustls::pki_types::CertificateDer::from(cert.cert)],
			private_key: rustls::pki_types::PrivateKeyDer::from(rustls::pki_types::PrivatePkcs8KeyDer::from(
				cert.signing_key.serialize_der(),
			)),
		}
	}

	#[test]
	fn bbr3_builds_the_selected_controller_on_both_endpoints() {
		use quinn::congestion::Bbr3;

		let now = std::time::Instant::now();
		let inbound = TuicInbound::new(
			wind_core::AppHandle::new().context(),
			TuicInboundOpts {
				congestion_control: CongestionControl::Bbr3,
				initial_window: 40_500,
				..Default::default()
			},
		);
		let controller = inbound.congestion_controller_factory().build(now, 1350);
		assert_eq!(controller.initial_window(), 40_500);
		assert!(controller.into_any().is::<Bbr3>());
		let factory = super::super::utils::congestion_controller_factory;
		assert!(factory(CongestionControl::Bbr3).build(now, 1350).into_any().is::<Bbr3>());
		assert!(
			factory(CongestionControl::Bbr)
				.build(now, 1350)
				.into_any()
				.is::<quinn_congestions::bbr::Bbr>()
		);
	}

	#[test]
	fn bbr3_lfn_builds_on_both_endpoints_and_honors_server_window() {
		use quinn_congestions::bbr3::Bbr3Lfn;

		let cc = CongestionControl::Bbr3Lfn;
		assert_eq!("bbr3-lfn".parse(), Ok(cc));
		assert_eq!(cc.effective_name(), "bbr3-lfn");
		let inbound = TuicInbound::new(
			wind_core::AppHandle::new().context(),
			TuicInboundOpts {
				congestion_control: cc,
				initial_window: 40_500,
				..Default::default()
			},
		);
		let server = inbound.congestion_controller_factory().build(std::time::Instant::now(), 1350);
		assert_eq!(server.initial_window(), 40_500);
		assert!(server.into_any().is::<Bbr3Lfn>());
		let client = super::super::utils::congestion_controller_factory(cc).build(std::time::Instant::now(), 1350);
		assert!(client.into_any().is::<Bbr3Lfn>());
		#[cfg(feature = "quiche")]
		assert_eq!(
			crate::quiche::CongestionControl::from(cc).effective_name(),
			crate::quiche::CongestionControl::effective_from_str("bbr3-lfn")
		);
	}

	#[test]
	fn vivace_modes_build_on_both_endpoints() {
		use quinn_congestions::vivace::Vivace;

		for (name, cc) in [
			("vivace-loss", CongestionControl::VivaceLoss),
			("vivace-latency", CongestionControl::VivaceLatency),
		] {
			assert_eq!(name.parse(), Ok(cc));
			assert_eq!(cc.effective_name(), name);
			let inbound = TuicInbound::new(
				wind_core::AppHandle::new().context(),
				TuicInboundOpts {
					congestion_control: cc,
					..Default::default()
				},
			);
			for factory in [
				inbound.congestion_controller_factory(),
				super::super::utils::congestion_controller_factory(cc),
			] {
				assert!(factory.build(std::time::Instant::now(), 1350).into_any().is::<Vivace>());
			}
			#[cfg(feature = "quiche")]
			assert_eq!(
				crate::quiche::CongestionControl::from(cc).effective_name(),
				crate::quiche::CongestionControl::effective_from_str(name)
			);
		}
	}

	fn ensure_crypto_provider() {
		if rustls::crypto::CryptoProvider::get_default().is_none() {
			let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
		}
	}

	/// [`TuicInbound::listen`] must read the bound address without panicking
	/// and publish exactly the address the socket is really bound to — the
	/// value a caller that asked for port 0 needs in order to reach the
	/// listener.
	///
	/// The read is fallible in quinn (`Endpoint::local_addr` returns
	/// `io::Result`), so it is neither unwrapped nor duplicated: one read
	/// feeds both the log line and the `bound_addr` report.
	#[tokio::test]
	async fn listen_publishes_the_os_assigned_bound_address() {
		ensure_crypto_provider();
		let bind_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
		let (tx, mut rx) = watch::channel(None);
		let host = wind_core::AppHandle::new();
		let ctx = host.context();
		let opts = TuicInboundOpts {
			listen_addr: bind_addr,
			tls: self_signed_tls(),
			bound_addr: Some(tx),
			..Default::default()
		};
		let inbound = TuicInbound::new(ctx.clone(), opts);
		let dispatcher = Dispatcher::<_, std::convert::Infallible>::new(TestRouter, ctx.clone());
		let listener = tokio::spawn(async move { inbound.listen(InboundStart::standalone(dispatcher)).await });


		let reported = tokio::time::timeout(Duration::from_secs(5), async {
			loop {
				let current = rx.borrow_and_update().to_owned();
				if let Some(addr) = current {
					return addr;
				}
				rx.changed().await.expect("the listener dropped its bound_addr sender");
			}
		})
		.await
		.expect("the listener never published a bound address");

		// Cancelling the context token makes `listen` return cleanly instead of
		// leaving a detached endpoint (and a leaked test task) behind.
		host.cancel();
		tokio::time::timeout(Duration::from_secs(5), listener)
			.await
			.expect("the listener did not stop after cancellation")
			.expect("the listener task panicked")
			.expect("the listener failed after successfully publishing an address");

		assert_eq!(
			reported.ip(),
			bind_addr.ip(),
			"the listener must stay on the requested interface"
		);
		assert_ne!(reported.port(), 0, "a port-0 bind must report the port the OS assigned");
	}

	/// Windows defaults `IPV6_V6ONLY` to 1: without dual-stack mode a wildcard
	/// IPv6 listener never sees the IPv4 peers of a host that resolved this
	/// server to an IPv4 address.
	#[tokio::test]
	async fn wildcard_v6_listener_accepts_ipv4_peers() {
		let listener = match bind_listener_socket("[::]:0".parse().unwrap()) {
			Ok(listener) => listener,
			Err(err) => {
				eprintln!("skipping: no IPv6 wildcard bind ({err})");
				return;
			}
		};
		let port = listener.local_addr().unwrap().port();
		listener.set_nonblocking(true).unwrap();
		let listener = tokio::net::UdpSocket::from_std(listener).unwrap();

		let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
		peer.send_to(b"ping", ("127.0.0.1", port)).unwrap();

		let mut buf = [0u8; 8];
		let (len, _) = tokio::time::timeout(Duration::from_secs(5), listener.recv_from(&mut buf))
			.await
			.expect("IPv4 peer must reach a dual-stack listener")
			.expect("recv_from failed");
		assert_eq!(&buf[..len], b"ping");
	}

	#[tokio::test]
	async fn closed_endpoint_does_not_wait_for_cancellation() {
		let endpoint = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
		let cancel = CancellationToken::new();
		endpoint.close(0u32.into(), b"test driver shutdown");
		let result = tokio::time::timeout(Duration::from_secs(1), accept_incoming(&endpoint, &cancel))
			.await
			.expect("closed endpoint must not hang the listener");
		assert!(result.is_err());
		assert!(!cancel.is_cancelled());
	}

	#[tokio::test]
	async fn cancellation_is_a_clean_listener_shutdown() {
		let endpoint = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
		let cancel = CancellationToken::new();
		cancel.cancel();
		assert!(accept_incoming(&endpoint, &cancel).await.unwrap().is_none());
		endpoint.close(0u32.into(), b"test shutdown");
		assert!(accept_incoming(&endpoint, &cancel).await.unwrap().is_none());
	}
}

#[cfg(test)]
mod listener_mode_tests {
	use super::*;
	#[test]
	fn listener_honors_v6_only_and_keeps_ipv4_valid() {
		for dual in [false, true] {
			let socket = bind_listener_socket_with_mode("[::]:0".parse().unwrap(), dual).unwrap();
			assert_eq!(socket2::SockRef::from(&socket).only_v6().unwrap(), !dual);
			assert!(bind_listener_socket_with_mode("127.0.0.1:0".parse().unwrap(), dual).is_ok());
		}
	}
	#[test]
	fn fragment_gc_rejects_zero_durations() {
		for (interval, lifetime) in [
			(Duration::ZERO, Duration::from_secs(1)),
			(Duration::from_secs(1), Duration::ZERO),
		] {
			assert!(crate::server::FragmentGc { interval, lifetime }.validate().is_err());
		}
	}
}
