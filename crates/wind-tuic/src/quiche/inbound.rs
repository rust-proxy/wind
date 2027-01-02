//! TUIC inbound server — quiche (tokio-quiche) backend.
//!
//! This adapter builds
//! a [`wind_quic::quiche`] listener (with live certificate rotation via
//! [`CertStore`]), accepts established connections, and drives each through the
//! backend-agnostic [`crate::server::serve_connection`]. All TUIC protocol
//! logic is shared with the quinn backend.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tracing::{Instrument as _, info};
use wind_core::{AbstractInbound, InboundHooks, InboundStart, SessionDispatch};
use wind_quic::{
	QuicConnection as _, ServerTlsConfig,
	quiche::{CertStore, bind_server_with_socket},
};

use crate::{Result, StaticTuicAuth, TuicAuthenticator, quiche::utils::ConnectionOpts};

/// Default authentication timeout for quiche connections. The peer must send
/// its `Auth` command within this window or the connection is closed (matches
/// the quinn backend's default). Override it per-inbound with
/// [`TuicheInboundBuilder::auth_timeout`].
const AUTH_TIMEOUT: Duration = Duration::from_secs(3);

/// TUIC server using the quiche / tokio-quiche backend.
#[allow(dead_code)]
pub struct TuicheInbound {
	dual_stack: Option<bool>,
	udp_settings: crate::server::UdpSettings,
	listen_addr: SocketAddr,
	authenticator: Arc<dyn TuicAuthenticator>,
	opts: ConnectionOpts,
	/// How long an accepted connection may stay unauthenticated before it is
	/// closed. Set through [`TuicheInboundBuilder::auth_timeout`]; the direct
	/// constructor uses [`AUTH_TIMEOUT`].
	auth_timeout: Duration,
	/// Path to the PEM-encoded TLS certificate chain.
	cert_path: String,
	/// Path to the PEM-encoded private key.
	private_key_path: String,
	/// Hot-swappable certificate served to every handshake; update via
	/// [`TuicheInbound::cert_store`] for live rotation (e.g. ACME renewal).
	cert_store: CertStore,
	/// Root cancellation token: cancelling it stops the accept loop and tears
	/// down every live connection (each gets a child token).
	cancel: CancellationToken,
	/// HTTP/3 masquerade config; when `Some`, non-TUIC connections are served
	/// as a reverse-proxy HTTP/3 web server.
	masquerade: Option<crate::server::MasqueradeConfig>,
	/// Shared connection hooks and traffic accounting.
	hooks: InboundHooks,
	/// Stable per-inbound identifier used by `IN-NAME` routing rules.
	inbound_tag: Arc<str>,
	/// Live-connection registry for per-user connection limits + active kick.
	active: Option<crate::active::ActiveConnections>,
	/// Optional channel for reporting the actually-bound address back to the
	/// caller (e.g. a test that binds to `0.0.0.0:0`). `None` disables it.
	bound_addr: Option<watch::Sender<Option<SocketAddr>>>,
}

impl TuicheInbound {
	/// Create a new TUIC server builder.
	pub fn builder() -> TuicheInboundBuilder {
		TuicheInboundBuilder::new()
	}

	/// Direct constructor — build a [`TuicheInbound`] without going through the
	/// async builder. Useful when the caller has already generated certs and
	/// knows the paths are valid.
	///
	/// The authentication window is the default [`AUTH_TIMEOUT`]; build a
	/// [`TuicheInboundBuilder`] and call
	/// [`auth_timeout`](TuicheInboundBuilder::auth_timeout) to change it.
	#[allow(clippy::too_many_arguments)]
	pub fn new(
		listen_addr: SocketAddr,
		authenticator: Arc<dyn TuicAuthenticator>,
		opts: ConnectionOpts,
		cert_path: String,
		private_key_path: String,
		cert_store: CertStore,
		cancel: CancellationToken,
		masquerade: Option<crate::server::MasqueradeConfig>,
		hooks: InboundHooks,
		active: Option<crate::active::ActiveConnections>,
		inbound_tag: Arc<str>,
		bound_addr: Option<watch::Sender<Option<SocketAddr>>>,
	) -> Self {
		Self {
			dual_stack: None,
			udp_settings: Default::default(),
			listen_addr,
			authenticator,
			opts,
			auth_timeout: AUTH_TIMEOUT,
			cert_path,
			private_key_path,
			cert_store,
			cancel,
			masquerade,
			hooks,
			active,
			inbound_tag,
			bound_addr,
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
		self.dual_stack = Some(dual_stack);
		self.udp_settings.fragments = crate::server::FragmentGc {
			interval: gc_interval,
			lifetime: gc_lifetime,
		};
		self
	}

	/// Set the deadline for a peer to authenticate after its QUIC handshake.
	pub fn with_auth_timeout(mut self, timeout: Duration) -> Self {
		self.auth_timeout = timeout;
		self
	}

	/// Prefer hybrid key exchange without requiring it from legacy clients.
	pub fn with_prefer_post_quantum(mut self, prefer: bool) -> Self {
		self.cert_store = self.cert_store.with_prefer_post_quantum(prefer);
		self
	}

	/// Handle to the hot-swappable certificate store. Call
	/// [`CertStore::update`] to rotate the served certificate live.
	pub fn cert_store(&self) -> CertStore {
		self.cert_store.clone()
	}
}

impl AbstractInbound for TuicheInbound {
	fn tag(&self) -> &str {
		&self.inbound_tag
	}

	async fn listen<D: SessionDispatch>(&self, start: InboundStart<D>) -> eyre::Result<()> {
		info!("Starting wind-tuic (quiche) inbound on {}", self.listen_addr);

		let tls = ServerTlsConfig::from_pem_paths(self.cert_path.clone(), self.private_key_path.clone());
		let transport = self.opts.to_transport();

		self.udp_settings.fragments.validate()?;
		let socket = socket2::Socket::new(socket2::Domain::for_address(self.listen_addr), socket2::Type::DGRAM, None)?;
		if self.listen_addr.is_ipv6()
			&& let Some(dual) = self.dual_stack
		{
			socket.set_only_v6(!dual)?;
		}
		socket.bind(&self.listen_addr.into())?;
		socket.set_nonblocking(true)?;
		let socket = tokio::net::UdpSocket::from_std(socket.into())?;
		let mut acceptor = bind_server_with_socket(socket, &tls, &transport, Some(&self.cert_store)).await?;
		if let Some(tx) = &self.bound_addr {
			let _ = tx.send_replace(Some(acceptor.local_addr()));
		}

		let cb = start.ready();
		// Root of every per-connection token: cancelling `self.cancel` (e.g.
		// from a ctrl-c handler via `TuicheInboundBuilder::cancel_token`)
		// stops the accept loop *and* winds down every spawned connection
		// handler, whose `serve_connection` closes its QUIC connection on
		// cancellation.
		let root_cancel = self.cancel.child_token();
		// Each handler waits for the driver's final counters before returning.
		let conn_tasks = tokio_util::task::TaskTracker::new();

		info!("wind-tuic (quiche) listening loop started");

		loop {
			let conn = tokio::select! {
				biased;
				_ = root_cancel.cancelled() => {
					info!("wind-tuic (quiche) inbound shutting down");
					break;
				}
				maybe_conn = acceptor.accept() => {
					let Some(conn) = maybe_conn else {
						info!("wind-tuic (quiche) acceptor closed; shutting down listen loop");
						break;
					};
					conn
				}
			};
			let remote = conn.peer_addr().unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
			let span = tracing::info_span!(
				"conn",
				peer = %remote,
				id = tracing::field::Empty,
				user = tracing::field::Empty,
			);
			let cb = cb.clone();
			let cancel = root_cancel.child_token();
			let masquerade = self.masquerade.clone();
			let hooks = self.hooks.clone();
			let active = self.active.clone();
			conn_tasks.spawn(
				crate::server::serve_connection_with_udp(
					conn,
					remote,
					self.authenticator.clone(),
					self.auth_timeout,
					cb,
					cancel,
					masquerade,
					hooks,
					active,
					self.inbound_tag.clone(),
					self.udp_settings,
				)
				.instrument(span),
			);
		}

		drop(acceptor);
		// An unexpected acceptor exit must also stop existing connections,
		// without cancelling the parent and hiding the listener failure.
		root_cancel.cancel();
		conn_tasks.close();
		conn_tasks.wait().await;

		Ok(())
	}
}

/// Builder for [`TuicheInbound`].
pub struct TuicheInboundBuilder {
	listen_addr: Option<SocketAddr>,
	authenticator: Arc<dyn TuicAuthenticator>,
	cert_path: Option<String>,
	private_key_path: Option<String>,
	opts: ConnectionOpts,
	auth_timeout: Duration,
	cancel: Option<CancellationToken>,
	masquerade: Option<crate::server::MasqueradeConfig>,
	hooks: InboundHooks,
	inbound_tag: Arc<str>,
	active: Option<crate::active::ActiveConnections>,
	bound_addr: Option<watch::Sender<Option<SocketAddr>>>,
}

impl TuicheInboundBuilder {
	/// Create a new builder.
	pub fn new() -> Self {
		Self {
			listen_addr: None,
			authenticator: Arc::new(StaticTuicAuth::default()),
			cert_path: None,
			private_key_path: None,
			opts: ConnectionOpts::default(),
			auth_timeout: AUTH_TIMEOUT,
			cancel: None,
			masquerade: None,
			hooks: InboundHooks::default(),
			inbound_tag: Arc::from("tuic"),
			active: None,
			bound_addr: None,
		}
	}

	/// Select a static or custom identity lookup for this listener.
	/// The default empty [`StaticTuicAuth`] rejects all users.
	pub fn authenticator(mut self, authenticator: Arc<dyn TuicAuthenticator>) -> Self {
		self.authenticator = authenticator;
		self
	}

	/// Set shared connection hooks and traffic accounting.
	pub fn hooks(mut self, hooks: InboundHooks) -> Self {
		self.hooks = hooks;
		self
	}

	/// Set the stable per-inbound identifier used by `IN-NAME` routing rules.
	/// Defaults to `"tuic"`.
	pub fn inbound_tag(mut self, tag: impl Into<Arc<str>>) -> Self {
		self.inbound_tag = tag.into();
		self
	}

	/// Set the live-connection registry for per-user connection limits + active
	/// kick. Each authenticated connection registers itself; `kick_user` drops
	/// it.
	pub fn active(mut self, active: Option<crate::active::ActiveConnections>) -> Self {
		self.active = active;
		self
	}

	/// Enable the HTTP/3 masquerade: non-TUIC connections are reverse-proxied
	/// to the configured upstream site instead of being dropped.
	pub fn masquerade(mut self, masquerade: Option<crate::server::MasqueradeConfig>) -> Self {
		self.masquerade = masquerade;
		self
	}

	/// Set the cancellation token driving graceful shutdown. Cancelling it
	/// stops the accept loop and closes every live connection. Defaults to a
	/// fresh token (i.e. the server only stops when the acceptor closes).
	pub fn cancel_token(mut self, cancel: CancellationToken) -> Self {
		self.cancel = Some(cancel);
		self
	}

	/// Set the listen address.
	pub fn listen_addr(mut self, addr: SocketAddr) -> Self {
		self.listen_addr = Some(addr);
		self
	}

	/// Report the actually-bound address (once the OS assigns the port) through
	/// this watch channel. Useful for `0.0.0.0:0` binds.
	pub fn bound_addr(mut self, tx: watch::Sender<Option<SocketAddr>>) -> Self {
		self.bound_addr = Some(tx);
		self
	}

	/// Set the path to the PEM-encoded TLS certificate chain.
	pub fn certificate_path(mut self, path: impl Into<String>) -> Self {
		self.cert_path = Some(path.into());
		self
	}

	/// Set the path to the PEM-encoded private key.
	pub fn private_key_path(mut self, path: impl Into<String>) -> Self {
		self.private_key_path = Some(path.into());
		self
	}

	/// Set maximum idle time.
	pub fn max_idle_time(mut self, time: Duration) -> Self {
		self.opts.max_idle_timeout = time;
		self
	}

	/// Set connection options.
	pub fn connection_opts(mut self, opts: ConnectionOpts) -> Self {
		self.opts = opts;
		self
	}

	/// Set how long an accepted connection may stay unauthenticated before the
	/// server closes it. Defaults to 3 s, matching the quinn backend.
	///
	/// A window that is too long leaves unauthenticated peers (and their
	/// per-connection state) alive; too short can drop a client whose first
	/// `Authenticate` is delayed by a slow link.
	pub fn auth_timeout(mut self, timeout: Duration) -> Self {
		self.auth_timeout = timeout;
		self
	}

	/// Set the ALPN protocols the server offers during the TLS handshake.
	/// Defaults to `["h3"]`; entries are used verbatim (no `h3` is injected).
	pub fn alpn(mut self, alpn: Vec<Vec<u8>>) -> Self {
		self.opts.alpn = alpn;
		self
	}

	/// Build the server. Reads the certificate and key files to seed the
	/// hot-swappable [`CertStore`]; both paths are required.
	pub async fn build(self) -> Result<TuicheInbound> {
		let listen_addr = self.listen_addr.ok_or_else(|| eyre::eyre!("Listen address not set"))?;
		let cert_path = self
			.cert_path
			.ok_or_else(|| eyre::eyre!("wind-tuic quiche inbound requires a certificate (set certificate_path)"))?;
		let private_key_path = self
			.private_key_path
			.ok_or_else(|| eyre::eyre!("wind-tuic quiche inbound requires a private key (set private_key_path)"))?;

		let cert_pem = std::fs::read(&cert_path).map_err(|e| eyre::eyre!("reading certificate {}: {e}", cert_path))?;
		let key_pem =
			std::fs::read(&private_key_path).map_err(|e| eyre::eyre!("reading private key {}: {e}", private_key_path))?;
		let cert_store = CertStore::from_pem(&cert_pem, &key_pem)?;

		Ok(TuicheInbound {
			dual_stack: None,
			udp_settings: Default::default(),
			listen_addr,
			authenticator: self.authenticator,
			opts: self.opts,
			auth_timeout: self.auth_timeout,
			cert_path,
			private_key_path,
			cert_store,
			cancel: self.cancel.unwrap_or_default(),
			masquerade: self.masquerade,
			hooks: self.hooks,
			active: self.active,
			inbound_tag: self.inbound_tag,
			bound_addr: self.bound_addr,
		})
	}
}

impl Default for TuicheInboundBuilder {
	fn default() -> Self {
		Self::new()
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	/// W46: before the builder exposed the window it lived in a private const,
	/// so a server operator could not lengthen or shorten it. The historical
	/// 3 s default must survive the new knob (an unconfigured server keeps the
	/// exact previous behavior).
	#[test]
	fn the_default_auth_window_stays_three_seconds() {
		assert_eq!(AUTH_TIMEOUT, Duration::from_secs(3), "the historical default must not change");
		assert_eq!(
			TuicheInboundBuilder::new().auth_timeout,
			Duration::from_secs(3),
			"an unconfigured builder must keep the historical 3 s window"
		);
	}

	/// The builder is the only way to reach the window, so the setter must
	/// actually store what the caller passed.
	#[test]
	fn the_builder_stores_a_configured_auth_window() {
		assert_eq!(
			TuicheInboundBuilder::new()
				.auth_timeout(Duration::from_millis(250))
				.auth_timeout,
			Duration::from_millis(250)
		);
	}

	/// `build()` is where the builder's value must land on the server: if it
	/// were dropped here the accept loop would silently fall back to the
	/// default and the setter would be a no-op.
	#[tokio::test]
	async fn build_carries_the_configured_auth_window_onto_the_server() -> Result<()> {
		let dir = tempfile::tempdir()?;
		let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
		let cert_path = dir.path().join("cert.pem");
		let key_path = dir.path().join("key.pem");
		std::fs::write(&cert_path, generated.cert.pem())?;
		std::fs::write(&key_path, generated.signing_key.serialize_pem())?;

		let inbound = TuicheInboundBuilder::new()
			.listen_addr("127.0.0.1:0".parse()?)
			.certificate_path(cert_path.to_string_lossy().into_owned())
			.private_key_path(key_path.to_string_lossy().into_owned())
			.auth_timeout(Duration::from_millis(250))
			.build()
			.await?;
		assert_eq!(inbound.auth_timeout, Duration::from_millis(250));
		Ok(())
	}
}
