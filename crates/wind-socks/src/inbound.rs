use std::{
	net::{Ipv4Addr, SocketAddr},
	sync::Arc,
	time::Duration,
};

use async_trait::async_trait;
use eyre::WrapErr;
use tokio::{
	io::AsyncReadExt,
	net::{TcpListener, TcpStream},
	sync::{mpsc, watch},
	time::{Instant, timeout_at},
};
use tokio_util::sync::CancellationToken;
use tracing::{Instrument as _, error, info, warn};
use wind_core::{
	AbstractInbound, ConnInfo, ConnectDecision, Dispatcher, FlowContext, InboundCallback, InboundHooks, Protocol, Router,
	StatsCollector, UserId,
	hooks::{CountingStream, next_conn_id},
	rule::{InboundType, NetworkType},
	tcp::AbstractTcpStream,
	types::TargetAddr,
	udp::{UdpPacket, UdpStream},
};

use crate::wire;

pub struct SocksInboundOpt {
	/// Bind on address address. eg. `127.0.0.1:1080`
	pub listen_addr: SocketAddr,

	/// Our external IP address to be sent in reply packets (required for UDP)
	pub public_addr: Option<std::net::IpAddr>,

	/// Choose authentication type
	pub auth: AuthMode,

	/// Don't perform the auth handshake, send directly the command request
	pub skip_auth: bool,

	/// Allow UDP proxying, requires public-addr to be set
	pub allow_udp: bool,

	/// Stable per-inbound identifier used by `IN-NAME` routing rules.
	pub inbound_tag: Arc<str>,

	/// Downstream extensibility hooks (auth / traffic stats / connection
	/// management). Defaults to all-`None` (no behavior change).
	pub hooks: InboundHooks,

	/// Optional channel for reporting the actually-bound address back to the
	/// caller (e.g. a test that binds to `127.0.0.1:0`). `None` disables it.
	pub bound_addr: Option<watch::Sender<Option<SocketAddr>>>,
}

pub enum AuthMode {
	NoAuth,
	Password { username: String, password: String },
}

/// Protocols accepted by one TCP listener.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InboundMode {
	Socks5,
	Socks,
	Http,
	Mixed,
}

#[derive(Clone, Copy)]
enum SessionProtocol {
	Http,
	Socks4,
	Socks5,
}

impl From<SessionProtocol> for Protocol {
	fn from(selected: SessionProtocol) -> Self {
		match selected {
			SessionProtocol::Http => Self::Http,
			SessionProtocol::Socks4 => Self::Socks4,
			SessionProtocol::Socks5 => Self::Socks5,
		}
	}
}

impl InboundMode {
	async fn protocol(self, stream: &TcpStream) -> Option<SessionProtocol> {
		// Fixed modes can run admission hooks immediately on accept.
		match self {
			Self::Socks5 => Some(SessionProtocol::Socks5),
			Self::Http => Some(SessionProtocol::Http),
			Self::Socks | Self::Mixed => {
				let mut first = [0];
				if stream.peek(&mut first).await.ok()? != 1 {
					return None;
				}
				match first[0] {
					4 => Some(SessionProtocol::Socks4),
					5 => Some(SessionProtocol::Socks5),
					_ if self == Self::Mixed => Some(SessionProtocol::Http),
					_ => None,
				}
			}
		}
	}
}

pub struct SocksInbound {
	admission: wind_core::TcpAdmission,
	handshake_timeout: Duration,
	mode: InboundMode,
	dual_stack: Option<bool>,
	max_packet_size: usize,
	opts: Arc<SocksInboundOpt>,
	cancel: CancellationToken,
}

#[async_trait]
impl<R: Router> AbstractInbound<R> for SocksInbound {
	fn tag(&self) -> &str {
		&self.opts.inbound_tag
	}

	async fn listen(&self, cb: &Dispatcher<R>) -> eyre::Result<()> {
		self.listen_with_ready(cb, Default::default()).await
	}

	async fn listen_with_ready(&self, cb: &Dispatcher<R>, ready: wind_core::InboundReady) -> eyre::Result<()> {
		if !(1..=65535).contains(&self.max_packet_size) {
			return Err(eyre::eyre!("SOCKS max_packet_size must be between 1 and 65535"));
		}
		let socket = socket2::Socket::new(
			socket2::Domain::for_address(self.opts.listen_addr),
			socket2::Type::STREAM,
			None,
		)?;
		if self.opts.listen_addr.is_ipv6()
			&& let Some(dual) = self.dual_stack
		{
			socket.set_only_v6(!dual)?;
		}
		#[cfg(unix)]
		socket.set_reuse_address(true)?;
		socket
			.bind(&self.opts.listen_addr.into())
			.wrap_err_with(|| format!("failed to bind {}", self.opts.listen_addr))?;
		socket.listen(1024)?;
		socket.set_nonblocking(true)?;
		let listener = TcpListener::from_std(socket.into())?;
		let local_addr = listener.local_addr()?;
		if let Some(tx) = &self.opts.bound_addr {
			let _ = tx.send_replace(Some(local_addr));
		}
		info!(target: "wind_boot", "inbound '{}' [{:?}] ({local_addr}) listening", self.opts.inbound_tag, self.mode);
		ready.signal();
		// Track per-connection tasks so shutdown can wait for them instead of
		// leaving in-flight sessions to be killed by runtime teardown. Each
		// task also gets a child token so cancellation aborts the session
		// promptly.
		let conn_tasks = tokio_util::task::TaskTracker::new();
		loop {
			tokio::select! {
				_ = self.cancel.cancelled() => {
					info!(target: "socks_in_reactor", "Cancellation received, shutting down");
					break;
				}
				res = listener.accept() => {
					let (stream, client_addr) = match res {
						Err(err) => {
							error!(target:"[IN] REACTOR", "{:}", err);
							tokio::select! {
								_ = self.cancel.cancelled() => break,
								_ = tokio::time::sleep(Duration::from_millis(100)) => {}
							}
							continue;
						}
						Ok(conn) => conn,
					};

					let Some(permit) = self.admission.try_admit(client_addr.ip()) else { continue };
					let handshake_timeout = self.handshake_timeout;
					let Some(deadline) = Instant::now().checked_add(handshake_timeout) else { continue };
					let opts = self.opts.clone();
					let max_packet_size = self.max_packet_size;
					let dual_stack = self.dual_stack;
					let mode = self.mode;
					let cb = cb.clone();
					let conn_cancel = self.cancel.child_token();
					conn_tasks.spawn(
						async move {
							let _permit = permit;
							let protocol = tokio::select! {
								_ = conn_cancel.cancelled() => return,
								p = timeout_at(deadline, mode.protocol(&stream)) => match p { Ok(Some(p)) => p, _ => return },
							};
							let conn_info = ConnInfo {
								remote_addr: client_addr,
								protocol: protocol.into(),
								conn_id: next_conn_id(),
							};

							// Pre-auth connection veto — no identity exists yet, so
							// it is reported as a plain accept/reject and never as a
							// disconnected session.
							if let Some(ch) = &opts.hooks.connection {
								tokio::select! {
									_ = conn_cancel.cancelled() => return,
									decision = timeout_at(deadline, ch.on_connect(&conn_info)) => match decision {
										Ok(ConnectDecision::Accept) => (),
										Ok(ConnectDecision::Reject(reason)) => {
											info!(target: "socks_in_handler", "connection from {} rejected by hook: {}", client_addr, reason);
											return;
										}
										Err(_) => return,
									}
								}
							}

							// The identity only exists inside the session, which
							// cancellation may drop mid-flight; record it here so the
							// disconnect hook below still reports who the session was,
							// whatever ends it.
							let authenticated: std::sync::Mutex<Option<UserId>> = std::sync::Mutex::new(None);
							let record_auth = |id: &UserId| {
								*authenticated.lock().unwrap() = Some(id.clone());
							};

							// The disconnect hook is cloned out of `opts` first: the
							// session future below borrows `opts`, so `opts` itself is
							// gone by the time the post-select hook runs.
							let connection_hooks = opts.hooks.connection.clone();

							let result = tokio::select! {
								_ = conn_cancel.cancelled() => {
									info!(target: "socks_in_handler", "session aborted by shutdown");
									Ok(())
								}
								res = handle_session(
									opts, stream, client_addr, cb, protocol, record_auth, max_packet_size,
									dual_stack, deadline, handshake_timeout,
								) => res,
							};
							if let Err(err) = result {
								error!(target: "socks_in_handler" , "{:}", err);
							}

							// Connection lifecycle: the hook runs on every exit path —
							// normal completion, error, or cancellation — so a shutdown
							// that aborts an in-flight session is still observable.
							if let Some(ch) = &connection_hooks {
								let user = authenticated.lock().unwrap().clone();
								ch.on_disconnect(&conn_info, user.as_ref()).await;
							}
						}
						.in_current_span(),
					);
				}
			};
		}
		conn_tasks.close();
		conn_tasks.wait().await;
		Ok(())
	}
}

impl SocksInbound {
	/// Use a dedicated limit or share one with other TCP inbounds.
	pub fn with_admission(mut self, admission: wind_core::TcpAdmission) -> Self {
		self.admission = admission;
		self
	}

	/// Limit protocol detection, SOCKS negotiation and HTTP header/auth waits.
	/// Established tunnels are not subject to the handshake timeout.
	pub fn with_handshake_timeout(mut self, timeout: Duration) -> Self {
		self.handshake_timeout = timeout;
		self
	}

	pub fn with_mode(mut self, mode: InboundMode) -> Self {
		self.mode = mode;
		self
	}

	/// Override IPv6 dual-stack mode and the maximum SOCKS UDP payload in bytes
	/// (1..=65535).
	pub fn with_socket_options(mut self, dual_stack: Option<bool>, max_packet_size: usize) -> Self {
		self.dual_stack = dual_stack;
		self.max_packet_size = max_packet_size;
		self
	}

	// Pure plumbing — no `await` was reached inside. Drop the redundant
	// `async`. Callers update from `.await` to plain call.
	pub fn new(opts: SocksInboundOpt, cancel: CancellationToken) -> Self {
		Self {
			admission: wind_core::TcpAdmission::default(),
			handshake_timeout: Duration::from_secs(15),
			opts: Arc::new(opts),
			mode: InboundMode::Socks5,
			dual_stack: None,
			max_packet_size: 65535,
			cancel,
		}
	}
}

impl SocksInboundOpt {
	pub(crate) fn requires_password(&self) -> bool {
		self.hooks.userpass_auth.is_some() || matches!(self.auth, AuthMode::Password { .. })
	}

	pub(crate) async fn authenticate(&self, name: &str, pass: &str) -> Option<UserId> {
		if let Some(auth) = &self.hooks.userpass_auth {
			return auth.authenticate(name, pass).await;
		}
		match &self.auth {
			AuthMode::Password { username, password } => {
				wind_core::StaticUserPass::matches_credentials(username, password, name, pass).then(|| UserId::from(name))
			}
			_ => None,
		}
	}
}

pub(crate) async fn dispatch_tcp(
	cb: impl InboundCallback,
	ctx: FlowContext,
	stream: impl AbstractTcpStream + 'static,
	stats: Option<Arc<StatsCollector>>,
) -> eyre::Result<()> {
	if let (Some(stats), Some(user)) = (stats, ctx.user.clone()) {
		stats.record_request(&user);
		cb.handle_tcpstream(ctx, CountingStream::new(stream, stats, user)).await
	} else {
		cb.handle_tcpstream(ctx, stream).await
	}
}

enum Socks5Admission {
	Rejected,
	Admitted { stream: TcpStream, user: Option<UserId> },
}

async fn negotiate_socks5(mut stream: TcpStream, opts: &SocksInboundOpt) -> eyre::Result<Socks5Admission> {
	let password = opts.requires_password();
	wire::select_method(&mut stream, if password { 2 } else { 0 }).await?;
	if !password {
		return Ok(Socks5Admission::Admitted { stream, user: None });
	}
	let (name, pass) = wire::read_credentials(&mut stream).await?;
	let user = opts.authenticate(&name, &pass).await;
	wire::auth_status(&mut stream, user.is_some()).await?;
	Ok(match user {
		Some(user) => Socks5Admission::Admitted {
			stream,
			user: Some(user),
		},
		None => Socks5Admission::Rejected,
	})
}

#[allow(clippy::too_many_arguments)]
async fn handle_session<C: InboundCallback>(
	opts: Arc<SocksInboundOpt>,
	mut stream: TcpStream,
	client_addr: SocketAddr,
	cb: C,
	protocol: SessionProtocol,
	record_auth: impl Fn(&UserId) + Send + Sync,
	max_packet_size: usize,
	dual_stack: Option<bool>,
	deadline: Instant,
	handshake_timeout: Duration,
) -> eyre::Result<()> {
	let bound = TargetAddr::IPv4(Ipv4Addr::LOCALHOST, 0);
	let mut ctx = FlowContext {
		target: bound.clone(),
		network: NetworkType::Tcp,
		source: Some(client_addr),
		inbound_tag: opts.inbound_tag.clone(),
		protocol: protocol.into(),
		user: None,
		inbound_port: Some(stream.local_addr()?.port()),
		inbound_type: Some(InboundType::Socks),
	};
	match protocol {
		SessionProtocol::Http => {
			ctx.inbound_type = Some(InboundType::Http);
			return crate::http::serve(stream, cb, ctx, &opts, record_auth, handshake_timeout).await;
		}
		SessionProtocol::Socks4 => {
			// SOCKS4 has a USERID but no password authentication.
			let target = timeout_at(deadline, wire::read_v4(&mut stream)).await?;
			if opts.requires_password() {
				wire::v4_status(&mut stream, false).await?;
				return Ok(());
			}
			wire::v4_status(&mut stream, target.is_ok()).await?;
			ctx.target = target?;
			return dispatch_tcp(cb, ctx, stream, opts.hooks.stats.clone()).await;
		}
		SessionProtocol::Socks5 => {}
	}
	let Socks5Admission::Admitted { mut stream, user } = timeout_at(deadline, negotiate_socks5(stream, &opts)).await?? else {
		return Ok(());
	};
	if let Some(id) = &user {
		record_auth(id);
	}
	ctx.user = user;
	let (cmd, target) = match timeout_at(deadline, wire::read_command(&mut stream)).await? {
		Ok(command) => command,
		Err(error) => {
			let code = if error.kind() == std::io::ErrorKind::Unsupported {
				8
			} else {
				1
			};
			wire::write_command(&mut stream, code, &bound).await?;
			return Err(error.into());
		}
	};

	match cmd {
		1 => {
			wire::write_command(&mut stream, 0, &bound).await?;
			ctx.target = target;
			dispatch_tcp(cb, ctx, stream, opts.hooks.stats.clone()).await?;
		}
		3 if opts.allow_udp => {
			// RFC 1928 §6: the reply IP in BND.ADDR must be reachable by the
			// client. Previously hardcoded to 127.0.0.1, which broke any
			// non-loopback client. Prefer the operator-supplied `public_addr`;
			// otherwise fall back to the local TCP listen address (still
			// reachable for same-host clients) and log a warning.
			let reply_ip = match opts.public_addr {
				Some(ip) => ip,
				None => {
					warn!(
						target: "socks_in_handler",
						"SOCKS5 UDPAssociate from {} without `public_addr` configured; \
						 falling back to listen-IP {}. Remote clients will not be able \
						 to reach the UDP relay.",
						client_addr,
						opts.listen_addr.ip(),
					);
					opts.listen_addr.ip()
				}
			};
			let expected_client_ip = client_addr.ip();

			// Per-user UDP accounting (only when stats are enabled and the
			// client is identified). One associate ≈ one request.
			let stats = opts.hooks.stats.clone();
			let stats_user = ctx.user.clone();
			if let (Some(s), Some(u)) = (&stats, &stats_user) {
				s.record_request(u);
			}
			ctx.network = NetworkType::Udp;
			ctx.target = TargetAddr::IPv4(Ipv4Addr::UNSPECIFIED, 0);
			let socket =
				crate::ext::open_udp_relay(&mut stream, dual_stack.map(|_| opts.listen_addr.ip()), reply_ip, dual_stack)
					.await?;
			let (tx_to_out, rx_from_in) = mpsc::channel(100);
			let (tx_to_in, rx_from_out) = mpsc::channel(100);
			let udp = UdpStream {
				tx: tx_to_out,
				rx: rx_from_out,
			};
			let udp = match (stats, stats_user) {
				(Some(s), Some(u)) => count_udp(udp, s, u),
				_ => udp,
			};
			let relay = UdpStream {
				tx: tx_to_in,
				rx: rx_from_in,
			};
			tokio::select! {
				_ = stream.read_u8() => {}
				// A callback can hand its channels to a worker and return successfully.
				// The relay then lives until a channel or the control socket closes.
				Err(error) = cb.handle_udpstream(ctx, udp) => return Err(error),
				res = crate::udp::serve_udp_with_client_limit(socket.into(), relay, Some(expected_client_ip), max_packet_size) => res?,
			}
		}
		_ => wire::write_command(&mut stream, 7, &bound).await?,
	};
	Ok(())
}

/// Interpose counting forwarders on a callback-facing [`UdpStream`]: payloads
/// the callback reads (client→proxy) are recorded as upload, payloads it writes
/// (proxy→client) as download. Used only when SOCKS5 stats are enabled — the
/// default path keeps the raw channels with zero overhead. The forwarder tasks
/// exit when either side closes its channel.
fn count_udp(stream: UdpStream, stats: Arc<StatsCollector>, user: UserId) -> UdpStream {
	let UdpStream {
		tx: inner_tx,
		rx: mut inner_rx,
	} = stream;
	let (cb_tx, mut cb_tx_rx) = mpsc::channel::<UdpPacket>(100); // callback writes here (download)
	let (up_tx, cb_rx) = mpsc::channel::<UdpPacket>(100); // callback reads here (upload)

	// download: callback → client.
	let dl_stats = stats.clone();
	let dl_user = user.clone();
	tokio::spawn(async move {
		while let Some(pkt) = cb_tx_rx.recv().await {
			dl_stats.record_download(&dl_user, pkt.payload.len() as u64);
			if inner_tx.send(pkt).await.is_err() {
				break;
			}
		}
	});

	// upload: client → callback.
	tokio::spawn(async move {
		while let Some(pkt) = inner_rx.recv().await {
			stats.record_upload(&user, pkt.payload.len() as u64);
			if up_tx.send(pkt).await.is_err() {
				break;
			}
		}
	});

	UdpStream { tx: cb_tx, rx: cb_rx }
}
