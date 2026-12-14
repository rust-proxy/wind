//! Backend-agnostic TUIC server core.
//!
//! This is the TUIC inbound protocol logic — auth handshake, the three parallel
//! accept loops (datagram / uni / bi), command dispatch, and per-association
//! UDP session management — written **once** generic over
//! [`wind_quic::QuicConnection`]. Both the quinn and quiche backends construct
//! their endpoint, accept an established connection, and hand it to
//! [`serve_connection`]; everything above the QUIC handle is shared.
//!
//! It is the generalization of the former quinn-only `quinn::inbound` server
//! (the reference behavior) and the replacement for the bespoke `wind-tuiche`
//! driver.

use std::{
	net::SocketAddr,
	sync::{Arc, Mutex, OnceLock},
	time::Duration,
};

use eyre::Context as _;
use moka::future::Cache;
use tokio::{
	io::{AsyncRead, AsyncReadExt as _},
	sync::{Semaphore, mpsc, watch},
};
use tokio_util::{sync::CancellationToken, task::TaskTracker};
use tracing::{Instrument as _, error, info, warn};
use uuid::Uuid;
use wind_core::{
	ConnInfo, ConnectionPermit, FlowContext, InboundHooks, Protocol, SendFuture, SessionDispatch, StatsCollector, UserId,
	rule::NetworkType,
	udp::{UdpChannels, UdpPacket},
};
use wind_quic::{QuicConnection, QuicError};

use crate::{
	TuicAuthenticator,
	active::ActiveConnections,
	authentication::{Admission, AuthState, Position, Rejection, Turn},
	proto::{UdpStream, read_address_exact, read_header_exact, read_packet_exact},
	wire::{self, CommandTag},
};

pub(crate) mod auth;
#[cfg(feature = "masquerade")]
mod masquerade;

/// Configuration for the HTTP/3 masquerade.
///
/// Kept dependency-free (just the upstream URL) so it threads through the
/// always-compiled [`serve_connection`] even when the `masquerade` feature is
/// off. The actual reverse-proxy engine lives in the feature-gated
/// [`masquerade`] module.
#[derive(Clone, Debug)]
pub struct MasqueradeConfig {
	/// Upstream site to reverse-proxy non-TUIC HTTP/3 requests to,
	/// e.g. `https://example.com`.
	pub upstream: String,
}

/// Server fragment reassembly lifetime and collection interval.
#[derive(Clone, Copy, Debug, Default)]
pub struct FragmentGc {
	pub interval: Duration = UDP_FRAGMENT_GC_INTERVAL,
	pub lifetime: Duration = crate::udp::DEFAULT_FRAGMENT_TIMEOUT,
}

impl FragmentGc {
	pub fn validate(self) -> eyre::Result<()> {
		if self.interval.is_zero() || self.lifetime.is_zero() {
			return Err(eyre::eyre!("TUIC GC interval and lifetime must be positive"));
		}
		Ok(())
	}
}

async fn spawn_logged(label: &str, fut: impl std::future::Future<Output = eyre::Result<()>>) {
	if let Err(err) = fut.await {
		error!("{label} error: {err:?}");
	}
}

fn spawn_connection_child<F>(tasks: &TaskTracker, cancel: CancellationToken, fut: F) -> tokio::task::JoinHandle<()>
where
	F: SendFuture<()> + 'static,
{
	tasks.spawn(
		async move {
			tokio::select! {
				biased;
				_ = cancel.cancelled() => {}
				_ = fut => {}
			}
		}
		.in_current_span(),
	)
}

/// Wait for the connection to be authenticated. Returns `true` once the
/// verified identity is published; returns `false` if the auth timeout elapses
/// first. Callers that get `false` must drop the request.
async fn ensure_authed<C: QuicConnection>(ctx: &InboundCtx<C>) -> bool {
	if ctx.is_authenticated() {
		return true;
	}
	let mut changes = ctx.auth.subscribe();
	let resolved = changes.wait_for(|state| matches!(state, AuthState::Authenticated(_) | AuthState::Closed(_)));
	matches!(tokio::time::timeout(ctx.auth_timeout, resolved).await, Ok(Ok(state)) if matches!(*state, AuthState::Authenticated(_)))
}

/// Drive an `accept`-style call in a loop until the connection errors or
/// `cancel` fires. Each accepted value is handed to `handle`; the loop exits on
/// connection error (benign closes logged at debug) or cancellation (silent).
async fn acceptor_loop<A, AccFut, HFut, AccFn, HFn>(
	cancel: CancellationToken,
	label: &'static str,
	mut accept: AccFn,
	mut handle: HFn,
) where
	AccFn: FnMut() -> AccFut,
	HFn: FnMut(A) -> HFut,
	AccFut: std::future::Future<Output = Result<A, QuicError>>,
	HFut: std::future::Future<Output = ()>,
{
	loop {
		let result = tokio::select! {
			biased;
			_ = cancel.cancelled() => return,
			r = accept() => r,
		};
		match result {
			Err(e) => {
				// `ApplicationClosed`, `LocallyClosed`, and `TimedOut` are
				// normal lifecycle events; log at debug instead of error so
				// legitimate disconnects don't muddy operator logs.
				if matches!(
					&e,
					QuicError::ApplicationClosed { .. } | QuicError::LocallyClosed | QuicError::TimedOut
				) {
					tracing::debug!("{label} loop ending after benign connection close: {e:?}");
				} else {
					error!("{label} error: {e:?}");
				}
				return;
			}
			Ok(v) => tokio::select! {
				biased;
				_ = cancel.cancelled() => return,
				_ = handle(v) => {}
			},
		}
	}
}

// Request tasks share one allocation. Authentication, traffic sampling and
// shutdown only borrow the protocol state and do not depend on D.
struct RequestContext<C: QuicConnection, D> {
	connection: InboundCtx<C>,
	dispatcher: D,
}

struct InboundCtx<C: QuicConnection> {
	/// Track the acceptors and every descendant that may start more work
	/// while cancellation is propagating.
	tasks: TaskTracker,
	fragment_budget: Arc<tokio::sync::Semaphore>,
	fragment_gc: FragmentGc,
	conn: C,
	/// The per-connection `conn` span (created by the backend, entered for the
	/// whole `serve_connection`). Held so `handle_auth` can record the
	/// authenticated `user` onto it, so every later per-connection log line —
	/// stream, datagram, relay — carries the user, not just the auth line.
	conn_span: tracing::Span,
	auth: watch::Sender<AuthState<UserId>>,
	/// Installed only by the winning authentication turn. Stream tasks share
	/// this context, but the connection owns the lifetime of the reservation.
	auth_permit: Mutex<ConnectionPermit>,
	authenticator: Arc<dyn TuicAuthenticator>,
	auth_timeout: Duration,
	udp_sessions: Cache<u16, UdpSession<C>>,
	/// Cancelling this on connection teardown stops all UDP sessions.
	udp_root_cancel: CancellationToken,
	/// Capture the baseline before publishing the identity. A short-lived
	/// connection can close before the sampler observes authentication.
	traffic_baseline: OnceLock<(u64, u64)>,
	/// Shared connection hooks and traffic accounting.
	hooks: InboundHooks,
	/// Per-connection context handed to connection-management hooks.
	conn_info: ConnInfo,
	/// Stable per-inbound identifier used by `IN-NAME` routing rules.
	inbound_tag: Arc<str>,
	/// Live-connection registry for per-user limits + active kick. The
	/// connection registers itself here once authenticated and deregisters on
	/// close; `kick_user` cancels `conn_cancel` to drop it.
	active: Option<ActiveConnections>,
	/// This connection's cancel token (clone of the one driving
	/// `serve_connection`). Cancelling it closes the connection — used as the
	/// kick handle stored in `active`.
	conn_cancel: CancellationToken,
}

impl<C: QuicConnection> InboundCtx<C> {
	/// The published identity remains available to already admitted requests,
	/// the final traffic sample, and the disconnect hook.
	fn user(&self) -> Option<UserId> {
		self.auth.borrow().reported_user().cloned()
	}

	fn is_authenticated(&self) -> bool {
		self.auth.borrow().live_user().is_some()
	}

	async fn claim_authentication(&self) -> eyre::Result<AuthAttempt<'_, C>> {
		let mut admission = Admission::Refused;
		self.auth.send_if_modified(|state| {
			admission = state.admit();
			matches!(admission, Admission::Turn(_))
		});
		let turn = match admission {
			Admission::Turn(turn) => turn,
			Admission::AlreadyAuthenticated => {
				self.conn.close(0, b"already authenticated");
				eyre::bail!("already authenticated")
			}
			Admission::Refused => eyre::bail!("too many authentication attempts"),
		};
		let mut changes = self.auth.subscribe();
		let state = changes.wait_for(|state| state.position(&turn) != Position::Waiting).await?;
		match state.position(&turn) {
			Position::Ready => Ok(AuthAttempt { connection: self, turn }),
			// An earlier turn succeeded while this command was queued.
			Position::AlreadyAuthenticated => eyre::bail!("already authenticated"),
			Position::Closed => eyre::bail!("connection closed"),
			Position::Waiting | Position::Spent => eyre::bail!("authentication turn is unavailable"),
		}
	}

	fn finish_authentication(&self) {
		let closed = self.auth.send_if_modified(AuthState::disconnect);
		if closed && let Some(active) = &self.active {
			active.deregister(self.conn_info.conn_id);
		}
	}

	fn close_pending_auth(&self, turn: Option<&Turn>, reason: &[u8]) -> bool {
		let closed = self.auth.send_if_modified(|state| state.close_pending(turn));
		if closed {
			self.conn.close(0, reason);
		}
		closed
	}
}

/// Revoke pending authentication even if the server future itself is dropped
/// while a child task still holds the shared context.
struct ConnectionGuard<'a, C: QuicConnection> {
	connection: &'a InboundCtx<C>,
	acceptors: CancellationToken,
}

impl<C: QuicConnection> ConnectionGuard<'_, C> {
	fn stop(&self) {
		self.connection.finish_authentication();
		self.acceptors.cancel();
		self.connection.udp_root_cancel.cancel();
	}
}

impl<C: QuicConnection> Drop for ConnectionGuard<'_, C> {
	fn drop(&mut self) {
		self.stop();
		// Release after draining children, outside the auth and permit locks.
		let permit = std::mem::take(&mut *self.connection.auth_permit.lock().unwrap());
		drop(permit);
	}
}

/// A credential turn stays bound to the connection that admitted it across
/// every await. Results are checked again under the watch lock.
struct AuthAttempt<'a, C: QuicConnection> {
	connection: &'a InboundCtx<C>,
	turn: Turn,
}

impl<C: QuicConnection> AuthAttempt<'_, C> {
	fn reject_credentials(&self) {
		let mut exhausted = false;
		self.connection.auth.send_if_modified(|state| match state.reject(&self.turn) {
			Rejection::Ignored => false,
			Rejection::Retry => true,
			Rejection::Exhausted => {
				exhausted = true;
				true
			}
		});
		if exhausted {
			self.connection.conn.close(0, b"auth failed");
		}
	}

	fn publish_identity(&self, user: UserId, mut permit: ConnectionPermit) -> bool {
		let connection = self.connection;
		connection.auth.send_if_modified(|state| {
			if !state.publish(&self.turn, user.clone()) {
				return false;
			}
			// Registration and publication share the watch lock with teardown.
			*connection.auth_permit.lock().unwrap() = std::mem::take(&mut permit);
			if let Some(active) = &connection.active {
				active.register(connection.conn_info.conn_id, user, connection.conn_cancel.clone());
			}
			true
		})
	}

	fn abort(&self, reason: &[u8]) {
		self.connection.close_pending_auth(Some(&self.turn), reason);
	}
}

/// Per-UDP-session state stored in the LRU cache.
///
/// The eviction listener cancels this child of `InboundCtx::udp_root_cancel`
/// to stop session tasks and any packets waiting for dispatch capacity.
struct UdpSession<C: QuicConnection> {
	tuic_stream: Arc<UdpStream<C>>,
	cancel: CancellationToken,
}

impl<C: QuicConnection> Clone for UdpSession<C> {
	fn clone(&self) -> Self {
		Self {
			tuic_stream: self.tuic_stream.clone(),
			cancel: self.cancel.clone(),
		}
	}
}

/// Per-connection ceiling on concurrent UDP associations. Bounds per-connection
/// memory: each session spawns tasks and owns channels, so an unbounded space
/// would let one authenticated peer pin a large amount of background work.
const MAX_UDP_SESSIONS_PER_CONN: u64 = 1024;

/// Keep the combined capacity of the former reassembly and dispatch queues.
const UDP_DISPATCH_CAPACITY: usize = 128 + 100;

/// Bound pending native UDP work even when an association's queues are full.
const MAX_DATAGRAM_TASKS_PER_CONN: usize = 256;

/// How often a UDP session sweeps its fragment reassembly buffer.
///
/// The server has no GC configuration knob (unlike both client outbounds), so
/// this is a fixed period; the lifetime that actually decides eviction is
/// [`DEFAULT_FRAGMENT_TIMEOUT`](crate::udp::DEFAULT_FRAGMENT_TIMEOUT) (30 s),
/// measured per group from its last fragment. Without a tick the buffer would
/// only ever shrink under capacity pressure, so an incomplete group would stay
/// pinned for the association's lifetime.
const UDP_FRAGMENT_GC_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum H3Phase {
	#[cfg(feature = "masquerade")]
	Parked,
	Active,
}

/// Per-connection senders for the lazily-started HTTP/3 masquerade. The
/// per-stream router pushes streams it classified as h3 here; `run_masquerade`
/// (spawned parked) pulls them after the first activation. `None`
/// everywhere when the masquerade is disabled or not compiled in.
#[cfg_attr(not(feature = "masquerade"), allow(dead_code))]
struct H3Senders<C: QuicConnection> {
	uni_tx: mpsc::UnboundedSender<wind_quic::PrefixedRecv<C::RecvStream>>,
	bidi_tx: mpsc::UnboundedSender<(C::SendStream, wind_quic::PrefixedRecv<C::RecvStream>)>,
	phase: watch::Sender<H3Phase>,
}

/// A non-TUIC stream handed to the h3 masquerade by the per-stream router.
enum H3Stream<C: QuicConnection> {
	Uni(wind_quic::PrefixedRecv<C::RecvStream>),
	Bi(C::SendStream, wind_quic::PrefixedRecv<C::RecvStream>),
}

/// Whether a 2-byte prefix is TUIC framing: `[VER, CommandTag]` with
/// `CommandTag` in `Auth..=Heartbeat` (0..=4). An HTTP/3 stream-type /
/// frame-type byte won't satisfy both, so this distinguishes the two even when
/// an h3 stream happens to start with `VER`.
fn is_tuic_prefix(prefix: [u8; 2]) -> bool {
	wire::parse_header(&prefix).is_ok()
}

/// Read the 2-byte classifier prefix from a stream (`None` if it closes first).
async fn read_prefix<R: AsyncRead + Unpin>(recv: &mut R) -> Option<[u8; 2]> {
	let mut prefix = [0u8; 2];
	recv.read_exact(&mut prefix).await.ok().map(|_| prefix)
}

/// Build this connection's HTTP/3 masquerade router: two channels feeding a
/// **parked** `run_masquerade` task (it only builds the h3 server once the
/// router wakes it on the first h3 stream). Returns `None` (and spawns nothing)
/// when the masquerade is disabled.
#[cfg(feature = "masquerade")]
fn spawn_h3_router<C: QuicConnection>(
	ctx: &InboundCtx<C>,
	masq: Option<MasqueradeConfig>,
	cancel: CancellationToken,
) -> Option<Arc<H3Senders<C>>> {
	let cfg = masq?;
	let (uni_tx, uni_rx) = mpsc::unbounded_channel();
	let (bidi_tx, bidi_rx) = mpsc::unbounded_channel();
	let (phase, activation) = watch::channel(H3Phase::Parked);
	// Run the masquerade parked. If it fails (invalid upstream URL, h3 setup
	// error) the connection would otherwise leak: a non-TUIC stream has already
	// activated the router, so the auth-timeout guard won't reap it. Log the
	// error and close the connection ourselves, mirroring that guard's
	// cleanup.
	let conn = ctx.conn.clone();
	let close_conn = conn.clone();
	ctx.tasks.spawn(async move {
		if let Err(e) = masquerade::run_masquerade(conn, uni_rx, bidi_rx, activation, cfg, cancel).await {
			warn!("HTTP/3 masquerade task failed; closing connection: {e:?}");
			close_conn.close(0, b"");
		}
	});
	Some(Arc::new(H3Senders { uni_tx, bidi_tx, phase }))
}

/// No router when the masquerade isn't compiled in.
#[cfg(not(feature = "masquerade"))]
fn spawn_h3_router<C: QuicConnection>(
	_ctx: &InboundCtx<C>,
	_masq: Option<MasqueradeConfig>,
	_cancel: CancellationToken,
) -> Option<Arc<H3Senders<C>>> {
	None
}

/// Route a stream the classifier decided is **not** TUIC: hand it to the h3
/// masquerade (waking the parked server), or close the connection if the
/// masquerade is off.
fn route_non_tuic<C: QuicConnection>(ctx: &InboundCtx<C>, h3: Option<&Arc<H3Senders<C>>>, stream: H3Stream<C>) {
	if let Some(s) = h3 {
		s.phase.send_if_modified(|phase| {
			let changed = *phase != H3Phase::Active;
			*phase = H3Phase::Active;
			changed
		});
		match stream {
			H3Stream::Uni(recv) => {
				let _ = s.uni_tx.send(recv);
			}
			H3Stream::Bi(send, recv) => {
				let _ = s.bidi_tx.send((send, recv));
			}
		}
	} else {
		drop(stream);
		ctx.conn.close(0, b"");
	}
}

/// Drive an established TUIC connection: spawn the auth-timeout guard and the
/// datagram/uni/bi accept loops, then run until the peer disconnects or
/// `cancel` fires. Backend-agnostic — both backends call this after their
/// handshake.
#[allow(clippy::too_many_arguments)]
pub async fn serve_connection<C>(
	conn: C,
	remote_addr: SocketAddr,
	authenticator: Arc<dyn TuicAuthenticator>,
	auth_timeout: Duration,
	callback: impl SessionDispatch,
	cancel: CancellationToken,
	masq: Option<MasqueradeConfig>,
	hooks: InboundHooks,
	active: Option<ActiveConnections>,
	inbound_tag: Arc<str>,
) where
	C: QuicConnection,
{
	serve_connection_with_gc(
		conn,
		remote_addr,
		authenticator,
		auth_timeout,
		callback,
		cancel,
		masq,
		hooks,
		active,
		inbound_tag,
		FragmentGc::default(),
	)
	.await;
}

/// Serve a TUIC connection with explicit fragment reassembly timing.
#[allow(clippy::too_many_arguments)]
pub async fn serve_connection_with_gc<C>(
	conn: C,
	remote_addr: SocketAddr,
	authenticator: Arc<dyn TuicAuthenticator>,
	auth_timeout: Duration,
	callback: impl SessionDispatch,
	cancel: CancellationToken,
	masq: Option<MasqueradeConfig>,
	hooks: InboundHooks,
	active: Option<ActiveConnections>,
	inbound_tag: Arc<str>,
	fragment_gc: FragmentGc,
) where
	C: QuicConnection,
{
	if fragment_gc.validate().is_err() {
		conn.close(0, b"invalid GC configuration");
		return;
	}
	let conn_info = ConnInfo {
		remote_addr,
		protocol: Protocol::Tuic,
		conn_id: wind_core::hooks::next_conn_id(),
	};

	// The backend entered the per-connection `conn` span for the whole lifetime
	// of this future. Record the stable connection id onto it now (the user is
	// recorded later, on auth) so every line logged under this connection —
	// each stream, datagram, and relay — carries `id`/`user` without
	// re-stating them. Mirrors upstream tuic's `info_span!("conn", id, addr,
	// user = Empty)`.
	let conn_span = tracing::Span::current();
	conn_span.record("id", conn_info.conn_id);

	// Share the authentication deadline with pre-auth admission.
	let auth_started = tokio::time::Instant::now();
	let connection_permit = if let Some(ch) = &hooks.connection {
		tokio::select! {
			_ = cancel.cancelled() => {
				conn.close(0, b"server shutdown");
				return;
			}
			_ = conn.closed() => return,
			decision = tokio::time::timeout(auth_timeout, ch.on_connect(&conn_info)) => match decision {
				Ok(Ok(permit)) => permit,
				Ok(Err(reason)) => {
					info!("connection rejected by hook: {reason}");
					conn.close(0, b"rejected");
					return;
				}
				Err(_) => {
					conn.close(0, b"auth timeout");
					return;
				}
			}
		}
	} else {
		ConnectionPermit::default()
	};

	let udp_root_cancel = cancel.child_token();

	// Eviction listener fires for both explicit `remove()` (via Dissociate) and
	// capacity/LRU pressure. Cancel the session's token so the session tasks
	// unstick from their channel waits and shut down promptly.
	let eviction_cancel = move |_k: Arc<u16>, v: UdpSession<C>, _cause| -> moka::notification::ListenerFuture {
		Box::pin(async move {
			v.cancel.cancel();
		})
	};
	let udp_sessions = Cache::builder()
		.max_capacity(MAX_UDP_SESSIONS_PER_CONN)
		.async_eviction_listener(eviction_cancel)
		.build();

	let connection = InboundCtx {
		tasks: TaskTracker::new(),
		fragment_budget: crate::udp::connection_budget(),
		fragment_gc,
		conn,
		conn_span,
		traffic_baseline: OnceLock::new(),
		auth: watch::Sender::new(AuthState::initial()),
		auth_permit: Mutex::default(),
		authenticator,
		auth_timeout,
		udp_sessions,
		udp_root_cancel,
		hooks,
		conn_info,
		inbound_tag,
		active,
		conn_cancel: cancel.clone(),
	};
	let shared = Arc::new(RequestContext {
		connection,
		dispatcher: callback,
	});
	let connection = &shared.connection;
	let tasks = &connection.tasks;

	let acceptor_cancel = cancel.child_token();
	let guard = ConnectionGuard {
		connection,
		acceptors: acceptor_cancel.clone(),
	};

	// Per-connection HTTP/3 masquerade router: a parked `run_masquerade` task
	// plus two channels the acceptor loops feed. `None` when masquerade is
	// disabled. The router becomes active once any stream classifies as h3 so
	// the auth-timeout guard knows not to close what is actually an HTTP/3
	// connection.
	let h3 = spawn_h3_router(connection, masq, acceptor_cancel.clone());

	// Authentication timeout: close the connection if it never authenticated
	// AND never turned out to be an HTTP/3 (masquerade) connection.
	{
		let conn_auth = shared.clone();
		let auth_cancel = acceptor_cancel.clone();
		let h3_phase = h3.as_ref().map(|router| router.phase.subscribe());
		tasks.spawn(
			async move {
				tokio::select! {
					_ = tokio::time::sleep(auth_timeout.saturating_sub(auth_started.elapsed())) => {
						if !h3_phase.as_ref().is_some_and(|phase| *phase.borrow() == H3Phase::Active)
							&& conn_auth.connection.close_pending_auth(None, b"auth timeout")
						{
							warn!("authentication timeout");
						}
					}
					_ = auth_cancel.cancelled() => {}
					_ = conn_auth.connection.conn.closed() => {}
				}
			}
			.in_current_span(),
		);
	}

	// Datagram acceptor. Classify each datagram by its first two bytes: TUIC
	// datagrams (heartbeat / native-mode UDP) are handled inline pre-auth (so
	// an unauthenticated peer can't spawn unbounded tasks waiting for
	// authentication) and spawned within a per-connection limit post-auth.
	// The masquerade serves no QUIC datagrams, so drop non-TUIC traffic.
	{
		let request = shared.clone();
		let dg_cancel = acceptor_cancel.clone();
		let dg_task_cancel = dg_cancel.clone();
		let slots = Arc::new(Semaphore::new(MAX_DATAGRAM_TASKS_PER_CONN));
		let children = tasks.clone();
		tasks.spawn(
			async move {
				acceptor_loop(
					dg_cancel,
					"Read datagram",
					|| request.connection.conn.read_datagram(),
					|datagram| async {
						if datagram.len() < 2 || !is_tuic_prefix([datagram[0], datagram[1]]) {
							return;
						}
						if !request.connection.is_authenticated() {
							spawn_logged("Datagram", handle_datagram(request.clone(), datagram)).await;
							return;
						}
						// DATAGRAM is unreliable. Drop on overload before
						// spawning so waiting senders cannot accumulate behind
						// a full queue.
						let Ok(permit) = slots.clone().try_acquire_owned() else {
							return;
						};
						let request = request.clone();
						spawn_connection_child(&children, dg_task_cancel.clone(), async move {
							let _permit = permit;
							spawn_logged("Datagram", handle_datagram(request, datagram)).await;
						});
					},
				)
				.await;
			}
			.in_current_span(),
		);
	}

	// Uni stream acceptor. Every accepted stream reads its 2-byte prefix and
	// routes itself: TUIC (`is_tuic_prefix`) → `handle_uni_stream`, otherwise →
	// the h3 masquerade (or close). The peeked bytes are replayed via
	// `PrefixedRecv` so the chosen handler reads from byte 0.
	{
		let request = shared.clone();
		let uni_cancel = acceptor_cancel.clone();
		let uni_task_cancel = uni_cancel.clone();
		let h3 = h3.clone();
		let children = tasks.clone();
		tasks.spawn(
			async move {
				acceptor_loop(
					uni_cancel,
					"Accept uni",
					|| request.connection.conn.accept_uni(),
					|recv| {
						let request = request.clone();
						let h3 = h3.clone();
						let children = &children;
						let task_cancel = uni_task_cancel.clone();
						async move {
							spawn_connection_child(children, task_cancel, async move {
								let mut recv = recv;
								let Some(prefix) = read_prefix(&mut recv).await else { return };
								let recv = wind_quic::PrefixedRecv::new(bytes::Bytes::copy_from_slice(&prefix), recv);
								if is_tuic_prefix(prefix) {
									if let Err(e) = handle_uni_stream(request, recv).await {
										error!("Uni stream error: {e:?}");
									}
								} else {
									route_non_tuic(&request.connection, h3.as_ref(), H3Stream::Uni(recv));
								}
							});
						}
					},
				)
				.await;
			}
			.in_current_span(),
		);
	}

	// Bi stream acceptor — same per-stream classify + route.
	{
		let request = shared.clone();
		let bi_cancel = acceptor_cancel.clone();
		let bi_task_cancel = bi_cancel.clone();
		let h3 = h3.clone();
		let children = tasks.clone();
		tasks.spawn(
			async move {
				acceptor_loop(
					bi_cancel,
					"Accept bi",
					|| request.connection.conn.accept_bi(),
					|(send, recv)| {
						let request = request.clone();
						let h3 = h3.clone();
						let children = &children;
						let task_cancel = bi_task_cancel.clone();
						async move {
							spawn_connection_child(children, task_cancel, async move {
								let mut recv = recv;
								let Some(prefix) = read_prefix(&mut recv).await else { return };
								let recv = wind_quic::PrefixedRecv::new(bytes::Bytes::copy_from_slice(&prefix), recv);
								if is_tuic_prefix(prefix) {
									#[cfg(all(test, feature = "quinn", feature = "client"))]
									if prefix[1] == CommandTag::Connect as u8
										&& let Some(peer) = request.connection.conn.peer_addr()
									{
										let _ = CONNECT_PREFIX.send((peer, std::time::Instant::now()));
									}
									if let Err(e) = handle_bi_stream(request, send, recv).await {
										error!("Bi stream error: {e:?}");
									}
								} else {
									route_non_tuic(&request.connection, h3.as_ref(), H3Stream::Bi(send, recv));
								}
							});
						}
					},
				)
				.await;
			}
			.in_current_span(),
		);
	}

	let drain = async {
		// Exit on either server shutdown or peer disconnect.
		tokio::select! {
			_ = cancel.cancelled() => {
				connection.conn.close(0, b"server shutdown");
				info!("connection closed by server shutdown");
			}
			_ = connection.conn.closed() => {
				info!("connection closed");
			}
		}
		// Revoke outstanding credential turns before any asynchronous UDP
		// cleanup.
		guard.stop();
		tasks.close();
		tasks.wait().await;
	};
	// Both providers wait for the connection handler. Keep the sampler in
	// that same future, including during rollback and peer disconnect.
	tokio::join!(drain, run_traffic_sampler(connection));
	connection.udp_sessions.invalidate_all();
	connection.udp_sessions.run_pending_tasks().await;
	drop(guard);
	drop(connection_permit);

	// Connection lifecycle: notify the disconnect hook (user is `None` if the
	// connection never authenticated).
	if let Some(ch) = &connection.hooks.connection {
		ch.on_disconnect(&connection.conn_info, connection.user().as_ref()).await;
	}
}

/// Only authenticated TUIC connections have a billable identity. A local
/// close can be asynchronous: quiche publishes its last counters immediately
/// before waking `closed()`, not when the cancellation token fires.
async fn run_traffic_sampler<C: QuicConnection>(ctx: &InboundCtx<C>) {
	let Some(stats) = &ctx.hooks.stats else { return };
	let mut auth = ctx.auth.subscribe();
	let _ = auth.wait_for(|state| !matches!(state, AuthState::Pending { .. })).await;
	let Some(user) = ctx.user() else { return };
	let Some(mut cursor) = ctx.traffic_baseline.get().copied() else {
		return;
	};

	let mut tick = tokio::time::interval(ctx.hooks.sample_interval);
	tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
	tick.tick().await; // consume the immediate first tick

	loop {
		tokio::select! {
			biased;
			_ = ctx.conn.closed() => break,
			_ = tick.tick() => sample_once(ctx, stats, &user, &mut cursor).await,
		}
	}
	sample_once(ctx, stats, &user, &mut cursor).await;
}

/// Read the connection's `(sent, recv)` wire counters and record the delta
/// since `cursor` as download/upload for `user`, then advance the cursor.
async fn sample_once<C: QuicConnection>(ctx: &InboundCtx<C>, stats: &StatsCollector, user: &UserId, cursor: &mut (u64, u64)) {
	if let Some((sent, recv)) = ctx.conn.byte_stats().await {
		let download = sent.saturating_sub(cursor.0);
		let upload = recv.saturating_sub(cursor.1);
		if upload > 0 || download > 0 {
			stats.record_bytes(user, upload, download);
		}
		*cursor = (sent, recv);
	}
}

async fn handle_uni_stream<C: QuicConnection>(
	request: Arc<RequestContext<C, impl SessionDispatch>>,
	mut recv: impl AsyncRead + Unpin + Send + 'static,
) -> eyre::Result<()> {
	let ctx = &request.connection;
	let header = read_header_exact(&mut recv, "uni stream").await?;

	match header {
		CommandTag::Auth => {
			let mut body = [0u8; 16 + 32];
			recv.read_exact(&mut body)
				.await
				.map_err(|e| eyre::eyre!("Failed to read auth body: {}", e))?;
			let (_, auth) = wire::parse_auth(&body).map_err(|e| eyre::eyre!("Invalid auth body: {e}"))?;
			if let Err(e) = handle_auth(ctx, Uuid::from_slice(auth.uuid)?, auth.token.try_into()?).await {
				warn!("Authentication failed: {e}");
			}
		}
		cmd_type => {
			if !ensure_authed(ctx).await {
				warn!(
					command = ?cmd_type,
					"Uni stream rejected: not authenticated within {:?}",
					ctx.auth_timeout
				);
				return Ok(());
			}

			match cmd_type {
				CommandTag::Packet => {
					let (packet, addr, payload) = read_packet_exact(&mut recv).await?;
					handle_udp_packet(ctx, &request.dispatcher, packet, addr, payload).await?;
				}
				CommandTag::Dissociate => {
					let mut body = [0u8; 2];
					recv.read_exact(&mut body)
						.await
						.map_err(|e| eyre::eyre!("Failed to read dissociate body: {}", e))?;
					let (_, assoc_id) =
						wire::parse_dissociate(&body).map_err(|e| eyre::eyre!("Invalid dissociate body: {e}"))?;
					handle_dissociate(ctx, assoc_id).await?;
				}
				CommandTag::Heartbeat => {
					tracing::trace!("heartbeat received");
				}
				other => {
					warn!("Unexpected command on uni stream: {:?}", other);
				}
			}
		}
	}

	Ok(())
}

// Observe the two-byte CONNECT prefix before the admission wait in the
// loopback latency and ordering tests. Never read the address ahead of auth.
#[cfg(all(test, feature = "quinn", feature = "client"))]
pub(crate) static CONNECT_PREFIX: std::sync::LazyLock<tokio::sync::broadcast::Sender<(SocketAddr, std::time::Instant)>> =
	std::sync::LazyLock::new(|| tokio::sync::broadcast::channel(256).0);

async fn handle_bi_stream<C: QuicConnection>(
	request: Arc<RequestContext<C, impl SessionDispatch>>,
	send: C::SendStream,
	mut recv: impl AsyncRead + Unpin + Send + 'static,
) -> eyre::Result<()> {
	let connection = &request.connection;
	if !ensure_authed(connection).await {
		warn!("Bi stream rejected: not authenticated within {:?}", connection.auth_timeout);
		return Ok(());
	}

	let header = read_header_exact(&mut recv, "bi stream").await?;

	match header {
		CommandTag::Connect => {
			let target_addr = read_address_exact(&mut recv)
				.await
				.wrap_err("Failed to read connect address")?
				.ok_or_else(|| eyre::eyre!("Connect requires a target address"))?;

			info!(target = %target_addr, "TCP connect");

			if let Some(stats) = &connection.hooks.stats
				&& let Some(user) = connection.user()
			{
				stats.record_request(&user);
			}

			let ctx = FlowContext {
				target: target_addr,
				network: NetworkType::Tcp,
				source: Some(connection.conn_info.remote_addr),
				inbound_tag: connection.inbound_tag.clone(),
				protocol: Protocol::Tuic,
				user: connection.user(),
				inbound_port: None,
				inbound_type: None,
			};

			let stream = tokio::io::join(recv, send);

			request.dispatcher.handle_tcpstream(ctx, stream).await?;
		}
		_ => {
			warn!("Unexpected command on bi stream: {:?}", header);
		}
	}

	Ok(())
}

async fn handle_datagram<C: QuicConnection>(
	request: Arc<RequestContext<C, impl SessionDispatch>>,
	data: bytes::Bytes,
) -> eyre::Result<()> {
	let connection = &request.connection;
	if !ensure_authed(connection).await {
		warn!("Datagram rejected: not authenticated within {:?}", connection.auth_timeout);
		return Ok(());
	}

	let mut buf = data;

	let header = crate::proto::decode_header(&mut buf, "datagram")?;

	match header {
		CommandTag::Packet => {
			let (packet, addr, payload) = crate::proto::decode_packet(&mut buf)?;
			tracing::debug!(
				assoc_id = packet.assoc_id, pkt_id = packet.pkt_id,
				frag = format_args!("{}/{}", packet.frag_id, packet.frag_total),
				target = ?addr, payload_len = payload.len(), "UDP datagram received",
			);
			handle_udp_packet(connection, &request.dispatcher, packet, addr, payload).await?;
		}
		CommandTag::Heartbeat => {
			tracing::trace!("UDP heartbeat received");
		}
		other => {
			tracing::debug!(command = ?other, "unexpected datagram command");
		}
	}

	Ok(())
}

// Always compare all 32 bytes, including for the dummy password.
fn tokens_match(token: &[u8; 32], expected: &[u8; 32]) -> bool {
	let mut diff = 0;
	for (a, b) in token.iter().zip(expected) {
		diff |= a ^ b;
	}
	diff == 0
}

/// Validate one `Authenticate` command.
///
/// A connection may retry invalid credentials within its original auth
/// deadline. TLS errors and admission vetoes are terminal. Credential failures
/// share a generic error for unknown users and incorrect tokens.
async fn handle_auth<C: QuicConnection>(connection: &InboundCtx<C>, uuid: Uuid, token: [u8; 32]) -> eyre::Result<()> {
	let attempt = connection.claim_authentication().await?;

	// Never short-circuit on an unknown UUID — that would give an attacker both
	// a timing oracle (skipped keying-material export) and an error-message
	// oracle that reveals whether a UUID exists. Always run the export against
	// either the real password or a fixed dummy and a constant-time
	// comparison; both failure paths return the same generic error.
	const DUMMY_PASSWORD: &[u8] = b"\x00\x00\x00\x00\x00\x00\x00\x00";
	let (user, password_bytes) = match connection.authenticator.lookup(&uuid).await {
		Some((user, password)) => (Some(user), password),
		None => (None, Arc::from(DUMMY_PASSWORD)),
	};

	// A queued early stream may be read after the handshake. Stream arrival
	// time alone cannot select the exporter. Older clients can also resume
	// with 0-RTT enabled and send ordinary Authenticate after the handshake.
	let early_match = match connection.conn.early_keying_material(uuid.as_bytes(), &password_bytes) {
		Ok(Some(expected)) => tokens_match(&token, &expected),
		Ok(None) => false,
		Err(_) => {
			attempt.abort(b"auth failed");
			return Err(eyre::eyre!("Invalid authentication"));
		}
	};

	// Only an opted-in Quinn listener can supply a replayable early token.
	// Never admit an unknown user with the dummy credential. Ordinary and
	// invalid tokens continue through the original Finished check.
	let token_ok = if early_match && user.is_some() {
		true
	} else {
		if connection.conn.authenticated().await.is_err() {
			attempt.abort(b"auth failed");
			return Err(eyre::eyre!("Invalid authentication"));
		}

		let mut expected = [0u8; 32];
		if connection
			.conn
			.export_keying_material(&mut expected, uuid.as_bytes(), &password_bytes)
			.await
			.is_err()
		{
			attempt.abort(b"auth failed");
			return Err(eyre::eyre!("Invalid authentication"));
		}
		tokens_match(&token, &expected)
	};
	let Some(user) = user.filter(|_| token_ok) else {
		attempt.reject_credentials();
		return Err(eyre::eyre!("Invalid authentication"));
	};

	// Connection-management veto now that the identity is known (e.g. a
	// per-user concurrent-connection limit). A rejected connection is closed
	// and never publishes its auth state, so `ensure_authed` drops all
	// subsequent streams.
	let permit = if let Some(ch) = &connection.hooks.connection {
		match ch.on_authenticated(&connection.conn_info, &user).await {
			Ok(permit) => permit,
			Err(reason) => {
				info!(uuid = %uuid, "authenticated user rejected by hook: {}", reason);
				attempt.abort(b"rejected");
				return Ok(());
			}
		}
	} else {
		ConnectionPermit::default()
	};

	if connection.hooks.stats.is_some() {
		let baseline = connection.conn.byte_stats().await.unwrap_or_default();
		let _ = connection.traffic_baseline.set(baseline);
	}
	if attempt.publish_identity(user.clone(), permit) {
		connection.conn_span.record("user", tracing::field::display(&user));
		info!(uuid = %uuid, "authenticated");
	}

	Ok(())
}

async fn handle_udp_packet<C: QuicConnection>(
	ctx: &InboundCtx<C>,
	dispatcher: &impl SessionDispatch,
	packet: wire::Packet,
	addr: Option<wind_core::types::TargetAddr>,
	payload: bytes::Bytes,
) -> eyre::Result<()> {
	let wire::Packet {
		assoc_id,
		pkt_id,
		frag_total,
		frag_id,
		..
	} = packet;
	let target_addr = addr.unwrap_or(wind_core::types::TargetAddr::IPv4(std::net::Ipv4Addr::UNSPECIFIED, 0));
	if frag_total == 0 {
		tracing::debug!(assoc_id, pkt_id, "dropping packet with frag_total=0");
		return Ok(());
	}

	let session = get_or_create_session(ctx, dispatcher, assoc_id).await?;

	let complete = if frag_total == 1 {
		tracing::trace!(assoc_id, pkt_id, target = %target_addr, len = payload.len(), "UDP packet → outbound");
		UdpPacket {
			source: None,
			target: target_addr,
			payload,
		}
	} else {
		let Some(complete) = session
			.tuic_stream
			.process_fragment(assoc_id, pkt_id, frag_total, frag_id, payload, None, target_addr)
			.await
		else {
			return Ok(());
		};
		tracing::debug!(assoc_id, pkt_id, frag_total, target = %complete.target, len = complete.payload.len(), "UDP packet reassembled → outbound");
		complete
	};

	tokio::select! {
		biased;
		_ = session.cancel.cancelled() => Ok(()),
		result = tokio::time::timeout(Duration::from_secs(5), session.tuic_stream.receive_packet(complete)) => match result {
			Ok(sent) => sent,
			Err(_) => {
				warn!("UDP outbound queue full (assoc {}), dropping packet after 5s", assoc_id);
				Ok(())
			}
		},
	}
}

/// Drive one UDP session's fragment-reassembly GC.
///
/// Runs until `cancel` fires (the session's own token, so it always dies with
/// the session) or the session's `UdpStream` is gone. The weak handle matters:
/// if the session-creation future is cancelled before moka admits the entry,
/// nothing else holds the session's cancel token, and a strong handle would
/// keep both the stream and this task alive forever.
///
/// `interval` is a parameter rather than the constant directly so the
/// regression test can exercise eviction without a multi-second wait.
async fn run_udp_fragment_gc<C: QuicConnection>(
	stream: std::sync::Weak<UdpStream<C>>,
	cancel: CancellationToken,
	interval: Duration,
) {
	let mut gc_interval = tokio::time::interval(interval);
	gc_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
	gc_interval.tick().await; // The first tick resolves immediately.
	loop {
		tokio::select! {
			biased;
			_ = cancel.cancelled() => break,
			_ = gc_interval.tick() => {
				match stream.upgrade() {
					Some(stream) => stream.collect_garbage().await,
					None => break,
				}
			},
		}
	}
}

/// Get an existing UDP session for `assoc_id` or create a new one.
async fn get_or_create_session<C: QuicConnection>(
	ctx: &InboundCtx<C>,
	dispatcher: &impl SessionDispatch,
	assoc_id: u16,
) -> eyre::Result<UdpSession<C>> {
	if let Some(session) = ctx.udp_sessions.get(&assoc_id).await {
		return Ok(session);
	}

	// New UDP association ≈ one request.
	if let Some(stats) = &ctx.hooks.stats
		&& let Some(user) = ctx.user()
	{
		stats.record_request(&user);
	}

	// Session-level context: the destination is a placeholder — the dispatcher
	// stamps the first packet's real target onto it before routing (the
	// per-session routing decision is made on that packet, once).
	let udp_ctx = FlowContext {
		target: wind_core::types::TargetAddr::IPv4(std::net::Ipv4Addr::UNSPECIFIED, 0),
		network: NetworkType::Udp,
		source: Some(ctx.conn_info.remote_addr),
		inbound_tag: ctx.inbound_tag.clone(),
		protocol: Protocol::Tuic,
		user: ctx.user(),
		inbound_port: None,
		inbound_type: None,
	};

	let conn = ctx.conn.clone();
	let session_cancel = ctx.udp_root_cancel.child_token();
	let session = ctx
		.udp_sessions
		.entry(assoc_id)
		.or_insert_with(async {
			info!("Creating new UDP session for assoc_id {}", assoc_id);

			let (to_outbound_tx, to_outbound_rx) = mpsc::channel::<UdpPacket>(UDP_DISPATCH_CAPACITY);
			let (from_outbound_tx, mut from_outbound_rx) = mpsc::channel::<UdpPacket>(100);

			// The reply transport is not negotiated on the wire: `UdpStream`
			// keeps the datagram path only while the peer advertises DATAGRAM
			// support and otherwise falls back to one uni stream per packet, so
			// a client on stream relay (`udp_relay_mode = "quic"`) still
			// receives its replies.
			let tuic_stream = Arc::new(
				UdpStream::new(conn, assoc_id, to_outbound_tx)
					.with_gc_lifetime(ctx.fragment_gc.lifetime)
					.with_fragment_budget(ctx.fragment_budget.clone()),
			);

			let outbound_stream = UdpChannels {
				tx: from_outbound_tx,
				rx: to_outbound_rx,
			};

			// Fragment-reassembly GC for this session. Without it the buffer
			// only ever shrinks under capacity pressure, so an incomplete group
			// stays pinned for the association's lifetime. A weak handle keeps
			// the task from pinning the session if this insert is cancelled.
			ctx.tasks.spawn(
				run_udp_fragment_gc(Arc::downgrade(&tuic_stream), session_cancel.clone(), ctx.fragment_gc.interval)
					.in_current_span(),
			);

			{
				let response_stream = tuic_stream.clone();
				// Flow control can stall a send as well as the channel read.
				spawn_connection_child(&ctx.tasks, session_cancel.clone(), async move {
					while let Some(packet) = from_outbound_rx.recv().await {
						if let Err(e) = response_stream.send_packet(packet).await {
							warn!("Failed to send UDP response (assoc {}): {}", assoc_id, e);
							break;
						}
					}
				});
			}

			{
				let cb = dispatcher.clone();
				spawn_connection_child(&ctx.tasks, session_cancel.clone(), async move {
					if let Err(e) = cb.handle_udpstream(udp_ctx, outbound_stream).await {
						error!("UDP stream handler error (assoc {}): {}", assoc_id, e);
					}
				});
			}

			UdpSession {
				tuic_stream,
				cancel: session_cancel,
			}
		})
		.await;

	Ok(session.into_value())
}

async fn handle_dissociate<C: QuicConnection>(connection: &InboundCtx<C>, assoc_id: u16) -> eyre::Result<()> {
	connection.udp_sessions.remove(&assoc_id).await;
	info!("Dissociated UDP session {}", assoc_id);
	Ok(())
}

#[cfg(test)]
pub(super) mod tests {
	mod late_auth {
		include!("auth_tests.rs");
	}

	use std::{
		future, io,
		net::Ipv4Addr,
		pin::Pin,
		sync::{
			Arc, Mutex,
			atomic::{AtomicBool, AtomicUsize, Ordering},
		},
		task::{Context, Poll},
	};

	use bytes::Bytes;
	use tokio::{
		io::{AsyncRead, AsyncWrite, ReadBuf},
		sync::Notify,
	};
	use uuid::Uuid;
	use wind_core::{
		ConnectionHooks, Dispatcher, Outbound, RouteDecision, RouteRequest, RoutedFlow, Router, SessionDispatch, UserId,
		tcp::AbstractTcpStream,
		udp::{DatagramReceiver, UdpStream as CoreUdpStream},
	};
	use wind_quic::{QuicRecvStream, QuicSendStream};

	// Brings in Arc, Duration, Ordering, CancellationToken, QuicError,
	// CommandTag, and the private helpers under test (`acceptor_loop`,
	// `is_tuic_prefix`, `read_prefix`).
	use super::*;

	/// Visible to the sibling `server::masquerade` test module as well.
	pub(crate) struct DummyQuicStream(tokio::io::DuplexStream);

	impl DummyQuicStream {
		fn pair() -> (Self, Self) {
			let (a, b) = tokio::io::duplex(64);
			(Self(a), Self(b))
		}
	}

	impl AsyncRead for DummyQuicStream {
		fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
			Pin::new(&mut self.0).poll_read(cx, buf)
		}
	}

	impl AsyncWrite for DummyQuicStream {
		fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
			Pin::new(&mut self.0).poll_write(cx, buf)
		}

		fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
			Pin::new(&mut self.0).poll_flush(cx)
		}

		fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
			Pin::new(&mut self.0).poll_shutdown(cx)
		}
	}

	impl QuicSendStream for DummyQuicStream {
		fn finish(&mut self) -> Result<(), QuicError> {
			Ok(())
		}

		fn reset(&mut self, _code: u64) {}

		fn id(&self) -> u64 {
			0
		}
	}

	impl QuicRecvStream for DummyQuicStream {
		fn stop(&mut self, _code: u64) {}

		fn id(&self) -> u64 {
			0
		}
	}

	/// What a [`DummyConn`] observed, for tests that need to assert on the
	/// connection-lifecycle calls the server makes.
	#[derive(Default)]
	struct ConnObservations {
		closes: Mutex<Vec<(u32, Vec<u8>)>>,
		exports: AtomicUsize,
		handshake_fails: AtomicBool,
	}

	/// Visible to the sibling `server::masquerade` test module, which drives
	/// `run_masquerade` with it.
	#[derive(Clone, Default)]
	pub(crate) struct DummyConn {
		blocked_uni: Option<CancellationToken>,
		stream_reply_dropped: Option<CancellationToken>,
		obs: Option<Arc<ConnObservations>>,
		traffic: Option<Arc<TestTraffic>>,
		datagrams: Option<Arc<tokio::sync::Mutex<mpsc::UnboundedReceiver<Bytes>>>>,
		pub(crate) heartbeat_sent: Arc<Notify>,
	}

	impl DummyConn {
		pub(crate) fn with_datagrams(datagrams: mpsc::UnboundedReceiver<Bytes>) -> Self {
			Self {
				datagrams: Some(Arc::new(tokio::sync::Mutex::new(datagrams))),
				..Self::default()
			}
		}

		#[cfg(any(feature = "masquerade", all(feature = "client", any(feature = "quinn", feature = "quiche"))))]
		pub(crate) fn with_blocked_uni(started: CancellationToken) -> Self {
			Self {
				blocked_uni: Some(started),
				..Self::default()
			}
		}

		/// A connection whose `close`/`export_keying_material` calls are
		/// recorded. The exporter yields a fixed `0xAB` token so a test can
		/// present the value the server expects.
		fn observed() -> (Self, Arc<ConnObservations>) {
			let obs = Arc::new(ConnObservations::default());
			(
				Self {
					obs: Some(obs.clone()),
					..Self::default()
				},
				obs,
			)
		}

		/// Like [`DummyConn::observed`], but the TLS handshake never completes
		/// (the 0.5-RTT case `handle_auth` waits for).
		fn observed_with_failed_handshake() -> (Self, Arc<ConnObservations>) {
			let (conn, obs) = Self::observed();
			obs.handshake_fails.store(true, Ordering::SeqCst);
			(conn, obs)
		}
	}

	impl QuicConnection for DummyConn {
		type RecvStream = DummyQuicStream;
		type SendStream = DummyQuicStream;

		async fn open_bi(&self) -> Result<(Self::SendStream, Self::RecvStream), QuicError> {
			Ok(DummyQuicStream::pair())
		}

		async fn accept_bi(&self) -> Result<(Self::SendStream, Self::RecvStream), QuicError> {
			future::pending().await
		}

		async fn open_uni(&self) -> Result<Self::SendStream, QuicError> {
			if let Some(started) = &self.blocked_uni {
				let _guard = self.stream_reply_dropped.clone().map(CancellationToken::drop_guard);
				started.cancel();
				return future::pending().await;
			}
			Ok(DummyQuicStream::pair().0)
		}

		async fn accept_uni(&self) -> Result<Self::RecvStream, QuicError> {
			if let Some(traffic) = &self.traffic
				&& !traffic.auth_sent.swap(true, Ordering::SeqCst)
			{
				use tokio::io::AsyncWriteExt;
				let (mut tx, rx) = DummyQuicStream::pair();
				tx.write_all(&[5, CommandTag::Auth as u8]).await.unwrap();
				tx.write_all(traffic.user.as_bytes()).await.unwrap();
				tx.write_all(&[0xAB; 32]).await.unwrap();
				return Ok(rx);
			}
			future::pending().await
		}

		fn send_datagram(&self, data: bytes::Bytes) -> Result<(), QuicError> {
			if data.as_ref() == [crate::proto::VER, CommandTag::Heartbeat as u8] {
				self.heartbeat_sent.notify_waiters();
			}
			Ok(())
		}

		async fn read_datagram(&self) -> Result<bytes::Bytes, QuicError> {
			if let Some(datagrams) = &self.datagrams {
				return datagrams.lock().await.recv().await.ok_or(QuicError::LocallyClosed);
			}
			future::pending().await
		}

		fn max_datagram_size(&self) -> Option<usize> {
			self.stream_reply_dropped.is_none().then_some(1200)
		}

		async fn export_keying_material(&self, out: &mut [u8], _label: &[u8], _context: &[u8]) -> Result<(), QuicError> {
			if let Some(obs) = &self.obs {
				obs.exports.fetch_add(1, Ordering::SeqCst);
			}
			out.fill(0xAB);
			Ok(())
		}

		async fn authenticated(&self) -> Result<(), QuicError> {
			match &self.obs {
				Some(obs) if obs.handshake_fails.load(Ordering::SeqCst) => Err(QuicError::TimedOut),
				_ => Ok(()),
			}
		}

		fn close(&self, code: u32, reason: &[u8]) {
			if let Some(traffic) = &self.traffic {
				traffic.closing.notify_one();
			}
			if let Some(obs) = &self.obs {
				obs.closes
					.lock()
					.expect("close recorder poisoned")
					.push((code, reason.to_vec()));
			}
		}

		async fn closed(&self) {
			if let Some(traffic) = &self.traffic {
				traffic.closed.cancelled().await;
			} else {
				future::pending::<()>().await;
			}
		}

		async fn byte_stats(&self) -> Option<(u64, u64)> {
			let traffic = self.traffic.as_ref()?;
			if traffic.closed.is_cancelled() {
				traffic.sampling.notify_one();
				traffic.release.notified().await;
				Some((83, 61))
			} else {
				traffic.baseline.notify_one();
				Some((10, 20))
			}
		}
	}

	#[derive(Default)]
	struct TestTraffic {
		user: Uuid,
		auth_sent: AtomicBool,
		baseline: Notify,
		closing: Notify,
		closed: CancellationToken,
		sampling: Notify,
		release: Notify,
	}

	#[derive(Default)]
	struct Reservations(Arc<AtomicUsize>);

	#[async_trait::async_trait]
	impl ConnectionHooks for Reservations {
		async fn on_connect(&self, _: &ConnInfo) -> Result<ConnectionPermit, String> {
			let count = self.0.clone();
			count.fetch_add(1, Ordering::SeqCst);
			Ok(ConnectionPermit::new(move || {
				count.fetch_sub(1, Ordering::SeqCst);
			}))
		}

		async fn on_authenticated(&self, info: &ConnInfo, _: &UserId) -> Result<ConnectionPermit, String> {
			self.on_connect(info).await
		}
	}

	#[tokio::test(start_paused = true)]
	async fn connection_waits_for_final_wire_counters() {
		for peer_close in [false, true] {
			let traffic = Arc::new(TestTraffic {
				user: Uuid::new_v4(),
				..Default::default()
			});
			let conn = DummyConn {
				traffic: Some(traffic.clone()),
				..Default::default()
			};
			let stats = Arc::new(StatsCollector::new());
			let reservations = Arc::new(Reservations::default());
			let cancel = CancellationToken::new();
			let mut task = tokio::spawn(serve_connection(
				conn,
				"127.0.0.1:12345".parse().unwrap(),
				Arc::new(crate::StaticTuicAuth::new([(traffic.user, Arc::from([]))].into())),
				Duration::from_secs(5),
				Dispatcher::<_, std::convert::Infallible>::new(TestRouter, wind_core::AppHandle::new().context()),
				cancel.clone(),
				None,
				InboundHooks {
					connection: Some(reservations.clone()),
					stats: Some(stats.clone()),
					..Default::default()
				},
				None,
				Arc::from("test"),
			));
			let limit = Duration::from_secs(1);
			tokio::time::timeout(limit, traffic.baseline.notified()).await.unwrap();
			if !peer_close {
				cancel.cancel();
				tokio::time::timeout(limit, traffic.closing.notified()).await.unwrap();
				assert!(
					tokio::time::timeout(limit, &mut task).await.is_err(),
					"driver is still closing"
				);
			}
			traffic.closed.cancel();
			tokio::time::timeout(limit, traffic.sampling.notified()).await.unwrap();
			assert!(tokio::time::timeout(limit, &mut task).await.is_err(), "final read is blocked");
			assert_eq!(
				reservations.0.load(Ordering::SeqCst),
				2,
				"both permits must survive the drain"
			);
			traffic.release.notify_one();
			tokio::time::timeout(limit, task).await.unwrap().unwrap();
			assert_eq!(reservations.0.load(Ordering::SeqCst), 0);
			let row = stats.snapshot_user(&UserId::new(traffic.user.into_bytes())).unwrap();
			assert_eq!((row.upload, row.download), (41, 73));
		}
	}

	struct TestRouter;

	impl Router for TestRouter {
		async fn route(&self, _: RouteRequest<'_>) -> eyre::Result<RouteDecision<'_>> {
			Ok(RouteDecision::forward("test"))
		}
	}

	fn callback(handler: impl Outbound) -> impl SessionDispatch {
		let mut dispatcher = Dispatcher::new(TestRouter, wind_core::AppHandle::new().context());
		dispatcher.add_handler("test", Arc::new(handler)).unwrap();
		dispatcher
	}

	struct HangingUdp {
		started: Arc<Notify>,
		dropped: Arc<Notify>,
		was_dropped: Arc<AtomicBool>,
	}

	struct NotifyOnDrop {
		dropped: Arc<Notify>,
		was_dropped: Arc<AtomicBool>,
	}

	impl Drop for NotifyOnDrop {
		fn drop(&mut self) {
			self.was_dropped.store(true, Ordering::SeqCst);
			self.dropped.notify_waiters();
		}
	}

	#[tokio::test]
	async fn connection_child_task_is_dropped_on_cancel() {
		let cancel = CancellationToken::new();
		let dropped = Arc::new(Notify::new());
		let was_dropped = Arc::new(AtomicBool::new(false));
		let task = {
			let dropped = dropped.clone();
			let was_dropped = was_dropped.clone();
			spawn_connection_child(&TaskTracker::new(), cancel.clone(), async move {
				let _guard = NotifyOnDrop { dropped, was_dropped };
				future::pending::<()>().await;
			})
		};

		tokio::task::yield_now().await;
		assert!(!was_dropped.load(Ordering::SeqCst));

		let dropped_notified = dropped.notified();
		cancel.cancel();
		tokio::time::timeout(Duration::from_secs(1), task)
			.await
			.expect("connection child task did not exit after cancellation")
			.expect("connection child task panicked");
		tokio::time::timeout(Duration::from_secs(1), dropped_notified)
			.await
			.expect("connection child future was not dropped");
		assert!(was_dropped.load(Ordering::SeqCst));
	}

	impl Outbound for HangingUdp {
		async fn handle_tcp<S: AbstractTcpStream + 'static>(&self, _: RoutedFlow, _: S) -> eyre::Result<()> {
			unreachable!()
		}

		async fn handle_udp<R: DatagramReceiver>(&self, _: RoutedFlow, _stream: CoreUdpStream<R>) -> eyre::Result<()> {
			let _guard = NotifyOnDrop {
				dropped: self.dropped.clone(),
				was_dropped: self.was_dropped.clone(),
			};
			self.started.notify_one();
			future::pending().await
		}
	}

	#[tokio::test]
	async fn udp_sessions_are_cancelled_when_connection_tears_down() {
		let udp_root_cancel = CancellationToken::new();
		let started = Arc::new(Notify::new());
		let dropped = Arc::new(Notify::new());
		let was_dropped = Arc::new(AtomicBool::new(false));
		let cb = callback(HangingUdp {
			started: started.clone(),
			dropped: dropped.clone(),
			was_dropped: was_dropped.clone(),
		});

		let eviction_cancel = move |_k: Arc<u16>, v: UdpSession<DummyConn>, _cause| -> moka::notification::ListenerFuture {
			Box::pin(async move {
				v.cancel.cancel();
			})
		};
		let ctx = InboundCtx {
			tasks: TaskTracker::new(),
			fragment_budget: crate::udp::connection_budget(),
			fragment_gc: FragmentGc {
				interval: Duration::from_millis(10),
				lifetime: Duration::from_millis(40),
			},
			conn: DummyConn::default(),
			conn_span: tracing::Span::none(),
			traffic_baseline: OnceLock::new(),
			auth: watch::Sender::new(AuthState::Authenticated(UserId::from("test-user"))),
			auth_permit: Mutex::default(),
			authenticator: Arc::new(crate::StaticTuicAuth::default()),
			auth_timeout: Duration::from_secs(1),
			udp_sessions: Cache::builder()
				.max_capacity(MAX_UDP_SESSIONS_PER_CONN)
				.async_eviction_listener(eviction_cancel)
				.build(),
			udp_root_cancel: udp_root_cancel.clone(),
			hooks: InboundHooks::default(),
			conn_info: ConnInfo {
				remote_addr: "127.0.0.1:12345".parse().unwrap(),
				protocol: Protocol::Tuic,
				conn_id: 1,
			},
			inbound_tag: Arc::from("test-tuic"),
			active: None,
			conn_cancel: CancellationToken::new(),
		};

		let stream = get_or_create_session(&ctx, &cb, 7).await.unwrap().tuic_stream;
		let target = wind_core::types::TargetAddr::IPv4(Ipv4Addr::LOCALHOST, 9);
		// The dispatcher starts the outbound only after the first complete
		// packet.
		stream
			.receive_packet(UdpPacket {
				source: None,
				target: target.clone(),
				payload: "first".into(),
			})
			.await
			.unwrap();
		tokio::time::timeout(Duration::from_secs(1), started.notified())
			.await
			.expect("UDP callback did not start");
		assert!(!was_dropped.load(Ordering::SeqCst));

		// Exercise the configured lifetime and interval through session
		// creation.
		assert!(
			stream
				.process_fragment(7, 1, 2, 0, Bytes::from_static(b"fragment"), None, target)
				.await
				.is_none()
		);
		assert_eq!(stream.incomplete_group_count_without_cleanup(), 1);
		tokio::time::timeout(Duration::from_secs(2), async {
			while stream.incomplete_group_count_without_cleanup() != 0 {
				tokio::time::sleep(Duration::from_millis(10)).await;
			}
		})
		.await
		.expect("configured server fragment GC must run");

		let dropped_notified = dropped.notified();
		udp_root_cancel.cancel();
		ctx.udp_sessions.invalidate_all();
		ctx.udp_sessions.run_pending_tasks().await;

		tokio::time::timeout(Duration::from_secs(1), dropped_notified)
			.await
			.expect("UDP callback future was not dropped after teardown");
		assert!(was_dropped.load(Ordering::SeqCst));
	}

	/// F17/W10: the session GC task must actually evict a group that outlived
	/// the fragment lifetime. Before this, the server never ticked
	/// `collect_garbage` at all, so `DEFAULT_FRAGMENT_TIMEOUT` was dead on the
	/// server side and an incomplete group stayed pinned until the association
	/// was dissociated.
	#[tokio::test]
	async fn udp_fragment_gc_evicts_groups_past_the_fragment_lifetime() {
		let lifetime = Duration::from_millis(50);
		let (tx, _rx) = mpsc::channel::<UdpPacket>(8);
		let stream = Arc::new(UdpStream::new(DummyConn::default(), 7, tx).with_gc_lifetime(lifetime));
		let target = wind_core::types::TargetAddr::IPv4(Ipv4Addr::new(127, 0, 0, 1), 8080);

		// One fragment of two: tracked, but never completed.
		let incomplete = stream
			.process_fragment(7, 1, 2, 0, Bytes::from_static(b"AA"), None, target)
			.await;
		assert!(incomplete.is_none());
		assert_eq!(
			stream.incomplete_group_count_without_cleanup(),
			1,
			"the incomplete group must be tracked"
		);

		// Only the periodic task may evict it: the polling below never calls
		// cleanup itself, so an expired group can only disappear if the tick
		// fired.
		let cancel = CancellationToken::new();
		let gc = tokio::spawn(run_udp_fragment_gc(
			Arc::downgrade(&stream),
			cancel.clone(),
			Duration::from_millis(10),
		));

		let evicted = tokio::time::timeout(Duration::from_secs(5), async {
			while stream.incomplete_group_count_without_cleanup() != 0 {
				tokio::time::sleep(Duration::from_millis(10)).await;
			}
		})
		.await;
		cancel.cancel();
		gc.await.expect("GC task panicked");

		evicted.expect("the server-side GC never evicted a stale fragment group");
	}

	/// Cancellation must interrupt an accept that is parked forever. This is
	/// the core of the graceful-shutdown chain: every per-connection acceptor
	/// loop is blocked in `accept()` when shutdown fires, and must unstick
	/// promptly without handling another item.
	#[tokio::test]
	async fn acceptor_loop_exits_when_cancelled_mid_accept() {
		let cancel = CancellationToken::new();
		let handled = Arc::new(AtomicUsize::new(0));
		let h = handled.clone();
		let loop_cancel = cancel.clone();

		let task = tokio::spawn(async move {
			acceptor_loop(
				loop_cancel,
				"test-mid-accept",
				// Never resolves: only the cancel branch can complete the loop.
				std::future::pending::<Result<(), QuicError>>,
				move |_item: ()| {
					let h = h.clone();
					async move {
						h.fetch_add(1, Ordering::SeqCst);
					}
				},
			)
			.await;
		});

		// Let the loop reach its `select!` and park on `accept()`.
		tokio::task::yield_now().await;
		cancel.cancel();

		tokio::time::timeout(Duration::from_secs(1), task)
			.await
			.expect("acceptor_loop did not exit within 1s of cancellation")
			.expect("acceptor_loop task panicked");

		assert_eq!(
			handled.load(Ordering::SeqCst),
			0,
			"no item should be handled when accept never resolves"
		);
	}

	/// A loop that is cancelled before it ever runs must exit without spinning.
	#[tokio::test]
	async fn acceptor_loop_exits_when_already_cancelled() {
		let cancel = CancellationToken::new();
		cancel.cancel();
		let handled = Arc::new(AtomicUsize::new(0));
		let h = handled.clone();

		tokio::time::timeout(
			Duration::from_secs(1),
			acceptor_loop(
				cancel,
				"test-pre-cancelled",
				std::future::pending::<Result<(), QuicError>>,
				move |_item: ()| {
					let h = h.clone();
					async move {
						h.fetch_add(1, Ordering::SeqCst);
					}
				},
			),
		)
		.await
		.expect("acceptor_loop did not exit promptly when pre-cancelled");

		assert_eq!(handled.load(Ordering::SeqCst), 0);
	}

	/// Items accepted before a benign connection close are handled, then the
	/// loop returns (it does not treat `LocallyClosed` as a fatal error nor
	/// spin).
	#[tokio::test]
	async fn acceptor_loop_handles_items_then_exits_on_benign_close() {
		let cancel = CancellationToken::new();
		let handled = Arc::new(AtomicUsize::new(0));
		let calls = Arc::new(AtomicUsize::new(0));
		let h = handled.clone();
		let c = calls.clone();

		tokio::time::timeout(
			Duration::from_secs(1),
			acceptor_loop(
				cancel,
				"test-benign-close",
				move || {
					let n = c.fetch_add(1, Ordering::SeqCst);
					async move { if n < 3 { Ok(()) } else { Err(QuicError::LocallyClosed) } }
				},
				move |_item: ()| {
					let h = h.clone();
					async move {
						h.fetch_add(1, Ordering::SeqCst);
					}
				},
			),
		)
		.await
		.expect("acceptor_loop did not terminate after a benign close");

		assert_eq!(
			handled.load(Ordering::SeqCst),
			3,
			"the three Ok items must be handled before the close ends the loop"
		);
	}

	/// `TimedOut` (idle timeout) is a benign lifecycle close: the loop returns.
	#[tokio::test]
	async fn acceptor_loop_exits_on_timed_out() {
		let cancel = CancellationToken::new();
		let handled = Arc::new(AtomicUsize::new(0));
		let h = handled.clone();

		tokio::time::timeout(
			Duration::from_secs(1),
			acceptor_loop(
				cancel,
				"test-timed-out",
				|| async { Err::<(), _>(QuicError::TimedOut) },
				move |_item: ()| {
					let h = h.clone();
					async move {
						h.fetch_add(1, Ordering::SeqCst);
					}
				},
			),
		)
		.await
		.expect("acceptor_loop did not terminate on TimedOut");

		assert_eq!(handled.load(Ordering::SeqCst), 0);
	}

	/// A non-benign error (e.g. connection lost) also ends the loop rather than
	/// retrying forever.
	#[tokio::test]
	async fn acceptor_loop_exits_on_fatal_error() {
		let cancel = CancellationToken::new();
		let handled = Arc::new(AtomicUsize::new(0));
		let h = handled.clone();

		tokio::time::timeout(
			Duration::from_secs(1),
			acceptor_loop(
				cancel,
				"test-fatal",
				|| async { Err::<(), _>(QuicError::ConnectionLost("boom".into())) },
				move |_item: ()| {
					let h = h.clone();
					async move {
						h.fetch_add(1, Ordering::SeqCst);
					}
				},
			),
		)
		.await
		.expect("acceptor_loop did not terminate on a fatal error");

		assert_eq!(handled.load(Ordering::SeqCst), 0);
	}

	#[tokio::test]
	async fn stream_addresses_match_datagrams_and_leave_following_bytes_unread() {
		use wind_core::types::TargetAddr;

		use crate::proto::decode_address;

		let mut ipv6 = vec![2];
		let octets: [u8; 16] = std::array::from_fn(|i| i as u8);
		ipv6.extend(octets);
		ipv6.extend([0x12, 0x34]);
		let mut longest = vec![0, 255];
		longest.extend([b'a'; 255]);
		longest.extend([0, 80]);
		let packet = wire::Packet {
			assoc_id: 1,
			pkt_id: 2,
			frag_total: 1,
			frag_id: 0,
			size: 0,
		};
		for (expected, wire) in [
			(None, vec![0xff]),
			(
				Some(TargetAddr::IPv4([192, 0, 2, 1].into(), 0x1234)),
				vec![1, 192, 0, 2, 1, 0x12, 0x34],
			),
			(Some(TargetAddr::IPv6(octets.into(), 0x1234)), ipv6),
			(Some(TargetAddr::Domain(String::new(), 80)), vec![0, 0, 0, 80]),
			(Some(TargetAddr::Domain("a".repeat(255), 80)), longest),
		] {
			let encoded = crate::proto::packet_datagram(packet, expected.as_ref(), &[]).unwrap();
			assert_eq!(&encoded[2 + wire::PACKET_LEN..], wire);
			for end in 0..wire.len() {
				assert!(read_address_exact(&mut &wire[..end]).await.is_err());
			}
			let mut frame = wire;
			frame.extend_from_slice(b"next");
			let mut datagram = frame.as_slice();
			assert_eq!(decode_address(&mut datagram, "datagram").unwrap(), expected);
			let mut stream = frame.as_slice();
			assert_eq!(read_address_exact(&mut stream).await.unwrap(), expected);
			assert_eq!(datagram, b"next");
			assert_eq!(stream, b"next");
		}
	}

	/// The 2-byte classifier must accept only `[VER, CommandTag]` framing and
	/// reject anything an HTTP/3 stream would start with.
	#[test]
	fn is_tuic_prefix_distinguishes_tuic_from_h3() {
		let auth = CommandTag::Auth as u8;
		let heartbeat = CommandTag::Heartbeat as u8;

		assert!(is_tuic_prefix([crate::proto::VER, auth]));
		assert!(is_tuic_prefix([crate::proto::VER, heartbeat]));
		// CommandTag byte just past the valid range (Auth..=Heartbeat).
		assert!(!is_tuic_prefix([crate::proto::VER, heartbeat + 1]));
		// Correct command byte but wrong version byte.
		assert!(!is_tuic_prefix([crate::proto::VER.wrapping_add(1), auth]));
	}

	/// `read_prefix` yields the first two bytes, or `None` if the stream closes
	/// before two bytes arrive.
	#[tokio::test]
	async fn read_prefix_returns_two_bytes_or_none() {
		let mut full: &[u8] = &[0x05, 0x00, 0x42];
		assert_eq!(read_prefix(&mut full).await, Some([0x05, 0x00]));

		let mut short: &[u8] = &[0x05];
		assert_eq!(read_prefix(&mut short).await, None);

		let mut empty: &[u8] = &[];
		assert_eq!(read_prefix(&mut empty).await, None);
	}

	/// A bounded sink so tests can stall the outbound by pausing reads.
	struct RecordingUdp {
		tx: mpsc::Sender<UdpPacket>,
	}

	impl Outbound for RecordingUdp {
		async fn handle_tcp<S: AbstractTcpStream + 'static>(&self, _: RoutedFlow, _: S) -> eyre::Result<()> {
			unreachable!()
		}

		async fn handle_udp<R: DatagramReceiver>(&self, _: RoutedFlow, mut stream: CoreUdpStream<R>) -> eyre::Result<()> {
			while let Some(packet) = stream.rx.recv().await {
				if self.tx.send(packet).await.is_err() {
					break;
				}
			}
			Ok(())
		}
	}

	fn udp_frame(value: u8) -> Bytes {
		crate::proto::packet_datagram(
			wire::Packet {
				assoc_id: 1,
				pkt_id: 1,
				frag_total: 1,
				frag_id: 0,
				size: 1,
			},
			Some(&wind_core::types::TargetAddr::IPv4(Ipv4Addr::LOCALHOST, 8080)),
			&[value],
		)
		.unwrap()
	}

	#[tokio::test(start_paused = true)]
	async fn connection_drains_blocked_udp_reply_before_releasing_permits() {
		struct Echo(CancellationToken);
		impl Outbound for Echo {
			async fn handle_tcp<S: AbstractTcpStream + 'static>(&self, _: RoutedFlow, _: S) -> eyre::Result<()> {
				unreachable!()
			}

			async fn handle_udp<R: DatagramReceiver>(&self, _: RoutedFlow, mut stream: CoreUdpStream<R>) -> eyre::Result<()> {
				let _guard = self.0.clone().drop_guard();
				let packet = stream.rx.recv().await.unwrap();
				stream.tx.send(packet).await.unwrap();
				future::pending().await
			}
		}

		#[derive(Default)]
		struct Probe {
			reply_dropped: CancellationToken,
			handler_dropped: CancellationToken,
			releases: Arc<Mutex<Vec<bool>>>,
		}

		#[async_trait::async_trait]
		impl ConnectionHooks for Probe {
			async fn on_connect(&self, _: &ConnInfo) -> Result<ConnectionPermit, String> {
				let reply = self.reply_dropped.clone();
				let handler = self.handler_dropped.clone();
				let releases = self.releases.clone();
				Ok(ConnectionPermit::new(move || {
					releases.lock().unwrap().push(reply.is_cancelled() && handler.is_cancelled());
				}))
			}

			async fn on_authenticated(&self, info: &ConnInfo, _: &UserId) -> Result<ConnectionPermit, String> {
				self.on_connect(info).await
			}

			async fn on_disconnect(&self, _: &ConnInfo, _: Option<&UserId>) {
				assert_eq!(*self.releases.lock().unwrap(), [true, true]);
			}
		}

		for peer_close in [false, true] {
			let traffic = Arc::new(TestTraffic::default());
			let (input, datagrams) = mpsc::unbounded_channel();
			let opened = CancellationToken::new();
			let probe = Arc::new(Probe::default());
			let cancel = CancellationToken::new();
			let task = tokio::spawn(serve_connection(
				DummyConn {
					traffic: Some(traffic.clone()),
					blocked_uni: Some(opened.clone()),
					stream_reply_dropped: Some(probe.reply_dropped.clone()),
					..DummyConn::with_datagrams(datagrams)
				},
				"127.0.0.1:12345".parse().unwrap(),
				Arc::new(crate::StaticTuicAuth::new([(traffic.user, Arc::from([]))].into())),
				Duration::from_secs(5),
				callback(Echo(probe.handler_dropped.clone())),
				cancel.clone(),
				None,
				InboundHooks {
					connection: Some(probe.clone()),
					..Default::default()
				},
				None,
				Arc::from("test"),
			));
			let limit = Duration::from_secs(1);
			input.send(udp_frame(0)).unwrap();
			tokio::time::timeout(limit, opened.cancelled()).await.unwrap();
			assert!(!probe.reply_dropped.is_cancelled());
			if peer_close {
				traffic.closed.cancel();
			} else {
				cancel.cancel();
			}
			tokio::time::timeout(limit, task).await.unwrap().unwrap();
			assert_eq!(*probe.releases.lock().unwrap(), [true, true]);
		}
	}

	#[tokio::test(start_paused = true)]
	async fn udp_dispatch_queue_times_out_only_the_excess_packet() {
		let ctx = unauthenticated_test_ctx(DummyConn::default(), Arc::new(crate::StaticTuicAuth::default()));
		ctx.auth.send_replace(AuthState::Authenticated(UserId::from("test-user")));
		let (tx, mut output) = mpsc::channel(1);
		let stalled = tx.clone().reserve_owned().await.unwrap();
		let cb = callback(RecordingUdp { tx });
		let send = |frag_total, frag_id, value| {
			handle_udp_packet(
				&ctx,
				&cb,
				wire::Packet {
					assoc_id: 1,
					pkt_id: 1,
					frag_total,
					frag_id,
					size: 1,
				},
				(frag_id == 0).then_some(wind_core::types::TargetAddr::IPv4(Ipv4Addr::LOCALHOST, 8080)),
				Bytes::copy_from_slice(&[value]),
			)
		};

		// RecordingUdp holds the first packet. The rest fill the dispatch
		// queue.
		let limit = Duration::from_secs(1);
		tokio::time::timeout(limit, async {
			for _ in 0..=UDP_DISPATCH_CAPACITY {
				send(1, 0, 1).await.unwrap();
			}
			send(2, 0, 2).await.unwrap();
		})
		.await
		.unwrap();
		let start = tokio::time::Instant::now();
		tokio::time::timeout(Duration::from_secs(6), send(2, 1, 3))
			.await
			.unwrap()
			.unwrap();
		assert_eq!(start.elapsed(), Duration::from_secs(5));

		drop(stalled);
		tokio::time::timeout(limit, async {
			send(1, 0, 4).await.unwrap();
			for _ in 0..=UDP_DISPATCH_CAPACITY {
				assert_eq!(output.recv().await.unwrap().payload.as_ref(), &[1]);
			}
			assert_eq!(output.recv().await.unwrap().payload.as_ref(), &[4]);
		})
		.await
		.unwrap();
		ctx.udp_root_cancel.cancel();
	}

	#[tokio::test(start_paused = true)]
	async fn stalled_udp_outbound_bounds_authenticated_datagram_tasks() {
		let traffic = Arc::new(TestTraffic::default());
		let (input, datagrams) = mpsc::unbounded_channel();
		let (tx, mut output) = mpsc::channel(1);
		let cancel = CancellationToken::new();
		let task = tokio::spawn(serve_connection(
			DummyConn {
				traffic: Some(traffic.clone()),
				..DummyConn::with_datagrams(datagrams)
			},
			"127.0.0.1:12345".parse().unwrap(),
			Arc::new(crate::StaticTuicAuth::new([(traffic.user, Arc::from([]))].into())),
			Duration::from_secs(5),
			callback(RecordingUdp { tx }),
			cancel.clone(),
			None,
			InboundHooks::default(),
			None,
			Arc::from("test"),
		));
		let limit = Duration::from_secs(1);
		input.send(udp_frame(0)).unwrap();
		tokio::time::timeout(limit, output.recv()).await.unwrap().unwrap();

		// The connection is authenticated and its session is live. With time
		// paused, sleep advances only after all runnable work has stalled.
		let idle = Duration::from_millis(1);
		tokio::time::sleep(idle).await;
		let metrics = tokio::runtime::Handle::current().metrics();
		let baseline = metrics.num_alive_tasks();
		let packet = udp_frame(1);
		let saturate = async || {
			// Let the first burst fill the queues and release its permits.
			// The second burst fills any remaining task slots.
			for _ in 0..2 {
				for _ in 0..2 * MAX_DATAGRAM_TASKS_PER_CONN {
					input.send(packet.clone()).unwrap();
				}
				tokio::time::sleep(idle).await;
			}
			assert_eq!(metrics.num_alive_tasks() - baseline, MAX_DATAGRAM_TASKS_PER_CONN);
		};
		saturate().await;

		// A saturated acceptor must still read and discard the new packet.
		let excess = udp_frame(2);
		input.send(excess.clone()).unwrap();
		tokio::time::sleep(idle).await;
		assert!(excess.is_unique());
		while let Ok(Some(packet)) = tokio::time::timeout(idle, output.recv()).await {
			assert_eq!(packet.payload.as_ref(), &[1]);
		}
		assert_eq!(metrics.num_alive_tasks(), baseline);
		input.send(udp_frame(3)).unwrap();
		let resumed = tokio::time::timeout(limit, output.recv()).await.unwrap().unwrap();
		assert_eq!(resumed.payload.as_ref(), &[3]);

		saturate().await;
		cancel.cancel();
		tokio::time::timeout(limit, task).await.unwrap().unwrap();
	}

	/// Drive the uni-stream reader with the bytes an independent TUIC client
	/// sends.
	#[tokio::test]
	async fn uni_stream_packet_command_forwards_the_datagram_instead_of_panicking() {
		let (tx, mut rx) = mpsc::channel(1);
		let cb = callback(RecordingUdp { tx });

		// Pre-authenticated context: the packet path requires it, and the fix
		// must not disturb the forwarding itself.
		let ctx = unauthenticated_test_ctx(
			DummyConn::default(),
			Arc::new(CountingAuth {
				known: None,
				password: Arc::from(&b"pw"[..]),
				lookups: AtomicUsize::new(0),
			}),
		);
		ctx.auth.send_replace(AuthState::Authenticated(UserId::from("test-user")));
		let request = Arc::new(RequestContext {
			connection: ctx,
			dispatcher: cb,
		});
		let ctx = &request.connection;

		let payload = b"uni-stream-datagram";
		let mut bytes = vec![crate::proto::VER, CommandTag::Packet as u8];
		bytes.extend_from_slice(&7u16.to_be_bytes()); // assoc_id
		bytes.extend_from_slice(&1u16.to_be_bytes()); // pkt_id
		bytes.push(1); // frag_total == 1: a complete datagram
		bytes.push(0); // frag_id
		bytes.extend_from_slice(&(payload.len() as u16).to_be_bytes());
		bytes.push(0x01); // AddressTag::Ipv4
		bytes.extend_from_slice(&[127, 0, 0, 1]);
		bytes.extend_from_slice(&8080u16.to_be_bytes());
		bytes.extend_from_slice(payload);

		let (mut writer, recv) = tokio::io::duplex(4096);
		tokio::io::AsyncWriteExt::write_all(&mut writer, &bytes)
			.await
			.expect("the duplex fixture must accept the frame");
		drop(writer);

		handle_uni_stream(request.clone(), recv)
			.await
			.expect("a well-formed Packet command must be forwarded, not panic");

		let forwarded = tokio::time::timeout(Duration::from_secs(1), rx.recv())
			.await
			.expect("the datagram must reach the callback's outbound stream")
			.expect("the recording callback must stay alive");
		assert_eq!(forwarded.payload.as_ref(), payload.as_slice());
		assert_eq!(
			forwarded.target,
			wind_core::types::TargetAddr::IPv4(Ipv4Addr::new(127, 0, 0, 1), 8080)
		);

		ctx.udp_root_cancel.cancel();
		ctx.udp_sessions.invalidate_all();
		ctx.udp_sessions.run_pending_tasks().await;
	}

	/// Counting [`TuicAuthenticator`] that records the credential lookups the
	/// server performs and whether the UUID was known.
	struct CountingAuth {
		known: Option<Uuid>,
		password: Arc<[u8]>,
		lookups: AtomicUsize,
	}

	#[async_trait::async_trait]
	impl TuicAuthenticator for CountingAuth {
		async fn lookup(&self, uuid: &Uuid) -> Option<(UserId, Arc<[u8]>)> {
			self.lookups.fetch_add(1, Ordering::SeqCst);
			self.known
				.filter(|known| known == uuid)
				.map(|_| (UserId::new(uuid.into_bytes()), self.password.clone()))
		}
	}

	/// An unauthenticated connection context over `conn`, wired to `auth`, with
	/// a pristine auth state and attempt budget.
	fn auth_test_ctx(conn: DummyConn, auth: Arc<dyn TuicAuthenticator>) -> Arc<InboundCtx<DummyConn>> {
		Arc::new(unauthenticated_test_ctx(conn, auth))
	}

	/// The same context as [`auth_test_ctx`], additionally wired to the
	/// connection-management `connection` hooks.
	fn auth_test_ctx_with_hooks(
		conn: DummyConn,
		auth: Arc<dyn TuicAuthenticator>,
		connection: Arc<dyn ConnectionHooks>,
	) -> InboundCtx<DummyConn> {
		let mut ctx = unauthenticated_test_ctx(conn, auth);
		ctx.hooks.connection = Some(connection);
		ctx
	}

	/// The same context as [`auth_test_ctx`], but unwrapped so a test can seed
	/// the auth state before sharing it.
	fn unauthenticated_test_ctx(conn: DummyConn, auth: Arc<dyn TuicAuthenticator>) -> InboundCtx<DummyConn> {
		InboundCtx {
			tasks: TaskTracker::new(),
			fragment_budget: crate::udp::connection_budget(),
			fragment_gc: FragmentGc::default(),
			conn,
			conn_span: tracing::Span::none(),
			traffic_baseline: OnceLock::new(),
			auth: watch::Sender::new(AuthState::initial()),
			auth_permit: Mutex::default(),
			authenticator: auth,
			auth_timeout: Duration::from_secs(1),
			udp_sessions: Cache::builder().max_capacity(MAX_UDP_SESSIONS_PER_CONN).build(),
			udp_root_cancel: CancellationToken::new(),
			hooks: InboundHooks::default(),
			conn_info: ConnInfo {
				remote_addr: "127.0.0.1:12345".parse().unwrap(),
				protocol: Protocol::Tuic,
				conn_id: 1,
			},
			inbound_tag: Arc::from("test-tuic"),
			active: None,
			conn_cancel: CancellationToken::new(),
		}
	}

	#[tokio::test]
	async fn disconnect_serializes_with_identity_publication() {
		let auth = Arc::new(CountingAuth {
			known: None,
			password: Arc::from([]),
			lookups: AtomicUsize::new(0),
		});
		let user = UserId::from("test-user");
		for publish_first in [false, true] {
			let active = ActiveConnections::new();
			let mut ctx = unauthenticated_test_ctx(DummyConn::default(), auth.clone());
			ctx.active = Some(active.clone());
			let attempt = ctx.claim_authentication().await.unwrap();
			if publish_first {
				assert!(attempt.publish_identity(user.clone(), ConnectionPermit::default()));
				assert_eq!(active.count_for(&user), 1);
			}
			ctx.finish_authentication();
			assert!(!attempt.publish_identity(user.clone(), ConnectionPermit::default()));
			assert_eq!(active.count_for(&user), 0);
			assert_eq!(ctx.user(), publish_first.then(|| user.clone()));
			assert!(!ensure_authed(&ctx).await);
		}
	}

	#[tokio::test]
	async fn auth_attempt_budget_bounds_lookups_per_connection() {
		let (conn, obs) = DummyConn::observed();
		let uuid = Uuid::new_v4();
		let auth = Arc::new(CountingAuth {
			known: Some(uuid),
			password: Arc::from(&b"pw"[..]),
			lookups: AtomicUsize::new(0),
		});
		let ctx = auth_test_ctx(conn, auth.clone());

		// Unknown users and bad tokens consume the same budget, even when
		// the unknown user happens to supply the dummy exporter's token.
		for (index, (id, token)) in [(Uuid::new_v4(), [0xAB; 32]), (uuid, [0xFF; 32]), (Uuid::new_v4(), [0xFF; 32])]
			.into_iter()
			.enumerate()
		{
			let err = handle_auth(&ctx, id, token).await.unwrap_err();
			assert_eq!(err.to_string(), "Invalid authentication");
			assert_eq!(auth.lookups.load(Ordering::SeqCst), index + 1);
			assert_eq!(obs.exports.load(Ordering::SeqCst), index + 1);
			assert!(ctx.user().is_none());
			assert_eq!(obs.closes.lock().unwrap().len(), usize::from(index == 2));
		}

		assert!(!ensure_authed(&ctx).await);
		assert!(handle_auth(&ctx, uuid, [0xAB; 32]).await.is_err());
		assert_eq!(auth.lookups.load(Ordering::SeqCst), 3);
		assert_eq!(obs.exports.load(Ordering::SeqCst), 3);
		assert_eq!(*obs.closes.lock().unwrap(), [(0, b"auth failed".to_vec())]);
	}

	#[tokio::test]
	async fn auth_retries_can_succeed_on_the_second_or_third_attempt() {
		let uuid = Uuid::new_v4();
		let auth = Arc::new(CountingAuth {
			known: Some(uuid),
			password: Arc::from(&b"pw"[..]),
			lookups: AtomicUsize::new(0),
		});
		for failures in [1, 2] {
			let (conn, obs) = DummyConn::observed();
			let ctx = auth_test_ctx(conn, auth.clone());
			let (released, result) = tokio::join!(
				biased;
				ensure_authed(&ctx),
				async {
					for _ in 0..failures {
						assert!(handle_auth(&ctx, uuid, [0xFF; 32]).await.is_err());
						assert!(!ctx.is_authenticated());
					}
					handle_auth(&ctx, uuid, [0xAB; 32]).await
				}
			);
			result.unwrap();
			assert!(released);
			assert_eq!(ctx.user(), Some(UserId::new(uuid.into_bytes())));
			assert!(obs.closes.lock().unwrap().is_empty());
			assert_eq!(obs.exports.load(Ordering::SeqCst), failures + 1);
		}
	}

	#[tokio::test]
	async fn pipelined_auth_commands_preserve_the_last_admitted_attempt() {
		let (conn, obs) = DummyConn::observed();
		let uuid = Uuid::new_v4();
		let auth = Arc::new(CountingAuth {
			known: Some(uuid),
			password: Arc::from(&b"pw"[..]),
			lookups: AtomicUsize::new(0),
		});
		let ctx = auth_test_ctx(conn, auth.clone());
		// Hold the first turn as if its lookup were still running.
		let attempt = ctx.claim_authentication().await.unwrap();
		let mut second = std::pin::pin!(handle_auth(&ctx, uuid, [0xFF; 32]));
		let mut third = std::pin::pin!(handle_auth(&ctx, uuid, [0xAB; 32]));
		assert!(futures_util::poll!(&mut second).is_pending());
		assert!(futures_util::poll!(&mut third).is_pending());
		assert!(handle_auth(&ctx, uuid, [0xAB; 32]).await.is_err());
		assert_eq!(auth.lookups.load(Ordering::SeqCst), 0);
		assert!(obs.closes.lock().unwrap().is_empty());

		attempt.reject_credentials();
		assert!(second.await.is_err());
		third.await.unwrap();
		assert_eq!(ctx.user(), Some(UserId::new(uuid.into_bytes())));
		assert_eq!(auth.lookups.load(Ordering::SeqCst), 2);
		assert_eq!(obs.exports.load(Ordering::SeqCst), 2);
		assert!(obs.closes.lock().unwrap().is_empty());
	}

	/// A failed TLS handshake is terminal even on the first attempt.
	#[tokio::test]
	async fn auth_before_the_handshake_completes_closes_the_connection() {
		let (conn, obs) = DummyConn::observed_with_failed_handshake();
		let uuid = Uuid::new_v4();
		let auth = Arc::new(CountingAuth {
			known: Some(uuid),
			password: Arc::from(&b"pw"[..]),
			lookups: AtomicUsize::new(0),
		});
		let ctx = auth_test_ctx(conn, auth.clone());

		// The lookup still happens (it precedes the handshake wait), and the
		// error stays generic so it does not reveal whether the UUID exists.
		let err = handle_auth(&ctx, uuid, [0xAB; 32])
			.await
			.expect_err("an incomplete handshake must fail auth");
		assert_eq!(err.to_string(), "Invalid authentication");
		assert!(!ctx.is_authenticated(), "a failed handshake must not publish an identity");
		assert_eq!(auth.lookups.load(Ordering::SeqCst), 1);

		let closes = obs.closes.lock().expect("close recorder poisoned");
		assert_eq!(closes.len(), 1, "the connection must be closed exactly once");
		assert_eq!(closes[0], (0, b"auth failed".to_vec()));
	}

	#[tokio::test]
	async fn auth_hook_rejection_ends_retries_and_releases_waiters() {
		struct RejectUser;
		#[async_trait::async_trait]
		impl ConnectionHooks for RejectUser {
			async fn on_authenticated(&self, _info: &ConnInfo, _user: &UserId) -> Result<ConnectionPermit, String> {
				Err("connection limit".into())
			}
		}

		let (conn, obs) = DummyConn::observed();
		let uuid = Uuid::new_v4();
		let auth = Arc::new(CountingAuth {
			known: Some(uuid),
			password: Arc::from(&b"pw"[..]),
			lookups: AtomicUsize::new(0),
		});
		let ctx = auth_test_ctx_with_hooks(conn, auth.clone(), Arc::new(RejectUser));
		assert!(handle_auth(&ctx, uuid, [0xFF; 32]).await.is_err());
		let (allowed, _) = tokio::join!(biased; ensure_authed(&ctx), handle_auth(&ctx, uuid, [0xAB; 32]));
		assert!(!allowed);
		assert!(handle_auth(&ctx, uuid, [0xAB; 32]).await.is_err());
		assert!(ctx.user().is_none());
		assert_eq!(auth.lookups.load(Ordering::SeqCst), 2);
		assert_eq!(*obs.closes.lock().unwrap(), [(0, b"rejected".to_vec())]);
	}

	/// [`ConnectionHooks`] implementation that counts the lifecycle callbacks
	/// the server makes, so a test can pin how often the `on_authenticated`
	/// connection-management veto is asked.
	struct CountingConnectionHooks {
		authenticated: AtomicUsize,
	}

	#[async_trait::async_trait]
	impl ConnectionHooks for CountingConnectionHooks {
		async fn on_authenticated(&self, _info: &ConnInfo, _user: &UserId) -> Result<ConnectionPermit, String> {
			self.authenticated.fetch_add(1, Ordering::SeqCst);
			tokio::task::yield_now().await;
			Ok(ConnectionPermit::default())
		}
	}

	/// W44: a repeated `Authenticate` on an already-authenticated connection
	/// must not re-enter the connection-management hook (`on_authenticated`),
	/// re-run the credential lookup, or republish the identity.
	#[tokio::test]
	async fn auth_on_an_already_authenticated_connection_is_refused() {
		let (conn, obs) = DummyConn::observed();
		let uuid = Uuid::new_v4();
		let auth = Arc::new(CountingAuth {
			known: Some(uuid),
			password: Arc::from(&b"pw"[..]),
			lookups: AtomicUsize::new(0),
		});
		let hooks = Arc::new(CountingConnectionHooks {
			authenticated: AtomicUsize::new(0),
		});
		let ctx = auth_test_ctx_with_hooks(conn, auth.clone(), hooks.clone());

		// First attempt: `DummyConn::observed` exports a fixed `0xAB` token.
		handle_auth(&ctx, uuid, [0xAB; 32])
			.await
			.expect("the token must match the mock exporter");
		assert_eq!(
			hooks.authenticated.load(Ordering::SeqCst),
			1,
			"auth publishes the identity once"
		);
		let published = ctx.user().expect("a successful auth publishes the identity");

		// Same credentials again on the same connection: the identity is
		// already published, so this must not authenticate a second
		// time.
		let err = handle_auth(&ctx, uuid, [0xAB; 32])
			.await
			.expect_err("a repeated Authenticate must be refused");
		assert_eq!(err.to_string(), "already authenticated");
		assert_eq!(
			auth.lookups.load(Ordering::SeqCst),
			1,
			"a repeated Authenticate must not reach the authenticator again"
		);
		assert_eq!(
			obs.exports.load(Ordering::SeqCst),
			1,
			"a repeated Authenticate must not run another keying-material export"
		);
		assert_eq!(
			hooks.authenticated.load(Ordering::SeqCst),
			1,
			"on_authenticated must not fire twice for one connection"
		);
		assert_eq!(ctx.user(), Some(published), "the published identity must not change");

		let closes = obs.closes.lock().expect("close recorder poisoned");
		assert_eq!(closes.len(), 1, "the repeated attempt terminates the connection");
		assert_eq!(closes[0], (0, b"already authenticated".to_vec()));
	}

	/// Concurrent valid commands may publish an identity and run the hook only
	/// once.
	#[tokio::test]
	async fn concurrent_duplicate_auth_commands_authenticate_exactly_once() {
		let (conn, obs) = DummyConn::observed();
		let uuid = Uuid::new_v4();
		let auth = Arc::new(CountingAuth {
			known: Some(uuid),
			password: Arc::from(&b"pw"[..]),
			lookups: AtomicUsize::new(0),
		});
		let hooks = Arc::new(CountingConnectionHooks {
			authenticated: AtomicUsize::new(0),
		});
		let ctx = auth_test_ctx_with_hooks(conn, auth.clone(), hooks.clone());
		let mut first = std::pin::pin!(handle_auth(&ctx, uuid, [0xAB; 32]));
		let mut second = std::pin::pin!(handle_auth(&ctx, uuid, [0xAB; 32]));
		assert!(futures_util::poll!(&mut first).is_pending());
		assert!(futures_util::poll!(&mut second).is_pending());
		first.await.unwrap();
		assert_eq!(second.await.unwrap_err().to_string(), "already authenticated");
		assert_eq!(
			auth.lookups.load(Ordering::SeqCst),
			1,
			"only one attempt may reach the authenticator"
		);
		assert_eq!(
			obs.exports.load(Ordering::SeqCst),
			1,
			"only one attempt may run the keying-material export"
		);
		assert_eq!(
			hooks.authenticated.load(Ordering::SeqCst),
			1,
			"on_authenticated must fire exactly once for one connection"
		);
		assert!(ctx.is_authenticated(), "the winning attempt publishes the identity");

		assert!(
			obs.closes.lock().unwrap().is_empty(),
			"a queued attempt preserves the winning connection"
		);
	}

	/// A correct token must still authenticate on its first attempt and must
	/// not trip the new terminal paths.
	#[tokio::test]
	async fn successful_auth_publishes_identity_and_does_not_close() {
		let (conn, obs) = DummyConn::observed();
		let uuid = Uuid::new_v4();
		let auth = Arc::new(CountingAuth {
			known: Some(uuid),
			password: Arc::from(&b"pw"[..]),
			lookups: AtomicUsize::new(0),
		});
		let ctx = auth_test_ctx(conn, auth.clone());

		// Start both waiters before publishing, then check a late arrival as
		// well.
		let (first, second, result) = tokio::join!(
			biased;
			ensure_authed(&ctx),
			ensure_authed(&ctx),
			handle_auth(&ctx, uuid, [0xAB; 32]),
		);
		result.expect("the token must match the mock exporter");
		assert!(first && second && ensure_authed(&ctx).await);

		assert!(ctx.is_authenticated(), "a successful auth publishes the identity");
		assert_eq!(auth.lookups.load(Ordering::SeqCst), 1);
		assert!(
			obs.closes.lock().expect("close recorder poisoned").is_empty(),
			"a successful auth must not close the connection"
		);
	}
}
