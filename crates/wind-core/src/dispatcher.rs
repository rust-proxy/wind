//! Generic dispatcher: sits between inbound and outbound.
//!
//! The dispatcher receives every inbound connection from an [`InboundCallback`]
//! implementation, evaluates routing rules via a user-supplied [`Router`], and
//! hands the connection off to the matching [`Outbound`] handler.
//!
//! # Design
//!
//! * [`Router`] – an **async** trait that inspects the destination and returns
//!   a [`RouteAction`].  Implementations live in the application crate (e.g.
//!   `tuic-server`) where ACL rules and outbound configs are known.
//! * [`Outbound`] – an **object-safe** trait representing a concrete outbound
//!   handler (direct, socks5, …).  Handlers are keyed by name string.
//! * [`Dispatcher`] – wraps a router and a map of named handlers, and
//!   implements [`InboundCallback`] so it can be passed directly to
//!   `inbound.listen()`.

use std::{borrow::Cow, collections::HashMap, future::Future, sync::Arc};

use tracing::Instrument;
use wind_sniff::{Destination, SniffOutcome};

use crate::{
	AppContext, InboundCallback, flow::FlowContext, outbound::Outbound, tcp::AbstractTcpStream, types::TargetAddr,
	udp::UdpStream,
};

/// Verdict borrowing a configured name or carrying a dynamically generated
/// message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteAction<'a> {
	/// Reject the connection with a reason.
	Reject(Cow<'a, str>),
	/// Forward to the named outbound, falling back to the default handler.
	Forward(Cow<'a, str>),
}

/// Determines which outbound handler should serve a connection.
///
/// Implementations are free to perform DNS resolution, consult ACL tables, or
/// apply any other policy.
pub trait Router: Send + Sync + 'static {
	/// Classify a TCP or UDP connection from its full [`FlowContext`].
	/// This returns only a verdict; use [`Self::route_with_target`] or
	/// [`Dispatcher`] when forwarding to preserve resolved-address checks.
	fn route(&self, ctx: &FlowContext) -> impl Future<Output = eyre::Result<RouteAction<'_>>> + Send;

	/// Classify a flow. `None` keeps the original destination. `Some` replaces
	/// it with the exact target that must be handed to the outbound.
	///
	/// Policies that validate resolved addresses must override this method to
	/// pin the checked address, while evaluating rules against the original
	/// context. The default preserves the original target.
	/// Wrappers around another router must delegate this method as well as
	/// [`Self::route`] to preserve that router's address checks.
	fn route_with_target(
		&self,
		ctx: &FlowContext,
	) -> impl Future<Output = eyre::Result<(RouteAction<'_>, Option<TargetAddr>)>> + Send {
		async move { Ok((self.route(ctx).await?, None)) }
	}

	/// Classify TCP using a sniffed domain for domain rules. Guards and IP
	/// rules still receive the actual destination. Routers without domain
	/// rules inherit their normal forwarding and address-pinning behavior.
	fn route_with_sniffed_domain(
		&self,
		ctx: &FlowContext,
		_domain: &str,
	) -> impl Future<Output = eyre::Result<(RouteAction<'_>, Option<TargetAddr>)>> + Send {
		self.route_with_target(ctx)
	}

	/// Validate and prepare a later packet's target in an existing UDP session.
	///
	/// Evaluate the same destination policy as the first packet. Rejection
	/// or lookup failure drops only this packet. A Forward verdict permits
	/// delivery to its checked target through the already selected handler,
	/// even if a new session would select another outbound. Overrides must
	/// preserve both authorization and address pinning. As with
	/// [`Self::route_with_target`], `None` preserves the packet destination.
	fn prepare_udp_target(&self, ctx: &FlowContext) -> impl Future<Output = eyre::Result<Option<TargetAddr>>> + Send {
		async move {
			match self.route_with_target(ctx).await? {
				(RouteAction::Forward(_), target) => Ok(target),
				(RouteAction::Reject(reason), _) => eyre::bail!("{reason}"),
			}
		}
	}
}

/// Routes inbound connections to named [`Outbound`] handlers.
///
/// # Construction
///
/// ```ignore
/// let mut dispatcher = Dispatcher::new(my_router);
/// dispatcher.add_handler("default", Arc::new(DirectOutbound::new(/* ... */)));
/// dispatcher.add_handler("socks5", Arc::new(SocksOutbound::new(/* ... */)));
/// ```
///
/// Then pass `dispatcher` (or `dispatcher.clone()`) to `inbound.listen()`.
pub struct Dispatcher<R: Router> {
	router: Arc<R>,
	handlers: Arc<HashMap<String, Arc<dyn Outbound>>>,
	fixed_outbound: Option<String>,
	sniffer: Option<Arc<crate::sniff::TlsSniffer>>,
	/// Owner of the dispatcher's internal tasks. Without one, dispatcher-local
	/// helper tasks are detached (see [`Dispatcher::context`]).
	context: Arc<AppContext>,
}

impl<R: Router> Dispatcher<R> {
	/// Create a new dispatcher with the given router and no handlers yet.
	pub fn new(router: R) -> Self {
		Self {
			router: Arc::new(router),
			handlers: Arc::new(HashMap::new()),
			fixed_outbound: None,
			sniffer: None,
			context: Arc::new(AppContext::default()),
		}
	}

	pub fn with_tls_sniffer(mut self, sniffer: Option<Arc<crate::sniff::TlsSniffer>>) -> Self {
		self.sniffer = sniffer;
		self
	}

	/// Attach the application context that owns this dispatcher's internal
	/// tasks, so graceful shutdown drains them like any other task.
	///
	/// Pass the same context the inbound driving this dispatcher was built
	/// with. Without this call the dispatcher owns a private context whose
	/// tasks are never drained by `App::run`; they are still all
	/// self-terminating, so this is a shutdown-timing gap rather than a leak.
	pub fn context(mut self, ctx: Arc<AppContext>) -> Self {
		self.context = ctx;
		self
	}

	/// Register a named outbound handler.
	///
	/// Call this before passing the dispatcher to an inbound.  The name
	/// `"default"` is used as the fallback when the router returns a name that
	/// is not otherwise registered.
	pub fn add_handler(&mut self, name: impl Into<String>, handler: Arc<dyn Outbound>) {
		Arc::make_mut(&mut self.handlers).insert(name.into(), handler);
	}

	/// Derive an inbound-specific dispatcher that bypasses the router.
	/// Explicit bindings never use the default-handler fallback.
	pub fn with_outbound(&self, name: impl Into<String>) -> eyre::Result<Self> {
		let name = name.into();
		if !self.handlers.contains_key(&name) {
			return Err(eyre::eyre!("unknown fixed outbound '{name}'"));
		}
		let mut dispatcher = self.clone();
		dispatcher.fixed_outbound = Some(name);
		Ok(dispatcher)
	}

	async fn route<'a>(&'a self, ctx: &mut FlowContext, domain: Option<&str>) -> eyre::Result<RouteAction<'a>> {
		match &self.fixed_outbound {
			Some(name) => Ok(RouteAction::Forward(name.as_str().into())),
			None => {
				let (decision, target) = match domain {
					Some(domain) => self.router.route_with_sniffed_domain(ctx, domain).await?,
					None => self.router.route_with_target(ctx).await?,
				};
				if let Some(target) = target {
					ctx.target = target;
				}
				Ok(decision)
			}
		}
	}

	/// Look up a handler by name, falling back to `"default"` if the exact
	/// name is not registered.
	fn resolve_handler(&self, name: &str) -> Option<Arc<dyn Outbound>> {
		self.handlers
			.get(name)
			.or_else(|| self.fixed_outbound.is_none().then(|| self.handlers.get("default")).flatten())
			.cloned()
	}
}

impl<R: Router> Clone for Dispatcher<R> {
	fn clone(&self) -> Self {
		Self {
			router: self.router.clone(),
			handlers: self.handlers.clone(),
			fixed_outbound: self.fixed_outbound.clone(),
			sniffer: self.sniffer.clone(),
			context: self.context.clone(),
		}
	}
}

impl<R: Router> InboundCallback for Dispatcher<R> {
	fn handle_tcpstream(
		&self,
		ctx: FlowContext,
		stream: impl AbstractTcpStream + 'static,
	) -> impl Future<Output = eyre::Result<()>> + Send {
		let span = tracing::debug_span!("dispatch_tcp", target = %ctx.target);
		async move { self.dispatch_tcp(ctx, stream).instrument(span).await }
	}

	#[allow(clippy::manual_async_fn)]
	fn handle_udpstream(&self, ctx: FlowContext, udp_stream: UdpStream) -> impl Future<Output = eyre::Result<()>> + Send {
		async move {
			self.dispatch_udp(ctx, udp_stream)
				.instrument(tracing::debug_span!("dispatch_udp"))
				.await
		}
	}
}

impl<R: Router> Dispatcher<R> {
	async fn dispatch_tcp(&self, mut ctx: FlowContext, stream: impl AbstractTcpStream + 'static) -> eyre::Result<()> {
		let (destination, port) = match &ctx.target {
			TargetAddr::IPv4(ip, port) => (Destination::Ip((*ip).into()), *port),
			TargetAddr::IPv6(ip, port) => (Destination::Ip((*ip).into()), *port),
			TargetAddr::Domain(name, port) => (Destination::Domain(name), *port),
		};
		let mut sniffed_domain = None;
		let stream: Box<dyn AbstractTcpStream> = if let Some(sniffer) = &self.sniffer
			&& (self.fixed_outbound.is_none() || sniffer.overrides_destination())
			&& sniffer.should_inspect(&ctx.inbound_tag, ctx.source.map(|s| s.ip()), destination, port)
		{
			let (outcome, stream) = tokio::select! {
				_ = self.context.token.cancelled() => return Ok(()),
				result = sniffer.inspect(stream) => result,
			};
			match outcome {
				SniffOutcome::PassThrough => {}
				SniffOutcome::OverrideDestination(domain) => ctx.target = TargetAddr::Domain(domain, port),
				SniffOutcome::RouteByDomain(domain) => sniffed_domain = Some(domain),
			}
			Box::new(stream)
		} else {
			Box::new(stream)
		};
		match self.route(&mut ctx, sniffed_domain.as_deref()).await? {
			RouteAction::Reject(reason) => {
				tracing::debug!(reason = %reason, "rejected");
				Err(eyre::eyre!("connection rejected: {}", reason))
			}
			RouteAction::Forward(name) => {
				tracing::debug!(outbound = %name, "forwarding");

				let handler = self
					.resolve_handler(&name)
					.ok_or_else(|| eyre::eyre!("no outbound handler registered for '{}' (and no 'default')", name))?;

				handler.handle_tcp(ctx, stream).await
			}
		}
	}

	async fn dispatch_udp(&self, mut ctx: FlowContext, udp_stream: UdpStream) -> eyre::Result<()> {
		// Wait for the first packet so the routing decision can be made
		// against the real `packet.target`. The previous implementation
		// routed against a `TargetAddr::IPv4(0.0.0.0, 0)` sentinel, so every
		// UDP session matched the same set of rules regardless of its actual
		// destination — `IP-CIDR`, `DOMAIN-SUFFIX`, `DST-PORT` and friends
		// were effectively no-ops on UDP traffic.
		//
		// Outbound selection is done ONCE on the first packet; subsequent
		// packets follow the same handler. SOCKS5-style sessions that
		// target many remotes in one logical UDP session will all flow
		// through the handler picked for the first packet — this
		// matches Clash behaviour and is a strict improvement over the
		// sentinel.
		let UdpStream { tx, mut rx } = udp_stream;
		let Some(mut first) = rx.recv().await else {
			return Ok(()); // remote closed before sending anything
		};

		// The inbound could not know the destination before the first packet,
		// so the real target is stamped in here.
		std::mem::swap(&mut ctx.target, &mut first.target);
		match self.route(&mut ctx, None).await? {
			RouteAction::Reject(reason) => {
				tracing::debug!(reason = %reason, "rejected");
				Err(eyre::eyre!("UDP session rejected: {}", reason))
			}
			RouteAction::Forward(name) => {
				tracing::debug!(outbound = %name, target = %ctx.target, "forwarding");
				// The outbound and the first packet both own the checked
				// target. Reuse the former placeholder for subsequent packet
				// checks.
				let mut packet_ctx = ctx.clone();
				std::mem::swap(&mut packet_ctx.target, &mut first.target);

				let handler = self
					.resolve_handler(&name)
					.ok_or_else(|| eyre::eyre!("no outbound handler registered for '{}' (and no 'default')", name))?;

				// Rebuild the inbound side of the UdpStream so the handler
				// sees the first packet too. A small proxy channel replays
				// the first packet and then forwards everything else from the
				// original receiver after validating each packet's destination.
				//
				// The replayer is spawned on the dispatcher's [`AppContext`]
				// so graceful shutdown awaits it: a detached task would keep
				// the session's upstream receiver and buffers alive past the
				// drain. It still self-terminates as soon as the handler drops
				// its receiver — either the next `send` fails, or the `closed`
				// arm fires while the upstream is idle — so the drain cannot
				// block on it indefinitely.
				let (proxy_tx, proxy_rx) = tokio::sync::mpsc::channel(32);
				let router = self.router.clone();
				let fixed = self.fixed_outbound.is_some();
				let token = self.context.token.clone();
				self.context.tasks.spawn(async move {
					let first_sent = tokio::select! {
						sent = proxy_tx.send(first) => sent,
						_ = token.cancelled() => return,
					};
					if first_sent.is_err() {
						return;
					}
					loop {
						let packet = tokio::select! {
							packet = rx.recv() => packet,
							_ = proxy_tx.closed() => None,
							_ = token.cancelled() => None,
						};
						let Some(mut packet) = packet else {
							break;
						};
						if !fixed {
							std::mem::swap(&mut packet_ctx.target, &mut packet.target);
							let result = tokio::select! {
								result = router.prepare_udp_target(&packet_ctx) => result,
								_ = proxy_tx.closed() => break,
								_ = token.cancelled() => break,
							};
							std::mem::swap(&mut packet_ctx.target, &mut packet.target);
							match result {
								Ok(Some(target)) => packet.target = target,
								Ok(None) => {}
								Err(error) => {
									tracing::debug!(%error, "dropping UDP packet rejected by target policy");
									continue;
								}
							}
						}
						let sent = tokio::select! {
							sent = proxy_tx.send(packet) => sent,
							_ = token.cancelled() => break,
						};
						if sent.is_err() {
							break;
						}
					}
				});

				let routed_stream = UdpStream { tx, rx: proxy_rx };
				handler.handle_udp(ctx, routed_stream).await
			}
		}
	}
}

// ---------------------------------------------------------------------------
#[cfg(test)]
mod tests {
	use std::sync::atomic::{AtomicBool, Ordering};

	use async_trait::async_trait;
	use tokio::sync::oneshot;

	use super::*;
	use crate::{hooks::Protocol, rule::NetworkType, types::TargetAddr};

	/// A [`Router`] stub that always returns a fixed action.
	struct StubRouter {
		action: RouteAction<'static>,
	}

	impl StubRouter {
		fn new(action: RouteAction<'static>) -> Self {
			Self { action }
		}
	}

	impl Router for StubRouter {
		fn route(&self, _ctx: &FlowContext) -> impl Future<Output = eyre::Result<RouteAction<'_>>> + Send {
			let action = self.action.clone();
			async move { Ok(action) }
		}
	}

	/// Build a minimal [`FlowContext`] for routing tests.
	fn fc(target: &TargetAddr, tcp: bool) -> FlowContext {
		FlowContext {
			target: target.clone(),
			network: if tcp { NetworkType::Tcp } else { NetworkType::Udp },
			source: None,
			inbound_tag: Arc::from("test"),
			protocol: Protocol::Tuic,
			user: None,
			inbound_port: None,
			inbound_type: None,
		}
	}

	/// UDP placeholder context — the dispatcher stamps the real target from
	/// the first packet.
	fn fc_udp() -> FlowContext {
		fc(&TargetAddr::IPv4(std::net::Ipv4Addr::UNSPECIFIED, 0), false)
	}

	/// A trivial `Outbound` that just records whether it was called.
	struct MockHandler {
		tcp_called: AtomicBool,
		udp_called: AtomicBool,
	}

	impl MockHandler {
		fn new() -> Self {
			Self {
				tcp_called: AtomicBool::new(false),
				udp_called: AtomicBool::new(false),
			}
		}
	}

	#[async_trait]
	impl Outbound for MockHandler {
		async fn handle_tcp(&self, _ctx: FlowContext, _stream: Box<dyn AbstractTcpStream + 'static>) -> eyre::Result<()> {
			self.tcp_called.store(true, Ordering::Relaxed);
			Ok(())
		}

		async fn handle_udp(&self, _ctx: FlowContext, _stream: UdpStream) -> eyre::Result<()> {
			self.udp_called.store(true, Ordering::Relaxed);
			Ok(())
		}
	}

	#[tokio::test]
	async fn fixed_outbound_bypasses_router_without_default_fallback() -> eyre::Result<()> {
		let selected = Arc::new(MockHandler::new());
		let fallback = Arc::new(MockHandler::new());
		let mut dispatcher = Dispatcher::new(StubRouter::new(RouteAction::Reject("router must be bypassed".into())));
		dispatcher.add_handler("selected", selected.clone());
		dispatcher.add_handler("default", fallback.clone());
		assert!(dispatcher.with_outbound("missing").is_err());
		let fixed = dispatcher.with_outbound("selected")?;
		let target = TargetAddr::Domain("remote.invalid".into(), 443);
		let (stream, _peer) = tokio::io::duplex(8);
		fixed.handle_tcpstream(fc(&target, true), stream).await?;
		let (tx, _rx) = tokio::sync::mpsc::channel(1);
		let (send, rx) = tokio::sync::mpsc::channel(1);
		send.send(crate::udp::UdpPacket {
			source: None,
			target,
			payload: bytes::Bytes::new(),
		})
		.await?;
		fixed.handle_udpstream(fc_udp(), UdpStream { tx, rx }).await?;
		assert!(selected.tcp_called.load(Ordering::Relaxed));
		assert!(selected.udp_called.load(Ordering::Relaxed));
		assert!(!fallback.tcp_called.load(Ordering::Relaxed));
		assert!(!fallback.udp_called.load(Ordering::Relaxed));
		let (stream, _peer) = tokio::io::duplex(8);
		assert!(dispatcher.handle_tcpstream(fc_udp(), stream).await.is_err());
		Ok(())
	}

	#[tokio::test]
	async fn dispatcher_routes_tcp_to_correct_handler() {
		let proxy_handler = Arc::new(MockHandler::new());
		let default_handler = Arc::new(MockHandler::new());

		let mut dispatcher = Dispatcher::new(StubRouter::new(RouteAction::Forward("proxy_out".into())));
		dispatcher.add_handler("proxy_out", proxy_handler.clone());
		dispatcher.add_handler("default", default_handler.clone());

		let (client, _server) = tokio::io::duplex(1024);

		let target = TargetAddr::Domain("app.proxy.me".into(), 443);
		dispatcher.handle_tcpstream(fc(&target, true), client).await.unwrap();

		assert!(proxy_handler.tcp_called.load(Ordering::Relaxed));
		assert!(!default_handler.tcp_called.load(Ordering::Relaxed));
	}

	#[tokio::test]
	async fn dispatcher_routes_udp_to_correct_handler() {
		let handler = Arc::new(MockHandler::new());

		let mut dispatcher = Dispatcher::new(StubRouter::new(RouteAction::Forward("relay".into())));
		dispatcher.add_handler("relay", handler.clone());

		let (tx, _rx) = tokio::sync::mpsc::channel(1);
		let (tx2, rx2) = tokio::sync::mpsc::channel(1);
		let stream = UdpStream { tx, rx: rx2 };

		// `dispatch_udp` now awaits the first packet so it can route by the
		// real target rather than a sentinel — push one in so the routing
		// decision happens, then drop the sender to signal end-of-stream.
		tx2.send(crate::udp::UdpPacket {
			source: None,
			target: TargetAddr::Domain("anywhere.example".into(), 80),
			payload: bytes::Bytes::new(),
		})
		.await
		.unwrap();
		drop(tx2);

		dispatcher.handle_udpstream(fc_udp(), stream).await.unwrap();
		assert!(handler.udp_called.load(Ordering::Relaxed));
	}

	#[tokio::test]
	async fn dispatcher_rejects_connection() {
		let mut dispatcher = Dispatcher::new(StubRouter::new(RouteAction::Reject("blocked by test".into())));
		dispatcher.add_handler("default", Arc::new(MockHandler::new()));

		let (client, _server) = tokio::io::duplex(1024);
		let target = TargetAddr::Domain("blocked.com".into(), 80);

		let result = dispatcher.handle_tcpstream(fc(&target, true), client).await;
		assert!(result.is_err());
		assert!(result.unwrap_err().to_string().contains("rejected"));
	}

	#[tokio::test]
	async fn dispatcher_fallback_to_default_handler() {
		let default_handler = Arc::new(MockHandler::new());
		let mut dispatcher = Dispatcher::new(StubRouter::new(RouteAction::Forward("special_out".into())));
		dispatcher.add_handler("default", default_handler.clone());

		let (client, _server) = tokio::io::duplex(1024);
		let target = TargetAddr::Domain("other.com".into(), 80);
		dispatcher.handle_tcpstream(fc(&target, true), client).await.unwrap();

		assert!(default_handler.tcp_called.load(Ordering::Relaxed));
	}

	#[tokio::test]
	async fn dispatcher_unknown_handler_falls_back_to_default() {
		// Router returns a name that isn't registered — should fall back to
		// "default"
		let default_handler = Arc::new(MockHandler::new());
		let mut dispatcher = Dispatcher::new(StubRouter::new(RouteAction::Forward("nonexistent_handler".into())));
		dispatcher.add_handler("default", default_handler.clone());

		let (client, _server) = tokio::io::duplex(1024);
		let target = TargetAddr::Domain("any.com".into(), 80);
		dispatcher.handle_tcpstream(fc(&target, true), client).await.unwrap();

		assert!(default_handler.tcp_called.load(Ordering::Relaxed));
	}

	#[tokio::test]
	async fn dispatcher_no_handler_returns_error() {
		// No handlers registered at all — should error
		let dispatcher = Dispatcher::new(StubRouter::new(RouteAction::Forward("missing".into())));

		let (client, _server) = tokio::io::duplex(1024);
		let result = dispatcher
			.handle_tcpstream(fc(&TargetAddr::Domain("a.com".into(), 80), true), client)
			.await;
		assert!(result.is_err());
	}

	/// Signals the test once the replayed first packet arrives, then keeps the
	/// session open until the test flips `open` to `false`. That gives the
	/// replay task a well-defined end: it stops when this handler drops its
	/// receiver.
	struct SignalThenEnd {
		seen: std::sync::Mutex<Option<oneshot::Sender<()>>>,
		open: Arc<AtomicBool>,
	}

	#[async_trait]
	impl Outbound for SignalThenEnd {
		async fn handle_tcp(&self, _ctx: FlowContext, _stream: Box<dyn AbstractTcpStream + 'static>) -> eyre::Result<()> {
			Ok(())
		}

		async fn handle_udp(&self, _ctx: FlowContext, mut stream: UdpStream) -> eyre::Result<()> {
			let packet = stream.rx.recv().await.expect("the replay task must deliver the first packet");
			assert_eq!(
				packet.target,
				TargetAddr::Domain("drain.example".into(), 53),
				"the replayed packet must be the one the session was routed on"
			);
			if let Some(seen) = self.seen.lock().unwrap().take() {
				let _ = seen.send(());
			}
			while self.open.load(Ordering::Relaxed) {
				tokio::time::sleep(std::time::Duration::from_millis(5)).await;
			}
			// Dropping `stream` here closes the relay channel, which is what
			// tells the replay task to finish.
			Ok(())
		}
	}

	/// The UDP first-packet replayer must be registered on the dispatcher's
	/// `AppContext`, so graceful shutdown drains it instead of leaving a
	/// detached task holding the session's upstream receiver and buffers.
	///
	/// A bare `tokio::spawn` leaves the replayer invisible to the tracker, so
	/// the drain would complete while the session is still live.
	#[tokio::test]
	async fn udp_replay_task_participates_in_the_shutdown_drain() {
		let ctx = Arc::new(crate::AppContext::default());
		let open = Arc::new(AtomicBool::new(true));
		let (seen_tx, seen_rx) = oneshot::channel();

		let mut dispatcher = Dispatcher::new(StubRouter::new(RouteAction::Forward("relay".into()))).context(ctx.clone());
		dispatcher.add_handler(
			"relay",
			Arc::new(SignalThenEnd {
				seen: std::sync::Mutex::new(Some(seen_tx)),
				open: open.clone(),
			}),
		);

		let (tx, _rx) = tokio::sync::mpsc::channel(1);
		let (tx2, rx2) = tokio::sync::mpsc::channel(1);
		tx2.send(crate::udp::UdpPacket {
			source: None,
			target: TargetAddr::Domain("drain.example".into(), 53),
			payload: bytes::Bytes::new(),
		})
		.await
		.unwrap();
		let stream = UdpStream { tx, rx: rx2 };

		let dispatch = tokio::spawn({
			let dispatcher = dispatcher.clone();
			async move { dispatcher.handle_udpstream(fc_udp(), stream).await }
		});
		tokio::time::timeout(std::time::Duration::from_secs(5), seen_rx)
			.await
			.expect("the handler never saw the replayed first packet")
			.expect("the handler dropped its signal");

		// The session is live, so a drain must still be waiting on the
		// replayer.
		assert!(
			!ctx.tasks.is_empty(),
			"the UDP replay task must be registered on the app's TaskTracker"
		);
		ctx.tasks.close();
		assert!(
			tokio::time::timeout(std::time::Duration::from_secs(5), ctx.tasks.wait())
				.await
				.is_err(),
			"the drain must await the replay task while the session is still live"
		);

		// End the session; the same drain must now complete and leave nothing
		// behind.
		open.store(false, Ordering::Relaxed);
		assert!(
			tokio::time::timeout(std::time::Duration::from_secs(5), ctx.tasks.wait())
				.await
				.is_ok(),
			"the drain must finish once the session's handler is gone"
		);
		assert!(ctx.tasks.is_empty(), "no replay task may be left behind after the drain");
		assert!(
			tokio::time::timeout(std::time::Duration::from_secs(5), dispatch)
				.await
				.expect("dispatch_udp did not return after the session ended")
				.expect("dispatch task panicked")
				.is_ok(),
			"the UDP session must end without an error"
		);
	}
}
