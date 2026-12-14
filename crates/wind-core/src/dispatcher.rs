//! Generic dispatcher: sits between inbound and outbound.
//!
//! The dispatcher receives every inbound connection from an [`InboundCallback`]
//! implementation, evaluates routing rules via a user-supplied [`Router`], and
//! hands the connection off to the matching [`Outbound`] handler.
//!
//! # Design
//!
//! * [`Router`] – an **async** trait that inspects the destination and returns
//!   a [`RouteDecision`].  Implementations live in the application crate (e.g.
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

/// The policy input for one routing operation. A wrapper can pass this
/// request on unchanged, including the reason for the lookup.
#[derive(Clone, Copy, Debug)]
pub enum RouteRequest<'a> {
	/// Select the handler for TCP or the first packet of a UDP session.
	Flow(&'a FlowContext),
	/// Match domain rules against the inspected name while checking the
	/// actual destination in the context.
	Sniffed { context: &'a FlowContext, domain: &'a str },
	/// Authorize a later packet without changing the session's handler.
	UdpPacket(&'a FlowContext),
}

impl<'a> RouteRequest<'a> {
	pub fn context(self) -> &'a FlowContext {
		match self {
			Self::Flow(ctx) | Self::Sniffed { context: ctx, .. } | Self::UdpPacket(ctx) => ctx,
		}
	}

	pub fn match_domain(self) -> Option<&'a str> {
		match self {
			Self::Sniffed { domain, .. } => Some(domain),
			_ => None,
		}
	}
}

/// The verdict and any address checked by the policy travel together.
/// Forward to the checked address when present to avoid a second lookup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteDecision<'a> {
	pub action: RouteAction<'a>,
	pub checked_target: Option<TargetAddr>,
}

impl<'a> RouteDecision<'a> {
	pub fn forward(outbound: impl Into<Cow<'a, str>>) -> Self {
		Self {
			action: RouteAction::Forward(outbound.into()),
			checked_target: None,
		}
	}

	pub fn reject(reason: impl Into<Cow<'a, str>>) -> Self {
		Self {
			action: RouteAction::Reject(reason.into()),
			checked_target: None,
		}
	}

	/// For later UDP packets only the destination may change. Rejection
	/// drops this packet and leaves the session open.
	pub fn into_udp_target(self) -> eyre::Result<Option<TargetAddr>> {
		match self.action {
			RouteAction::Forward(_) => Ok(self.checked_target),
			RouteAction::Reject(reason) => eyre::bail!("{reason}"),
		}
	}
}

/// Determine the handler and checked destination in one operation.
/// Transparent wrappers should forward the whole request and decision.
///
/// ```
/// use wind_core::{RouteDecision, RouteRequest, Router};
///
/// struct Logged<R>(R);
///
/// impl<R: Router> Router for Logged<R> {
///     async fn route(&self, request: RouteRequest<'_>) -> eyre::Result<RouteDecision<'_>> {
///         tracing::debug!(target = %request.context().target, "routing");
///         self.0.route(request).await
///     }
/// }
/// ```
pub trait Router: Send + Sync + 'static {
	fn route(&self, request: RouteRequest<'_>) -> impl Future<Output = eyre::Result<RouteDecision<'_>>> + Send;
}

/// Routes inbound connections to named [`Outbound`] handlers.
///
/// # Construction
///
/// ```ignore
/// let mut dispatcher = Dispatcher::new(my_router, Default::default());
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
	context: Arc<AppContext>,
}

impl<R: Router> Dispatcher<R> {
	/// Use the listener's task tracker and cancellation token for all flows.
	/// An independent caller can supply a dedicated [`AppContext`].
	pub fn new(router: R, context: Arc<AppContext>) -> Self {
		Self {
			router: Arc::new(router),
			handlers: Arc::new(HashMap::new()),
			fixed_outbound: None,
			sniffer: None,
			context,
		}
	}

	pub fn with_tls_sniffer(mut self, sniffer: Option<Arc<crate::sniff::TlsSniffer>>) -> Self {
		self.sniffer = sniffer;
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

	/// Start a transport dependency before [`App::run`](crate::App::run).
	/// Build this dispatcher with [`AppContext::child`]. Dropping the owner
	/// cancels that scope, including UDP replay tasks.
	pub fn start_inbound(self, inbound: impl crate::AbstractInbound<R>) -> crate::RunningInbound {
		let ctx = self.context.clone();
		crate::RunningInbound::spawn(&ctx, Box::new(inbound), self, Some(ctx.token.clone()))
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
				let input = match domain {
					Some(domain) => RouteRequest::Sniffed { context: ctx, domain },
					None => RouteRequest::Flow(ctx),
				};
				let RouteDecision {
					action: decision,
					checked_target: target,
				} = self.router.route(input).await?;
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
								result = router.route(RouteRequest::UdpPacket(&packet_ctx)) => result,
								_ = proxy_tx.closed() => break,
								_ = token.cancelled() => break,
							};
							std::mem::swap(&mut packet_ctx.target, &mut packet.target);
							match result.and_then(RouteDecision::into_udp_target) {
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
		async fn route(&self, _: RouteRequest<'_>) -> eyre::Result<RouteDecision<'_>> {
			Ok(RouteDecision {
				action: self.action.clone(),
				checked_target: None,
			})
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
		let mut dispatcher = Dispatcher::new(
			StubRouter::new(RouteAction::Reject("router must be bypassed".into())),
			Default::default(),
		);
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

		let mut dispatcher = Dispatcher::new(StubRouter::new(RouteAction::Forward("proxy_out".into())), Default::default());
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

		let mut dispatcher = Dispatcher::new(StubRouter::new(RouteAction::Forward("relay".into())), Default::default());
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
		let mut dispatcher = Dispatcher::new(
			StubRouter::new(RouteAction::Reject("blocked by test".into())),
			Default::default(),
		);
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
		let mut dispatcher = Dispatcher::new(
			StubRouter::new(RouteAction::Forward("special_out".into())),
			Default::default(),
		);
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
		let mut dispatcher = Dispatcher::new(
			StubRouter::new(RouteAction::Forward("nonexistent_handler".into())),
			Default::default(),
		);
		dispatcher.add_handler("default", default_handler.clone());

		let (client, _server) = tokio::io::duplex(1024);
		let target = TargetAddr::Domain("any.com".into(), 80);
		dispatcher.handle_tcpstream(fc(&target, true), client).await.unwrap();

		assert!(default_handler.tcp_called.load(Ordering::Relaxed));
	}

	#[tokio::test]
	async fn dispatcher_no_handler_returns_error() {
		// No handlers registered at all — should error
		let dispatcher = Dispatcher::new(StubRouter::new(RouteAction::Forward("missing".into())), Default::default());

		let (client, _server) = tokio::io::duplex(1024);
		let result = dispatcher
			.handle_tcpstream(fc(&TargetAddr::Domain("a.com".into(), 80), true), client)
			.await;
		assert!(result.is_err());
	}

	/// Keep the outbound channels alive independently of the dispatch future.
	struct Handoff(tokio::sync::mpsc::UnboundedSender<UdpStream>);

	#[async_trait]
	impl Outbound for Handoff {
		async fn handle_tcp(&self, _: FlowContext, _: Box<dyn AbstractTcpStream>) -> eyre::Result<()> {
			unreachable!()
		}

		async fn handle_udp(&self, _: FlowContext, stream: UdpStream) -> eyre::Result<()> {
			self.0.send(stream).unwrap();
			Ok(())
		}
	}

	#[tokio::test(start_paused = true)]
	async fn udp_replay_task_participates_in_the_shutdown_drain() {
		use std::time::Duration;

		use tokio::{sync::mpsc, time::timeout};

		enum End {
			HandlerClosed,
			CancelIdle,
			CancelFull,
		}
		for end in [End::HandlerClosed, End::CancelIdle, End::CancelFull] {
			let ctx = Arc::new(crate::AppContext::default());
			let router = StubRouter::new(RouteAction::Forward("relay".into()));
			let mut dispatcher = Dispatcher::new(router, ctx.clone());
			let (handoff, mut worker) = mpsc::unbounded_channel();
			dispatcher.add_handler("relay", Arc::new(Handoff(handoff)));
			if matches!(end, End::CancelFull) {
				dispatcher = dispatcher.with_outbound("relay").unwrap();
			}

			let (tx, _replies) = mpsc::channel(1);
			let (input, rx) = mpsc::channel(1);
			let packet = crate::udp::UdpPacket {
				source: None,
				target: TargetAddr::Domain("drain.example".into(), 53),
				payload: "first".into(),
			};
			input.send(packet.clone()).await.unwrap();
			dispatcher.handle_udpstream(fc_udp(), UdpStream { tx, rx }).await.unwrap();
			let mut stream = worker.try_recv().unwrap();
			let first = timeout(Duration::from_secs(1), stream.rx.recv()).await.unwrap().unwrap();
			assert_eq!(first.target, packet.target);
			assert_eq!(first.payload, packet.payload);
			if matches!(end, End::CancelFull) {
				// The last send into a one-slot input proves the replayer
				// already took a packet it cannot forward to the full output.
				timeout(Duration::from_secs(1), async {
					for _ in 0..stream.rx.max_capacity() + 2 {
						input.send(packet.clone()).await.unwrap();
					}
				})
				.await
				.unwrap();
				assert_eq!(stream.rx.capacity(), 0);
			}

			ctx.tasks.close();
			assert_eq!(ctx.tasks.len(), 1);
			assert!(timeout(Duration::from_secs(1), ctx.tasks.wait()).await.is_err());
			assert!(!input.is_closed());
			match end {
				End::HandlerClosed => stream.rx.close(),
				End::CancelIdle | End::CancelFull => ctx.token.cancel(),
			}
			timeout(Duration::from_secs(1), ctx.tasks.wait()).await.unwrap();
			assert!(ctx.tasks.is_empty());
			assert!(input.is_closed());
			assert!(stream.rx.is_closed());
		}
	}
}
