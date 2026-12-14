//! Generic dispatcher: sits between inbound and outbound.
//!
//! The dispatcher receives flows through an [`InboundCallback`], evaluates
//! routing rules via a user-supplied [`Router`], and hands the connection off
//! to the matching [`Outbound`] handler.
//!
//! # Design
//!
//! * [`Router`] – an **async** trait that inspects the destination and returns
//!   a [`RouteDecision`].  Implementations live in the application crate (e.g.
//!   `tuic-server`) where ACL rules and outbound configs are known.
//! * [`Outbound`] – an **object-safe** trait representing a concrete outbound
//!   handler (direct, socks5, …).  Handlers are keyed by name string.
//! * [`Dispatcher`] – wraps a router and a map of named handlers, and supplies
//!   a cloneable [`InboundCallback`] to listeners.

use std::{
	borrow::Cow,
	collections::{HashMap, hash_map::Entry},
	future::Future,
	sync::Arc,
};

use async_trait::async_trait;
use tracing::Instrument;
use wind_sniff::Destination;

use crate::{
	AppContext, BoxTcpStream,
	flow::{FlowContext, InspectedFlow, RoutedFlow},
	outbound::Outbound,
	tcp::AbstractTcpStream,
	types::TargetAddr,
	udp::{UdpPacket, UdpStream},
};

/// Select an outbound for TCP or the first UDP packet. Later UDP packets
/// use either forwarding verdict as permission to keep the session handler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteAction<'a> {
	/// Reject the connection with a reason.
	Reject(Cow<'a, str>),
	/// Forward to the first registered outbound.
	Default,
	/// Forward to this exact name. An unknown name fails dispatch.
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
	/// Select the first registered outbound, regardless of its name.
	pub fn forward_default() -> Self {
		Self {
			action: RouteAction::Default,
			checked_target: None,
		}
	}

	/// Select a registered outbound by exact name.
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
			RouteAction::Default | RouteAction::Forward(_) => Ok(self.checked_target),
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

/// Keep the first registration and the name table in the same snapshot
/// when an eager listener starts before registration finishes.
#[derive(Clone, Default)]
pub(crate) struct OutboundRegistry {
	first: Option<String>,
	by_name: HashMap<String, Arc<dyn Outbound>>,
}

impl OutboundRegistry {
	pub(crate) fn insert(&mut self, name: String, handler: Arc<dyn Outbound>) -> eyre::Result<()> {
		match self.by_name.entry(name) {
			Entry::Occupied(entry) => eyre::bail!("duplicate outbound '{}'", entry.key()),
			Entry::Vacant(entry) => {
				self.first.get_or_insert_with(|| entry.key().clone());
				entry.insert(handler);
				Ok(())
			}
		}
	}

	pub(crate) fn get(&self, name: &str) -> Option<&Arc<dyn Outbound>> {
		self.by_name.get(name)
	}
}

/// Routes inbound connections to named [`Outbound`] handlers.
///
/// # Construction
///
/// ```
/// # use std::sync::Arc;
/// # use wind_core::{AbstractInbound, AppContext, Outbound, Router};
/// # async fn serve(inbound: &dyn AbstractInbound, ctx: Arc<AppContext>,
/// #     router: impl Router, outbound: Arc<dyn Outbound>) -> eyre::Result<()> {
/// use wind_core::{Dispatcher, InboundStart};
///
/// let mut dispatcher = Dispatcher::new(router, ctx);
/// dispatcher.add_handler("direct", outbound)?;
/// let start = InboundStart::standalone(dispatcher.into_callback());
/// inbound.listen(start).await
/// # }
/// ```
pub struct Dispatcher<R: Router> {
	router: Arc<R>,
	handlers: Arc<OutboundRegistry>,
	fixed_outbound: Option<String>,
	sniffer: Option<Arc<crate::sniff::TlsSniffer>>,
	context: Arc<AppContext>,
}

impl<R: Router> Dispatcher<R> {
	/// Use the listener's task tracker and cancellation token for all flows.
	/// An independent host supplies [`crate::AppHandle::context`].
	pub fn new(router: R, context: Arc<AppContext>) -> Self {
		Self::from_registry(Arc::new(router), Arc::default(), None, context)
	}

	pub(crate) fn from_registry(
		router: Arc<R>,
		handlers: Arc<OutboundRegistry>,
		sniffer: Option<Arc<crate::sniff::TlsSniffer>>,
		context: Arc<AppContext>,
	) -> Self {
		Self {
			router,
			handlers,
			fixed_outbound: None,
			sniffer,
			context,
		}
	}

	pub fn with_tls_sniffer(mut self, sniffer: Option<Arc<crate::sniff::TlsSniffer>>) -> Self {
		self.sniffer = sniffer;
		self
	}

	/// Register an outbound before [`Self::into_callback`]. The first handler
	/// serves [`RouteAction::Default`]. Duplicate names leave the original
	/// intact.
	pub fn add_handler(&mut self, name: impl Into<String>, handler: Arc<dyn Outbound>) -> eyre::Result<()> {
		Arc::make_mut(&mut self.handlers).insert(name.into(), handler)
	}

	/// Finish configuration and share only the flow submission interface.
	pub fn into_callback(self) -> InboundCallback {
		InboundCallback(Arc::new(self))
	}

	/// Derive an inbound-specific dispatcher that bypasses the router.
	/// The outbound name must match an existing registration.
	pub fn with_outbound(&self, name: impl Into<String>) -> eyre::Result<Self> {
		let name = name.into();
		if self.handlers.get(&name).is_none() {
			return Err(eyre::eyre!("unknown fixed outbound '{name}'"));
		}
		let mut dispatcher = self.clone();
		dispatcher.fixed_outbound = Some(name);
		Ok(dispatcher)
	}

	async fn route(&self, request: InspectedFlow) -> eyre::Result<(Arc<dyn Outbound>, RoutedFlow)> {
		let ctx = &request.context;
		let RouteDecision { action, checked_target } = if let Some(name) = &self.fixed_outbound {
			RouteDecision::forward(name.as_str())
		} else {
			let input = match request.match_domain() {
				Some(domain) => RouteRequest::Sniffed { context: ctx, domain },
				None => RouteRequest::Flow(ctx),
			};
			self.router.route(input).await?
		};
		let name = match &action {
			RouteAction::Reject(reason) => {
				tracing::debug!(%reason, "rejected");
				let kind = if ctx.is_tcp() { "connection" } else { "UDP session" };
				eyre::bail!("{kind} rejected: {reason}")
			}
			RouteAction::Default => self
				.handlers
				.first
				.as_deref()
				.ok_or_else(|| eyre::eyre!("no default outbound registered"))?,
			RouteAction::Forward(name) => name.as_ref(),
		};
		let handler = self
			.handlers
			.get(name)
			.ok_or_else(|| eyre::eyre!("unknown outbound '{name}'"))?;
		let flow = request.forward(checked_target);
		tracing::debug!(outbound = %name, target = %flow.forward_target(), "forwarding");
		Ok((handler.clone(), flow))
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

/// Obtain this handle from [`Dispatcher::into_callback`] or the listener
/// entry point and clone it into connection tasks. Each call submits one TCP
/// stream or a whole UDP association, including all its subsequent
/// destinations.
#[derive(Clone)]
pub struct InboundCallback(Arc<dyn Dispatch>);

// Erase the router only at the session boundary. Inspect the concrete TCP
// stream before boxing so even a replay stream has a single I/O trait object.
#[async_trait]
trait Dispatch: Send + Sync {
	fn inspection(&self) -> Option<(&crate::sniff::TlsSniffer, &AppContext)>;
	async fn dispatch_tcp(&self, request: InspectedFlow, stream: BoxTcpStream) -> eyre::Result<()>;
	async fn dispatch_udp(&self, inbound: FlowContext, udp_stream: UdpStream) -> eyre::Result<()>;
}

impl InboundCallback {
	/// Submit the accepted stream with the destination requested by the client.
	pub async fn handle_tcpstream(&self, ctx: FlowContext, stream: impl AbstractTcpStream + 'static) -> eyre::Result<()> {
		let span = tracing::debug_span!("dispatch_tcp", target = %ctx.target);
		self.dispatch_tcp(ctx, stream).instrument(span).await
	}

	/// Submit both directions of one association. The first packet provides
	/// the destination for routing, so the initial context may use a
	/// placeholder.
	pub async fn handle_udpstream(&self, ctx: FlowContext, udp_stream: UdpStream) -> eyre::Result<()> {
		self.0
			.dispatch_udp(ctx, udp_stream)
			.instrument(tracing::debug_span!("dispatch_udp"))
			.await
	}

	async fn dispatch_tcp(&self, ctx: FlowContext, stream: impl AbstractTcpStream + 'static) -> eyre::Result<()> {
		let (destination, port) = match &ctx.target {
			TargetAddr::IPv4(ip, port) => (Destination::Ip((*ip).into()), *port),
			TargetAddr::IPv6(ip, port) => (Destination::Ip((*ip).into()), *port),
			TargetAddr::Domain(name, port) => (Destination::Domain(name), *port),
		};
		let (request, stream): (_, BoxTcpStream) = if let Some((sniffer, context)) = self.0.inspection()
			&& sniffer.should_inspect(&ctx.inbound_tag, ctx.source.map(|s| s.ip()), destination, port)
		{
			let (outcome, stream) = tokio::select! {
				_ = context.cancelled() => return Ok(()),
				result = sniffer.inspect(stream) => result,
			};
			(InspectedFlow::inspected(ctx, outcome, port), Box::new(stream))
		} else {
			(InspectedFlow::new(ctx), Box::new(stream))
		};
		self.0.dispatch_tcp(request, stream).await
	}
}

#[async_trait]
impl<R: Router> Dispatch for Dispatcher<R> {
	fn inspection(&self) -> Option<(&crate::sniff::TlsSniffer, &AppContext)> {
		let sniffer = self.sniffer.as_deref()?;
		(self.fixed_outbound.is_none() || sniffer.overrides_destination()).then_some((sniffer, &self.context))
	}

	async fn dispatch_tcp(&self, request: InspectedFlow, stream: BoxTcpStream) -> eyre::Result<()> {
		let (handler, flow) = self.route(request).await?;
		handler.handle_tcp(flow, stream).await
	}

	async fn dispatch_udp(&self, inbound: FlowContext, udp_stream: UdpStream) -> eyre::Result<()> {
		let UdpStream { tx, mut rx } = udp_stream;
		let Some(first) = rx.recv().await else {
			return Ok(());
		};

		// The inbound target may be a placeholder. Only the first packet
		// selects the session handler, even when later destinations differ.
		let request = FlowContext {
			target: first.target,
			inbound_tag: inbound.inbound_tag.clone(),
			user: inbound.user.clone(),
			..inbound
		};
		let (handler, session) = self.route(InspectedFlow::new(request)).await?;
		let first = UdpPacket {
			target: session.forward_target().clone(),
			..first
		};

		// Track replay through shutdown even if the handler hands off its
		// receiver. Closing that receiver interrupts an idle read or lookup.
		let (proxy_tx, proxy_rx) = tokio::sync::mpsc::channel(32);
		// Only reuse the metadata for later packet checks. The session
		// and its first destination stay with the outbound.
		let mut packet_ctx = inbound;
		let router = self.fixed_outbound.is_none().then(|| self.router.clone());
		let token = self.context.clone();
		self.context.spawn(async move {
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
				let Some(packet) = packet else {
					break;
				};
				let packet = if let Some(router) = &router {
					packet_ctx.target = packet.target;
					let result = tokio::select! {
						result = router.route(RouteRequest::UdpPacket(&packet_ctx)) => result,
						_ = proxy_tx.closed() => break,
						_ = token.cancelled() => break,
					};
					match result.and_then(RouteDecision::into_udp_target) {
						Ok(checked) => UdpPacket {
							target: checked.unwrap_or(packet_ctx.target),
							..packet
						},
						Err(error) => {
							tracing::debug!(%error, "dropping UDP packet rejected by target policy");
							continue;
						}
					}
				} else {
					packet
				};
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
		handler.handle_udp(session, routed_stream).await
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
		async fn handle_tcp(&self, _ctx: RoutedFlow, _stream: Box<dyn AbstractTcpStream + 'static>) -> eyre::Result<()> {
			self.tcp_called.store(true, Ordering::Relaxed);
			Ok(())
		}

		async fn handle_udp(&self, _ctx: RoutedFlow, _stream: UdpStream) -> eyre::Result<()> {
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
			crate::AppHandle::new().context(),
		);
		dispatcher.add_handler("default", fallback.clone())?;
		dispatcher.add_handler("selected", selected.clone())?;
		assert!(dispatcher.with_outbound("missing").is_err());
		let fixed = dispatcher.with_outbound("selected")?.into_callback();
		let target = TargetAddr::Domain("remote.invalid".into(), 443);
		let (stream, _peer) = tokio::io::duplex(8);
		fixed.handle_tcpstream(fc(&target, true), stream).await?;
		let (tx, _rx) = tokio::sync::mpsc::channel(1);
		let (send, rx) = tokio::sync::mpsc::channel(1);
		send.send(UdpPacket {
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
		assert!(dispatcher.into_callback().handle_tcpstream(fc_udp(), stream).await.is_err());
		Ok(())
	}

	#[tokio::test]
	async fn dispatcher_routes_tcp_to_correct_handler() -> eyre::Result<()> {
		let proxy_handler = Arc::new(MockHandler::new());
		let default_handler = Arc::new(MockHandler::new());

		let mut dispatcher = Dispatcher::new(
			StubRouter::new(RouteAction::Forward("proxy_out".into())),
			crate::AppHandle::new().context(),
		);
		dispatcher.add_handler("default", default_handler.clone())?;
		dispatcher.add_handler("proxy_out", proxy_handler.clone())?;

		let (client, _server) = tokio::io::duplex(1024);

		let target = TargetAddr::Domain("app.proxy.me".into(), 443);
		dispatcher.into_callback().handle_tcpstream(fc(&target, true), client).await?;

		assert!(proxy_handler.tcp_called.load(Ordering::Relaxed));
		assert!(!default_handler.tcp_called.load(Ordering::Relaxed));
		Ok(())
	}

	#[tokio::test]
	async fn dispatcher_routes_udp_to_correct_handler() {
		let handler = Arc::new(MockHandler::new());

		let mut dispatcher = Dispatcher::new(
			StubRouter::new(RouteAction::Forward("relay".into())),
			crate::AppHandle::new().context(),
		);
		dispatcher.add_handler("relay", handler.clone()).unwrap();

		let (tx, _rx) = tokio::sync::mpsc::channel(1);
		let (tx2, rx2) = tokio::sync::mpsc::channel(1);
		let stream = UdpStream { tx, rx: rx2 };

		// `dispatch_udp` now awaits the first packet so it can route by the
		// real target rather than a sentinel — push one in so the routing
		// decision happens, then drop the sender to signal end-of-stream.
		tx2.send(UdpPacket {
			source: None,
			target: TargetAddr::Domain("anywhere.example".into(), 80),
			payload: bytes::Bytes::new(),
		})
		.await
		.unwrap();
		drop(tx2);

		dispatcher.into_callback().handle_udpstream(fc_udp(), stream).await.unwrap();
		assert!(handler.udp_called.load(Ordering::Relaxed));
	}

	#[tokio::test]
	async fn dispatcher_rejects_connection() {
		let mut dispatcher = Dispatcher::new(
			StubRouter::new(RouteAction::Reject("blocked by test".into())),
			crate::AppHandle::new().context(),
		);
		dispatcher.add_handler("default", Arc::new(MockHandler::new())).unwrap();

		let (client, _server) = tokio::io::duplex(1024);
		let target = TargetAddr::Domain("blocked.com".into(), 80);

		let result = dispatcher.into_callback().handle_tcpstream(fc(&target, true), client).await;
		assert!(result.is_err());
		assert!(result.unwrap_err().to_string().contains("rejected"));
	}

	#[tokio::test]
	async fn explicit_default_and_a_handler_named_default_are_distinct() -> eyre::Result<()> {
		for (action, use_first) in [(RouteAction::Default, true), (RouteAction::Forward("default".into()), false)] {
			let first = Arc::new(MockHandler::new());
			let named = Arc::new(MockHandler::new());
			let mut dispatcher = Dispatcher::new(StubRouter::new(action), crate::AppHandle::new().context());
			dispatcher.add_handler("primary", first.clone())?;
			dispatcher.add_handler("default", named.clone())?;
			let (client, _server) = tokio::io::duplex(8);
			let target = TargetAddr::Domain("example.com".into(), 80);
			dispatcher.into_callback().handle_tcpstream(fc(&target, true), client).await?;
			assert_eq!(first.tcp_called.load(Ordering::Relaxed), use_first);
			assert_eq!(named.tcp_called.load(Ordering::Relaxed), !use_first);
		}
		Ok(())
	}

	#[tokio::test]
	async fn duplicate_handler_leaves_original_registered() -> eyre::Result<()> {
		let original = Arc::new(MockHandler::new());
		let mut dispatcher = Dispatcher::new(StubRouter::new(RouteAction::Default), crate::AppHandle::new().context());
		dispatcher.add_handler("primary", original.clone())?;
		let error = dispatcher.add_handler("primary", Arc::new(MockHandler::new())).unwrap_err();
		assert_eq!(error.to_string(), "duplicate outbound 'primary'");
		let (client, _server) = tokio::io::duplex(8);
		let target = TargetAddr::Domain("example.com".into(), 80);
		dispatcher.into_callback().handle_tcpstream(fc(&target, true), client).await?;
		assert!(original.tcp_called.load(Ordering::Relaxed));
		Ok(())
	}

	#[tokio::test]
	async fn dispatcher_no_handler_returns_error() {
		for (action, error) in [
			(RouteAction::Default, "no default outbound registered"),
			(RouteAction::Forward("missing".into()), "unknown outbound 'missing'"),
		] {
			let dispatcher = Dispatcher::new(StubRouter::new(action), crate::AppHandle::new().context());
			let (client, _server) = tokio::io::duplex(8);
			let result = dispatcher
				.into_callback()
				.handle_tcpstream(fc(&TargetAddr::Domain("example.com".into(), 80), true), client)
				.await;
			assert_eq!(result.unwrap_err().to_string(), error);
		}
	}

	/// Keep the outbound channels alive independently of the dispatch future.
	struct Handoff(tokio::sync::mpsc::UnboundedSender<UdpStream>);

	#[async_trait]
	impl Outbound for Handoff {
		async fn handle_tcp(&self, _: RoutedFlow, _: Box<dyn AbstractTcpStream>) -> eyre::Result<()> {
			unreachable!()
		}

		async fn handle_udp(&self, _: RoutedFlow, stream: UdpStream) -> eyre::Result<()> {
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
			let ctx = crate::AppHandle::new();
			let router = StubRouter::new(RouteAction::Forward("relay".into()));
			let mut dispatcher = Dispatcher::new(router, ctx.context());
			let (handoff, mut worker) = mpsc::unbounded_channel();
			dispatcher.add_handler("relay", Arc::new(Handoff(handoff))).unwrap();
			if matches!(end, End::CancelFull) {
				dispatcher = dispatcher.with_outbound("relay").unwrap();
			}

			let (tx, _replies) = mpsc::channel(1);
			let (input, rx) = mpsc::channel(1);
			let packet = UdpPacket {
				source: None,
				target: TargetAddr::Domain("drain.example".into(), 53),
				payload: "first".into(),
			};
			input.send(packet.clone()).await.unwrap();
			dispatcher
				.into_callback()
				.handle_udpstream(fc_udp(), UdpStream { tx, rx })
				.await
				.unwrap();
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

			assert_eq!(ctx.task_count(), 1);
			assert!(timeout(Duration::from_secs(1), ctx.wait()).await.is_err());
			assert!(!input.is_closed());
			match end {
				End::HandlerClosed => stream.rx.close(),
				End::CancelIdle | End::CancelFull => ctx.cancel(),
			}
			timeout(Duration::from_secs(1), ctx.wait()).await.unwrap();
			assert!(ctx.task_count() == 0);
			assert!(input.is_closed());
			assert!(stream.rx.is_closed());
		}
	}
}
