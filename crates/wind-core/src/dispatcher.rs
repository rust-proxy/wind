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
//! * [`Outbound`] – a statically dispatched handler. A host can use an enum for
//!   a heterogeneous set of named protocols.
//! * [`Dispatcher`] – wraps a router and a map of named handlers, and supplies
//!   a cloneable [`InboundCallback`] to listeners.

use std::{
	borrow::Cow,
	collections::{HashMap, hash_map::Entry},
	future::Future,
	sync::Arc,
};

use async_trait::async_trait;
use futures_util::stream::{self, Stream};
use tokio::sync::mpsc;
use tracing::Instrument;
use wind_sniff::Destination;

use crate::{
	AppContext, BoxTcpStream,
	flow::{FlowContext, InspectedFlow, RoutedFlow},
	outbound::Outbound,
	tcp::AbstractTcpStream,
	types::TargetAddr,
	udp::{DatagramReceiver, UdpChannels, UdpPacket, UdpStream},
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
pub(crate) struct OutboundRegistry<O> {
	first: Option<String>,
	by_name: HashMap<String, Arc<O>>,
}

impl<O> Default for OutboundRegistry<O> {
	fn default() -> Self {
		Self {
			first: None,
			by_name: HashMap::new(),
		}
	}
}

impl<O> Clone for OutboundRegistry<O> {
	fn clone(&self) -> Self {
		Self {
			first: self.first.clone(),
			by_name: self.by_name.clone(),
		}
	}
}

impl<O> OutboundRegistry<O> {
	pub(crate) fn insert(&mut self, name: String, handler: Arc<O>) -> eyre::Result<()> {
		match self.by_name.entry(name) {
			Entry::Occupied(entry) => eyre::bail!("duplicate outbound '{}'", entry.key()),
			Entry::Vacant(entry) => {
				self.first.get_or_insert_with(|| entry.key().clone());
				entry.insert(handler);
				Ok(())
			}
		}
	}

	pub(crate) fn get(&self, name: &str) -> Option<&Arc<O>> {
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
/// #     router: impl Router, outbound: Arc<impl Outbound>) -> eyre::Result<()> {
/// use wind_core::{Dispatcher, InboundStart};
///
/// let mut dispatcher = Dispatcher::new(router, ctx);
/// dispatcher.add_handler("direct", outbound)?;
/// let start = InboundStart::standalone(dispatcher.into_callback());
/// inbound.listen(start).await
/// # }
/// ```
pub struct Dispatcher<R: Router, O: Outbound> {
	router: Arc<R>,
	handlers: Arc<OutboundRegistry<O>>,
	fixed_outbound: Option<String>,
	sniffer: Option<Arc<crate::sniff::TlsSniffer>>,
	context: Arc<AppContext>,
}

impl<R: Router, O: Outbound> Dispatcher<R, O> {
	/// Use the listener's task tracker and cancellation token for all flows.
	/// An independent host supplies [`crate::AppHandle::context`].
	pub fn new(router: R, context: Arc<AppContext>) -> Self {
		Self::from_registry(Arc::new(router), Arc::default(), None, context)
	}

	pub(crate) fn from_registry(
		router: Arc<R>,
		handlers: Arc<OutboundRegistry<O>>,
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
	pub fn add_handler(&mut self, name: impl Into<String>, handler: Arc<O>) -> eyre::Result<()> {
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

	async fn route(&self, request: InspectedFlow) -> eyre::Result<(Arc<O>, RoutedFlow)> {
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

impl<R: Router, O: Outbound> Clone for Dispatcher<R, O> {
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
	async fn dispatch_udp(&self, inbound: FlowContext, udp_stream: UdpChannels) -> eyre::Result<()>;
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
	pub async fn handle_udpstream(&self, ctx: FlowContext, udp_stream: UdpChannels) -> eyre::Result<()> {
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
impl<R: Router, O: Outbound> Dispatch for Dispatcher<R, O> {
	fn inspection(&self) -> Option<(&crate::sniff::TlsSniffer, &AppContext)> {
		let sniffer = self.sniffer.as_deref()?;
		(self.fixed_outbound.is_none() || sniffer.overrides_destination()).then_some((sniffer, &self.context))
	}

	async fn dispatch_tcp(&self, request: InspectedFlow, stream: BoxTcpStream) -> eyre::Result<()> {
		let (handler, flow) = self.route(request).await?;
		handler.handle_tcp(flow, stream).await
	}

	async fn dispatch_udp(&self, inbound: FlowContext, udp_stream: UdpChannels) -> eyre::Result<()> {
		let UdpChannels { tx, mut rx } = udp_stream;
		let first = tokio::select! {
			biased;
			_ = self.context.cancelled() => return Ok(()),
			packet = rx.recv() => match packet {
				Some(packet) => packet,
				None => return Ok(()),
			},
		};

		// The inbound target may be a placeholder. Only the first packet
		// selects the session handler, even when later destinations differ.
		let request = FlowContext {
			target: first.target,
			inbound_tag: inbound.inbound_tag.clone(),
			user: inbound.user.clone(),
			..inbound
		};
		let (handler, session) = tokio::select! {
			biased;
			_ = self.context.cancelled() => return Ok(()),
			result = self.route(InspectedFlow::new(request)) => result?,
		};
		let first = UdpPacket {
			target: session.forward_target().clone(),
			..first
		};

		let rx = if self.fixed_outbound.is_some() {
			DatagramReceiver::dispatched(self.context.clone(), first, stream::poll_fn(move |cx| rx.poll_recv(cx)))
		} else {
			let packets = authorized_packets(self.router.clone(), inbound, rx);
			DatagramReceiver::dispatched(self.context.clone(), first, packets)
		};
		handler.handle_udp(session, UdpStream { tx, rx }).await
	}
}

// The stream holds the in-flight lookup across cancelled recv calls.
// Only the first packet selects a handler. Later lookups can reject a
// single packet or replace its destination with an already checked address.
fn authorized_packets<R: Router>(
	router: Arc<R>,
	inbound: FlowContext,
	rx: mpsc::Receiver<UdpPacket>,
) -> impl Stream<Item = UdpPacket> {
	stream::unfold((router, inbound, rx), |(router, mut ctx, mut rx)| async move {
		while let Some(mut packet) = rx.recv().await {
			// Borrow the packet's destination for policy without cloning
			// domains.
			std::mem::swap(&mut ctx.target, &mut packet.target);
			let result = router.route(RouteRequest::UdpPacket(&ctx)).await;
			std::mem::swap(&mut ctx.target, &mut packet.target);
			match result.and_then(RouteDecision::into_udp_target) {
				Ok(checked) => {
					if let Some(target) = checked {
						packet.target = target;
					}
					return Some((packet, (router, ctx, rx)));
				}
				Err(error) => tracing::debug!(%error, "dropping UDP packet rejected by target policy"),
			}
		}
		None
	})
}

// ---------------------------------------------------------------------------
#[cfg(test)]
mod tests {
	use std::{
		sync::atomic::{AtomicBool, AtomicUsize, Ordering},
		time::Duration,
	};

	use tokio::{sync::Notify, time::timeout};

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

	impl Outbound for MockHandler {
		async fn handle_tcp<S: AbstractTcpStream + 'static>(&self, _ctx: RoutedFlow, _stream: S) -> eyre::Result<()> {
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
		fixed.handle_udpstream(fc_udp(), UdpChannels { tx, rx }).await?;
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
		let stream = UdpChannels { tx, rx: rx2 };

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
			let dispatcher = Dispatcher::<_, MockHandler>::new(StubRouter::new(action), crate::AppHandle::new().context());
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

	impl Outbound for Handoff {
		async fn handle_tcp<S: AbstractTcpStream + 'static>(&self, _: RoutedFlow, _: S) -> eyre::Result<()> {
			unreachable!()
		}

		async fn handle_udp(&self, _: RoutedFlow, stream: UdpStream) -> eyre::Result<()> {
			self.0.send(stream).unwrap();
			Ok(())
		}
	}

	fn packet(payload: &'static str) -> UdpPacket {
		UdpPacket {
			source: Some(TargetAddr::IPv4(std::net::Ipv4Addr::LOCALHOST, 1234)),
			target: TargetAddr::Domain("drain.example".into(), 53),
			payload: payload.into(),
		}
	}

	async fn handoff(ctx: &crate::AppHandle, router: impl Router, fixed: bool) -> (mpsc::Sender<UdpPacket>, DatagramReceiver) {
		let mut dispatcher = Dispatcher::new(router, ctx.context());
		let (handoff, mut worker) = mpsc::unbounded_channel();
		dispatcher.add_handler("relay", Arc::new(Handoff(handoff))).unwrap();
		if fixed {
			dispatcher = dispatcher.with_outbound("relay").unwrap();
		}
		let (tx, _replies) = mpsc::channel(1);
		let (input, rx) = mpsc::channel(1);
		input.try_send(packet("first")).unwrap();
		dispatcher
			.into_callback()
			.handle_udpstream(fc_udp(), UdpChannels { tx, rx })
			.await
			.unwrap();
		(input, worker.try_recv().unwrap().rx)
	}

	#[tokio::test(start_paused = true)]
	async fn handed_off_udp_preserves_backpressure_and_stops_without_a_worker() {
		enum End {
			HandlerClosed,
			CancelIdle,
			CancelFull,
		}
		for fixed in [false, true] {
			for end in [End::HandlerClosed, End::CancelIdle, End::CancelFull] {
				let ctx = crate::AppHandle::new();
				let router = StubRouter::new(RouteAction::Default);
				let (input, mut rx) = handoff(&ctx, router, fixed).await;
				input.try_send(packet("second")).unwrap();
				assert_eq!(ctx.task_count(), 0);
				let first = rx.recv().await.unwrap();
				assert_eq!(first.target, packet("first").target);
				assert_eq!(first.source, packet("first").source);
				assert_eq!(first.payload, "first");
				// The original one-slot channel stays full until the next read.
				assert!(timeout(Duration::from_secs(1), input.reserve()).await.is_err());
				match end {
					End::HandlerClosed => rx.close(),
					End::CancelIdle => {
						assert_eq!(rx.recv().await.unwrap().payload, "second");
						let mut read = std::pin::pin!(rx.recv());
						tokio::select! {
							biased;
							_ = &mut read => panic!("idle stream ended before shutdown"),
							_ = std::future::ready(()) => ctx.cancel(),
						}
						assert!(timeout(Duration::from_secs(1), read).await.unwrap().is_none());
					}
					End::CancelFull => ctx.cancel(),
				}
				timeout(Duration::from_secs(1), ctx.wait()).await.unwrap();
				assert!(rx.is_closed());
				assert!(rx.recv().await.is_none());
				assert!(input.is_closed());
				assert_eq!(ctx.task_count(), 0);
			}
		}
	}

	struct Gate {
		hold_first: bool,
		lookups: Arc<AtomicUsize>,
		release: Arc<Notify>,
	}

	impl Router for Gate {
		async fn route(&self, request: RouteRequest<'_>) -> eyre::Result<RouteDecision<'_>> {
			let mut decision = RouteDecision::forward_default();
			if matches!(request, RouteRequest::Flow(_)) == self.hold_first && self.lookups.fetch_add(1, Ordering::Relaxed) == 0
			{
				self.release.notified().await;
				decision.checked_target = Some(TargetAddr::IPv4(std::net::Ipv4Addr::LOCALHOST, 5353));
			}
			Ok(decision)
		}
	}

	#[tokio::test(start_paused = true)]
	async fn shutdown_interrupts_both_first_packet_and_first_route() {
		for queued in [false, true] {
			let ctx = crate::AppHandle::new();
			let lookups = Arc::new(AtomicUsize::new(0));
			let router = Gate {
				hold_first: true,
				lookups: lookups.clone(),
				release: Arc::new(Notify::new()),
			};
			let callback = Dispatcher::<_, MockHandler>::new(router, ctx.context()).into_callback();
			let (tx, _replies) = mpsc::channel(1);
			let (input, rx) = mpsc::channel(1);
			if queued {
				input.try_send(packet("first")).unwrap();
			}
			let mut dispatch = std::pin::pin!(callback.handle_udpstream(fc_udp(), UdpChannels { tx, rx }));
			tokio::select! {
				biased;
				_ = &mut dispatch => panic!("dispatch ended before shutdown"),
				_ = std::future::ready(()) => ctx.cancel(),
			}
			assert_eq!(lookups.load(Ordering::Relaxed), usize::from(queued));
			timeout(Duration::from_secs(1), dispatch).await.unwrap().unwrap();
			assert!(input.is_closed());
			assert_eq!(ctx.task_count(), 0);
		}
	}

	#[tokio::test(start_paused = true)]
	async fn cancelled_udp_read_retains_the_same_lookup_until_resumed_or_shutdown() {
		for shutdown in [false, true] {
			let ctx = crate::AppHandle::new();
			let lookups = Arc::new(AtomicUsize::new(0));
			let release = Arc::new(Notify::new());
			let router = Gate {
				hold_first: false,
				lookups: lookups.clone(),
				release: release.clone(),
			};
			let (input, mut rx) = handoff(&ctx, router, false).await;
			input.try_send(packet("second")).unwrap();
			assert_eq!(rx.recv().await.unwrap().payload, "first");
			assert_eq!(lookups.load(Ordering::Relaxed), 0);
			for _ in 0..2 {
				// Simulate a reply or timer winning while the upload is
				// checked.
				tokio::select! {
					biased;
					_ = rx.recv() => panic!("pending packet escaped policy"),
					_ = std::future::ready(()) => {}
				}
			}
			input.try_send(packet("third")).unwrap();
			assert_eq!(lookups.load(Ordering::Relaxed), 1);
			if shutdown {
				ctx.cancel();
				assert!(rx.is_closed());
				assert!(rx.recv().await.is_none());
				assert!(input.is_closed());
				assert_eq!(Arc::strong_count(&release), 1, "lookup still owns the router");
			} else {
				release.notify_one();
				let second = timeout(Duration::from_secs(1), rx.recv()).await.unwrap().unwrap();
				assert_eq!(second.payload, "second");
				assert_eq!(second.source, packet("second").source);
				assert_eq!(second.target, TargetAddr::IPv4(std::net::Ipv4Addr::LOCALHOST, 5353));
				assert_eq!(lookups.load(Ordering::Relaxed), 1);
				drop(input);
				let third = rx.recv().await.unwrap();
				assert_eq!(third.payload, "third");
				assert_eq!(third.target, packet("third").target);
				assert_eq!(lookups.load(Ordering::Relaxed), 2);
				assert!(rx.recv().await.is_none());
				assert!(rx.recv().await.is_none());
			}
		}
	}
}
