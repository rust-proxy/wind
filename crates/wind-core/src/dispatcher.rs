//! Generic dispatcher: sits between inbound and outbound.
//!
//! The dispatcher receives flows through [`SessionDispatch`], evaluates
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
//! * [`Dispatcher`] – wraps a router and a map of named handlers, and
//!   implements [`SessionDispatch`] for listeners.

use std::{
	borrow::Cow,
	collections::{HashMap, hash_map::Entry},
	sync::Arc,
};

use futures_util::{
	future::Either,
	stream::{self, Stream},
};
use tokio::sync::mpsc;
use tracing::Instrument;

use crate::{
	AppContext, SendFuture,
	flow::{FlowContext, InspectedFlow, RoutedFlow},
	outbound::Outbound,
	sniff::{NoopSniffer, Replay, TcpSniffer},
	tcp::AbstractTcpStream,
	types::TargetAddr,
	udp::{self, UdpChannels, UdpPacket, UdpStream},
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
	fn route(&self, request: RouteRequest<'_>) -> impl SendFuture<eyre::Result<RouteDecision<'_>>>;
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
/// # async fn serve(inbound: &impl AbstractInbound, ctx: Arc<AppContext>,
/// #     router: impl Router, outbound: Arc<impl Outbound>) -> eyre::Result<()> {
/// use wind_core::{Dispatcher, InboundStart};
///
/// let mut dispatcher = Dispatcher::new(router, ctx);
/// dispatcher.add_handler("direct", outbound)?;
/// let start = InboundStart::standalone(dispatcher);
/// inbound.listen(start).await
/// # }
/// ```
pub struct Dispatcher<R, O, Sn = NoopSniffer> {
	router: Arc<R>,
	handlers: Arc<OutboundRegistry<O>>,
	fixed_outbound: Option<Arc<str>>,
	sniffer: Option<Arc<Sn>>,
	context: Arc<AppContext>,
}

impl<R: Router, O: Outbound> Dispatcher<R, O, NoopSniffer> {
	/// Use the listener's task tracker and cancellation token for all flows.
	/// An independent host supplies [`crate::AppHandle::context`].
	pub fn new(router: R, context: Arc<AppContext>) -> Self {
		Self::from_registry(Arc::new(router), Arc::default(), None, context)
	}
}

impl<R: Router, O: Outbound, Sn: TcpSniffer> Dispatcher<R, O, Sn> {
	pub(crate) fn from_registry(
		router: Arc<R>,
		handlers: Arc<OutboundRegistry<O>>,
		sniffer: Option<Arc<Sn>>,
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

	pub fn with_sniffer<S2: TcpSniffer>(self, sniffer: Option<Arc<S2>>) -> Dispatcher<R, O, S2> {
		Dispatcher {
			router: self.router,
			handlers: self.handlers,
			fixed_outbound: self.fixed_outbound,
			sniffer,
			context: self.context,
		}
	}

	/// Register an outbound before starting a listener. The first handler
	/// serves [`RouteAction::Default`]. Duplicate names leave the original
	/// intact.
	pub fn add_handler(&mut self, name: impl Into<String>, handler: Arc<O>) -> eyre::Result<()> {
		Arc::make_mut(&mut self.handlers).insert(name.into(), handler)
	}

	/// Derive an inbound-specific dispatcher that bypasses the router.
	/// The outbound name must match an existing registration.
	pub fn with_outbound(&self, name: impl Into<String>) -> eyre::Result<Self> {
		let name = name.into();
		if self.handlers.get(&name).is_none() {
			return Err(eyre::eyre!("unknown fixed outbound '{name}'"));
		}
		let mut dispatcher = self.clone();
		dispatcher.fixed_outbound = Some(name.into());
		Ok(dispatcher)
	}

	async fn route(&self, request: InspectedFlow) -> eyre::Result<(Arc<O>, RoutedFlow)> {
		let ctx = &request.context;
		let RouteDecision { action, checked_target } = if let Some(name) = &self.fixed_outbound {
			RouteDecision::forward(name.as_ref())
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

impl<R: Router, O: Outbound, Sn: TcpSniffer> Clone for Dispatcher<R, O, Sn> {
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

/// Clone the dispatcher into each connection task. Listeners only need this
/// interface and never name the application's router or outbound types.
pub trait SessionDispatch: Clone + Send + Sync + 'static {
	/// Submit the accepted stream with the destination requested by the client.
	fn handle_tcpstream<S: AbstractTcpStream + 'static>(
		&self,
		ctx: FlowContext,
		stream: S,
	) -> impl SendFuture<eyre::Result<()>>;

	/// Submit both directions of one association. The first packet provides
	/// the destination for routing, so the initial context may use a
	/// placeholder.
	fn handle_udpstream(&self, ctx: FlowContext, stream: UdpChannels) -> impl SendFuture<eyre::Result<()>>;

	/// Apply the inbound transport's reply budget when dispatching to
	/// an outbound. Legacy custom dispatchers retain their own queue policy.
	fn handle_udpstream_with_budget(
		&self,
		ctx: FlowContext,
		stream: UdpChannels,
		_replies: udp::UdpQueueBudget,
	) -> impl SendFuture<eyre::Result<()>> {
		self.handle_udpstream(ctx, stream)
	}
}

impl<R: Router, O: Outbound, Sn: TcpSniffer> SessionDispatch for Dispatcher<R, O, Sn> {
	fn handle_tcpstream<S: AbstractTcpStream + 'static>(
		&self,
		ctx: FlowContext,
		stream: S,
	) -> impl SendFuture<eyre::Result<()>> {
		let span = tracing::debug_span!("dispatch_tcp", target = %ctx.target);
		self.dispatch_tcp(ctx, stream).instrument(span)
	}

	fn handle_udpstream(&self, ctx: FlowContext, stream: UdpChannels) -> impl SendFuture<eyre::Result<()>> {
		self.dispatch_udp(ctx, stream, None)
			.instrument(tracing::debug_span!("dispatch_udp"))
	}

	fn handle_udpstream_with_budget(
		&self,
		ctx: FlowContext,
		stream: UdpChannels,
		replies: udp::UdpQueueBudget,
	) -> impl SendFuture<eyre::Result<()>> {
		self.dispatch_udp(ctx, stream, Some(replies))
			.instrument(tracing::debug_span!("dispatch_udp"))
	}
}

impl<R: Router, O: Outbound, Sn: TcpSniffer> Dispatcher<R, O, Sn> {
	async fn dispatch_tcp(&self, ctx: FlowContext, mut stream: impl AbstractTcpStream + 'static) -> eyre::Result<()> {
		let port = match &ctx.target {
			TargetAddr::IPv4(_, port) | TargetAddr::IPv6(_, port) | TargetAddr::Domain(_, port) => *port,
		};
		// Keep a single outbound instantiation per incoming stream type.
		let (request, stream) = if let Some(sniffer) = &self.sniffer
			&& (self.fixed_outbound.is_none() || sniffer.overrides_destination())
			&& sniffer.should_inspect(&ctx)
		{
			let result = tokio::select! {
				biased;
				_ = self.context.cancelled() => return Ok(()),
				result = sniffer.inspect(&mut stream) => result,
			};
			(
				InspectedFlow::inspected(ctx, result.outcome, port),
				Replay::from_parts(stream, result.prefix, result.read_error),
			)
		} else {
			(InspectedFlow::new(ctx), Replay::passthrough(stream))
		};
		let (handler, flow) = self.route(request).await?;
		handler.handle_tcp(flow, stream).await
	}

	async fn dispatch_udp(
		&self,
		inbound: FlowContext,
		udp_stream: UdpChannels,
		replies: Option<udp::UdpQueueBudget>,
	) -> eyre::Result<()> {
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

		// Both paths instantiate the outbound with the same receiver type.
		let rest = if self.fixed_outbound.is_some() {
			Either::Left(stream::poll_fn(move |cx| rx.poll_recv(cx)))
		} else {
			Either::Right(authorized_packets(self.router.clone(), inbound, rx))
		};
		let rx = udp::dispatched(self.context.clone(), first, rest);
		let tx = match replies {
			Some(budget) => budget.sender(tx),
			None => tx.into(),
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

	use tokio::{
		sync::{Notify, oneshot},
		task::JoinHandle,
		time::timeout,
	};

	use super::*;
	use crate::{hooks::Protocol, rule::NetworkType, types::TargetAddr, udp::DatagramReceiver};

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

		async fn handle_udp<R: DatagramReceiver>(&self, _ctx: RoutedFlow, _stream: UdpStream<R>) -> eyre::Result<()> {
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
		let fixed = dispatcher.with_outbound("selected")?;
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
		assert!(dispatcher.handle_tcpstream(fc_udp(), stream).await.is_err());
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
		dispatcher.handle_tcpstream(fc(&target, true), client).await?;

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

		dispatcher.handle_udpstream(fc_udp(), stream).await.unwrap();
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

		let result = dispatcher.handle_tcpstream(fc(&target, true), client).await;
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
			dispatcher.handle_tcpstream(fc(&target, true), client).await?;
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
		dispatcher.handle_tcpstream(fc(&target, true), client).await?;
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
				.handle_tcpstream(fc(&TargetAddr::Domain("example.com".into(), 80), true), client)
				.await;
			assert_eq!(result.unwrap_err().to_string(), error);
		}
	}

	/// Keep the outbound channels alive independently of the dispatch future.
	struct Handoff(mpsc::UnboundedSender<(oneshot::Sender<Worker>, JoinHandle<()>)>);

	struct Worker {
		ctx: crate::AppHandle,
		input: mpsc::Sender<UdpPacket>,
		check: Check,
	}

	enum Check {
		Backpressure(End),
		Lookup {
			shutdown: bool,
			lookups: Arc<AtomicUsize>,
			release: Arc<Notify>,
		},
	}

	enum End {
		HandlerClosed,
		CancelIdle,
		CancelFull,
	}

	impl Outbound for Handoff {
		async fn handle_tcp<S: AbstractTcpStream + 'static>(&self, _: RoutedFlow, _: S) -> eyre::Result<()> {
			unreachable!()
		}

		async fn handle_udp<R: DatagramReceiver>(&self, _: RoutedFlow, stream: UdpStream<R>) -> eyre::Result<()> {
			let (start, ready) = oneshot::channel::<Worker>();
			let task = tokio::spawn(async move {
				let Worker { ctx, input, check } = ready.await.unwrap();
				match check {
					Check::Backpressure(end) => check_backpressure(ctx, input, stream.rx, end).await,
					Check::Lookup {
						shutdown,
						lookups,
						release,
					} => check_lookup(ctx, input, stream.rx, shutdown, lookups, release).await,
				}
			});
			self.0.send((start, task)).unwrap();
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

	async fn handoff(router: impl Router, fixed: bool, check: Check) {
		let ctx = crate::AppHandle::new();
		let mut dispatcher = Dispatcher::new(router, ctx.context());
		let (handoff, mut worker) = mpsc::unbounded_channel();
		dispatcher.add_handler("relay", Arc::new(Handoff(handoff))).unwrap();
		if fixed {
			dispatcher = dispatcher.with_outbound("relay").unwrap();
		}
		let (tx, _replies) = mpsc::channel(1);
		let (input, rx) = mpsc::channel(1);
		input.try_send(packet("first")).unwrap();
		dispatcher.handle_udpstream(fc_udp(), UdpChannels { tx, rx }).await.unwrap();
		drop(dispatcher);
		let (start, task) = worker.try_recv().unwrap();
		// Begin reading only once the dispatcher and handler are gone.
		assert!(start.send(Worker { ctx, input, check }).is_ok());
		task.await.unwrap();
	}

	#[tokio::test(start_paused = true)]
	async fn handed_off_udp_preserves_backpressure_and_stops_without_a_worker() {
		for fixed in [false, true] {
			for end in [End::HandlerClosed, End::CancelIdle, End::CancelFull] {
				let router = StubRouter::new(if fixed {
					RouteAction::Reject("must bypass".into())
				} else {
					RouteAction::Default
				});
				handoff(router, fixed, Check::Backpressure(end)).await;
			}
		}
	}

	async fn check_backpressure(
		ctx: crate::AppHandle,
		input: mpsc::Sender<UdpPacket>,
		mut rx: impl DatagramReceiver,
		end: End,
	) {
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
			let callback = Dispatcher::<_, MockHandler>::new(router, ctx.context());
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
			let lookups = Arc::new(AtomicUsize::new(0));
			let release = Arc::new(Notify::new());
			let router = Gate {
				hold_first: false,
				lookups: lookups.clone(),
				release: release.clone(),
			};
			handoff(
				router,
				false,
				Check::Lookup {
					shutdown,
					lookups,
					release,
				},
			)
			.await;
		}
	}

	async fn check_lookup(
		ctx: crate::AppHandle,
		input: mpsc::Sender<UdpPacket>,
		mut rx: impl DatagramReceiver,
		shutdown: bool,
		lookups: Arc<AtomicUsize>,
		release: Arc<Notify>,
	) {
		input.try_send(packet("second")).unwrap();
		assert_eq!(rx.recv().await.unwrap().payload, "first");
		assert_eq!(lookups.load(Ordering::Relaxed), 0);
		// Move the receiver between tasks while the same policy check is
		// pending.
		for _ in 0..2 {
			rx = tokio::spawn(async move {
				tokio::select! {
					biased;
					_ = rx.recv() => panic!("pending packet escaped policy"),
					_ = std::future::ready(()) => {}
				}
				rx
			})
			.await
			.unwrap();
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
