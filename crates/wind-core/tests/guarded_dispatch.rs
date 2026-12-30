use std::{
	net::SocketAddr,
	sync::{Arc, Mutex},
	time::Duration,
};

use bytes::Bytes;
use tokio::{
	io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
	sync::{Notify, mpsc},
};
use wind_core::{
	AppHandle, ConnectRequest, ConnectTarget, Dispatcher, FlowContext, Outbound, RouteAction, RouteDecision, RouteRequest,
	RoutedFlow, Router, SessionDispatch, SniffOutcome, SniffResult, TcpSniffer,
	hooks::{Protocol, UserId},
	rule::{InboundType, NetworkType},
	tcp::AbstractTcpStream,
	types::TargetAddr,
	udp::{DatagramReceiver, UdpChannels, UdpPacket, UdpStream},
};

struct LoggingRouter<R>(R);

impl<R: Router> Router for LoggingRouter<R> {
	async fn route(&self, request: RouteRequest<'_>) -> eyre::Result<RouteDecision<'_>> {
		tracing::debug!(target = %request.context().target, "routing");
		self.0.route(request).await
	}
}

fn flow(target: TargetAddr, network: NetworkType) -> FlowContext {
	FlowContext {
		target,
		network,
		source: Some("198.51.100.2:12345".parse().unwrap()),
		inbound_tag: Arc::from("guard-test"),
		protocol: Protocol::Socks5,
		user: Some(UserId::from("guard-user")),
		inbound_port: Some(1080),
		inbound_type: Some(InboundType::Socks),
	}
}

fn target(addr: &str, port: u16) -> TargetAddr {
	SocketAddr::new(addr.parse().unwrap(), port).into()
}

#[derive(Default)]
struct Observations {
	context: Option<RoutedFlow>,
	packets: Vec<(TargetAddr, Bytes)>,
}

struct RecordingOutbound {
	seen: Mutex<Observations>,
}

impl RecordingOutbound {
	fn new() -> Self {
		Self {
			seen: Mutex::new(Observations::default()),
		}
	}

	fn check_metadata(ctx: &FlowContext, network: NetworkType) {
		assert_eq!(ctx.network, network);
		assert_eq!(ctx.source, Some("198.51.100.2:12345".parse().unwrap()));
		assert_eq!(ctx.inbound_tag.as_ref(), "guard-test");
		assert_eq!(ctx.protocol, Protocol::Socks5);
		assert_eq!(ctx.user, Some(UserId::from("guard-user")));
		assert_eq!(ctx.inbound_port, Some(1080));
		assert_eq!(ctx.inbound_type, Some(InboundType::Socks));
	}
}

impl Outbound for RecordingOutbound {
	async fn handle_tcp<S: AbstractTcpStream + 'static>(&self, ctx: RoutedFlow, mut stream: S) -> eyre::Result<()> {
		Self::check_metadata(ctx.routing_context(), NetworkType::Tcp);
		let mut payload = Vec::new();
		stream.read_to_end(&mut payload).await?;
		let mut seen = self.seen.lock().unwrap();
		seen.packets.push((ctx.forward_target().clone(), payload.into()));
		seen.context = Some(ctx);
		Ok(())
	}

	async fn handle_udp<R: DatagramReceiver>(&self, ctx: RoutedFlow, mut stream: UdpStream<R>) -> eyre::Result<()> {
		Self::check_metadata(ctx.routing_context(), NetworkType::Udp);
		self.seen.lock().unwrap().context = Some(ctx);
		while let Some(packet) = stream.rx.recv().await {
			self.seen.lock().unwrap().packets.push((packet.target, packet.payload));
		}
		Ok(())
	}
}

async fn dispatch_packets<const N: usize>(dispatcher: impl SessionDispatch, targets: [TargetAddr; N]) -> eyre::Result<()> {
	let (tx, _rx) = mpsc::channel(1);
	let (input, rx) = mpsc::channel(N);
	for (index, target) in targets.into_iter().enumerate() {
		input.try_send(UdpPacket {
			source: None,
			target,
			payload: Bytes::from(vec![index as u8]),
		})?;
	}
	drop(input);
	let ctx = flow(target("0.0.0.0", 0), NetworkType::Udp);
	tokio::time::timeout(
		Duration::from_secs(5),
		dispatcher.handle_udpstream(ctx, UdpChannels { tx, rx }),
	)
	.await?
}

struct MockSniffer {
	domain: &'static str,
	override_destination: bool,
}

impl TcpSniffer for MockSniffer {
	fn overrides_destination(&self) -> bool {
		self.override_destination
	}

	fn should_inspect(&self, _ctx: &FlowContext) -> bool {
		true
	}

	async fn inspect<R: AsyncRead + Unpin + Send + ?Sized>(&self, reader: &mut R) -> SniffResult {
		let mut prefix = Vec::new();
		let read_error = reader.read_to_end(&mut prefix).await.err();
		let outcome = if self.override_destination {
			SniffOutcome::OverrideDestination(self.domain.into())
		} else {
			SniffOutcome::RouteByDomain(self.domain.into())
		};
		SniffResult {
			outcome,
			prefix: prefix.into(),
			read_error,
		}
	}
}

struct PolicyRouter;

impl Router for PolicyRouter {
	async fn route(&self, request: RouteRequest<'_>) -> eyre::Result<RouteDecision<'_>> {
		let ctx = request.context();
		let match_host = request.match_domain().or(match &ctx.target {
			TargetAddr::Domain(name, _) => Some(name.as_str()),
			_ => None,
		});
		let checked_target = match &ctx.target {
			TargetAddr::Domain(name, port) if name == "rebind.example" => Some(target("203.0.113.1", *port)),
			TargetAddr::Domain(name, port) if name == "other.example" => Some(target("2001:db8::1", *port)),
			_ => None,
		};
		let action = match match_host {
			Some("rebind.example") => RouteAction::Forward("guarded".into()),
			Some("other.example") => RouteAction::Forward("other".into()),
			_ => RouteAction::Reject("blocked".into()),
		};
		Ok(RouteDecision { action, checked_target })
	}
}

#[tokio::test]
async fn sniffed_tcp_preserves_request_replays_prefix_and_pins_checked_target() -> eyre::Result<()> {
	for override_destination in [false, true] {
		let handler = Arc::new(RecordingOutbound::new());
		let sni = "rebind.example";
		let sniffer = Arc::new(MockSniffer {
			domain: sni,
			override_destination,
		});
		let mut dispatcher =
			Dispatcher::new(LoggingRouter(PolicyRouter), AppHandle::new().context()).with_sniffer(Some(sniffer));
		dispatcher.add_handler("guarded", handler.clone())?;

		let original = TargetAddr::Domain("other.example".into(), 443);
		let wire = b"synthetic-client-hello";
		let (mut peer, stream) = tokio::io::duplex(wire.len());
		peer.write_all(wire).await?;
		peer.shutdown().await?;
		dispatcher
			.handle_tcpstream(flow(original.clone(), NetworkType::Tcp), stream)
			.await?;

		let seen = handler.seen.lock().unwrap();
		let routed = seen.context.as_ref().unwrap();
		assert_eq!(routed.original_target(), &original);
		assert_eq!(routed.match_domain(), (!override_destination).then_some(sni));
		let (policy_target, checked) = if override_destination {
			(TargetAddr::Domain(sni.into(), 443), target("203.0.113.1", 443))
		} else {
			(original, target("2001:db8::1", 443))
		};
		assert_eq!(routed.routing_context().target, policy_target);
		assert_eq!(routed.forward_target(), &checked);
		let dial = ConnectRequest {
			destination: ConnectTarget::Routed(routed),
			mode: wind_core::ConnectMode::Established,
			initial_data: &[],
		};
		assert_eq!(dial.target(), &checked);
		assert_eq!(
			ConnectRequest::new(routed.original_target()).target(),
			routed.original_target()
		);
		assert_eq!(seen.packets[0].0, checked);
		assert_eq!(seen.packets[0].1.as_ref(), wire);
	}
	Ok(())
}

#[tokio::test]
async fn unknown_router_outbound_never_uses_the_default_for_tcp_or_udp() -> eyre::Result<()> {
	let handler = Arc::new(RecordingOutbound::new());
	let mut dispatcher = Dispatcher::new(PolicyRouter, AppHandle::new().context());
	dispatcher.add_handler("default", handler.clone())?;
	let domain = TargetAddr::Domain("other.example".into(), 443);
	let (stream, _peer) = tokio::io::duplex(8);
	let tcp = dispatcher
		.handle_tcpstream(flow(domain.clone(), NetworkType::Tcp), stream)
		.await;
	let udp = dispatch_packets(dispatcher, [domain]).await;
	for result in [tcp, udp] {
		assert_eq!(result.unwrap_err().to_string(), "unknown outbound 'other'");
	}
	assert!(handler.seen.lock().unwrap().context.is_none());
	Ok(())
}

struct PacketRouter(Arc<Mutex<Vec<(&'static str, TargetAddr)>>>);

impl Router for PacketRouter {
	async fn route(&self, request: RouteRequest<'_>) -> eyre::Result<RouteDecision<'_>> {
		let ctx = request.context();
		if !matches!(request, RouteRequest::UdpPacket(_)) {
			self.0.lock().unwrap().push(("route", ctx.target.clone()));
			return Ok(RouteDecision::forward_default());
		}
		self.0.lock().unwrap().push(("prepare", ctx.target.clone()));
		if ctx.target == target("192.0.2.2", 53) {
			return Ok(RouteDecision::reject("packet rejected"));
		}
		Ok(RouteDecision {
			action: RouteAction::Forward("fixed".into()),
			checked_target: Some(target("2001:db8::1", 5353)),
		})
	}
}

#[tokio::test]
async fn udp_close_before_first_packet_never_routes_the_placeholder() -> eyre::Result<()> {
	let calls = Arc::new(Mutex::new(Vec::new()));
	let dispatcher =
		Dispatcher::<_, RecordingOutbound>::new(LoggingRouter(PacketRouter(calls.clone())), AppHandle::new().context());
	let (tx, _replies) = mpsc::channel(1);
	let (input, rx) = mpsc::channel(1);
	drop(input);
	dispatcher
		.handle_udpstream(flow(target("0.0.0.0", 0), NetworkType::Udp), UdpChannels { tx, rx })
		.await?;
	assert!(calls.lock().unwrap().is_empty());
	Ok(())
}

#[tokio::test]
async fn explicit_default_udp_keeps_first_handler_and_fixed_binding_skips_checks() -> eyre::Result<()> {
	let calls = Arc::new(Mutex::new(Vec::new()));
	let mut dispatcher = Dispatcher::new(LoggingRouter(PacketRouter(calls.clone())), AppHandle::new().context());
	let primary = Arc::new(RecordingOutbound::new());
	let fixed = Arc::new(RecordingOutbound::new());
	dispatcher.add_handler("primary", primary.clone())?;
	dispatcher.add_handler("fixed", fixed.clone())?;
	let packets = [target("192.0.2.1", 53), target("192.0.2.2", 53), target("192.0.2.3", 53)];

	assert!(dispatcher.with_outbound("missing").is_err());
	dispatch_packets(dispatcher.with_outbound("fixed")?, packets.clone()).await?;
	assert!(calls.lock().unwrap().is_empty());
	assert!(primary.seen.lock().unwrap().context.is_none());
	{
		let seen = fixed.seen.lock().unwrap();
		let session = seen.context.as_ref().unwrap();
		assert_eq!(session.original_target(), &packets[0]);
		assert_eq!(session.forward_target(), &packets[0]);
		assert_eq!(seen.packets.iter().map(|p| &p.0).collect::<Vec<_>>(), packets.each_ref());
	}

	dispatch_packets(dispatcher, packets.clone()).await?;
	assert_eq!(
		*calls.lock().unwrap(),
		[
			("route", packets[0].clone()),
			("prepare", packets[1].clone()),
			("prepare", packets[2].clone()),
		]
	);
	let seen = primary.seen.lock().unwrap();
	assert_eq!(seen.packets.len(), 2);
	assert_eq!(seen.packets[0].0, packets[0]);
	assert_eq!(seen.packets[1].0, target("2001:db8::1", 5353));
	assert_eq!(seen.packets[1].1.as_ref(), &[2]);
	Ok(())
}

struct PendingTargetRouter {
	started: Arc<Notify>,
}

impl Router for PendingTargetRouter {
	async fn route(&self, request: RouteRequest<'_>) -> eyre::Result<RouteDecision<'_>> {
		if matches!(request, RouteRequest::UdpPacket(_)) {
			self.started.notify_one();
			return std::future::pending().await;
		}
		Ok(RouteDecision::forward_default())
	}
}

struct CloseAfterLookupStarted {
	started: Arc<Notify>,
}

impl Outbound for CloseAfterLookupStarted {
	async fn handle_tcp<S: AbstractTcpStream + 'static>(&self, _ctx: RoutedFlow, _stream: S) -> eyre::Result<()> {
		Ok(())
	}

	async fn handle_udp<R: DatagramReceiver>(&self, _ctx: RoutedFlow, mut stream: UdpStream<R>) -> eyre::Result<()> {
		assert!(stream.rx.recv().await.is_some());
		// Pull the second packet far enough to start its lookup, then drop
		// the association while that lookup is still pending.
		tokio::select! {
			_ = self.started.notified() => {}
			_ = stream.rx.recv() => panic!("pending lookup ended before the receiver was dropped"),
		}
		Ok(())
	}
}

#[tokio::test]
async fn udp_target_lookup_is_cancelled_when_outbound_closes() {
	let context = AppHandle::new();
	let started = Arc::new(Notify::new());
	let mut dispatcher = Dispatcher::new(
		PendingTargetRouter {
			started: started.clone(),
		},
		context.context(),
	);
	dispatcher
		.add_handler("default", Arc::new(CloseAfterLookupStarted { started }))
		.unwrap();
	let (tx, _rx) = mpsc::channel(1);
	let (input, rx) = mpsc::channel(2);
	for _ in 0..2 {
		input
			.send(UdpPacket {
				source: None,
				target: target("203.0.113.1", 53),
				payload: Bytes::new(),
			})
			.await
			.unwrap();
	}
	tokio::time::timeout(
		Duration::from_secs(5),
		dispatcher.handle_udpstream(flow(target("0.0.0.0", 0), NetworkType::Udp), UdpChannels { tx, rx }),
	)
	.await
	.unwrap()
	.unwrap();
	tokio::time::timeout(Duration::from_secs(5), context.wait()).await.unwrap();
	assert!(
		context.task_count() == 0,
		"a pending target lookup must not hold up task drain after outbound exit"
	);
	assert!(input.is_closed());
}

#[tokio::test]
async fn udp_target_lookup_is_cancelled_on_application_shutdown() {
	let context = AppHandle::new();
	let started = Arc::new(Notify::new());
	let mut dispatcher = Dispatcher::new(
		PendingTargetRouter {
			started: started.clone(),
		},
		context.context(),
	);
	let handler = Arc::new(RecordingOutbound::new());
	dispatcher.add_handler("default", handler).unwrap();
	let (tx, _rx) = mpsc::channel(1);
	let (input, rx) = mpsc::channel(2);
	for _ in 0..2 {
		input
			.send(UdpPacket {
				source: None,
				target: target("203.0.113.1", 53),
				payload: Bytes::new(),
			})
			.await
			.unwrap();
	}
	let dispatch = tokio::spawn(async move {
		dispatcher
			.handle_udpstream(flow(target("0.0.0.0", 0), NetworkType::Udp), UdpChannels { tx, rx })
			.await
	});
	tokio::time::timeout(Duration::from_secs(5), started.notified())
		.await
		.unwrap();
	context.cancel();
	tokio::time::timeout(Duration::from_secs(5), context.wait()).await.unwrap();
	tokio::time::timeout(Duration::from_secs(5), dispatch)
		.await
		.unwrap()
		.unwrap()
		.unwrap();
	assert!(input.is_closed());
}

struct PendingSniffer {
	started: Arc<Notify>,
}

impl TcpSniffer for PendingSniffer {
	fn overrides_destination(&self) -> bool {
		false
	}

	fn should_inspect(&self, _ctx: &FlowContext) -> bool {
		true
	}

	async fn inspect<R: AsyncRead + Unpin + Send + ?Sized>(&self, _reader: &mut R) -> SniffResult {
		self.started.notify_one();
		std::future::pending().await
	}
}

struct PanickingRouter;

impl Router for PanickingRouter {
	async fn route(&self, _request: RouteRequest<'_>) -> eyre::Result<RouteDecision<'_>> {
		panic!("router must not be called after sniff cancellation")
	}
}

#[tokio::test]
async fn tcp_sniff_is_cancelled_on_application_shutdown() {
	let context = AppHandle::new();
	let started = Arc::new(Notify::new());
	let handler = Arc::new(RecordingOutbound::new());
	let mut dispatcher = Dispatcher::new(PanickingRouter, context.context()).with_sniffer(Some(Arc::new(PendingSniffer {
		started: started.clone(),
	})));
	dispatcher.add_handler("default", handler.clone()).unwrap();

	let (stream, _peer) = tokio::io::duplex(64);
	let dispatch = tokio::spawn(async move {
		dispatcher
			.handle_tcpstream(
				flow(TargetAddr::Domain("other.example".into(), 443), NetworkType::Tcp),
				stream,
			)
			.await
	});
	tokio::time::timeout(Duration::from_secs(5), started.notified())
		.await
		.unwrap();
	context.cancel();
	tokio::time::timeout(Duration::from_secs(5), dispatch)
		.await
		.unwrap()
		.unwrap()
		.unwrap();
	assert!(handler.seen.lock().unwrap().context.is_none());
}

#[tokio::test]
async fn tcp_sniff_prefers_cancellation_when_already_cancelled() {
	let context = AppHandle::new();
	context.cancel();
	let handler = Arc::new(RecordingOutbound::new());
	let sniffer = Arc::new(MockSniffer {
		domain: "rebind.example",
		override_destination: false,
	});
	let mut dispatcher = Dispatcher::new(PanickingRouter, context.context()).with_sniffer(Some(sniffer));
	dispatcher.add_handler("default", handler.clone()).unwrap();

	let (mut peer, stream) = tokio::io::duplex(32);
	peer.write_all(b"hello").await.unwrap();
	peer.shutdown().await.unwrap();

	tokio::time::timeout(
		Duration::from_secs(5),
		dispatcher.handle_tcpstream(
			flow(TargetAddr::Domain("other.example".into(), 443), NetworkType::Tcp),
			stream,
		),
	)
	.await
	.unwrap()
	.unwrap();
	assert!(handler.seen.lock().unwrap().context.is_none());
}
