use std::{
	net::{IpAddr, SocketAddr},
	sync::{
		Arc, Mutex,
		atomic::{AtomicUsize, Ordering},
	},
	time::Duration,
};

use bytes::Bytes;
use support::LoggingRouter;
use tokio::{
	io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
	sync::{Notify, mpsc},
};
use wind_acl::{AclEngine, GuardConfig};
use wind_core::{
	AppHandle, ConnectRequest, ConnectTarget, Dispatcher, FlowContext, Outbound, RouteAction, RouteDecision, RouteRequest,
	RoutedFlow, Router, SessionDispatch, SniffOutcome, SniffResult, TcpSniffer,
	hooks::{Protocol, UserId},
	resolve::{Resolver, resolve_target_with_preference},
	rule::{InboundType, NetworkType},
	tcp::AbstractTcpStream,
	types::TargetAddr,
	udp::{DatagramReceiver, UdpChannels, UdpPacket, UdpStream},
	utils::StackPrefer,
};

mod support;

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

/// A second lookup or an outbound IP-family override selects a local address.
struct ChangingResolver {
	first: IpAddr,
	resolve_calls: AtomicUsize,
	rebind_calls: AtomicUsize,
	all_calls: AtomicUsize,
}

impl ChangingResolver {
	fn new(first: &str) -> Self {
		Self {
			first: first.parse().unwrap(),
			resolve_calls: AtomicUsize::new(0),
			rebind_calls: AtomicUsize::new(0),
			all_calls: AtomicUsize::new(0),
		}
	}
}

impl Resolver for ChangingResolver {
	async fn resolve(&self, host: &str) -> eyre::Result<IpAddr> {
		self.resolve_calls.fetch_add(1, Ordering::SeqCst);
		match host {
			"rebind.example" => Ok(if self.rebind_calls.fetch_add(1, Ordering::SeqCst) == 0 {
				self.first
			} else {
				"127.0.0.1".parse().unwrap()
			}),
			"blocked.example" | "other.example" => Ok("2001:db8::1".parse().unwrap()),
			"private.example" => Ok("::ffff:10.0.0.1".parse().unwrap()),
			_ => eyre::bail!("synthetic DNS failure"),
		}
	}

	async fn resolve_all(&self, _host: &str) -> eyre::Result<Vec<IpAddr>> {
		self.all_calls.fetch_add(1, Ordering::SeqCst);
		Ok(vec!["::1".parse().unwrap(), "10.0.0.1".parse().unwrap()])
	}
}

fn engine(resolver: Arc<ChangingResolver>, enabled: bool) -> AclEngine<ChangingResolver> {
	AclEngine::builder("default")
		.clash_rules(["DOMAIN,rebind.example,guarded", "DOMAIN,other.example,other"])
		.unwrap()
		.guards(GuardConfig {
			drop_loopback: enabled,
			drop_private: enabled,
		})
		.resolver(resolver)
		.build()
		.unwrap()
}

#[tokio::test]
async fn logging_preserves_acl_decisions() -> eyre::Result<()> {
	let resolver = Arc::new(ChangingResolver::new("203.0.113.1"));
	let logged = LoggingRouter(engine(resolver.clone(), true));
	let acl = &logged.0;
	let ctx = flow(TargetAddr::Domain("other.example".into(), 443), NetworkType::Tcp);
	let sni = "rebind.example";
	let plain = RouteRequest::Flow(&ctx);
	let inspected = RouteRequest::Sniffed {
		context: &ctx,
		domain: sni,
	};
	let direct = acl.route(plain).await?;
	let sniffed = acl.route(inspected).await?;
	assert_eq!(direct.action, RouteAction::Forward("other".into()));
	assert_eq!(direct.checked_target, Some(target("2001:db8::1", 443)));
	assert_eq!(sniffed.action, RouteAction::Forward("guarded".into()));
	assert_eq!(sniffed.checked_target, direct.checked_target);
	assert_eq!(logged.route(plain).await?, direct);
	assert_eq!(logged.route(inspected).await?, sniffed);
	assert_eq!(resolver.resolve_calls.load(Ordering::SeqCst), 4, "one lookup per call");
	assert_eq!(resolver.rebind_calls.load(Ordering::SeqCst), 0, "SNI is only a match key");
	Ok(())
}

#[derive(Default)]
struct Observations {
	context: Option<RoutedFlow>,
	packets: Vec<(TargetAddr, SocketAddr, Bytes)>,
}

/// Exercise the same resolver entry point as DirectOutbound, including its
/// per-outbound IP-family override, without contacting public destinations.
struct ResolvingOutbound {
	resolver: Arc<ChangingResolver>,
	seen: Mutex<Observations>,
}

impl ResolvingOutbound {
	fn new(resolver: Arc<ChangingResolver>) -> Self {
		Self {
			resolver,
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

impl Outbound for ResolvingOutbound {
	async fn handle_tcp<S: AbstractTcpStream + 'static>(&self, ctx: RoutedFlow, _stream: S) -> eyre::Result<()> {
		Self::check_metadata(ctx.routing_context(), NetworkType::Tcp);
		let addr =
			resolve_target_with_preference(ctx.forward_target(), self.resolver.as_ref(), Some(StackPrefer::V6first)).await?;
		let mut seen = self.seen.lock().unwrap();
		seen.packets.push((ctx.forward_target().clone(), addr, Bytes::new()));
		seen.context = Some(ctx);
		Ok(())
	}

	async fn handle_udp<R: DatagramReceiver>(&self, ctx: RoutedFlow, mut stream: UdpStream<R>) -> eyre::Result<()> {
		Self::check_metadata(ctx.routing_context(), NetworkType::Udp);
		self.seen.lock().unwrap().context = Some(ctx);
		while let Some(packet) = stream.rx.recv().await {
			let addr =
				resolve_target_with_preference(&packet.target, self.resolver.as_ref(), Some(StackPrefer::V6first)).await?;
			self.seen.lock().unwrap().packets.push((packet.target, addr, packet.payload));
		}
		Ok(())
	}
}

#[tokio::test]
async fn guarded_tcp_pins_checked_ip_and_matches_original_domain() {
	for public in ["203.0.113.1", "2001:db8::1"] {
		let resolver = Arc::new(ChangingResolver::new(public));
		let handler = Arc::new(ResolvingOutbound::new(resolver.clone()));
		let mut dispatcher = Dispatcher::new(
			LoggingRouter(engine(resolver.clone(), true)),
			wind_core::AppHandle::new().context(),
		);
		dispatcher.add_handler("guarded", handler.clone()).unwrap();
		let (stream, _peer) = tokio::io::duplex(64);
		dispatcher
			.handle_tcpstream(
				flow(TargetAddr::Domain("rebind.example".into(), 443), NetworkType::Tcp),
				stream,
			)
			.await
			.unwrap();

		let seen = handler.seen.lock().unwrap();
		let flow = seen.context.as_ref().unwrap();
		assert_eq!(flow.original_target(), &TargetAddr::Domain("rebind.example".into(), 443));
		assert_eq!(flow.match_domain(), None);
		assert_eq!(flow.forward_target(), &target(public, 443));
		assert_eq!(seen.packets[0].1, SocketAddr::new(public.parse().unwrap(), 443));
		assert_eq!(
			resolver.rebind_calls.load(Ordering::SeqCst),
			1,
			"the checked target must never be resolved again"
		);
		assert_eq!(
			resolver.all_calls.load(Ordering::SeqCst),
			0,
			"outbound preference must not change the checked address"
		);
	}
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

	fn inspect<'a>(
		&'a self,
		reader: &'a mut (dyn AsyncRead + Unpin + Send),
	) -> std::pin::Pin<Box<dyn std::future::Future<Output = SniffResult> + Send + 'a>> {
		let domain = self.domain;
		let override_destination = self.override_destination;
		Box::pin(async move {
			let mut prefix = Vec::new();
			let read_error = reader.read_to_end(&mut prefix).await.err();
			let outcome = if override_destination {
				SniffOutcome::OverrideDestination(domain.into())
			} else {
				SniffOutcome::RouteByDomain(domain.into())
			};
			SniffResult {
				outcome,
				prefix: prefix.into(),
				read_error,
			}
		})
	}
}

#[tokio::test]
async fn sniffed_tcp_preserves_request_and_pins_only_the_routed_destination() -> eyre::Result<()> {
	for override_destination in [false, true] {
		let resolver = Arc::new(ChangingResolver::new("203.0.113.1"));
		let handler = Arc::new(ResolvingOutbound::new(resolver.clone()));
		let sni = "rebind.example";
		let sniffer: Arc<dyn TcpSniffer> = Arc::new(MockSniffer {
			domain: sni,
			override_destination,
		});
		let mut dispatcher = Dispatcher::new(
			LoggingRouter(engine(resolver.clone(), true)),
			wind_core::AppHandle::new().context(),
		)
		.with_sniffer(Some(sniffer));
		dispatcher.add_handler("guarded", handler.clone())?;

		let original = TargetAddr::Domain("other.example".into(), 443);
		let wire = support::client_hello(sni);
		let (mut peer, stream) = tokio::io::duplex(wire.len());
		peer.write_all(&wire).await?;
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
		assert_eq!(resolver.resolve_calls.load(Ordering::SeqCst), 1);
		assert_eq!(
			resolver.rebind_calls.load(Ordering::SeqCst),
			usize::from(override_destination)
		);
		assert_eq!(resolver.all_calls.load(Ordering::SeqCst), 0);
	}
	Ok(())
}

#[tokio::test]
async fn disabled_guards_preserve_domain_and_outbound_resolution() {
	let resolver = Arc::new(ChangingResolver::new("203.0.113.1"));
	let handler = Arc::new(ResolvingOutbound::new(resolver.clone()));
	let mut dispatcher = Dispatcher::new(engine(resolver.clone(), false), wind_core::AppHandle::new().context());
	dispatcher.add_handler("guarded", handler.clone()).unwrap();
	let domain = TargetAddr::Domain("rebind.example".into(), 443);
	let (stream, _peer) = tokio::io::duplex(64);
	dispatcher
		.handle_tcpstream(flow(domain.clone(), NetworkType::Tcp), stream)
		.await
		.unwrap();
	assert_eq!(
		handler.seen.lock().unwrap().context.as_ref().unwrap().forward_target(),
		&domain
	);
	assert_eq!(
		resolver.rebind_calls.load(Ordering::SeqCst),
		0,
		"disabled guards must not look up the domain"
	);
	assert_eq!(resolver.all_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn disabled_guards_preserve_udp_domains_for_every_packet() {
	let resolver = Arc::new(ChangingResolver::new("203.0.113.1"));
	let handler = Arc::new(ResolvingOutbound::new(resolver.clone()));
	let mut dispatcher = Dispatcher::new(engine(resolver.clone(), false), wind_core::AppHandle::new().context());
	dispatcher.add_handler("guarded", handler.clone()).unwrap();
	let first = TargetAddr::Domain("rebind.example".into(), 53);
	let later = TargetAddr::Domain("other.example".into(), 5353);
	let (tx, _rx) = mpsc::channel(1);
	let (input, rx) = mpsc::channel(2);
	for target in [first.clone(), later.clone()] {
		input
			.send(UdpPacket {
				source: None,
				target,
				payload: Bytes::new(),
			})
			.await
			.unwrap();
	}
	drop(input);
	dispatcher
		.handle_udpstream(flow(first.clone(), NetworkType::Udp), UdpChannels { tx, rx })
		.await
		.unwrap();
	let seen = handler.seen.lock().unwrap();
	let session = seen.context.as_ref().unwrap();
	assert_eq!(session.original_target(), &first);
	assert_eq!(session.forward_target(), &first);
	assert_eq!(
		seen.packets.iter().map(|packet| packet.0.clone()).collect::<Vec<_>>(),
		vec![first, later]
	);
	assert_eq!(resolver.rebind_calls.load(Ordering::SeqCst), 0);
	assert_eq!(resolver.all_calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn guarded_dispatch_rejects_resolved_local_and_private_targets_before_outbound() {
	for ip in [
		"127.0.0.1",
		"::1",
		"::ffff:127.0.0.1",
		"0.0.0.0",
		"10.0.0.1",
		"::ffff:10.0.0.1",
		"fe80::1",
	] {
		let resolver = Arc::new(ChangingResolver::new(ip));
		let handler = Arc::new(ResolvingOutbound::new(resolver.clone()));
		let mut dispatcher = Dispatcher::new(engine(resolver, true), wind_core::AppHandle::new().context());
		dispatcher.add_handler("guarded", handler.clone()).unwrap();
		let domain = TargetAddr::Domain("rebind.example".into(), 53);
		let (stream, _peer) = tokio::io::duplex(64);
		assert!(
			dispatcher
				.handle_tcpstream(flow(domain.clone(), NetworkType::Tcp), stream)
				.await
				.is_err()
		);

		let (tx, _rx) = mpsc::channel(1);
		let (input, rx) = mpsc::channel(1);
		input
			.send(UdpPacket {
				source: None,
				target: domain.clone(),
				payload: Bytes::new(),
			})
			.await
			.unwrap();
		drop(input);
		assert!(
			dispatcher
				.handle_udpstream(flow(domain, NetworkType::Udp), UdpChannels { tx, rx })
				.await
				.is_err()
		);
		assert!(
			handler.seen.lock().unwrap().context.is_none(),
			"{ip} must never reach an outbound"
		);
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

#[tokio::test]
async fn unknown_acl_outbound_never_uses_the_default_for_tcp_or_udp() -> eyre::Result<()> {
	let resolver = Arc::new(ChangingResolver::new("203.0.113.1"));
	let handler = Arc::new(ResolvingOutbound::new(resolver.clone()));
	let mut dispatcher = Dispatcher::new(engine(resolver.clone(), true), AppHandle::new().context());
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
	assert_eq!(resolver.resolve_calls.load(Ordering::SeqCst), 2);
	assert!(handler.seen.lock().unwrap().context.is_none());
	Ok(())
}

#[tokio::test]
async fn guarded_udp_checks_every_target_and_keeps_first_outbound() {
	let resolver = Arc::new(ChangingResolver::new("203.0.113.1"));
	let handler = Arc::new(ResolvingOutbound::new(resolver.clone()));
	let other = Arc::new(ResolvingOutbound::new(resolver.clone()));
	let acl = AclEngine::builder("default")
		.clash_rules([
			"DOMAIN,rebind.example,guarded",
			"DOMAIN,other.example,other",
			"DOMAIN,blocked.example,REJECT",
			"IP-CIDR,192.0.2.0/24,REJECT",
			"DST-PORT,9000,REJECT",
		])
		.unwrap()
		.guards(GuardConfig {
			drop_private: true,
			drop_loopback: true,
		})
		.resolver(resolver.clone())
		.build()
		.unwrap();
	let mut dispatcher = Dispatcher::new(LoggingRouter(acl), wind_core::AppHandle::new().context());
	dispatcher.add_handler("guarded", handler.clone()).unwrap();
	dispatcher.add_handler("other", other.clone()).unwrap();
	let domain = TargetAddr::Domain("rebind.example".into(), 53);
	let targets = [
		domain.clone(),
		domain, // DNS has rebound to loopback.
		target("127.0.0.1", 53),
		target("10.0.0.1", 53),
		TargetAddr::Domain("private.example".into(), 53),
		TargetAddr::Domain("fail.example".into(), 53),
		TargetAddr::Domain("blocked.example".into(), 53),
		target("192.0.2.1", 53),
		target("203.0.113.1", 9000),
		TargetAddr::Domain("other.example".into(), 5353),
	];
	dispatch_packets(dispatcher, targets).await.unwrap();
	let seen = handler.seen.lock().unwrap();
	let session = seen.context.as_ref().unwrap();
	assert_eq!(session.original_target(), &TargetAddr::Domain("rebind.example".into(), 53));
	assert_eq!(session.match_domain(), None);
	assert_eq!(session.forward_target(), &target("203.0.113.1", 53));
	assert_eq!(
		seen.packets.len(),
		2,
		"rejected or unresolved subsequent destinations must be dropped"
	);
	assert_eq!(seen.packets[0].0, target("203.0.113.1", 53));
	assert_eq!(seen.packets[0].2.as_ref(), &[0]);
	assert_eq!(seen.packets[1].0, target("2001:db8::1", 5353));
	assert_eq!(seen.packets[1].2.as_ref(), &[9]);
	assert!(
		other.seen.lock().unwrap().context.is_none(),
		"later packets must keep the first outbound"
	);
	assert_eq!(
		resolver.resolve_calls.load(Ordering::SeqCst),
		6,
		"one lookup per domain packet"
	);
	assert_eq!(resolver.rebind_calls.load(Ordering::SeqCst), 2);
	assert_eq!(resolver.all_calls.load(Ordering::SeqCst), 0);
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
	let dispatcher = Dispatcher::<_, ResolvingOutbound>::new(
		LoggingRouter(PacketRouter(calls.clone())),
		wind_core::AppHandle::new().context(),
	);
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
	let mut dispatcher = Dispatcher::new(
		LoggingRouter(PacketRouter(calls.clone())),
		wind_core::AppHandle::new().context(),
	);
	let resolver = Arc::new(ChangingResolver::new("203.0.113.1"));
	let primary = Arc::new(ResolvingOutbound::new(resolver.clone()));
	let fixed = Arc::new(ResolvingOutbound::new(resolver));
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
	assert_eq!(seen.packets[1].2.as_ref(), &[2]);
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
	let handler = Arc::new(ResolvingOutbound::new(Arc::new(ChangingResolver::new("203.0.113.1"))));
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

#[tokio::test]
async fn ip_rules_resolve_once_and_pin_the_checked_address() {
	for (addr, allowed) in [("192.0.2.1", false), ("203.0.113.1", true)] {
		let resolver = Arc::new(ChangingResolver::new(addr));
		let acl = AclEngine::builder("fallback")
			.resolver(resolver.clone())
			.clash_rules(["IP-CIDR,192.0.2.0/24,REJECT", "DOMAIN,rebind.example,allowed"])
			.unwrap()
			.build()
			.unwrap();
		let ctx = flow(TargetAddr::Domain("rebind.example".into(), 443), NetworkType::Tcp);
		let RouteDecision {
			action,
			checked_target: pinned,
		} = acl.route(RouteRequest::Flow(&ctx)).await.unwrap();
		assert_eq!(matches!(action,RouteAction::Forward(ref name) if name == "allowed"), allowed);
		assert_eq!(pinned, Some(target(addr, 443)));
		assert_eq!(resolver.rebind_calls.load(Ordering::SeqCst), 1);
	}
}

#[tokio::test]
async fn ip_rules_preserve_prefix_order_and_no_resolve() {
	let acl = AclEngine::builder("direct")
		.clash_rules([
			"IP-CIDR,192.0.2.0/24,REJECT,no-resolve",
			"DOMAIN,early.example,proxy",
			"IP-CIDR,203.0.113.0/24,REJECT",
		])
		.unwrap()
		.build()
		.unwrap();
	let ctx = |name: &str| flow(TargetAddr::Domain(name.into(), 53), NetworkType::Udp);
	assert!(
		acl.route(RouteRequest::UdpPacket(&ctx("192.0.2.4")))
			.await
			.and_then(RouteDecision::into_udp_target)
			.is_err()
	);
	assert!(
		acl.route(RouteRequest::UdpPacket(&ctx("203.0.113.1")))
			.await
			.and_then(RouteDecision::into_udp_target)
			.is_err()
	);
	assert!(
		acl.route(RouteRequest::UdpPacket(&ctx("late.example")))
			.await
			.and_then(RouteDecision::into_udp_target)
			.is_err()
	);
	let early = ctx("early.example");
	assert_eq!(
		acl.route(RouteRequest::UdpPacket(&early))
			.await
			.and_then(RouteDecision::into_udp_target)
			.unwrap(),
		None
	);
}
