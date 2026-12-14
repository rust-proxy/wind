use bytes::Bytes;
use tokio::sync::mpsc;
use wind_core::{
	Dispatcher, InboundCallback, RouteAction, RouteDecision, RouteRequest, Router,
	udp::{UdpChannels, UdpPacket},
};

use super::*;

const PINNED: TargetAddr = TargetAddr::IPv4(std::net::Ipv4Addr::new(192, 0, 2, 1), 443);
const BLOCKED: TargetAddr = TargetAddr::IPv4(std::net::Ipv4Addr::new(192, 0, 2, 2), 443);

struct TestRouter;

impl Router for TestRouter {
	async fn route(&self, request: RouteRequest<'_>) -> eyre::Result<RouteDecision<'_>> {
		let ctx = request.context();
		if ctx.target == BLOCKED {
			return Ok(RouteDecision::reject("blocked"));
		}
		Ok(RouteDecision {
			action: RouteAction::Forward("group".into()),
			checked_target: matches!(ctx.target, TargetAddr::Domain(..)).then_some(PINNED),
		})
	}
}

#[derive(Debug)]
struct Session {
	child: usize,
	original: TargetAddr,
	target: TargetAddr,
	packets: Vec<(TargetAddr, Bytes)>,
}

struct Child {
	index: usize,
	sessions: mpsc::UnboundedSender<Session>,
}

#[async_trait]
impl Outbound for Child {
	async fn handle_tcp(&self, _: RoutedFlow, _: Box<dyn AbstractTcpStream>) -> eyre::Result<()> {
		unreachable!("UDP only")
	}

	async fn handle_udp(&self, ctx: RoutedFlow, mut stream: UdpStream) -> eyre::Result<()> {
		let mut packets = Vec::new();
		while let Some(packet) = stream.rx.recv().await {
			packets.push((packet.target, packet.payload));
		}
		self.sessions.send(Session {
			child: self.index,
			original: ctx.original_target().clone(),
			target: ctx.into_forward_target(),
			packets,
		})?;
		Ok(())
	}
}

struct Fixture {
	callback: InboundCallback,
	group: Arc<LoadBalanceOutbound<Child>>,
	sessions: mpsc::UnboundedReceiver<Session>,
}

impl Fixture {
	fn new(strategy: LoadBalanceStrategy) -> Self {
		let (tx, sessions) = mpsc::unbounded_channel();
		let children = (0..2)
			.map(|index| {
				Node::Leaf(Arc::new(Child {
					index,
					sessions: tx.clone(),
				}))
			})
			.collect();
		let group = Arc::new(LoadBalanceOutbound::new(make_opts(strategy), children));
		let mut dispatcher = Dispatcher::new(TestRouter, wind_core::AppHandle::new().context());
		dispatcher.add_handler("group", Arc::new(Node::Group(group.clone()))).unwrap();
		Self {
			callback: dispatcher.into_callback(),
			group,
			sessions,
		}
	}

	async fn dispatch(&mut self, targets: &[TargetAddr]) -> Session {
		let ctx = FlowContext {
			target: TargetAddr::IPv4(std::net::Ipv4Addr::UNSPECIFIED, 0),
			network: NetworkType::Udp,
			source: None,
			inbound_tag: "test".into(),
			protocol: Protocol::Tunnel,
			user: None,
			inbound_port: None,
			inbound_type: None,
		};
		let (input, rx) = mpsc::channel(targets.len());
		for (i, target) in targets.iter().enumerate() {
			input
				.try_send(UdpPacket {
					source: None,
					target: target.clone(),
					payload: Bytes::from(vec![i as u8]),
				})
				.unwrap();
		}
		drop(input);
		let (tx, _replies) = mpsc::channel(1);
		tokio::time::timeout(
			Duration::from_secs(2),
			self.callback.handle_udpstream(ctx, UdpChannels { tx, rx }),
		)
		.await
		.unwrap()
		.unwrap();
		let session = self.sessions.try_recv().unwrap();
		assert!(self.sessions.is_empty(), "more than one child invocation");
		session
	}
}

#[tokio::test]
async fn round_robin_advances_once_per_session() {
	let mut f = Fixture::new(LoadBalanceStrategy::RoundRobin);
	let first = TargetAddr::IPv4([192, 0, 2, 3].into(), 443);
	for expected in [0, 1, 0, 1] {
		let session = f
			.dispatch(&[first.clone(), TargetAddr::Domain("later.invalid".into(), 443)])
			.await;
		assert_eq!(session.child, expected);
		assert_eq!(
			session.packets,
			[(first.clone(), Bytes::from_static(&[0])), (PINNED, Bytes::from_static(&[1]))]
		);
	}
}

#[tokio::test]
async fn nested_groups_share_state_and_use_only_the_first_routed_target() {
	let mut f = Fixture::new(LoadBalanceStrategy::StickySessions);
	let outer = Arc::new(LoadBalanceOutbound::new(
		make_opts(LoadBalanceStrategy::RoundRobin),
		vec![Node::Group(f.group.clone()), Node::Group(f.group.clone())],
	));
	let mut dispatcher = Dispatcher::new(TestRouter, wind_core::AppHandle::new().context());
	dispatcher.add_handler("group", Arc::new(Node::Group(outer.clone()))).unwrap();
	f.callback = dispatcher.into_callback();

	let other = TargetAddr::IPv4([192, 0, 2, 3].into(), 443);
	for alias in ["one.invalid", "two.invalid"] {
		let session = f.dispatch(&[TargetAddr::Domain(alias.into(), 443), other.clone()]).await;
		assert_eq!(session.child, 0);
		assert_eq!(session.target, PINNED);
	}
	assert_eq!(outer.round_robin_counter.load(Ordering::Relaxed), 2);
	assert_eq!(f.group.sticky_cache.lock().await.len(), 1);
	assert_eq!(f.dispatch(&[other]).await.child, 1);
	f.group.proxies[0].set_alive(false);
	assert_eq!(f.dispatch(&[PINNED]).await.child, 1);
}

#[tokio::test]
async fn consistent_hash_uses_the_routed_first_target() {
	let mut f = Fixture::new(LoadBalanceStrategy::ConsistentHashing);
	let owner = |target: &TargetAddr| f.group.select_consistent_hash(hash_target(target));
	let expected = owner(&PINNED);
	// Avoid a hash collision masking a missing rewrite.
	let original = (0..256)
		.map(|i| TargetAddr::Domain(format!("alias{i}.invalid"), 443))
		.find(|target| owner(target) != expected)
		.unwrap();
	for _ in 0..3 {
		let session = f.dispatch(std::slice::from_ref(&original)).await;
		assert_eq!(session.child, expected);
		assert_eq!(session.original, original);
		assert_eq!(session.target, PINNED);
		assert_eq!(session.packets, [(PINNED, Bytes::from_static(&[0]))]);
	}

	let mut dispatcher = Dispatcher::new(TestRouter, wind_core::AppHandle::new().context());
	dispatcher
		.add_handler("group", Arc::new(Node::Group(f.group.clone())))
		.unwrap();
	f.callback = dispatcher.with_outbound("group").unwrap().into_callback();
	let fixed = f.dispatch(&[original.clone(), BLOCKED]).await;
	assert_ne!(fixed.child, expected);
	assert_eq!(fixed.original, original);
	assert_eq!(fixed.target, original);
	assert_eq!(
		fixed.packets,
		[(original, Bytes::from_static(&[0])), (BLOCKED, Bytes::from_static(&[1]))]
	);
}

#[tokio::test]
async fn consistent_hash_skips_unhealthy_children_and_falls_back_to_the_owner() {
	let mut f = Fixture::new(LoadBalanceStrategy::ConsistentHashing);
	let owner = f.dispatch(&[PINNED]).await.child;
	f.group.proxies[owner].set_alive(false);
	let alternate = f.dispatch(&[PINNED]).await.child;
	assert_ne!(alternate, owner);
	f.group.proxies[alternate].set_alive(false);
	assert_eq!(f.dispatch(&[PINNED]).await.child, owner);
}

#[tokio::test]
async fn sticky_sessions_keep_the_child_across_target_changes_and_rejection() {
	let mut f = Fixture::new(LoadBalanceStrategy::StickySessions);
	let other = TargetAddr::IPv4([192, 0, 2, 3].into(), 443);
	let alias = TargetAddr::Domain("alias.invalid".into(), 443);
	assert_eq!(f.dispatch(std::slice::from_ref(&other)).await.child, 0);
	for _ in 0..3 {
		let session = f.dispatch(&[alias.clone(), BLOCKED, other.clone()]).await;
		assert_eq!(session.child, 1);
		assert_eq!(session.original, alias);
		assert_eq!(session.target, PINNED);
		assert_eq!(
			session.packets,
			[(PINNED, Bytes::from_static(&[0])), (other.clone(), Bytes::from_static(&[2]))]
		);
	}
	assert_eq!(f.dispatch(&[PINNED]).await.child, 1);
	assert_eq!(f.dispatch(&[other]).await.child, 0);
}
