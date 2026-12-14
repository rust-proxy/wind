use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use wind_core::{ConnectTarget, TcpConnector, connector};

use super::*;

const URL: &str = "http://probe.test:8080/check";
const GET: &[u8] = b"GET /check HTTP/1.1\r\nHost: probe.test\r\nConnection: close\r\n\r\n";

enum Behavior {
	Dial,
	DialError,
	EmptyResponse,
	SlowDial(OnceLock<tokio::io::DuplexStream>),
	BlockedDial,
	Relay,
	BlockedRelay,
}

struct Probe {
	behavior: Behavior,
	dials: AtomicUsize,
	relays: AtomicUsize,
	entered: CancellationToken,
	stopped: CancellationToken,
}

impl Probe {
	fn new(behavior: Behavior) -> Arc<Self> {
		Arc::new(Self {
			behavior,
			dials: AtomicUsize::new(0),
			relays: AtomicUsize::new(0),
			entered: CancellationToken::new(),
			stopped: CancellationToken::new(),
		})
	}

	async fn block<T>(&self) -> T {
		let _guard = self.stopped.clone().drop_guard();
		self.entered.cancel();
		std::future::pending().await
	}

	fn calls(&self) -> (usize, usize) {
		(self.dials.load(Ordering::Relaxed), self.relays.load(Ordering::Relaxed))
	}
}

impl TcpConnector for Probe {
	type Stream = tokio::io::DuplexStream;

	async fn connect_tcp(&self, request: &ConnectRequest<'_>) -> eyre::Result<Self::Stream> {
		self.dials.fetch_add(1, Ordering::Relaxed);
		if matches!(self.behavior, Behavior::BlockedDial) {
			return self.block().await;
		}
		assert!(matches!(request.destination, ConnectTarget::Direct(_)));
		assert_eq!(request.target(), &TargetAddr::Domain("probe.test".into(), 8080));
		assert_eq!(request.mode, ConnectMode::AllowEarlyData);
		assert_eq!(request.initial_data, GET);
		if matches!(self.behavior, Behavior::DialError) {
			eyre::bail!("dial failed");
		}
		let (client, mut peer) = tokio::io::duplex(1);
		if let Behavior::SlowDial(held) = &self.behavior {
			tokio::time::sleep(Duration::from_secs(4)).await;
			held.set(peer).unwrap();
		} else if !matches!(self.behavior, Behavior::EmptyResponse) {
			// Dropping the peer leaves one response byte and rejects any
			// duplicate GET.
			peer.write_all(b"H").await?;
		}
		Ok(client)
	}
}

impl Outbound for Probe {
	async fn probe_tcp(&self, request: &ConnectRequest<'_>, response: &mut [u8]) -> Option<eyre::Result<usize>> {
		match self.behavior {
			Behavior::Relay | Behavior::BlockedRelay => None,
			_ => Some(connector::probe_tcp(self, request, response).await),
		}
	}

	async fn handle_tcp<S: AbstractTcpStream + 'static>(&self, flow: RoutedFlow, mut stream: S) -> eyre::Result<()> {
		self.relays.fetch_add(1, Ordering::Relaxed);
		if matches!(self.behavior, Behavior::BlockedRelay) {
			return self.block().await;
		}
		assert_eq!(flow.forward_target(), &TargetAddr::Domain("probe.test".into(), 8080));
		assert_eq!(flow.routing_context().inbound_tag.as_ref(), "health-check");
		let mut request = [0; GET.len()];
		stream.read_exact(&mut request).await?;
		assert_eq!(request, GET);
		stream.write_all(b"H").await?;
		Ok(())
	}

	async fn handle_udp<R: DatagramReceiver>(&self, _: RoutedFlow, _: UdpStream<R>) -> eyre::Result<()> {
		unreachable!("health checks use TCP")
	}
}

#[tokio::test]
async fn probes_use_the_connector_and_only_bridge_when_it_is_absent() {
	for (behavior, alive, expected) in [
		(Behavior::Dial, true, (1, 0)),
		(Behavior::DialError, false, (1, 0)),
		(Behavior::EmptyResponse, false, (1, 0)),
		(Behavior::Relay, true, (0, 1)),
	] {
		let proxy = Probe::new(behavior);
		assert_eq!(check_proxy_health(&Node::Leaf(proxy.clone()), URL).await, alive);
		assert_eq!(proxy.calls(), expected);
	}
}

#[tokio::test(start_paused = true)]
async fn dial_and_first_read_share_one_deadline() {
	let proxy = Probe::new(Behavior::SlowDial(OnceLock::new()));
	let started = tokio::time::Instant::now();
	let node = Node::Leaf(proxy.clone());
	let probe = check_proxy_health(&node, URL);
	assert!(!timeout(Duration::from_secs(6), probe).await.unwrap());
	assert!(started.elapsed() >= Duration::from_secs(5));
	assert_eq!(proxy.calls(), (1, 0));
}

#[tokio::test]
async fn nested_probes_select_once_even_for_relay_only_or_failed_leaves() {
	let dial = Probe::new(Behavior::Dial);
	let relay = Probe::new(Behavior::Relay);
	let failed = Probe::new(Behavior::DialError);
	let inner = Arc::new(LoadBalanceOutbound::new(
		make_opts(LoadBalanceStrategy::RoundRobin),
		vec![
			Node::Leaf(dial.clone()),
			Node::Leaf(relay.clone()),
			Node::Leaf(failed.clone()),
		],
	));
	let outer = Node::Group(Arc::new(LoadBalanceOutbound::new(
		make_opts(LoadBalanceStrategy::RoundRobin),
		vec![Node::Group(inner.clone())],
	)));
	assert!(check_proxy_health(&outer, URL).await);
	assert!(check_proxy_health(&outer, URL).await);
	assert!(!check_proxy_health(&outer, URL).await);
	assert_eq!(inner.round_robin_counter.load(Ordering::Relaxed), 3);
	assert_eq!(dial.calls(), (1, 0));
	assert_eq!(relay.calls(), (0, 1));
	assert_eq!(failed.calls(), (1, 0));
}

#[tokio::test(start_paused = true)]
async fn deadline_covers_dial_and_blocked_bridge_writes_and_cancels_both() {
	// Exceed the duplex capacity so a bridge cannot finish writing the request.
	let url = format!("{URL}{}", "x".repeat(8192));
	for (behavior, expected) in [(Behavior::BlockedDial, (1, 0)), (Behavior::BlockedRelay, (0, 1))] {
		let proxy = Probe::new(behavior);
		let started = tokio::time::Instant::now();
		let node = Node::Leaf(proxy.clone());
		let probe = check_proxy_health(&node, &url);
		assert!(!timeout(Duration::from_secs(6), probe).await.unwrap());
		assert!(started.elapsed() >= Duration::from_secs(5));
		timeout(Duration::from_secs(1), proxy.stopped.cancelled()).await.unwrap();
		assert_eq!(proxy.calls(), expected);
	}
}

#[tokio::test]
async fn dropping_the_group_cancels_an_in_flight_dial() {
	let proxy = Probe::new(Behavior::BlockedDial);
	let lb = Arc::new(LoadBalanceOutbound::new(
		LoadBalanceOpts {
			lazy: false,
			..make_opts(LoadBalanceStrategy::RoundRobin)
		},
		vec![Node::Group(Arc::new(LoadBalanceOutbound::new(
			make_opts(LoadBalanceStrategy::RoundRobin),
			vec![Node::Leaf(proxy.clone())],
		)))],
	));
	lb.start_health_check();
	let limit = Duration::from_secs(2);
	timeout(limit, proxy.entered.cancelled()).await.unwrap();
	drop(lb);
	timeout(limit, proxy.stopped.cancelled()).await.unwrap();
	assert_eq!(proxy.calls(), (1, 0));
}
