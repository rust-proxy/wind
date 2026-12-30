use std::{
	net::{IpAddr, SocketAddr},
	sync::{
		Arc, Mutex,
		atomic::{AtomicUsize, Ordering},
	},
};

use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use wind_acl::{AclEngine, GuardConfig};
use wind_core::{
	ConnectRequest, ConnectTarget, Dispatcher, FlowContext, Outbound, Protocol, RouteDecision, RouteRequest, RoutedFlow,
	Router, SessionDispatch,
	resolve::{Resolver, resolve_target_with_preference},
	rule::NetworkType,
	tcp::AbstractTcpStream,
	types::TargetAddr,
	udp::{DatagramReceiver, UdpStream},
	utils::StackPrefer,
};
use wind_sniff::TlsSnifferConfig;

struct LoggingRouter<R>(R);

impl<R: Router> Router for LoggingRouter<R> {
	async fn route(&self, request: RouteRequest<'_>) -> eyre::Result<RouteDecision<'_>> {
		self.0.route(request).await
	}
}

fn client_hello(domain: &'static str) -> Vec<u8> {
	let tls = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
		.with_safe_default_protocol_versions()
		.unwrap()
		.with_root_certificates(rustls::RootCertStore::empty())
		.with_no_client_auth();
	let mut client = rustls::ClientConnection::new(Arc::new(tls), domain.try_into().unwrap()).unwrap();
	let mut data = Vec::new();
	client.write_tls(&mut data).unwrap();
	data
}

fn flow(target: TargetAddr) -> FlowContext {
	FlowContext {
		target,
		network: NetworkType::Tcp,
		source: Some("[::ffff:192.0.2.1]:1234".parse().unwrap()),
		inbound_tag: "test".into(),
		protocol: Protocol::Socks5,
		user: None,
		inbound_type: None,
		inbound_port: None,
	}
}

fn ip_target() -> TargetAddr {
	"203.0.113.10:443".parse::<SocketAddr>().unwrap().into()
}

struct CheckOutbound {
	target: TargetAddr,
	match_domain: Option<&'static str>,
	wire: Vec<u8>,
}

impl Outbound for CheckOutbound {
	async fn handle_tcp<S: AbstractTcpStream + 'static>(&self, ctx: RoutedFlow, mut stream: S) -> eyre::Result<()> {
		assert_eq!(ctx.original_target(), &ip_target());
		assert_eq!(ctx.match_domain(), self.match_domain);
		assert_eq!(ctx.routing_context().target, self.target);
		assert_eq!(ctx.forward_target(), &self.target);
		let mut received = Vec::new();
		stream.read_to_end(&mut received).await?;
		assert_eq!(received, self.wire);
		Ok(())
	}

	async fn handle_udp<R: DatagramReceiver>(&self, _: RoutedFlow, _: UdpStream<R>) -> eyre::Result<()> {
		unreachable!()
	}
}

#[tokio::test]
async fn domain_rule_selects_outbound_and_only_explicit_override_changes_target() {
	for (fixed, override_dest) in [(false, false), (false, true), (true, false), (true, true)] {
		let acl = AclEngine::builder("unmatched")
			.clash_rules([if fixed {
				"DOMAIN,sni.example,REJECT"
			} else {
				"DOMAIN,sni.example,matched"
			}])
			.unwrap()
			.build()
			.unwrap();
		let p: TlsSnifferConfig = serde_json::from_value(json!({"enabled":true,"override_destination":override_dest})).unwrap();
		let mut dispatcher =
			Dispatcher::new(LoggingRouter(acl), wind_core::AppHandle::new().context()).with_sniffer(p.build().unwrap());
		let wire = client_hello("sni.example");
		let target = if override_dest {
			TargetAddr::Domain("sni.example".into(), 443)
		} else {
			ip_target()
		};
		dispatcher
			.add_handler(
				"matched",
				Arc::new(CheckOutbound {
					target,
					match_domain: (!fixed && !override_dest).then_some("sni.example"),
					wire: wire.clone(),
				}),
			)
			.unwrap();
		if fixed {
			dispatcher = dispatcher.with_outbound("matched").unwrap();
		}
		let (mut peer, stream) = duplex(wire.len() + 1);
		peer.write_all(&wire).await.unwrap();
		peer.shutdown().await.unwrap();
		dispatcher.handle_tcpstream(flow(ip_target()), stream).await.unwrap();
	}
}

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
			"other.example" => Ok("2001:db8::1".parse().unwrap()),
			_ => eyre::bail!("synthetic DNS failure"),
		}
	}

	async fn resolve_all(&self, _host: &str) -> eyre::Result<Vec<IpAddr>> {
		self.all_calls.fetch_add(1, Ordering::SeqCst);
		Ok(vec!["::1".parse().unwrap(), "10.0.0.1".parse().unwrap()])
	}
}

#[derive(Default)]
struct GuardedObservation {
	context: Option<RoutedFlow>,
	resolved: Option<SocketAddr>,
	wire: Vec<u8>,
}

struct GuardedOutbound {
	resolver: Arc<ChangingResolver>,
	seen: Mutex<GuardedObservation>,
}

impl GuardedOutbound {
	fn new(resolver: Arc<ChangingResolver>) -> Self {
		Self {
			resolver,
			seen: Mutex::new(GuardedObservation::default()),
		}
	}
}

impl Outbound for GuardedOutbound {
	async fn handle_tcp<S: AbstractTcpStream + 'static>(&self, ctx: RoutedFlow, mut stream: S) -> eyre::Result<()> {
		let addr =
			resolve_target_with_preference(ctx.forward_target(), self.resolver.as_ref(), Some(StackPrefer::V6first)).await?;
		let mut wire = Vec::new();
		stream.read_to_end(&mut wire).await?;
		let mut seen = self.seen.lock().unwrap();
		seen.resolved = Some(addr);
		seen.wire = wire;
		seen.context = Some(ctx);
		Ok(())
	}

	async fn handle_udp<R: DatagramReceiver>(&self, _: RoutedFlow, _: UdpStream<R>) -> eyre::Result<()> {
		unreachable!()
	}
}

#[tokio::test]
async fn real_tls_sniff_on_domain_target_pins_only_routed_destination() -> eyre::Result<()> {
	let target = |addr: &str, port: u16| -> TargetAddr { SocketAddr::new(addr.parse().unwrap(), port).into() };
	for override_destination in [false, true] {
		let resolver = Arc::new(ChangingResolver::new("203.0.113.1"));
		let handler = Arc::new(GuardedOutbound::new(resolver.clone()));
		let acl = AclEngine::builder("default")
			.clash_rules(["DOMAIN,rebind.example,guarded", "DOMAIN,other.example,other"])
			.unwrap()
			.guards(GuardConfig {
				drop_loopback: true,
				drop_private: true,
			})
			.resolver(resolver.clone())
			.build()
			.unwrap();
		let sniffer: TlsSnifferConfig = serde_json::from_value(json!({
			"enabled": true,
			"rewrite_domain": true,
			"override_destination": override_destination,
		}))?;
		let mut dispatcher =
			Dispatcher::new(LoggingRouter(acl), wind_core::AppHandle::new().context()).with_sniffer(sniffer.build()?);
		dispatcher.add_handler("guarded", handler.clone())?;

		let original = TargetAddr::Domain("other.example".into(), 443);
		let sni = "rebind.example";
		let wire = client_hello(sni);
		let (mut peer, stream) = duplex(wire.len() + 1);
		peer.write_all(&wire).await?;
		peer.shutdown().await?;
		dispatcher.handle_tcpstream(flow(original.clone()), stream).await?;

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
		assert_eq!(
			seen.resolved,
			Some(SocketAddr::new(
				if override_destination { "203.0.113.1" } else { "2001:db8::1" }
					.parse()
					.unwrap(),
				443
			))
		);
		assert_eq!(seen.wire, wire);
		assert_eq!(resolver.resolve_calls.load(Ordering::SeqCst), 1);
		assert_eq!(
			resolver.rebind_calls.load(Ordering::SeqCst),
			usize::from(override_destination)
		);
		assert_eq!(resolver.all_calls.load(Ordering::SeqCst), 0);
	}
	Ok(())
}
