use std::{net::SocketAddr, sync::Arc};

use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use wind_acl::AclEngine;
use wind_core::{
	Dispatcher, FlowContext, Outbound, Protocol, RouteDecision, RouteRequest, RoutedFlow, Router, SessionDispatch, TcpSniffer,
	rule::NetworkType,
	tcp::AbstractTcpStream,
	types::TargetAddr,
	udp::{DatagramReceiver, UdpStream},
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
		let sniffer = p.build().unwrap().map(|s| s as Arc<dyn TcpSniffer>);
		let mut dispatcher = Dispatcher::new(LoggingRouter(acl), wind_core::AppHandle::new().context()).with_sniffer(sniffer);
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
