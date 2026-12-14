use std::{net::SocketAddr, sync::Arc};

use serde_json::json;
use support::LoggingRouter;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use wind_acl::AclEngine;
use wind_core::{
	Dispatcher, FlowContext, InboundCallback, Outbound, Protocol, rule::NetworkType, sniff::TlsSnifferConfig,
	tcp::AbstractTcpStream, types::TargetAddr, udp::UdpStream,
};

mod support;

fn client_hello() -> Vec<u8> {
	let tls = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
		.with_safe_default_protocol_versions()
		.unwrap()
		.with_root_certificates(rustls::RootCertStore::empty())
		.with_no_client_auth();
	let mut client = rustls::ClientConnection::new(Arc::new(tls), "sni.example".try_into().unwrap()).unwrap();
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
	wire: Vec<u8>,
}

#[async_trait::async_trait]
impl Outbound for CheckOutbound {
	async fn handle_tcp(&self, ctx: FlowContext, mut stream: Box<dyn AbstractTcpStream>) -> eyre::Result<()> {
		assert_eq!(ctx.target, self.target);
		let mut received = Vec::new();
		stream.read_to_end(&mut received).await?;
		assert_eq!(received, self.wire);
		Ok(())
	}

	async fn handle_udp(&self, _: FlowContext, _: UdpStream) -> eyre::Result<()> {
		unreachable!()
	}
}

#[tokio::test]
async fn domain_rule_selects_outbound_and_only_explicit_override_changes_target() {
	for override_dest in [false, true] {
		let acl = AclEngine::builder("unmatched")
			.clash_rules(["DOMAIN,sni.example,matched"])
			.unwrap()
			.build()
			.unwrap();
		let p: TlsSnifferConfig = serde_json::from_value(json!({"enabled":true,"override_destination":override_dest})).unwrap();
		let mut dispatcher = Dispatcher::new(LoggingRouter(acl), Default::default()).with_tls_sniffer(p.build().unwrap());
		let wire = client_hello();
		let target = if override_dest {
			TargetAddr::Domain("sni.example".into(), 443)
		} else {
			ip_target()
		};
		dispatcher.add_handler(
			"matched",
			Arc::new(CheckOutbound {
				target,
				wire: wire.clone(),
			}),
		);
		let (mut peer, stream) = duplex(wire.len() + 1);
		peer.write_all(&wire).await.unwrap();
		peer.shutdown().await.unwrap();
		dispatcher.handle_tcpstream(flow(ip_target()), stream).await.unwrap();
	}
}
