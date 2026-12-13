#![cfg(any(feature = "sing-box-json", feature = "clash-text", feature = "clash-yaml", feature = "srs"))]

use std::sync::Arc;

use wind_acl::AclEngine;
use wind_core::{FlowContext, RouteAction, Router, hooks::Protocol, types::TargetAddr};
use wind_geodata::RuleSetFormat as Format;
use wind_rule::NetworkType;

fn request(domain: &str, port: u16) -> FlowContext {
	FlowContext {
		target: TargetAddr::Domain(domain.into(), port),
		network: NetworkType::Tcp,
		source: Some("192.0.2.12:10000".parse().unwrap()),
		inbound_tag: Arc::from("test"),
		protocol: Protocol::Tuic,
		user: None,
		inbound_port: None,
		inbound_type: None,
	}
}

#[cfg(feature = "sing-box-json")]
#[tokio::test]
async fn nested_conditions_bind_source_network_ports_and_inversion() {
	let raw=br#"{"version":3,"rules":[
		{"type":"logical","mode":"and","rules":[
			{"domain_suffix":"test","network":["tcp"],"source_ip_cidr":"192.0.2.0/24","port":[80,443],"port_range":"8000:9000","source_port_range":"10000:"},
			{"domain":"allowed.test","invert":true}
		]}
	]}"#;
	let engine = AclEngine::builder("direct")
		.rule_set_bytes("Blocked", Format::SingBoxJson, raw)
		.unwrap()
		.clash_rules(["RULE-SET,blocked,REJECT"])
		.unwrap()
		.build()
		.unwrap();
	let direct = RouteAction::Forward("direct".into());
	for port in [80, 443, 8000, 9000] {
		assert!(matches!(
			engine.route(&request("sub.test", port)).await.unwrap(),
			RouteAction::Reject(_)
		));
	}
	assert_eq!(engine.route(&request("allowed.test", 443)).await.unwrap(), direct);
	assert_eq!(engine.route(&request("sub.test", 7000)).await.unwrap(), direct);
	let mut ctx = request("sub.test", 443);
	ctx.network = NetworkType::Udp;
	assert_eq!(engine.route(&ctx).await.unwrap(), direct);
	ctx.network = NetworkType::Tcp;
	ctx.source = Some("203.0.113.1:10000".parse().unwrap());
	assert_eq!(engine.route(&ctx).await.unwrap(), direct);
	ctx.source = Some("192.0.2.12:9999".parse().unwrap());
	assert_eq!(engine.route(&ctx).await.unwrap(), direct);
}

#[cfg(feature = "sing-box-json")]
#[tokio::test]
async fn mixed_imports_keep_dns_phase_and_reject_ambiguous_names() {
	let raw = br#"{"version":1,"rules":[{"domain":"first.example","ip_cidr":"192.0.2.0/24"}]}"#;
	let builder = || {
		AclEngine::builder("direct")
			.rule_set_bytes("web", Format::SingBoxJson, raw)
			.unwrap()
	};
	let engine = builder().clash_rules(["RULE-SET,web,REJECT"]).unwrap().build().unwrap();
	assert!(matches!(
		engine.route(&request("first.example", 443)).await.unwrap(),
		RouteAction::Reject(_)
	));
	assert!(engine.route(&request("other.example", 443)).await.is_err());
	let mut ctx = request("other.example", 443);
	ctx.target = TargetAddr::IPv4("192.0.2.2".parse().unwrap(), 443);
	assert!(matches!(engine.route(&ctx).await.unwrap(), RouteAction::Reject(_)));
	assert!(
		builder()
			.rule_set_bytes("WEB", Format::SingBoxJson, raw)
			.unwrap()
			.build()
			.is_err()
	);
	let db = wind_geodata::GeoData::builder()
		.rule_set_bytes("web", Format::SingBoxJson, raw)
		.build()
		.unwrap();
	assert!(builder().geodata(Arc::new(db)).build().is_err());
}

#[cfg(any(feature = "clash-text", feature = "clash-yaml"))]
#[tokio::test]
async fn classical_rules_match_without_an_embedded_action() {
	use wind_geodata::ClashBehavior::Classical;
	#[cfg(feature = "clash-text")]
	let (format, bytes) = (
		Format::ClashText(Classical),
		b"DST-PORT,8080\nDOMAIN-SUFFIX,example.org".as_slice(),
	);
	#[cfg(not(feature = "clash-text"))]
	let (format, bytes) = (
		Format::ClashYaml(Classical),
		b"payload: ['DST-PORT,8080','DOMAIN-SUFFIX,example.org']".as_slice(),
	);
	let engine = AclEngine::builder("direct")
		.rule_set_bytes("deny", format, bytes)
		.unwrap()
		.clash_rules(["RULE-SET,deny,REJECT"])
		.unwrap()
		.build()
		.unwrap();
	for (name, port, yes) in [("x.test", 8080, true), ("x.example.org", 80, true), ("x.test", 80, false)] {
		assert_eq!(
			matches!(engine.route(&request(name, port)).await.unwrap(), RouteAction::Reject(_)),
			yes
		);
	}
}

#[cfg(feature = "clash-text")]
#[tokio::test]
async fn classical_no_resolve_uses_only_known_addresses() {
	let format = Format::ClashText(wind_geodata::ClashBehavior::Classical);
	let engine = AclEngine::builder("direct")
		.rule_set_bytes("lan", format, b"IP-CIDR,192.0.2.0/24,no-resolve")
		.unwrap()
		.clash_rules(["RULE-SET,lan,REJECT"])
		.unwrap()
		.build()
		.unwrap();
	let mut flow = request("example.org", 443);
	assert!(matches!(engine.route(&flow).await.unwrap(), RouteAction::Forward(_)));
	flow.target = TargetAddr::IPv4("192.0.2.1".parse().unwrap(), 443);
	assert!(matches!(engine.route(&flow).await.unwrap(), RouteAction::Reject(_)));
	for bad in ["DST-PORT,80,forward", "NOT,((RULE-SET,missing))", "AND,()"] {
		let result = AclEngine::builder("direct")
			.rule_set_bytes("bad", format, bad.as_bytes())
			.and_then(|builder| builder.build());
		assert!(result.is_err(), "{bad}");
	}
}

#[cfg(feature = "srs")]
#[tokio::test]
async fn binary_logical_predicate_preserves_and_not() {
	// AND(dst port 443, NOT network udp)
	let bytes = [1, 1, 0, 2, 0, 9, 1, 1, 187, 255, 0, 0, 1, 1, 3, b'u', b'd', b'p', 255, 1, 0];
	use std::io::Write;
	let mut compressed = flate2::write::ZlibEncoder::new(b"SRS\x03".to_vec(), flate2::Compression::fast());
	compressed.write_all(&bytes).unwrap();
	let engine = AclEngine::builder("direct")
		.rule_set_bytes("deny", Format::Srs, &compressed.finish().unwrap())
		.unwrap()
		.clash_rules(["RULE-SET,deny,REJECT"])
		.unwrap()
		.build()
		.unwrap();
	let mut ctx = request("example.org", 443);
	assert!(matches!(engine.route(&ctx).await.unwrap(), RouteAction::Reject(_)));
	ctx.network = NetworkType::Udp;
	assert!(matches!(engine.route(&ctx).await.unwrap(), RouteAction::Forward(_)));
	assert!(matches!(
		engine.route(&request("example.org", 80)).await.unwrap(),
		RouteAction::Forward(_)
	));
}
