#![cfg(any(feature = "sing-box-json", feature = "clash-text", feature = "clash-yaml", feature = "srs"))]

use std::sync::Arc;

use wind_acl::AclEngine;
use wind_core::{FlowContext, RouteAction, RouteRequest, Router, hooks::Protocol, types::TargetAddr};
use wind_geodata::{GeoData, RuleSetFormat as Format};
use wind_rule::NetworkType;

fn engines(name: &str, format: Format, bytes: &[u8]) -> [AclEngine; 2] {
	let dir = tempfile::tempdir().unwrap();
	let path = dir.path().join("geo.cache");
	drop(
		GeoData::builder()
			.rule_set_bytes(name, format, bytes)
			.open_or_build(&path)
			.unwrap(),
	);
	let data = Arc::new(GeoData::open(&path).unwrap());
	assert!(data.has_rule_set(name));
	assert!(matches!(
		data.try_bind_rule_set(name).unwrap(),
		Some(wind_geodata::BoundRuleSet::Program(_))
	));
	assert!(data.try_rule_set_lookup(name, None, None).is_err());
	[
		AclEngine::builder("direct").rule_set_bytes(name, format, bytes).unwrap(),
		AclEngine::builder("direct").geodata(data),
	]
	.map(|builder| {
		builder
			.clash_rules([format!("RULE-SET,{name},REJECT")])
			.unwrap()
			.build()
			.unwrap()
	})
}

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
async fn indexed_ports_preserve_shared_exits_negation_and_direction() {
	let raw = br#"{"version":3,"rules":[
		{"type":"logical","mode":"and","rules":[
			{"port":[10,20,30,40,50,60,70,80]},
			{"port_range":"20:70"},
			{"source_port":[1,3,5,7,9,11,13],"invert":true}
		]},
		{"port":[1,2,3,4,5,6,7,8,9,65535]}
	]}"#;
	for engine in engines("ports", Format::SingBoxJson, raw) {
		for src in [None, Some(1), Some(2), Some(13)] {
			for dst in [0, 1, 9, 10, 20, 30, 35, 70, 80, 65535] {
				let mut flow = request("a.test", dst);
				flow.source = src.map(|port| ([192, 0, 2, 1], port).into());
				let expected =
					matches!(dst, 1..=9 | 65535) || ((20..=70).contains(&dst) && dst % 10 == 0 && !matches!(src, Some(1 | 13)));
				assert_eq!(
					matches!(
						engine.route(RouteRequest::Flow(&flow)).await.unwrap().action,
						RouteAction::Reject(_)
					),
					expected,
					"{src:?} {dst}"
				);
			}
		}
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
	for engine in engines("Blocked", Format::SingBoxJson, raw) {
		let direct = RouteAction::Forward("direct".into());
		for port in [80, 443, 8000, 9000] {
			assert!(matches!(
				engine
					.route(RouteRequest::Flow(&request("sub.test", port)))
					.await
					.unwrap()
					.action,
				RouteAction::Reject(_)
			));
		}
		assert_eq!(
			engine
				.route(RouteRequest::Flow(&request("allowed.test", 443)))
				.await
				.unwrap()
				.action,
			direct
		);
		assert_eq!(
			engine
				.route(RouteRequest::Flow(&request("sub.test", 7000)))
				.await
				.unwrap()
				.action,
			direct
		);
		let mut ctx = request("sub.test", 443);
		ctx.network = NetworkType::Udp;
		assert_eq!(engine.route(RouteRequest::Flow(&ctx)).await.unwrap().action, direct);
		ctx.network = NetworkType::Tcp;
		ctx.source = Some("203.0.113.1:10000".parse().unwrap());
		assert_eq!(engine.route(RouteRequest::Flow(&ctx)).await.unwrap().action, direct);
		ctx.source = Some("192.0.2.12:9999".parse().unwrap());
		assert_eq!(engine.route(RouteRequest::Flow(&ctx)).await.unwrap().action, direct);
	}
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
		engine
			.route(RouteRequest::Flow(&request("first.example", 443)))
			.await
			.unwrap()
			.action,
		RouteAction::Reject(_)
	));
	assert!(
		engine
			.route(RouteRequest::Flow(&request("other.example", 443)))
			.await
			.is_err()
	);
	let mut ctx = request("other.example", 443);
	ctx.target = TargetAddr::IPv4("192.0.2.2".parse().unwrap(), 443);
	assert!(matches!(
		engine.route(RouteRequest::Flow(&ctx)).await.unwrap().action,
		RouteAction::Reject(_)
	));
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
	for engine in engines("deny", format, bytes) {
		for (name, port, yes) in [("x.test", 8080, true), ("x.example.org", 80, true), ("x.test", 80, false)] {
			assert_eq!(
				matches!(
					engine.route(RouteRequest::Flow(&request(name, port))).await.unwrap().action,
					RouteAction::Reject(_)
				),
				yes
			);
		}
	}
}

#[cfg(feature = "clash-text")]
#[tokio::test]
async fn classical_no_resolve_uses_only_known_addresses() {
	let format = Format::ClashText(wind_geodata::ClashBehavior::Classical);
	for engine in engines("lan", format, b"IP-CIDR,192.0.2.0/24,no-resolve") {
		let mut flow = request("example.org", 443);
		assert!(matches!(
			engine.route(RouteRequest::Flow(&flow)).await.unwrap().action,
			RouteAction::Forward(_)
		));
		flow.target = TargetAddr::IPv4("192.0.2.1".parse().unwrap(), 443);
		assert!(matches!(
			engine.route(RouteRequest::Flow(&flow)).await.unwrap().action,
			RouteAction::Reject(_)
		));
	}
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
	for engine in engines("deny", Format::Srs, &compressed.finish().unwrap()) {
		let mut ctx = request("example.org", 443);
		assert!(matches!(
			engine.route(RouteRequest::Flow(&ctx)).await.unwrap().action,
			RouteAction::Reject(_)
		));
		ctx.network = NetworkType::Udp;
		assert!(matches!(
			engine.route(RouteRequest::Flow(&ctx)).await.unwrap().action,
			RouteAction::Forward(_)
		));
		assert!(matches!(
			engine
				.route(RouteRequest::Flow(&request("example.org", 80)))
				.await
				.unwrap()
				.action,
			RouteAction::Forward(_)
		));
	}
}

#[cfg(feature = "sing-box-json")]
#[tokio::test]
async fn program_preserves_dns_boundary_and_outer_negation() {
	let raw = br#"{"version":2,"rules":[{"ip_cidr":"192.0.2.1","port":80}]}"#;
	for engine in engines("web", Format::SingBoxJson, raw) {
		assert!(engine.route(RouteRequest::Flow(&request("a.test", 80))).await.is_err());
		let mut flow = request("a.test", 80);
		flow.target = TargetAddr::IPv4("192.0.2.1".parse().unwrap(), 80);
		assert!(matches!(
			engine.route(RouteRequest::Flow(&flow)).await.unwrap().action,
			RouteAction::Reject(_)
		));
		flow.target = TargetAddr::IPv4("192.0.2.1".parse().unwrap(), 443);
		assert!(matches!(
			engine.route(RouteRequest::Flow(&flow)).await.unwrap().action,
			RouteAction::Forward(_)
		));
	}
	let data = Arc::new(
		GeoData::builder()
			.rule_set_bytes("web", Format::SingBoxJson, raw)
			.build()
			.unwrap(),
	);
	let engine = AclEngine::builder("direct")
		.geodata(data)
		.clash_rules(["NOT,((RULE-SET,WeB)),REJECT,no-resolve"])
		.unwrap()
		.build()
		.unwrap();
	assert!(matches!(
		engine.route(RouteRequest::Flow(&request("a.test", 80))).await.unwrap().action,
		RouteAction::Reject(_)
	));
}

#[cfg(feature = "clash-text")]
#[tokio::test]
async fn classical_program_binds_referenced_blocks_and_propagates_damage() {
	use geosite_rs::{Domain, GeoSite, GeoSiteList, encode_geosite};
	let sites = encode_geosite(GeoSiteList {
		entry: vec![GeoSite {
			country_code: "TEST".to_owned(),
			domain: vec![Domain {
				r#type: 2,
				value: "example.org".into(),
				..Default::default()
			}],
		}],
	});
	let dir = tempfile::tempdir().unwrap();
	let path = dir.path().join("geo.cache");
	let format = Format::ClashText(wind_geodata::ClashBehavior::Classical);
	let raw = b"AND,((GEOSITE,test),(DOMAIN-WILDCARD,*.example.org),(DST-PORT,443))";
	let build = || {
		GeoData::builder()
			.geosite_dat(&sites)
			.rule_set_bytes("group", format, raw)
			.build_and_open(&path)
			.unwrap()
	};
	drop(build());
	let bytes = std::fs::read(&path).unwrap();
	let compile = |db| {
		AclEngine::builder("direct")
			.geodata(Arc::new(db))
			.clash_rules(["NOT,((RULE-SET,group)),REJECT"])
			.unwrap()
			.build()
	};
	// Memory-only imports must bind their external selectors against the
	// supplied database. Without it, a negated rule would accept a missing
	// GeoSite as a definite miss.
	let imported = || {
		AclEngine::builder("direct")
			.rule_set_bytes("group", format, raw)
			.unwrap()
			.clash_rules(["NOT,((RULE-SET,group)),REJECT"])
			.unwrap()
	};
	assert!(imported().build().is_err());
	let selectors = GeoData::builder().geosite_dat(&sites).build().unwrap();
	for engine in [
		compile(GeoData::open(&path).unwrap()).unwrap(),
		imported().geodata(Arc::new(selectors)).build().unwrap(),
	] {
		assert!(matches!(
			engine
				.route(RouteRequest::Flow(&request("WWW.Example.ORG.", 443)))
				.await
				.unwrap()
				.action,
			RouteAction::Forward(_)
		));
		assert!(matches!(
			engine
				.route(RouteRequest::Flow(&request("example.org", 443)))
				.await
				.unwrap()
				.action,
			RouteAction::Reject(_)
		));
	}
	let start = (96 + u64::from_le_bytes(bytes[48..56].try_into().unwrap()) as usize).next_multiple_of(16);
	// The only blocks are the referenced site and the program. The last
	// aligned chunk starts inside the program, before any trailing padding.
	for offset in [start, bytes.len() - 16] {
		let mut damaged = bytes.clone();
		damaged[offset] ^= 1;
		std::fs::write(&path, damaged).unwrap();
		let db = GeoData::open(&path).unwrap();
		assert!(db.has_rule_set("group"));
		assert!(compile(db).is_err());
	}
	assert!(compile(build()).is_ok());
}

#[cfg(any(feature = "clash-text", feature = "clash-yaml"))]
#[tokio::test]
async fn classical_flat_and_explicit_or_have_identical_verdicts() {
	use wind_geodata::ClashBehavior::Classical;
	for (line, target, miss) in [
		(
			r"DOMAIN-REGEX,^API\.test$",
			TargetAddr::Domain("API.test.".into(), 443),
			TargetAddr::Domain("api.test".into(), 443),
		),
		(
			"IP-CIDR6,::ffff:192.0.2.0/120",
			TargetAddr::IPv6("::ffff:192.0.2.1".parse().unwrap(), 443),
			TargetAddr::IPv4("192.0.2.1".parse().unwrap(), 443),
		),
	] {
		let mut flow = request("api.test", 443);
		flow.target = target;
		let mut other = request("other.test", 443);
		other.target = miss;
		let nested = format!("OR,(({line}),(DST-PORT,80))");
		for lines in [&[line, "DST-PORT,80"][..], &[nested.as_str()][..]] {
			for (format, input) in [
				#[cfg(feature = "clash-text")]
				(Format::ClashText(Classical), lines.join("\n")),
				#[cfg(feature = "clash-yaml")]
				(
					Format::ClashYaml(Classical),
					format!("payload:\n  - '{}'\n", lines.join("'\n  - '")),
				),
			] {
				for engine in engines("deny", format, input.as_bytes()) {
					assert!(
						matches!(
							engine.route(RouteRequest::Flow(&flow)).await.unwrap().action,
							RouteAction::Reject(_)
						),
						"{format:?} {input}"
					);
					assert_eq!(
						engine.route(RouteRequest::Flow(&other)).await.unwrap().action,
						RouteAction::Forward("direct".into()),
						"{format:?} {input}"
					);
				}
			}
		}
	}
}

#[cfg(any(feature = "clash-text", feature = "clash-yaml"))]
#[tokio::test]
async fn mixed_classical_destination_union_matches_before_dns() {
	use wind_geodata::ClashBehavior::Classical;
	for (format, input) in [
		#[cfg(feature = "clash-text")]
		(
			Format::ClashText(Classical),
			"DOMAIN-REGEX,^API[.]test$\nIP-CIDR,192.0.2.0/24",
		),
		#[cfg(feature = "clash-text")]
		(
			Format::ClashText(Classical),
			"OR,((DOMAIN-REGEX,^API[.]test$),(IP-CIDR,192.0.2.0/24))",
		),
		#[cfg(feature = "clash-yaml")]
		(
			Format::ClashYaml(Classical),
			"payload: ['DOMAIN-REGEX,^API[.]test$', 'IP-CIDR,192.0.2.0/24']",
		),
		#[cfg(feature = "clash-yaml")]
		(
			Format::ClashYaml(Classical),
			"payload: ['OR,((DOMAIN-REGEX,^API[.]test$),(IP-CIDR,192.0.2.0/24))']",
		),
	] {
		let build = |rule| {
			AclEngine::builder("direct")
				.rule_set_bytes("deny", format, input.as_bytes())
				.unwrap()
				.clash_rules([rule])
				.unwrap()
				.build()
				.unwrap()
		};
		let engine = build("RULE-SET,deny,REJECT");
		assert!(matches!(
			engine
				.route(RouteRequest::Flow(&request("API.test", 443)))
				.await
				.unwrap()
				.action,
			RouteAction::Reject(_)
		));
		let other = request("api.test", 443);
		assert!(
			engine
				.route(RouteRequest::Flow(&other))
				.await
				.unwrap_err()
				.to_string()
				.contains("resolver")
		);
		let local = build("RULE-SET,deny,REJECT,no-resolve");
		assert_eq!(
			local.route(RouteRequest::Flow(&other)).await.unwrap().action,
			RouteAction::Forward("direct".into())
		);
		let mut known = other;
		known.target = TargetAddr::IPv4("192.0.2.1".parse().unwrap(), 443);
		assert!(matches!(
			local.route(RouteRequest::Flow(&known)).await.unwrap().action,
			RouteAction::Reject(_)
		));
	}
}
