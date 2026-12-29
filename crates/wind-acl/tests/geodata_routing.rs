//! End-to-end check that `GEOIP` / `GEOSITE` rules actually match once a
//! geodata database is wired into the engine. Before the geodata was wired in,
//! these rules compiled but never matched (fail-open); this test guards against
//! that regression.

use std::{borrow::Cow, sync::Arc};

use geosite_rs::{Cidr, Domain, GeoIp, GeoIpList, GeoSite, GeoSiteList, encode_geoip, encode_geosite};
use wind_acl::{AclEngine, Ruleset};
use wind_core::{FlowContext, RouteAction, RouteDecision, RouteRequest, Router, hooks::Protocol, types::TargetAddr};
use wind_geodata::GeoData;
use wind_rule::{MatchContext, NetworkType, Rule};

/// Minimal [`FlowContext`] for a plain TCP connection with no client metadata.
fn fc(target: &TargetAddr) -> FlowContext {
	FlowContext {
		target: target.clone(),
		network: NetworkType::Tcp,
		source: None,
		inbound_tag: Arc::from("test"),
		protocol: Protocol::Tuic,
		user: None,
		inbound_port: None,
		inbound_type: None,
	}
}

fn build_geodata() -> (tempfile::TempPath, Arc<GeoData>) {
	let geosite = GeoSiteList {
		entry: vec![GeoSite {
			country_code: "GOOGLE".to_string(),
			// type 2 = Domain → suffix match (also matches subdomains).
			domain: vec![Domain {
				r#type: 2,
				value: "google.com.".to_string(),
				..Default::default()
			}],
		}],
	};
	let geoip = GeoIpList {
		entry: vec![GeoIp {
			country_code: "CN".to_string(),
			cidr: vec![Cidr {
				ip: [1, 2, 3, 0].to_vec(),
				prefix: 24,
			}],
			..Default::default()
		}],
	};
	let tmp = tempfile::NamedTempFile::new().unwrap().into_temp_path();
	let geo = GeoData::open_or_build(&encode_geosite(geosite), &encode_geoip(geoip), &tmp).unwrap();
	(tmp, Arc::new(geo))
}

// A one-node MaxMind DB with a record per half of the address space.
// Keep fixtures synthetic so these tests need no database files or network.
fn mmdb(kind: &str, family: u8, left: &[u8], right: &[u8]) -> Vec<u8> {
	fn string(s: &str) -> Vec<u8> {
		assert!(s.len() < 29);
		[&[0x40 + s.len() as u8][..], s.as_bytes()].concat()
	}
	let mut bytes = vec![0, 0, 17, 0, 0, 17 + left.len() as u8];
	bytes.extend([0; 16]);
	bytes.extend(left);
	bytes.extend(right);
	bytes.extend(b"\xab\xcd\xefMaxMind.com\xe9");
	for (key, value) in [
		("binary_format_major_version", vec![0xa1, 2]),
		("binary_format_minor_version", vec![0xa0]),
		("build_epoch", vec![1, 2, 1]),
		("database_type", string(kind)),
		("description", vec![0xe0]),
		("ip_version", vec![0xa1, family]),
		("languages", vec![0, 4]),
		("node_count", vec![0xc1, 1]),
		("record_size", vec![0xa1, 24]),
	] {
		bytes.extend(string(key));
		bytes.extend(value);
	}
	bytes
}

fn asn_record(number: u32) -> Vec<u8> {
	let mut bytes = b"\xe1\x58autonomous_system_number\xc4".to_vec();
	bytes.extend(number.to_be_bytes());
	bytes
}

#[tokio::test]
async fn mmdb_sources_bind_in_both_directions_and_preserve_bucket_rows() {
	let country = mmdb(
		"GeoLite2-Country",
		4,
		b"\xe1\x47country\xe1\x48iso_code\x42US",
		b"\xe1\x47country\xe1\x48iso_code\x42JP",
	);
	let asn = mmdb("GeoLite2-ASN", 4, &asn_record(64512), &asn_record(64513));
	let asn6 = mmdb("GeoLite2-ASN", 6, &asn_record(65536), &asn_record(u32::MAX));
	assert!(GeoData::builder().asn_mmdb(&country).build().is_err());
	assert!(GeoData::builder().geoip_mmdb(&asn).build().is_err());
	let tmp = tempfile::tempdir().unwrap();
	let path = tmp.path().join("geo.cache");
	let db = Arc::new(
		GeoData::builder()
			.geoip_mmdb(&country)
			.asn_mmdb(&asn)
			.asn_mmdb(&asn6)
			.open_or_build(&path)
			.unwrap(),
	);
	let low = "1.1.1.1".parse().unwrap();
	let high = "192.0.2.1".parse().unwrap();
	assert!(db.geoip_lookup()("us", low));
	assert!(db.geoip_lookup()("JP", high));
	assert!(db.asn_lookup()(64512, low));
	assert!(!db.asn_lookup()(64513, low));
	assert!(db.asn_lookup()(64513, "::ffff:192.0.2.1".parse().unwrap()));
	assert!(db.asn_lookup()(65536, "2001:db8::1".parse().unwrap()));
	assert!(db.asn_lookup()(u32::MAX, "ffff::1".parse().unwrap()));
	assert!(db.try_bind_asn(64514).unwrap().is_none());
	let asn_lookup = db.asn_lookup();
	assert!(Rule::parse("IP-ASN,64513,hit").unwrap().matches(&MatchContext {
		dst_ip: Some(high),
		asn_lookup: Some(&asn_lookup),
		..Default::default()
	}));
	for db in [db.clone(), Arc::new(GeoData::open(&path).unwrap())] {
		let engine = AclEngine::builder("miss")
			.geodata(db)
			.clash_rules([
				"SRC-IP-ASN,64512,src",
				"IP-ASN,64512,low",
				"IP-ASN,64513,high",
				"GEOIP,JP,country",
			])
			.unwrap()
			.build()
			.unwrap();
		let mut flow = fc(&TargetAddr::IPv4("192.0.2.1".parse().unwrap(), 443));
		assert_eq!(
			engine.route(RouteRequest::Flow(&flow)).await.unwrap().action,
			RouteAction::Forward("high".into())
		);
		flow.source = Some("1.1.1.1:5000".parse().unwrap());
		assert_eq!(
			engine.route(RouteRequest::Flow(&flow)).await.unwrap().action,
			RouteAction::Forward("src".into())
		);
	}
	let db = Arc::new(GeoData::open(&path).unwrap());
	let engine = AclEngine::builder("miss")
		.geodata(db)
		.clash_rules(["GEOIP,US,low", "IP-ASN,64513,high", "IP-ASN,64512,other", "GEOIP,JP,last"])
		.unwrap()
		.build()
		.unwrap();
	assert_eq!(
		engine
			.route(RouteRequest::Flow(&fc(&TargetAddr::IPv4("192.0.2.1".parse().unwrap(), 443))))
			.await
			.unwrap()
			.action,
		RouteAction::Forward("high".into())
	);
}

#[test]
fn meta_and_sing_country_encodings_allow_multiple_tags() {
	let meta = mmdb("Meta-geoip0", 4, b"\x02\x04\x42cn\x43ads", b"\x42jp");
	let sing = mmdb("sing-geoip", 4, b"\x42us", b"\x42ca");
	let db = GeoData::builder().geoip_mmdb(&meta).geoip_mmdb(&sing).build().unwrap();
	for tag in ["CN", "ADS", "US"] {
		assert!(db.geoip_lookup()(tag, "10.0.0.1".parse().unwrap()));
	}
	assert!(db.geoip_lookup()("jp", "192.0.2.1".parse().unwrap()));
}

#[tokio::test]
async fn rule_sets_bind_before_dns_respect_no_resolve_and_preserve_negation() {
	use wind_geodata::RuleSet;
	let db = Arc::new(
		GeoData::builder()
			.rule_set("early", RuleSet::new().domain("first.example"))
			.rule_set("net", RuleSet::new().ip_cidr("10.0.0.0/8".parse().unwrap()))
			.rule_set(
				"mixed",
				RuleSet::new()
					.domain_suffix("example.org")
					.ip_cidr("192.0.2.0/24".parse().unwrap()),
			)
			.build()
			.unwrap(),
	);
	let engine = AclEngine::builder("miss")
		.geodata(db.clone())
		.clash_rules([
			"RULE-SET,early,first",
			"RULE-SET,net,skip,no-resolve",
			"RULE-SET,Mixed,middle",
			"DOMAIN,other.test,late",
		])
		.unwrap()
		.build()
		.unwrap();
	let domain = |s: &str| fc(&TargetAddr::Domain(s.into(), 443));
	assert_eq!(
		engine
			.route(RouteRequest::Flow(&domain("FIRST.example.")))
			.await
			.unwrap()
			.action,
		RouteAction::Forward("first".into())
	);
	assert_eq!(
		engine
			.route(RouteRequest::Flow(&domain("www.example.org")))
			.await
			.unwrap()
			.action,
		RouteAction::Forward("middle".into())
	);
	assert!(
		engine
			.route(RouteRequest::Flow(&domain("other.test")))
			.await
			.unwrap_err()
			.to_string()
			.contains("resolver")
	);
	let ip = fc(&TargetAddr::IPv4("192.0.2.1".parse().unwrap(), 443));
	assert_eq!(
		engine.route(RouteRequest::Flow(&ip)).await.unwrap().action,
		RouteAction::Forward("middle".into())
	);
	let neg = AclEngine::builder("hit")
		.geodata(db.clone())
		.clash_rules(["NOT,((RULE-SET,mixed)),REJECT"])
		.unwrap()
		.build()
		.unwrap();
	assert_eq!(
		neg.route(RouteRequest::Flow(&ip)).await.unwrap().action,
		RouteAction::Forward("hit".into())
	);
	assert!(matches!(
		neg.route(RouteRequest::Flow(&fc(&TargetAddr::IPv4(
			"203.0.113.1".parse().unwrap(),
			443
		))))
		.await
		.unwrap()
		.action,
		RouteAction::Reject(_)
	));
	let lookup = db.rule_set_lookup();
	assert!(Rule::parse("RULE-SET,mixed,hit").unwrap().matches(&MatchContext {
		domain: Some("example.org"),
		rule_set_lookup: Some(&lookup),
		..Default::default()
	}));
	assert!(
		AclEngine::builder("miss")
			.geodata(db.clone())
			.clash_rules(["NOT,((RULE-SET,missing)),REJECT"])
			.unwrap()
			.build()
			.is_err()
	);
}

#[test]
fn damaged_asn_and_set_are_rejected_only_when_referenced() {
	let tmp = tempfile::tempdir().unwrap();
	let path = tmp.path().join("geo.cache");
	let asn = mmdb("GeoLite2-ASN", 4, &asn_record(64512), &asn_record(65536));
	drop(
		GeoData::builder()
			.asn_mmdb(&asn)
			.rule_set("bad", wind_geodata::RuleSet::new().domain("bad.example"))
			.build_and_open(&path)
			.unwrap(),
	);
	let mut bytes = std::fs::read(&path).unwrap();
	for key in [b"bad.example".as_slice(), b"0000FC00".as_slice()] {
		// Adjacent ASN bucket names in the directory can also spell the row
		// key. The block follows the directory.
		let at = bytes.windows(key.len()).rposition(|w| w == key).unwrap();
		bytes[at] ^= 1;
	}
	std::fs::write(&path, bytes).unwrap();
	let db = Arc::new(GeoData::open(&path).unwrap());
	let compile = |line| {
		AclEngine::builder("miss")
			.geodata(db.clone())
			.clash_rules([line])
			.unwrap()
			.build()
	};
	assert!(compile("IP-ASN,65536,REJECT").is_ok());
	for line in ["NOT,((RULE-SET,bad)),REJECT", "SRC-IP-ASN,64512,REJECT"] {
		assert!(compile(line).err().unwrap().to_string().contains("checksum mismatch"));
	}
}

#[test]
fn corrupt_blocks_fail_policy_compilation_even_under_negation() {
	let (path, db) = build_geodata();
	drop(db);
	let mut bytes = std::fs::read(&path).unwrap();
	let offset = bytes.windows(10).position(|s| s == b"google.com").unwrap();
	bytes[offset] ^= 1;
	std::fs::write(&path, &bytes).unwrap();
	let db = Arc::new(GeoData::open(&path).unwrap());
	let compile = |line| {
		AclEngine::builder("direct")
			.geodata(db.clone())
			.clash_rules([line])
			.unwrap()
			.build()
	};
	assert!(compile("GEOIP,cn,REJECT,no-resolve").is_ok());
	assert!(compile("GEOSITE,missing,REJECT").is_ok());
	for rule in ["GEOSITE,google,REJECT", "NOT,((GEOSITE,google)),REJECT"] {
		let error = compile(rule).err().unwrap().to_string();
		assert!(error.contains("GOOGLE") && error.contains("checksum mismatch"), "{error}");
	}
}

#[tokio::test]
async fn geoip_rule_matches_when_geodata_is_wired() {
	let (_tmp, geo) = build_geodata();
	let engine = AclEngine::builder("direct")
		.apernet_acl_str("reject(geoip:cn)")
		.unwrap()
		.geodata(geo)
		.build()
		.unwrap();

	// 1.2.3.4 is in the CN block → rejected.
	let cn = TargetAddr::IPv4("1.2.3.4".parse().unwrap(), 443);
	assert!(
		matches!(
			engine.route(RouteRequest::Flow(&fc(&cn))).await.unwrap().action,
			RouteAction::Reject(_)
		),
		"CN IP should be rejected by geoip:cn"
	);

	let numeric = TargetAddr::Domain("1.2.3.4".into(), 443);
	assert!(matches!(
		engine.route(RouteRequest::Flow(&fc(&numeric))).await.unwrap().action,
		RouteAction::Reject(_)
	));

	// 9.9.9.9 is outside CN → falls through to the default outbound.
	let other = TargetAddr::IPv4("9.9.9.9".parse().unwrap(), 443);
	assert!(
		matches!(engine.route(RouteRequest::Flow(&fc(&other))).await.unwrap().action, RouteAction::Forward(o) if o == "direct"),
		"non-CN IP should reach the default outbound"
	);
}

#[tokio::test]
async fn geosite_rule_matches_when_geodata_is_wired() {
	let (_tmp, geo) = build_geodata();
	let engine = AclEngine::builder("direct")
		.apernet_acl_str("reject(geosite:google)")
		.unwrap()
		.geodata(geo)
		.build()
		.unwrap();

	let g = TargetAddr::Domain("mail.google.com".to_string(), 443);
	assert!(
		matches!(
			engine.route(RouteRequest::Flow(&fc(&g))).await.unwrap().action,
			RouteAction::Reject(_)
		),
		"google.com subdomain should be rejected by geosite:google"
	);

	let other = TargetAddr::Domain("example.com".to_string(), 443);
	assert!(
		matches!(engine.route(RouteRequest::Flow(&fc(&other))).await.unwrap().action, RouteAction::Forward(o) if o == "direct"),
		"non-google domain should reach the default outbound"
	);
}

#[tokio::test]
async fn dispatch_borrows_verdict_text_and_only_replaces_changed_targets() {
	let (_tmp, geo) = build_geodata();
	let engine = AclEngine::builder("fallback")
		.clash_rules(["GEOSITE,google,proxy", "GEOIP,cn,REJECT,no-resolve"])
		.unwrap()
		.geodata(geo)
		.build()
		.unwrap();
	let mut ctx = fc(&TargetAddr::Domain("Mail.Google.Com.".into(), 443));
	assert!(matches!(
		engine.route(RouteRequest::Flow(&ctx)).await.unwrap(),
		RouteDecision {
			action: RouteAction::Forward(Cow::Borrowed("proxy")),
			checked_target: None
		}
	));
	ctx.network = NetworkType::Udp;
	assert_eq!(
		engine
			.route(RouteRequest::UdpPacket(&ctx))
			.await
			.and_then(RouteDecision::into_udp_target)
			.unwrap(),
		None
	);
	ctx.target = TargetAddr::Domain("1.2.3.4".into(), 443);
	let pinned = TargetAddr::IPv4("1.2.3.4".parse().unwrap(), 443);
	let RouteDecision {
		action,
		checked_target: replacement,
	} = engine.route(RouteRequest::Flow(&ctx)).await.unwrap();
	assert!(matches!(action, RouteAction::Reject(Cow::Borrowed(_))));
	assert_eq!(replacement, Some(pinned.clone()));
	assert!(
		engine
			.route(RouteRequest::UdpPacket(&ctx))
			.await
			.and_then(RouteDecision::into_udp_target)
			.is_err()
	);
	let RouteDecision {
		action,
		checked_target: replacement,
	} = engine
		.route(RouteRequest::Sniffed {
			context: &ctx,
			domain: "mail.google.com",
		})
		.await
		.unwrap();
	assert!(matches!(action, RouteAction::Forward(Cow::Borrowed("proxy"))));
	assert_eq!(replacement, Some(pinned));
	ctx.target = TargetAddr::Domain("192.0.2.1.".into(), 53);
	assert_eq!(
		engine
			.route(RouteRequest::UdpPacket(&ctx))
			.await
			.and_then(RouteDecision::into_udp_target)
			.unwrap(),
		Some(TargetAddr::IPv4("192.0.2.1".parse().unwrap(), 53))
	);
}

#[tokio::test]
async fn geosite_attribute_filters_reach_regex_rules_in_both_acl_dialects() {
	let sites = encode_geosite(GeoSiteList {
		entry: vec![GeoSite {
			country_code: "MEDIA".into(),
			domain: vec![
				Domain {
					r#type: 1,
					value: r"^edge[0-9]+\.test$".into(),
					attribute: ["ads", "CN"]
						.map(|key| geosite_rs::domain::Attribute {
							key: key.into(),
							typed_value: None,
						})
						.into(),
				},
				Domain {
					r#type: 3,
					value: "other.test".into(),
					..Default::default()
				},
			],
		}],
	});
	let db = Arc::new(GeoData::from_bytes(&sites, &[]).unwrap());
	for builder in [
		AclEngine::builder("direct")
			.apernet_acl_str("reject(geosite:media@cn@ads)")
			.unwrap(),
		AclEngine::builder("direct")
			.clash_rules(["GEOSITE,Media@ADS@cn,REJECT"])
			.unwrap(),
	] {
		let engine = builder.geodata(db.clone()).build().unwrap();
		for (host, reject) in [("Edge42.Test.", true), ("other.test", false), ("edge.test", false)] {
			let target = TargetAddr::Domain(host.into(), 443);
			assert_eq!(
				matches!(
					engine.route(RouteRequest::Flow(&fc(&target))).await.unwrap().action,
					RouteAction::Reject(_)
				),
				reject,
				"{host}"
			);
		}
	}
}

#[tokio::test]
async fn reverse_geoip_applies_to_source_and_destination_rules() {
	let ips = encode_geoip(GeoIpList {
		entry: vec![GeoIp {
			country_code: "OUTSIDE".into(),
			cidr: vec![Cidr {
				ip: vec![192, 0, 2, 0],
				prefix: 24,
			}],
			reverse_match: true,
		}],
	});
	let engine = AclEngine::builder("direct")
		.clash_rules(["SRC-GEOIP,outside,REJECT", "GEOIP,outside,REJECT"])
		.unwrap()
		.geodata(Arc::new(GeoData::from_bytes(&[], &ips).unwrap()))
		.build()
		.unwrap();
	for (src, dst, reject) in [
		("192.0.2.1:1234", "192.0.2.2", false),
		("192.0.2.1:1234", "198.51.100.1", true),
		("[2001:db8::1]:1234", "192.0.2.2", true),
	] {
		let mut ctx = fc(&TargetAddr::IPv4(dst.parse().unwrap(), 443));
		ctx.source = Some(src.parse().unwrap());
		assert_eq!(
			matches!(
				engine.route(RouteRequest::Flow(&ctx)).await.unwrap().action,
				RouteAction::Reject(_)
			),
			reject
		);
	}
}

#[tokio::test]
async fn indexed_runs_preserve_mixed_priority_and_fallthrough() {
	let (_tmp, db) = build_geodata();
	let lines = [
		"DOMAIN,first.google.com,before",
		"SRC-GEOIP,cn,source",
		"GEOSITE,missing,REJECT",
		"GEOSITE,google,site",
		"GEOIP,cn,REJECT,no-resolve",
		"GEOSITE,google,shadowed",
		"DOMAIN,later.test,between",
		"GEOIP,cn,too-late,no-resolve",
		"GEOSITE,google,too-late",
		"SRC-GEOIP,cn,too-late",
		"GEOSITE,google,too-late",
		"DOMAIN,finish.test,after",
	];
	let parse = || lines.map(|line| Rule::parse(line).unwrap());
	let reference = Ruleset::from_rules(parse().into(), "fallback");
	let engine = AclEngine::builder("fallback")
		.rules(parse())
		.geodata(db.clone())
		.build()
		.unwrap();
	let site = db.geosite_lookup();
	let ip = db.geoip_lookup();
	for target in [
		TargetAddr::IPv4([1, 2, 3, 4].into(), 443),
		TargetAddr::IPv6("::ffff:1.2.3.4".parse().unwrap(), 443),
		TargetAddr::IPv4([192, 0, 2, 1].into(), 443),
	] {
		for source in [None, Some("1.2.3.5:1234".parse().unwrap())] {
			let mut flow = fc(&target);
			flow.source = source;
			for name in [
				"first.google.com",
				"Mail.Google.Com.",
				"later.test",
				"finish.test",
				"other.test",
			] {
				let mut ctx = MatchContext::default();
				flow.apply_to_match_context(&mut ctx);
				ctx.domain = Some(name);
				ctx.geosite_lookup = Some(&site);
				ctx.geoip_lookup = Some(&ip);
				let RouteDecision {
					action,
					checked_target: replacement,
				} = engine
					.route(RouteRequest::Sniffed {
						context: &flow,
						domain: name,
					})
					.await
					.unwrap();
				assert_eq!(action, reference.route(&ctx), "{target:?} {source:?} {name}");
				assert_eq!(replacement, None);
			}
		}
	}
}

#[tokio::test]
async fn indexed_runs_do_not_move_matches_across_dns() {
	let (_tmp, db) = build_geodata();
	let engine = AclEngine::builder("fallback")
		.clash_rules([
			"GEOSITE,google,early",
			"GEOIP,cn,skip,no-resolve",
			"SRC-GEOIP,cn,skip",
			"GEOSITE,google,skip",
			"GEOIP,cn,late",
			"GEOSITE,google,skip",
			"SRC-GEOIP,cn,skip",
			"GEOIP,cn,skip",
			"DOMAIN,other.test,after",
		])
		.unwrap()
		.geodata(db)
		.build()
		.unwrap();
	let domain = |name: &str| fc(&TargetAddr::Domain(name.into(), 443));
	assert_eq!(
		engine.route(RouteRequest::Flow(&domain("google.com"))).await.unwrap().action,
		RouteAction::Forward(Cow::Borrowed("early"))
	);
	// The unresolved destination must still require DNS before the later
	// DOMAIN.
	assert!(
		engine
			.route(RouteRequest::Flow(&domain("other.test")))
			.await
			.unwrap_err()
			.to_string()
			.contains("resolver")
	);
}

#[tokio::test]
async fn mixed_port_indexes_preserve_first_match_and_dns_boundary() {
	let (_tmp, db) = build_geodata();
	let lines = [
		"DST-PORT,80-443,web",
		"SRC-PORT,1000-2000,source",
		"GEOSITE,google,site",
		"DST-PORT,400-500,overlap",
		"SRC-PORT,0-1500,low",
		"DST-PORT,65535,REJECT",
		"GEOIP,cn,country",
		"DST-PORT,7000-8000,late",
		"SRC-PORT,9000,source-late",
		"DST-PORT,22,ssh",
	];
	let engine = AclEngine::builder("other")
		.geodata(db)
		.clash_rules(lines)
		.unwrap()
		.build()
		.unwrap();
	for (host, dst, src, target) in [
		("google.com", 443, Some(1234), "web"),
		("google.com", 444, Some(1234), "source"),
		("google.com", 444, None, "site"),
		("a.test", 444, Some(17), "overlap"),
		("a.test", 0, Some(0), "low"),
	] {
		let mut flow = fc(&TargetAddr::Domain(host.into(), dst));
		flow.source = src.map(|p| ([192, 0, 2, 1], p).into());
		assert_eq!(
			engine.route(RouteRequest::Flow(&flow)).await.unwrap().action,
			RouteAction::Forward(target.into())
		);
	}
	assert!(matches!(
		engine
			.route(RouteRequest::Flow(&fc(&TargetAddr::Domain("a.test".into(), 65535))))
			.await
			.unwrap()
			.action,
		RouteAction::Reject(_)
	));
	assert!(
		engine
			.route(RouteRequest::Flow(&fc(&TargetAddr::Domain("a.test".into(), 22))))
			.await
			.is_err()
	);
	for (ip, dst, target) in [
		([1, 2, 3, 4], 22, "country"),
		([192, 0, 2, 1], 22, "ssh"),
		([192, 0, 2, 1], 9, "other"),
	] {
		assert_eq!(
			engine
				.route(RouteRequest::Flow(&fc(&TargetAddr::IPv4(ip.into(), dst))))
				.await
				.unwrap()
				.action,
			RouteAction::Forward(target.into())
		);
	}
}

#[tokio::test]
async fn bound_chains_agree_with_ordered_callback_rules() {
	let (_tmp, db) = build_geodata();
	let lines = [
		"GEOSITE,google@missing,REJECT",
		"AND,((GEOSITE,google),(SRC-GEOIP,cn)),both",
		"GEOSITE,google,site",
		"GEOSITE,google,shadowed",
		"OR,((GEOIP,cn),(DOMAIN,other.test)),dst,no-resolve",
		"SRC-GEOIP,cn,src",
		"NOT,((GEOSITE,missing)),negated",
	];
	let parse = || lines.map(|line| Rule::parse(line).unwrap());
	let reference = Ruleset::from_rules(parse().into(), "fallback");
	let engine = AclEngine::builder("fallback")
		.rules(parse())
		.geodata(db.clone())
		.build()
		.unwrap();
	let unbound = AclEngine::builder("fallback").rules(parse()).build().unwrap();
	let site = db.geosite_lookup();
	let ip = db.geoip_lookup();
	for (target, from_cn, expected) in [
		(TargetAddr::Domain("Mail.Google.Com.".into(), 443), true, "both"),
		(TargetAddr::Domain("google.com".into(), 443), false, "site"),
		(TargetAddr::Domain("other.test".into(), 443), false, "dst"),
		(TargetAddr::IPv4([1, 2, 3, 4].into(), 443), true, "dst"),
		(TargetAddr::IPv4([192, 0, 2, 1].into(), 443), true, "src"),
		(TargetAddr::IPv4([192, 0, 2, 1].into(), 443), false, "negated"),
	] {
		let mut flow = fc(&target);
		flow.source = from_cn.then(|| "1.2.3.5:1234".parse().unwrap());
		let mut ctx = MatchContext::default();
		flow.apply_to_match_context(&mut ctx);
		assert_eq!(
			unbound.route(RouteRequest::Flow(&flow)).await.unwrap().action,
			reference.route(&ctx)
		);
		ctx.geosite_lookup = Some(&site);
		ctx.geoip_lookup = Some(&ip);
		let action = engine.route(RouteRequest::Flow(&flow)).await.unwrap().action;
		assert_eq!(action, reference.route(&ctx));
		assert_eq!(action, RouteAction::Forward(Cow::Borrowed(expected)));
	}
}

#[tokio::test]
async fn bound_nested_selectors_keep_the_original_name_across_routing_phases() {
	let (_tmp, db) = build_geodata();
	let engine = AclEngine::builder("direct")
		.clash_rules([
			"GEOSITE,missing,REJECT",
			"GEOSITE,google@missing,REJECT",
			"GEOIP,missing,REJECT",
			"NOT,((GEOSITE,Google)),REJECT",
			"SUB-RULE,((GEOSITE,google),(SRC-GEOIP,cn)),accepted",
		])
		.unwrap()
		.geodata(db)
		.build()
		.unwrap();
	let mut ctx = fc(&TargetAddr::IPv4("192.0.2.1".parse().unwrap(), 443));
	ctx.source = Some("1.2.3.4:1234".parse().unwrap());
	for (host, accepted) in [("Mail.Google.Com.", true), ("other.test", false)] {
		let action = engine
			.route(RouteRequest::Sniffed {
				context: &ctx,
				domain: host,
			})
			.await
			.unwrap()
			.action;
		assert_eq!(matches!(action, RouteAction::Forward(ref tag) if tag == "accepted"), accepted);
	}
}

#[tokio::test]
async fn geoip_rule_never_matches_without_geodata() {
	// Without geodata the rule compiles but cannot match: the CN IP falls
	// through to the default outbound (the fail-open the build-time warning
	// flags).
	let engine = AclEngine::builder("direct")
		.apernet_acl_str("reject(geoip:cn)")
		.unwrap()
		.build()
		.unwrap();

	let cn = TargetAddr::IPv4("1.2.3.4".parse().unwrap(), 443);
	assert!(
		matches!(engine.route(RouteRequest::Flow(&fc(&cn))).await.unwrap().action, RouteAction::Forward(o) if o == "direct"),
		"without geodata the geoip rule must not match"
	);
}

#[tokio::test]
async fn ordinary_absolute_and_sniffed_domains_share_the_same_policy() {
	let (_tmp, geo) = build_geodata();
	let engine = AclEngine::builder("direct")
		.clash_rules([
			"DOMAIN,exact.test.,REJECT",
			"DOMAIN-SUFFIX,suffix.test,REJECT",
			"GEOSITE,GOOGLE,REJECT",
		])
		.unwrap()
		.geodata(geo)
		.build()
		.unwrap();
	for name in ["exact.test", "x.suffix.test", "mail.google.com"] {
		for host in [name.to_owned(), format!("{name}.")] {
			let target = TargetAddr::Domain(host.clone(), 443);
			assert!(matches!(
				engine.route(RouteRequest::Flow(&fc(&target))).await.unwrap().action,
				RouteAction::Reject(_)
			));
			let ip = TargetAddr::IPv4("192.0.2.1".parse().unwrap(), 443);
			assert!(matches!(
				engine
					.route(RouteRequest::Sniffed {
						context: &fc(&ip),
						domain: &host
					})
					.await
					.unwrap()
					.action,
				RouteAction::Reject(_)
			));
			assert!(
				engine
					.route(RouteRequest::UdpPacket(&fc(&target)))
					.await
					.and_then(RouteDecision::into_udp_target)
					.is_err()
			);
		}
	}
	for host in [".", "bad..", "bad..example"] {
		assert!(matches!(
			engine
				.route(RouteRequest::Flow(&fc(&TargetAddr::Domain(host.into(), 443))))
				.await
				.unwrap()
				.action,
			RouteAction::Reject(_)
		));
	}
	let absolute = TargetAddr::Domain("allowed.test.".into(), 443);
	assert_eq!(
		engine
			.route(RouteRequest::UdpPacket(&fc(&absolute)))
			.await
			.and_then(RouteDecision::into_udp_target)
			.unwrap(),
		None
	);
}
