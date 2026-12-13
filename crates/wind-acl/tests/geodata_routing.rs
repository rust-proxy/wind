//! End-to-end check that `GEOIP` / `GEOSITE` rules actually match once a
//! geodata database is wired into the engine. Before the geodata was wired in,
//! these rules compiled but never matched (fail-open); this test guards against
//! that regression.

use std::{borrow::Cow, sync::Arc};

use geosite_rs::{Cidr, Domain, GeoIp, GeoIpList, GeoSite, GeoSiteList, encode_geoip, encode_geosite};
use wind_acl::{AclEngine, Ruleset};
use wind_core::{FlowContext, RouteAction, Router, hooks::Protocol, types::TargetAddr};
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
		matches!(engine.route(&fc(&cn)).await.unwrap(), RouteAction::Reject(_)),
		"CN IP should be rejected by geoip:cn"
	);

	let numeric = TargetAddr::Domain("1.2.3.4".into(), 443);
	assert!(matches!(engine.route(&fc(&numeric)).await.unwrap(), RouteAction::Reject(_)));

	// 9.9.9.9 is outside CN → falls through to the default outbound.
	let other = TargetAddr::IPv4("9.9.9.9".parse().unwrap(), 443);
	assert!(
		matches!(engine.route(&fc(&other)).await.unwrap(), RouteAction::Forward(o) if o == "direct"),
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
		matches!(engine.route(&fc(&g)).await.unwrap(), RouteAction::Reject(_)),
		"google.com subdomain should be rejected by geosite:google"
	);

	let other = TargetAddr::Domain("example.com".to_string(), 443);
	assert!(
		matches!(engine.route(&fc(&other)).await.unwrap(), RouteAction::Forward(o) if o == "direct"),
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
		engine.route_with_target(&ctx).await.unwrap(),
		(RouteAction::Forward(Cow::Borrowed("proxy")), None)
	));
	ctx.network = NetworkType::Udp;
	assert_eq!(engine.prepare_udp_target(&ctx).await.unwrap(), None);
	ctx.target = TargetAddr::Domain("1.2.3.4".into(), 443);
	let pinned = TargetAddr::IPv4("1.2.3.4".parse().unwrap(), 443);
	let (action, replacement) = engine.route_with_target(&ctx).await.unwrap();
	assert!(matches!(action, RouteAction::Reject(Cow::Borrowed(_))));
	assert_eq!(replacement, Some(pinned.clone()));
	assert!(engine.prepare_udp_target(&ctx).await.is_err());
	let (action, replacement) = engine.route_with_sniffed_domain(&ctx, "mail.google.com").await.unwrap();
	assert!(matches!(action, RouteAction::Forward(Cow::Borrowed("proxy"))));
	assert_eq!(replacement, Some(pinned));
	ctx.target = TargetAddr::Domain("192.0.2.1.".into(), 53);
	assert_eq!(
		engine.prepare_udp_target(&ctx).await.unwrap(),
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
				matches!(engine.route(&fc(&target)).await.unwrap(), RouteAction::Reject(_)),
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
		assert_eq!(matches!(engine.route(&ctx).await.unwrap(), RouteAction::Reject(_)), reject);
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
				let (action, replacement) = engine.route_with_sniffed_domain(&flow, name).await.unwrap();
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
		engine.route(&domain("google.com")).await.unwrap(),
		RouteAction::Forward(Cow::Borrowed("early"))
	);
	// The unresolved destination must still require DNS before the later
	// DOMAIN.
	assert!(
		engine
			.route(&domain("other.test"))
			.await
			.unwrap_err()
			.to_string()
			.contains("resolver")
	);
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
		assert_eq!(unbound.route(&flow).await.unwrap(), reference.route(&ctx));
		ctx.geosite_lookup = Some(&site);
		ctx.geoip_lookup = Some(&ip);
		let action = engine.route(&flow).await.unwrap();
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
		let action = engine.route_with_sniffed_domain(&ctx, host).await.unwrap().0;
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
		matches!(engine.route(&fc(&cn)).await.unwrap(), RouteAction::Forward(o) if o == "direct"),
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
			assert!(matches!(engine.route(&fc(&target)).await.unwrap(), RouteAction::Reject(_)));
			let ip = TargetAddr::IPv4("192.0.2.1".parse().unwrap(), 443);
			assert!(matches!(
				engine.route_with_sniffed_domain(&fc(&ip), &host).await.unwrap().0,
				RouteAction::Reject(_)
			));
			assert!(engine.prepare_udp_target(&fc(&target)).await.is_err());
		}
	}
	for host in [".", "bad..", "bad..example"] {
		assert!(matches!(
			engine.route(&fc(&TargetAddr::Domain(host.into(), 443))).await.unwrap(),
			RouteAction::Reject(_)
		));
	}
	let absolute = TargetAddr::Domain("allowed.test.".into(), 443);
	assert_eq!(engine.prepare_udp_target(&fc(&absolute)).await.unwrap(), None);
}
