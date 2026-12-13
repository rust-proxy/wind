use std::{
	fmt::Write,
	hint::black_box,
	pin::pin,
	sync::Arc,
	task::{Context, Poll, Waker},
};

use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use geosite_rs::{Cidr, Domain, GeoIp, GeoIpList, GeoSite, GeoSiteList, domain::Type, encode_geoip, encode_geosite};
use wind_acl::{AclEngine, Ruleset, compile};
use wind_core::{
	FlowContext, RouteAction, Router,
	hooks::Protocol,
	rule::{MatchContext, NetworkType, Rule},
	types::TargetAddr,
};
use wind_geodata::GeoData;

fn port_map(c: &mut Criterion) {
	let mut config = String::new();
	for port in 8000..8064 {
		let outbound = if port % 2 == 0 { "even" } else { "odd" };
		writeln!(config, "DST-PORT,{port},{outbound}").unwrap();
	}
	let rules = Rule::parse_rules(&config).into_iter().collect::<Result<Vec<_>, _>>().unwrap();
	let input = Ruleset::from_rules(rules, "fallback");
	let compiled = compile(input.clone());
	assert_eq!(compiled.maps.len(), 1);
	assert_eq!(compiled.maps[0].entries.len(), 64);

	c.bench_function("acl/compile/64_disjoint_ports", |b| {
		b.iter_batched(|| input.clone(), compile, BatchSize::SmallInput)
	});
	for (case, port, expected) in [
		("first_hit", 8000, "even"),
		("last_hit", 8063, "odd"),
		("miss", 9000, "fallback"),
	] {
		let ctx = MatchContext {
			dst_port: Some(port),
			..Default::default()
		};
		assert!(matches!(compiled.route(&ctx), RouteAction::Forward(ref name) if name == expected));
		c.bench_function(&format!("acl/route/port_map/{case}"), |b| {
			b.iter(|| compiled.route(black_box(&ctx)))
		});
	}
}

fn flow(target: TargetAddr) -> FlowContext {
	FlowContext {
		target,
		network: NetworkType::Tcp,
		source: None,
		inbound_tag: Arc::from("bench"),
		protocol: Protocol::Socks5,
		user: None,
		inbound_port: None,
		inbound_type: None,
	}
}

// None of these rules requires DNS. Poll once without timing an executor.
fn route<'a>(engine: &'a AclEngine, ctx: &FlowContext) -> RouteAction<'a> {
	let Poll::Ready(action) = pin!(engine.route(ctx)).poll(&mut Context::from_waker(Waker::noop())) else {
		panic!("routing without DNS should complete synchronously");
	};
	action.unwrap()
}

fn site_engine(count: usize, width: usize) -> AclEngine {
	let sites = GeoSiteList {
		entry: (0..count)
			.map(|i| GeoSite {
				country_code: format!("group{i:02}"),
				domain: vec![Domain {
					r#type: Type::Domain as i32,
					value: format!("site{i:0width$}.test"),
					..Default::default()
				}],
			})
			.collect(),
	};
	let rules = (0..sites.entry.len()).map(|i| format!("GEOSITE,group{i:02},out{i:02}"));
	let geo = GeoData::from_bytes(&encode_geosite(sites), &[]).unwrap();
	AclEngine::builder("fallback")
		.clash_rules(rules)
		.unwrap()
		.geodata(Arc::new(geo))
		.build()
		.unwrap()
}

fn geosite_chain(c: &mut Criterion) {
	let engine = site_engine(16, 2);
	let dispatch = |ctx: &FlowContext| {
		let Poll::Ready(result) = pin!(engine.route_with_target(ctx)).poll(&mut Context::from_waker(Waker::noop())) else {
			panic!("GeoSite-only dispatch should complete synchronously");
		};
		result.unwrap()
	};
	for (case, host, expected) in [
		("first_hit", "www.site00.test", "out00"),
		("first_hit_mixed_case", "WWW.Site00.Test", "out00"),
		("last_hit", "www.site15.test", "out15"),
		("last_hit_mixed_case", "WWW.Site15.Test", "out15"),
		("miss", "www.site16.test", "fallback"),
		("miss_mixed_case", "WWW.Site16.Test", "fallback"),
	] {
		let ctx = flow(TargetAddr::Domain(host.into(), 443));
		assert!(matches!(route(&engine, &ctx), RouteAction::Forward(ref name) if name == expected));
		assert!(matches!(dispatch(&ctx), (RouteAction::Forward(std::borrow::Cow::Borrowed(name)), None) if name == expected));
		c.bench_function(&format!("acl/route/geosite_16/{case}"), |b| {
			b.iter(|| route(&engine, black_box(&ctx)))
		});
		c.bench_function(&format!("acl/dispatch/geosite_16/{case}"), |b| {
			b.iter(|| dispatch(black_box(&ctx)))
		});
	}
}

fn ip_engine(count: u16) -> AclEngine {
	let ips = GeoIpList {
		entry: (0..count)
			.map(|i| GeoIp {
				country_code: format!("group{i:02}"),
				cidr: vec![Cidr {
					ip: vec![10, i as u8, (i >> 8) as u8, 0],
					prefix: 24,
				}],
				..Default::default()
			})
			.collect(),
	};
	let rules = (0..ips.entry.len()).map(|i| format!("GEOIP,group{i:02},out{i:02},no-resolve"));
	let geo = GeoData::from_bytes(&[], &encode_geoip(ips)).unwrap();
	AclEngine::builder("fallback")
		.clash_rules(rules)
		.unwrap()
		.geodata(Arc::new(geo))
		.build()
		.unwrap()
}

fn geoip_chain(c: &mut Criterion) {
	let engine = ip_engine(16);
	for (case, subnet, expected) in [("first_hit", 0, "out00"), ("last_hit", 15, "out15"), ("miss", 16, "fallback")] {
		let ctx = flow(TargetAddr::IPv4([10, subnet, 0, 1].into(), 443));
		assert!(matches!(route(&engine, &ctx), RouteAction::Forward(ref name) if name == expected));
		c.bench_function(&format!("acl/route/geoip_16/{case}"), |b| {
			b.iter(|| route(&engine, black_box(&ctx)))
		});
	}
}

fn chain_scaling(c: &mut Criterion) {
	for count in [4u16, 16, 64, 256, 1024] {
		// Keep host lengths identical so a miss must probe the suffix index.
		let sites = site_engine(count.into(), 4);
		let ips = ip_engine(count);
		for (case, i) in [("first", 0), ("last", count - 1), ("miss", 4096)] {
			let expected = if i < count { format!("out{i:02}") } else { "fallback".into() };
			for (kind, engine, target) in [
				("site", &sites, TargetAddr::Domain(format!("www.site{i:04}.test"), 443)),
				("ip", &ips, TargetAddr::IPv4([10, i as u8, (i >> 8) as u8, 1].into(), 443)),
			] {
				let ctx = flow(target);
				assert!(matches!(route(engine, &ctx), RouteAction::Forward(ref name) if name == &expected));
				c.bench_function(&format!("acl/scale/{kind}/{case}/{count}"), |b| {
					b.iter(|| route(engine, black_box(&ctx)))
				});
			}
		}
	}
}

criterion_group!(benches, port_map, geosite_chain, geoip_chain, chain_scaling);
criterion_main!(benches);
