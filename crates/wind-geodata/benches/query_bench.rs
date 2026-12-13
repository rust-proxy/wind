//! Fixed inputs keep both the index sizes and the matching paths stable across
//! runs.

use std::{
	hint::black_box,
	net::{IpAddr, Ipv6Addr},
	sync::Arc,
};

use criterion::{Criterion, criterion_group, criterion_main};
use geosite_rs::{
	Cidr, Domain, GeoIp, GeoIpList, GeoSite, GeoSiteList,
	domain::{Attribute, Type},
	encode_geoip, encode_geosite,
};
use wind_geodata::{GeoData, GeoSiteDomain};

fn domain(kind: Type, value: &str, keys: &[&str]) -> Domain {
	Domain {
		r#type: kind as i32,
		value: value.into(),
		attribute: keys
			.iter()
			.map(|key| Attribute {
				key: key.to_string(),
				..Default::default()
			})
			.collect(),
	}
}

fn sites() -> Vec<u8> {
	// Give each matcher its own category so a hit can't come from a different
	// index.
	let indexed = |kind| (0..4096).map(|i| domain(kind, &format!("site{i:04}.test"), &[])).collect();
	let mut entry = Vec::new();
	for (name, rules) in [
		("exact", indexed(Type::Full)),
		("suffix", indexed(Type::Domain)),
		("keyword", vec![domain(Type::Plain, "needle", &[])]),
		("regex", vec![domain(Type::Regex, r"^cdn[0-9]+\.test$", &[])]),
		(
			"media",
			vec![
				domain(Type::Full, "video.test", &["cn", "ads"]),
				domain(Type::Full, "music.test", &["cn"]),
			],
		),
	] {
		entry.push(GeoSite {
			country_code: name.into(),
			domain: rules,
		});
	}
	// Keep selector lookup nontrivial even for the small keyword and regex
	// groups.
	entry.extend((0..1024).map(|i| GeoSite {
		country_code: format!("group{i:04}"),
		domain: vec![domain(Type::Domain, &format!("group{i:04}.test"), &[])],
	}));
	encode_geosite(GeoSiteList { entry })
}

fn countries() -> Vec<u8> {
	// Leave a gap after each range so merging cannot turn a search into
	// a single comparison. Odd subnets miss in the same country.
	let entry = (0..=255u8)
		.map(|country| GeoIp {
			country_code: format!("region{country}"),
			reverse_match: country == 0,
			cidr: (0..=254u8)
				.step_by(2)
				.flat_map(|subnet| {
					[
						Cidr {
							ip: vec![10, country, subnet, 0],
							prefix: 24,
						},
						Cidr {
							ip: Ipv6Addr::new(0x2001, 0xdb8, country.into(), subnet.into(), 0, 0, 0, 0)
								.octets()
								.to_vec(),
							prefix: 64,
						},
					]
				})
				.collect(),
		})
		.collect();
	encode_geoip(GeoIpList { entry })
}

fn bench_geosite(c: &mut Criterion, geo: &Arc<GeoData>) {
	let lookup = geo.geosite_lookup();
	assert!(lookup("media", "music.test"));
	for (kind, selector, hit, miss) in [
		("exact", "exact", "site1731.test", "site173x.test"),
		("suffix", "suffix", "www.site1731.test", "www.site173x.test"),
		("keyword", "keyword", "myneedlecdn.test", "mybeetlecdn.test"),
		("regex", "regex", "cdn123.test", "cdnabc.test"),
		("attribute", "media@cn@ads", "video.test", "music.test"),
	] {
		let bound = geo.bind_geosite(selector).unwrap();
		for (case, host, expected) in [("hit", hit, true), ("miss", miss, false)] {
			assert_eq!(lookup(selector, host), expected, "{selector}: {host}");
			assert_eq!(bound.contains(&GeoSiteDomain::new(host)), expected, "{selector}: {host}");
			c.bench_function(&format!("geosite/lookup/{kind}/{case}"), |b| {
				b.iter(|| lookup(black_box(selector), black_box(host)))
			});
			c.bench_function(&format!("geosite/bound/{kind}/{case}"), |b| {
				b.iter(|| bound.contains(&GeoSiteDomain::new(black_box(host))))
			});
		}
	}

	assert!(geo.bind_geosite("unknown").is_none());
	assert!(!lookup("unknown", "site1731.test"));
	c.bench_function("geosite/lookup/unknown_category", |b| {
		b.iter(|| lookup(black_box("unknown"), black_box("site1731.test")))
	});
}

fn bench_geoip(c: &mut Criterion, geo: &Arc<GeoData>) {
	let lookup = geo.geoip_lookup();
	for (kind, country, hit, miss) in [
		("v4", "region123", "10.123.86.1", "10.123.87.1"),
		("v6", "region123", "2001:db8:7b:56::1", "2001:db8:7b:57::1"),
		("reverse", "region0", "10.0.87.1", "10.0.86.1"),
	] {
		let bound = geo.bind_geoip(country).unwrap();
		for (case, addr, expected) in [("hit", hit, true), ("miss", miss, false)] {
			let ip: IpAddr = addr.parse().unwrap();
			assert_eq!(lookup(country, ip), expected, "{country}: {ip}");
			assert_eq!(bound.contains(ip), expected, "{country}: {ip}");
			c.bench_function(&format!("geoip/lookup/{kind}/{case}"), |b| {
				b.iter(|| lookup(black_box(country), black_box(ip)))
			});
			c.bench_function(&format!("geoip/bound/{kind}/{case}"), |b| {
				b.iter(|| bound.contains(black_box(ip)))
			});
		}
	}

	let ip: IpAddr = "10.123.86.1".parse().unwrap();
	assert!(geo.bind_geoip("unknown").is_none());
	assert!(!lookup("unknown", ip));
	c.bench_function("geoip/lookup/unknown_country", |b| {
		b.iter(|| lookup(black_box("unknown"), black_box(ip)))
	});
}

fn bench_queries(c: &mut Criterion) {
	let geo = Arc::new(GeoData::from_bytes(&sites(), &countries()).unwrap());
	bench_geosite(c, &geo);
	bench_geoip(c, &geo);
}

criterion_group!(benches, bench_queries);
criterion_main!(benches);
