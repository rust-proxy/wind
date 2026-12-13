#![cfg(feature = "dat")]

use std::{net::IpAddr, sync::Arc};

use geosite_rs::{
	Cidr, Domain, GeoIp, GeoIpList, GeoSite, GeoSiteList,
	domain::{Attribute, Type},
	encode_geoip, encode_geosite,
};
use wind_geodata::{GeoData, GeoDataError, GeoIpMap, GeoSiteDomain, GeoSiteMap};

#[test]
fn site_priority_matches_scalar_filters_and_patterns() {
	let site = |tag: &str, kind: Type, value: &str| GeoSite {
		country_code: tag.into(),
		domain: vec![Domain {
			r#type: kind as i32,
			value: value.into(),
			attribute: vec![Attribute {
				key: "ads".into(),
				typed_value: None,
			}],
		}],
	};
	let bytes = encode_geosite(GeoSiteList {
		entry: vec![
			site("PARENT", Type::Domain, "example.test"),
			site("CHILD", Type::Domain, "sub.example.test"),
			site("SAME", Type::Domain, "example.test"),
			site("FULL", Type::Full, "a.sub.example.test"),
			site("KEY", Type::Plain, "sub."),
			site("RE", Type::Regex, r"^a\..*test$"),
			GeoSite {
				country_code: "PARENT".into(),
				domain: vec![Domain {
					r#type: Type::Full as i32,
					value: "other.test".into(),
					..Default::default()
				}],
			},
		],
	});
	let db = Arc::new(GeoData::from_bytes(&bytes, &[]).unwrap());
	let mut sites = ["parent@ADS", "child", "same", "full", "key", "re", "parent"].map(|s| db.bind_geosite(s).unwrap());
	for _ in 0..sites.len() {
		// Feed reversed input to ensure ordinal, not insertion order, wins.
		let map = GeoSiteMap::new(sites.iter().enumerate().rev()).unwrap();
		for name in [
			"A.SUB.Example.Test.",
			"sub.example.test",
			"example.test",
			"notexample.test",
			"a.test",
			"other.test",
			"x.sub.test",
			"a..",
		] {
			let key = GeoSiteDomain::new(name);
			for end in 0..=sites.len() {
				assert_eq!(
					map.first_before(&key, end),
					sites[..end].iter().position(|s| s.contains(&key)),
					"{name} {end}"
				);
			}
		}
		sites.rotate_left(1);
	}
	let other = Arc::new(GeoData::from_bytes(&bytes, &[]).unwrap())
		.bind_geosite("same")
		.unwrap();
	assert!(GeoSiteMap::new([(0, &sites[0]), (1, &other)]).is_none());
}

#[test]
fn interval_sweep_matches_scalar_at_gaps_overlaps_and_maxima() {
	let country = |tag: &str, start: u8, prefix: u32, reverse_match| GeoIp {
		country_code: tag.into(),
		reverse_match,
		cidr: vec![
			Cidr {
				ip: vec![192, 0, 2, start],
				prefix,
			},
			Cidr {
				ip: u128::from(start).to_be_bytes().into(),
				prefix: prefix + 96,
			},
		],
	};
	let bytes = encode_geoip(GeoIpList {
		entry: vec![
			country("LEFT", 0, 25, false),
			country("MID", 64, 26, false),
			country("RIGHT", 128, 26, false),
			country("OUT", 0, 24, true),
			country("ALL", 0, 0, false),
		],
	});
	let db = Arc::new(GeoData::from_bytes(&[], &bytes).unwrap());
	let mut countries = ["mid", "right", "left", "out", "all", "mid"].map(|c| db.bind_geoip(c).unwrap());
	for _ in 0..countries.len() {
		for len in [1, 3, countries.len()] {
			let rules = &countries[..len];
			let map = GeoIpMap::new(rules.iter().enumerate().rev()).unwrap();
			let check = |ip: IpAddr| assert_eq!(map.first(ip), rules.iter().position(|c| c.contains(ip)), "{ip}");
			for i in 0..=255u8 {
				let v4 = std::net::Ipv4Addr::new(192, 0, 2, i);
				check(v4.into());
				check(v4.to_ipv6_mapped().into());
				check(std::net::Ipv6Addr::from(u128::from(i)).into());
			}
			check([0; 4].into());
			check([255; 4].into());
			check([255; 16].into());
		}
		countries.rotate_left(1);
	}
	let tied = GeoIpMap::new([(1, &countries[0]), (1, &countries[4])]).unwrap();
	assert_eq!(tied.first([192, 0, 2, 200].into()), Some(1));
}

#[test]
fn compact_positions_distinguish_gaps_from_the_last_valid_rank() {
	let bytes = encode_geoip(GeoIpList {
		entry: vec![GeoIp {
			country_code: "EDGE".into(),
			cidr: vec![Cidr {
				ip: vec![192, 0, 2, 7],
				prefix: 32,
			}],
			..Default::default()
		}],
	});
	let edge = Arc::new(GeoData::from_bytes(&[], &bytes).unwrap())
		.bind_geoip("edge")
		.unwrap();
	let last = u32::MAX as usize - 1;
	let map = GeoIpMap::new([(last, &edge)]).unwrap();
	assert_eq!(map.first([192, 0, 2, 6].into()), None);
	assert_eq!(map.first([192, 0, 2, 7].into()), Some(last));
	assert_eq!(map.first([192, 0, 2, 8].into()), None);
	assert_eq!(map.first([0; 16].into()), None);
	// On 64-bit targets the position after the sentinel would truncate to zero.
	let sentinel = u32::MAX as usize;
	for invalid in [sentinel, sentinel.saturating_add(1), usize::MAX] {
		assert!(matches!(
			GeoIpMap::new([(invalid, &edge)]),
			Err(GeoDataError::IndexOverflow(_))
		));
	}
}
