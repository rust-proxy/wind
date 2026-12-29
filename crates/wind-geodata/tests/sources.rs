#[cfg(feature = "dat")]
use std::sync::Arc;

#[cfg(feature = "dat")]
use geosite_rs::{Cidr, GeoIp, GeoIpList, encode_geoip};
#[cfg(feature = "dat")]
use wind_geodata::GeoSiteDomain;
use wind_geodata::{GeoData, GeoDataError, RuleSet};

#[test]
fn port_index_preserves_priority_gaps_and_mapped_cache_identity() {
	use wind_geodata::PortMap;
	let rules = [(4, 100, 500), (1, 200, 300), (0, 250, 250), (6, 0, 0), (2, 501, 65535)];
	let check = |map: &PortMap| {
		for port in 0..=u16::MAX {
			let first = rules
				.iter()
				.filter(|&&(_, lo, hi)| lo <= port && port <= hi)
				.map(|r| r.0)
				.min();
			assert_eq!(map.first(port), first, "port {port}");
		}
	};
	check(&PortMap::new(None, rules).unwrap());
	assert!(PortMap::new(None, [(0, 2, 1)]).is_err());
	assert!(PortMap::new(None, [(u32::MAX as usize, 0, 1)]).is_err());
	let dir = tempfile::tempdir().unwrap();
	let path = dir.path().join("geo.cache");
	let db = GeoData::builder().build_and_open(&path).unwrap();
	let size = || std::fs::metadata(&path).unwrap().len();
	let empty = size();
	let map = PortMap::new(Some(&db), rules).unwrap();
	let indexed = size();
	assert!(indexed > empty);
	drop(db);
	check(&map);
	let reopened = GeoData::open(&path).unwrap();
	check(&PortMap::new(Some(&reopened), rules.into_iter().rev()).unwrap());
	assert_eq!(size(), indexed);
	drop(map);
	drop(reopened);

	// A damaged record must be rebuilt before any port lookup.
	let mut bytes = std::fs::read(&path).unwrap();
	*bytes.last_mut().unwrap() ^= 1;
	std::fs::write(&path, bytes).unwrap();
	let reopened = GeoData::open(&path).unwrap();
	check(&PortMap::new(Some(&reopened), rules).unwrap());
	let repaired = size();
	assert!(repaired > indexed);
	let mut changed = rules;
	changed[2].1 = 249;
	assert_eq!(PortMap::new(Some(&reopened), changed).unwrap().first(249), Some(0));
	assert!(size() > repaired);
}

#[cfg(feature = "dat")]
#[test]
fn mixed_sources_are_unioned_without_aliasing_set_names() {
	let dat = |a| {
		encode_geoip(GeoIpList {
			entry: vec![GeoIp {
				country_code: "us".into(),
				cidr: vec![Cidr {
					ip: vec![a, 0, 0, 0],
					prefix: 8,
				}],
				..Default::default()
			}],
		})
	};
	let set = RuleSet::new()
		.domain("only.example")
		.domain_suffix("parent.example")
		.domain_keyword("word")
		.domain_regex(r"^node[0-9]+\.test$")
		.ip_cidr("192.0.2.0/24".parse().unwrap())
		.ip_cidr("2001:db8::/32".parse().unwrap());
	let db = Arc::new(
		GeoData::builder()
			.geoip_dat(&dat(10))
			.geoip_dat(&dat(11))
			.rule_set("US", set)
			.build()
			.unwrap(),
	);
	let bound = db.try_bind_rule_set("us").unwrap().unwrap();
	for (domain, yes) in [
		("ONLY.example.", true),
		("www.only.example", false),
		("a.parent.example", true),
		("parent.example", true),
		("keyword.test", true),
		("node13.test", true),
		("nodea.test", false),
	] {
		assert_eq!(bound.domains().unwrap().contains(&GeoSiteDomain::new(domain)), yes);
		assert_eq!(db.rule_set_lookup()("Us", Some(domain), None), yes);
		assert!(!db.geosite_lookup()("US", domain));
	}
	for addr in ["10.1.2.3", "11.1.2.3"] {
		let ip = addr.parse().unwrap();
		assert!(db.geoip_lookup()("US", ip));
		assert!(!bound.networks().unwrap().contains(ip));
	}
	for addr in ["192.0.2.0", "::ffff:192.0.2.255", "2001:db8::1"] {
		let ip = addr.parse().unwrap();
		assert!(bound.networks().unwrap().contains(ip));
		assert!(db.rule_set_lookup()("US", None, Some(ip)));
		assert!(!db.geoip_lookup()("US", ip));
	}
	assert!(db.try_bind_rule_set("missing").unwrap().is_none());
}

#[test]
fn v5_rebuilds_on_source_role_set_name_and_matcher_changes() {
	let dir = tempfile::tempdir().unwrap();
	let path = dir.path().join("geo.cache");
	let build = |name: &str, set| GeoData::builder().rule_set(name, set).open_or_build(&path);
	let original = build("web", RuleSet::new().domain("example.org")).unwrap();
	let db = build("web", RuleSet::new().domain_suffix("example.org")).unwrap();
	assert!(!original.rule_set_lookup()("web", Some("a.example.org"), None));
	assert!(db.rule_set_lookup()("web", Some("a.example.org"), None));
	let db = build("alt", RuleSet::new().domain_suffix("example.org")).unwrap();
	assert!(!db.rule_set_lookup()("web", Some("a.example.org"), None));
	let bytes = std::fs::read(&path).unwrap();
	assert_eq!(&bytes[8..12], &5u32.to_le_bytes());
	assert!(GeoData::from_snapshot_bytes(&bytes).unwrap().rule_set_lookup()(
		"ALT",
		Some("example.org"),
		None
	));
	assert!(build("alt", RuleSet::new().domain_regex("(")).is_err());
	assert_eq!(std::fs::read(&path).unwrap(), bytes);
	let old_path = dir.path().join("old.cache");
	for version in 1..=4u32 {
		let mut legacy = bytes.clone();
		legacy[8..12].copy_from_slice(&version.to_le_bytes());
		std::fs::write(&old_path, &legacy).unwrap();
		assert!(matches!(GeoData::from_snapshot_bytes(&legacy),Err(GeoDataError::UnsupportedVersion(v)) if v==version));
		assert!(matches!(GeoData::open(&old_path),Err(GeoDataError::UnsupportedVersion(v)) if v==version));
		GeoData::builder()
			.rule_set("alt", RuleSet::new().domain_suffix("example.org"))
			.open_or_build(&old_path)
			.unwrap();
		assert_eq!(std::fs::read(&old_path).unwrap(), bytes);
	}
	#[cfg(feature = "dat")]
	{
		GeoData::builder().geosite_dat(&[]).open_or_build(&old_path).unwrap();
		let previous = std::fs::read(&old_path).unwrap();
		GeoData::builder().geoip_dat(&[]).open_or_build(&old_path).unwrap();
		assert_ne!(std::fs::read(&old_path).unwrap(), previous);
	}
}

#[test]
fn rejects_ambiguous_or_empty_sets_and_bad_mmdb() {
	for name in ["", "a,b", "a@b", " foo"] {
		assert!(
			GeoData::builder()
				.rule_set(name, RuleSet::new().domain("test"))
				.build()
				.is_err()
		);
	}
	let set = || RuleSet::new().domain("test");
	assert!(GeoData::builder().rule_set("a", set()).rule_set("A", set()).build().is_err());
	assert!(GeoData::builder().rule_set("a", RuleSet::new()).build().is_err());
	assert!(
		GeoData::builder()
			.rule_set("a", RuleSet::new().domain_keyword(""))
			.build()
			.is_err()
	);
	#[cfg(feature = "mmdb")]
	assert!(GeoData::builder().geoip_mmdb(&[0; 32]).build().is_err());
	#[cfg(feature = "mmdb")]
	assert!(GeoData::builder().asn_mmdb(&[0; 32]).build().is_err());
}
