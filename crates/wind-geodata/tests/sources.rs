#[cfg(feature = "dat")]
use std::sync::Arc;

#[cfg(feature = "dat")]
use geosite_rs::{Cidr, GeoIp, GeoIpList, encode_geoip};
#[cfg(feature = "dat")]
use wind_geodata::GeoSiteDomain;
use wind_geodata::{GeoData, GeoDataError, RuleSet};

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
		assert_eq!(bound.contains(Some(&GeoSiteDomain::new(domain)), None), yes);
		assert_eq!(db.rule_set_lookup()("Us", Some(domain), None), yes);
		assert!(!db.geosite_lookup()("US", domain));
	}
	for addr in ["10.1.2.3", "11.1.2.3"] {
		let ip = addr.parse().unwrap();
		assert!(db.geoip_lookup()("US", ip));
		assert!(!bound.contains(None, Some(ip)));
	}
	for addr in ["192.0.2.0", "::ffff:192.0.2.255", "2001:db8::1"] {
		let ip = addr.parse().unwrap();
		assert!(bound.contains(None, Some(ip)));
		assert!(db.rule_set_lookup()("US", None, Some(ip)));
		assert!(!db.geoip_lookup()("US", ip));
	}
	assert!(db.try_bind_rule_set("missing").unwrap().is_none());
}

#[test]
fn v3_rebuilds_on_source_role_set_name_and_matcher_changes() {
	let dir = tempfile::tempdir().unwrap();
	let path = dir.path().join("geo.rkyv");
	let build = |name: &str, set| GeoData::builder().rule_set(name, set).open_or_build(&path);
	let original = build("web", RuleSet::new().domain("example.org")).unwrap();
	let db = build("web", RuleSet::new().domain_suffix("example.org")).unwrap();
	assert!(!original.rule_set_lookup()("web", Some("a.example.org"), None));
	assert!(db.rule_set_lookup()("web", Some("a.example.org"), None));
	let db = build("alt", RuleSet::new().domain_suffix("example.org")).unwrap();
	assert!(!db.rule_set_lookup()("web", Some("a.example.org"), None));
	let bytes = std::fs::read(&path).unwrap();
	assert_eq!(&bytes[8..12], &3u32.to_le_bytes());
	assert!(GeoData::from_snapshot_bytes(&bytes).unwrap().rule_set_lookup()(
		"ALT",
		Some("example.org"),
		None
	));
	assert!(build("alt", RuleSet::new().domain_regex("(")).is_err());
	assert_eq!(std::fs::read(&path).unwrap(), bytes);
	let mut v2 = bytes;
	v2[8..12].copy_from_slice(&2u32.to_le_bytes());
	assert!(matches!(
		GeoData::from_snapshot_bytes(&v2),
		Err(GeoDataError::UnsupportedVersion(2))
	));
	#[cfg(feature = "dat")]
	{
		let old_path = dir.path().join("old.rkyv");
		std::fs::write(&old_path, v2).unwrap();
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
