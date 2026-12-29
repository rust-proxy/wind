#![cfg(any(
	feature = "mrs",
	feature = "srs",
	feature = "clash-text",
	feature = "clash-yaml",
	feature = "sing-box-json"
))]

#[cfg(feature = "clash-text")]
#[test]
fn contextual_programs_and_destination_sets_share_one_namespace() {
	use wind_geodata::{GeoDataError, RuleSet};

	let program = Format::ClashText(Behavior::Classical);
	let bytes = b"DST-PORT,443";
	for set in [
		RuleSet::new().domain("example.org"),
		RuleSet::new().ip_cidr("192.0.2.0/24".parse().unwrap()),
	] {
		let result = GeoData::builder()
			.rule_set("Web", set)
			.rule_set_bytes("WEB", program, bytes)
			.build();
		assert!(matches!(result, Err(GeoDataError::Decode(msg)) if msg.contains("duplicate RULE-SET name")));
	}
	let result = GeoData::builder()
		.rule_set_bytes("Web", program, bytes)
		.rule_set_bytes("web", Format::ClashText(Behavior::Domain), b"example.org")
		.build();
	assert!(matches!(result, Err(GeoDataError::Decode(msg)) if msg.contains("duplicate RULE-SET name")));
}

#[cfg(any(feature = "clash-text", feature = "clash-yaml"))]
use wind_geodata::ClashBehavior as Behavior;
use wind_geodata::{GeoData, RuleSetFormat as Format};

fn import(format: Format, bytes: &[u8]) -> GeoData {
	let dir = tempfile::tempdir().unwrap();
	let path = dir.path().join("cache");
	let build = || {
		GeoData::builder()
			.rule_set_bytes("list", format, bytes)
			.open_or_build(&path)
			.unwrap()
	};
	drop(build());
	drop(build());
	let data = std::fs::read(path).unwrap();
	assert_eq!(&data[8..12], &5u32.to_le_bytes());
	GeoData::from_snapshot_bytes(&data).unwrap()
}

#[cfg(any(feature = "clash-text", feature = "clash-yaml"))]
fn check_clash_domains(db: GeoData) {
	for (name, yes) in [
		("EXACT.TEST.", true),
		("a.exact.test", false),
		("base.test", true),
		("a.b.base.test", true),
		("child.test", false),
		("a.b.child.test", true),
		("a.one.test", true),
		("one.test", false),
		("a.b.one.test", false),
		("left.any.right", true),
		("left.x.any.right", false),
	] {
		assert_eq!(db.try_rule_set_lookup("List", Some(name), None).unwrap(), yes, "{name}");
	}
}

#[cfg(feature = "clash-text")]
#[test]
fn clash_text_behaviors_and_comments() {
	check_clash_domains(import(
		Format::ClashText(Behavior::Domain),
		b"\xef\xbb\xbf# head\r\n// more\r\n exact.test \r\n+.base.test\n.child.test\n*.one.test\nleft.*.right",
	));
	let set = import(Format::ClashText(Behavior::IpCidr), b"192.0.2.0/24\n2001:db8::1");
	assert!(set.rule_set_lookup()(
		"list",
		None,
		Some("::ffff:192.0.2.255".parse().unwrap())
	));
	assert!(set.rule_set_lookup()("list", None, Some("2001:db8::1".parse().unwrap())));
	for bad in ["a*bc.org", "a.+.test", "a..test", "test.org/", "+", ".", "*bad.test"] {
		assert!(Format::ClashText(Behavior::Domain).decode(bad.as_bytes()).is_err(), "{bad}");
	}
}

#[cfg(feature = "clash-yaml")]
#[test]
fn clash_yaml_preserves_behavior_and_rejects_wrong_schema() {
	check_clash_domains(import(
		Format::ClashYaml(Behavior::Domain),
		b"payload: [exact.test, '+.base.test', '.child.test', '*.one.test', 'left.*.right']",
	));
	let db = import(
		Format::ClashYaml(Behavior::Classical),
		b"rules:\n  - DOMAIN-SUFFIX,example.com\n  - IP-CIDR,10.0.0.0/8\n",
	);
	assert!(db.rule_set_lookup()("list", Some("test.example.com"), None));
	assert!(db.rule_set_lookup()("list", None, Some("10.0.0.1".parse().unwrap())));
	for bad in ["payload: []", "bad: [a]", "payload: [not-an-ip]", "payload: [::bad"] {
		assert!(Format::ClashYaml(Behavior::IpCidr).decode(bad.as_bytes()).is_err());
	}
	let dir = tempfile::tempdir().unwrap();
	let path = dir.path().join("cache");
	let build = |behavior| {
		GeoData::builder()
			.rule_set_bytes("X", Format::ClashYaml(behavior), b"payload: [example.org]")
			.open_or_build(&path)
	};
	drop(build(Behavior::Domain).unwrap());
	let bytes = std::fs::read(&path).unwrap();
	assert!(build(Behavior::IpCidr).is_err());
	assert_eq!(std::fs::read(path).unwrap(), bytes);
}

#[cfg(any(feature = "clash-text", feature = "clash-yaml", feature = "sing-box-json", feature = "srs"))]
#[test]
fn indexed_ports_match_every_value_and_missing_fields() {
	use std::sync::Arc;

	use wind_rule::MatchContext;

	let ports = [65535u16, 0, 80, 443, 80, 1234, 8080, 53, 9000, 123, 2222];
	let check = |format, bytes: &[u8]| {
		let db = Arc::new(import(format, bytes));
		let program = db.try_bind_rule_set("list").unwrap().unwrap();
		assert!(!db.rule_set_needs_destination_ip("list"));
		for port in (0..=u16::MAX).map(Some).chain([None]) {
			let ctx = MatchContext {
				dst_port: port,
				src_port: Some(80),
				..Default::default()
			};
			assert_eq!(
				program.matches(&ctx),
				port.is_some_and(|p| ports.contains(&p)),
				"{format:?} {port:?}"
			);
		}
	};
	#[cfg(feature = "clash-text")]
	check(
		Format::ClashText(Behavior::Classical),
		ports.map(|p| format!("DST-PORT,{p}")).join("\n").as_bytes(),
	);
	#[cfg(feature = "clash-yaml")]
	check(
		Format::ClashYaml(Behavior::Classical),
		format!("payload:\n{}", ports.map(|p| format!("  - 'DST-PORT,{p}'")).join("\n")).as_bytes(),
	);
	#[cfg(feature = "sing-box-json")]
	check(
		Format::SingBoxJson,
		format!(r#"{{"version":3,"rules":[{{"port":{ports:?}}}]}}"#).as_bytes(),
	);
	#[cfg(feature = "srs")]
	{
		use std::io::Write;
		let mut writer = flate2::write::ZlibEncoder::new(b"SRS\x03".to_vec(), flate2::Compression::fast());
		writer.write_all(&[1, 0, 9, ports.len() as u8]).unwrap();
		for port in ports {
			writer.write_all(&port.to_be_bytes()).unwrap();
		}
		writer.write_all(&[255, 0]).unwrap();
		check(Format::Srs, &writer.finish().unwrap());
	}
}

#[cfg(any(feature = "clash-text", feature = "clash-yaml"))]
fn classical_inputs(lines: &[&str]) -> impl IntoIterator<Item = (Format, String)> {
	[
		#[cfg(feature = "clash-text")]
		(Format::ClashText(Behavior::Classical), lines.join("\n")),
		#[cfg(feature = "clash-yaml")]
		(
			Format::ClashYaml(Behavior::Classical),
			format!("payload:\n  - '{}'\n", lines.join("'\n  - '")),
		),
	]
}

#[cfg(any(feature = "clash-text", feature = "clash-yaml"))]
#[test]
fn classical_port_runs_keep_the_two_endpoints_independent() {
	use std::sync::Arc;

	use wind_rule::MatchContext;

	let lines = [
		"DST-PORT,30-40",
		"SRC-PORT,10-20",
		"DST-PORT,0",
		"SRC-PORT,65535",
		"AND,((DST-PORT,50-70),(SRC-PORT,50-70),(DST-PORT,60-80),(SRC-PORT,40-60))",
	];
	for (format, input) in classical_inputs(&lines) {
		let db = Arc::new(import(format, input.as_bytes()));
		let program = db.try_bind_rule_set("list").unwrap().unwrap();
		let ports = [None, Some(0), Some(15), Some(35), Some(50), Some(60), Some(70), Some(65535)];
		for src_port in ports {
			for dst_port in ports {
				let ctx = MatchContext {
					src_port,
					dst_port,
					..Default::default()
				};
				let expected = matches!(dst_port, Some(0 | 30..=40))
					|| matches!(src_port, Some(10..=20 | 65535))
					|| (matches!(src_port, Some(50..=60)) && matches!(dst_port, Some(60..=70)));
				assert_eq!(program.matches(&ctx), expected, "{src_port:?} {dst_port:?}");
			}
		}
	}
}

#[cfg(any(feature = "clash-text", feature = "clash-yaml"))]
#[test]
fn mapped_classical_cidr_runs_match_individual_rules() {
	use std::sync::Arc;

	use wind_rule::{MatchContext, Rule};

	let lines = [
		"IP-CIDR,192.0.2.128/25,no-resolve",
		"IP-CIDR6,2001:db8::/32,no-resolve",
		"IP-CIDR,192.0.2.0/25,no-resolve",
		"IP-CIDR6,::ffff:203.0.113.0/120,no-resolve",
		"SRC-IP-CIDR,10.0.0.0/8",
		"SRC-IP-CIDR,172.16.0.0/12",
		"AND,((DST-PORT,443),(OR,((IP-CIDR,198.51.100.0/25),(IP-CIDR,198.51.100.128/25)))),no-resolve",
		"IP-CIDR,127.0.0.1/32,no-resolve",
	];
	let rules: Vec<_> = lines
		.iter()
		.map(|line| {
			let body = line.strip_suffix(",no-resolve").unwrap_or(line);
			Rule::parse(&format!("{body},hit")).unwrap()
		})
		.collect();
	for (format, input) in classical_inputs(&lines) {
		let dir = tempfile::tempdir().unwrap();
		let path = dir.path().join("geo.cache");
		drop(
			GeoData::builder()
				.rule_set_bytes("net", format, input.as_bytes())
				.open_or_build(&path)
				.unwrap(),
		);
		let db = Arc::new(GeoData::open(&path).unwrap());
		assert!(!db.rule_set_needs_destination_ip("net"));
		let program = db.try_bind_rule_set("net").unwrap().unwrap();
		for src in ["", "10.1.2.3", "::ffff:172.31.255.255", "192.0.2.1"] {
			for dst in [
				"",
				"192.0.2.0",
				"192.0.2.255",
				"::ffff:192.0.2.128",
				"2001:db8::1",
				"203.0.113.1",
				"::ffff:203.0.113.1",
				"198.51.100.1",
				"127.0.0.1",
				"10.1.2.3",
			] {
				for port in [80, 443] {
					let ctx = MatchContext {
						src_ip: src.parse().ok(),
						dst_ip: dst.parse().ok(),
						dst_port: Some(port),
						..Default::default()
					};
					assert_eq!(
						program.matches(&ctx),
						rules.iter().any(|r| r.matches(&ctx)),
						"{format:?} {ctx:?}"
					);
				}
			}
		}
	}
}

#[cfg(feature = "sing-box-json")]
#[test]
fn sing_json_unions_scalars_lists_and_nested_or() {
	let bytes=br#"{"version":5,"rules":[{"domain":"one.test","domain_suffix":[".child.test","base.test"],"ip_cidr":"10.0.0.0/8"},{"type":"logical","mode":"or","rules":[{"domain_keyword":"word"},{"domain_regex":["^node[0-9]+$"]}]}]}"#;
	let db = import(Format::SingBoxJson, bytes);
	for (name, yes) in [
		("one.test", true),
		("other.one.test", false),
		("child.test", false),
		("sub.child.test", true),
		("base.test", true),
		("keyword.org", true),
		("node3", true),
	] {
		assert_eq!(db.rule_set_lookup()("list", Some(name), None), yes, "{name}");
	}
	assert!(db.rule_set_lookup()("list", None, Some("10.1.1.1".parse().unwrap())));
	for bad in [
		r#"{"version":6,"rules":[{"domain":"a"}]}"#,
		r#"{"version":1,"rules":[{"domain":"a","unknown":true}]}"#,
	] {
		assert!(
			GeoData::builder()
				.rule_set_bytes("bad", Format::SingBoxJson, bad.as_bytes())
				.build()
				.is_err()
		);
	}
}

// A single path. Each edge contributes a zero followed by a sibling
// terminator; the terminal node contributes one last terminator.
#[cfg(any(feature = "mrs", feature = "srs"))]
fn trie(key: &[u8], mrs: bool) -> Vec<u8> {
	let mut bytes = vec![mrs as u8];
	let put = |bytes: &mut Vec<u8>, n: u64| {
		if mrs {
			bytes.extend(n.to_be_bytes())
		} else {
			bytes.push(n as u8)
		}
	};
	put(&mut bytes, 1);
	bytes.extend((1u64 << key.len()).to_be_bytes());
	put(&mut bytes, 1);
	let marks = (0..key.len()).fold(1u64 << (key.len() * 2), |bits, i| bits | (2 << (2 * i)));
	bytes.extend(marks.to_be_bytes());
	put(&mut bytes, key.len() as u64);
	bytes.extend(key.iter().rev());
	bytes
}

#[cfg(any(feature = "mrs", feature = "srs"))]
fn rejects_truncation(format: Format, bytes: &[u8]) {
	for len in 0..bytes.len() {
		assert!(format.decode(&bytes[..len]).is_err(), "accepted {len}/{} bytes", bytes.len());
	}
}

#[cfg(feature = "mrs")]
#[test]
fn mrs_domain_and_mapped_ip_ranges() {
	let encode = |behavior: u8, body: &[u8]| {
		let mut input = b"MRS\x01".to_vec();
		input.push(behavior);
		input.extend(1u64.to_be_bytes());
		input.extend(2u64.to_be_bytes());
		input.extend([42, 43]);
		input.extend(body);
		zstd::encode_all(&input[..], 1).unwrap()
	};
	let mut domain = trie(b"+.only.test", true);
	let bytes = encode(0, &domain);
	rejects_truncation(Format::Mrs, &bytes);
	let db = import(Format::Mrs, &bytes);
	assert!(!db.rule_set_lookup()("list", Some("only.test"), None));
	assert!(db.rule_set_lookup()("list", Some("x.only.test"), None));
	domain[25] ^= 1;
	assert!(Format::Mrs.decode(&encode(0, &domain)).is_err());
	assert!(Format::Mrs.decode(&encode(2, &domain)).is_err());
	let mut ips = vec![1];
	ips.extend(1u64.to_be_bytes());
	for last in [3, 18] {
		ips.extend(std::net::Ipv4Addr::new(192, 0, 2, last).to_ipv6_mapped().octets());
	}
	let db = import(Format::Mrs, &encode(1, &ips));
	for i in [2, 3, 18, 19] {
		assert_eq!(
			db.rule_set_lookup()("LIST", None, Some([192, 0, 2, i].into())),
			(3..=18).contains(&i)
		);
	}
	ips[40] = 2;
	assert!(Format::Mrs.decode(&encode(1, &ips)).is_err());
}

#[cfg(feature = "srs")]
#[test]
fn srs_versions_ranges_and_logical_constraints() {
	use std::io::Write;
	let encode = |version: u8, data: &[u8]| {
		let mut stream = flate2::write::ZlibEncoder::new(vec![b'S', b'R', b'S', version], flate2::Compression::fast());
		stream.write_all(data).unwrap();
		stream.finish().unwrap()
	};
	let mut body = vec![1, 0, 2];
	body.extend(trie(b"\nbase.test", false));
	body.extend([6, 1]);
	body.extend(1u64.to_be_bytes());
	body.extend([4, 192, 0, 2, 1, 4, 192, 0, 2, 12, 255, 0]);
	for v in 1..=5 {
		let db = import(Format::Srs, &encode(v, &body));
		assert!(db.rule_set_lookup()("list", Some("x.base.test"), None));
		assert!(db.rule_set_lookup()("list", Some("base.test"), None));
		assert!(db.rule_set_lookup()("list", None, Some("192.0.2.9".parse().unwrap())));
	}
	rejects_truncation(Format::Srs, &encode(3, &body));
	assert!(Format::Srs.decode(&encode(6, &body)).is_err());
	let invert = body.len() - 1;
	body[invert] = 1;
	assert!(Format::Srs.decode(&encode(3, &body)).unwrap().into_set().is_err());
	for data in [
		&[255; 15][..],
		&[1, 0, 99, 255, 0],
		&[1, 0, 2, 0, 0, 0, 0, 255, 0],
		&[1, 0, 6, 1, 255, 255, 255, 255, 255, 255, 255, 255],
	] {
		assert!(Format::Srs.decode(&encode(3, data)).is_err());
	}
}

#[cfg(feature = "sing-box-json")]
#[test]
fn program_dfas_and_bindings_survive_reopen_and_atomic_replacement() {
	use std::sync::Arc;

	use wind_geodata::RuleSet;
	use wind_rule::MatchContext;

	let dir = tempfile::tempdir().unwrap();
	let path = dir.path().join("geo.cache");
	let build = |port| {
		let raw = format!(r#"{{"version":2,"rules":[{{"domain_regex":"^node[0-9]+$","port":{port}}}]}}"#);
		GeoData::builder()
			.rule_set("plain", RuleSet::new().domain_regex("^plain$"))
			.rule_set_bytes("web", Format::SingBoxJson, raw.as_bytes())
			.rule_set_bytes(
				"allow",
				Format::SingBoxJson,
				br#"{"version":1,"rules":[{"domain":"allow","invert":true}]}"#,
			)
			.open_or_build(&path)
			.unwrap()
	};
	let query = |db: &Arc<GeoData>| {
		assert!(db.try_rule_set_lookup("plain", Some("plain"), None).unwrap());
		assert!(!db.rule_set_needs_destination_ip("web"));
		db.try_bind_rule_set("WEB").unwrap().unwrap()
	};
	let check = |program: &wind_geodata::BoundRuleSet, name, port| {
		let ctx = MatchContext {
			domain: Some(name),
			dst_port: Some(port),
			network: Some(wind_rule::NetworkType::Udp),
			..Default::default()
		};
		program.matches(&ctx)
	};
	let db = Arc::new(build(443));
	let before = std::fs::metadata(&path).unwrap().len();
	let first = query(&db);
	assert!(check(&first, "NODE3.", 443));
	assert!(!check(&first, "plain", 443));
	let inverted = db.try_bind_rule_set("allow").unwrap().unwrap();
	assert!(!check(&inverted, "allow", 25));
	assert!(check(&inverted, "other", 25));
	drop(db);
	let bytes = std::fs::read(&path).unwrap();
	assert!(bytes.len() as u64 > before);
	for db in [
		GeoData::open(&path).unwrap(),
		GeoData::from_snapshot_bytes(&bytes).unwrap(),
		build(443),
	] {
		let db = Arc::new(db);
		let again = query(&db);
		assert!(!check(&again, "allow", 25));
		assert!(check(&again, "node1", 443));
	}
	assert_eq!(std::fs::read(&path).unwrap(), bytes);
	let changed = query(&Arc::new(build(80)));
	assert!(check(&first, "node2", 443));
	assert!(!check(&changed, "node2", 443));
	assert!(check(&changed, "node2", 80));
	assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[cfg(any(feature = "clash-text", feature = "clash-yaml"))]
#[test]
fn classical_flat_and_nested_rules_use_the_same_keys_as_wind_rule() {
	use std::sync::Arc;

	use wind_rule::{MatchContext, Rule};

	for (line, domains, addresses) in [
		(
			r"DOMAIN-REGEX,^API\.test$",
			&["API.test", "api.test", "API.test.", "Api.test"][..],
			&[][..],
		),
		(
			"IP-CIDR6,::ffff:192.0.2.0/120",
			&[][..],
			&["::ffff:192.0.2.1", "192.0.2.1", "::ffff:192.0.3.1"][..],
		),
		("IP-CIDR,::/0", &[][..], &["::ffff:192.0.2.1", "192.0.2.1", "2001:db8::1"][..]),
		(
			"IP-CIDR,192.0.2.0/24",
			&[][..],
			&["::ffff:192.0.2.1", "192.0.2.1", "2001:db8::1"][..],
		),
	] {
		let rule = Rule::parse(&format!("{line},hit")).unwrap();
		let nested = format!("OR,(({line}),(DST-PORT,80))");
		for lines in [&[line, "DST-PORT,80"][..], &[nested.as_str()][..]] {
			for (format, input) in classical_inputs(lines) {
				let db = Arc::new(import(format, input.as_bytes()));
				let program = db.try_bind_rule_set("list").unwrap().unwrap();
				let inputs = domains
					.iter()
					.map(|s| (Some(*s), None))
					.chain(addresses.iter().map(|s| (None, Some(s.parse().unwrap()))))
					.chain([(None, None)]);
				for (domain, dst_ip) in inputs {
					let ctx = MatchContext {
						domain,
						dst_ip,
						dst_port: Some(443),
						..Default::default()
					};
					assert_eq!(program.matches(&ctx), rule.matches(&ctx), "{format:?} {input} {ctx:?}");
				}
			}
		}
	}
}

#[cfg(feature = "clash-text")]
#[test]
fn classical_ipv6_prefixes_match_wind_rule_at_both_mapped_boundaries() {
	use std::{net::IpAddr, sync::Arc};

	use wind_geodata::GeoIpMap;
	use wind_rule::{MatchContext, Rule};

	let addresses: [IpAddr; 9] = [
		"::",
		"::1",
		"::ffff:0.0.0.0",
		"::ffff:192.0.2.1",
		"::ffff:255.255.255.255",
		"0.0.0.0",
		"192.0.2.1",
		"255.255.255.255",
		"2001:db8::1",
	]
	.map(|s| s.parse().unwrap());
	let format = Format::ClashText(Behavior::Classical);
	for (kind, addr) in [
		("IP-CIDR", "::ffff:192.0.2.1"),
		("IP-CIDR6", "::ffff:0.0.0.0"),
		("IP-CIDR6", "::ffff:255.255.255.255"),
		("IP-CIDR6", "2001:db8::1"),
	] {
		for len in 0..=128 {
			let line = format!("{kind},{addr}/{len}");
			let rule = Rule::parse(&format!("{line},hit")).unwrap();
			let nested = format!("OR,(({line}),(DST-PORT,80))");
			let db = Arc::new(
				GeoData::builder()
					.rule_set_bytes("flat", format, line.as_bytes())
					.rule_set_bytes("nested", format, nested.as_bytes())
					.build()
					.unwrap(),
			);
			let program = db.try_bind_rule_set("nested").unwrap().unwrap();
			let set = db.try_bind_rule_set("flat").unwrap().unwrap();
			let map = GeoIpMap::new([(5, set.networks().unwrap())]).unwrap();
			for ip in addresses {
				let ctx = MatchContext {
					dst_ip: Some(ip),
					dst_port: Some(443),
					..Default::default()
				};
				let hit = rule.matches(&ctx);
				assert_eq!(db.try_rule_set_lookup("flat", None, Some(ip)).unwrap(), hit, "{line} {ip}");
				assert_eq!(program.matches(&ctx), hit, "{nested} {ip}");
				assert_eq!(map.first(ip), hit.then_some(5), "{line} {ip}");
			}
		}
	}
}

#[cfg(any(feature = "clash-text", feature = "clash-yaml"))]
#[test]
fn classical_destination_unions_keep_direct_bound_and_ordered_queries() {
	use std::sync::Arc;

	use wind_geodata::{GeoIpMap, GeoSiteDomain, GeoSiteMap};

	let lines = [
		r"DOMAIN-REGEX,^API[0-9]{1,3}\.test$",
		"DOMAIN-SUFFIX,Example.org",
		"IP-CIDR6,::ffff:192.0.2.0/120",
		"IP-CIDR,198.51.100.0/24",
	];
	let nested = [
		"OR,((IP-CIDR,198.51.100.0/24),(DOMAIN-SUFFIX,Example.org),(OR,((IP-CIDR6,::ffff:192.0.2.0/120),(DOMAIN-REGEX,\
		 ^API[0-9][0-9]?[0-9]?[.]test$))))",
	];
	for (format, input) in classical_inputs(&lines).into_iter().chain(classical_inputs(&nested)) {
		let set = format.decode(input.as_bytes()).unwrap().into_set().unwrap();
		let native = GeoData::builder().rule_set("list", set).build().unwrap();
		for db in [native, import(format, input.as_bytes())] {
			let db = Arc::new(db);
			assert!(db.rule_set_needs_destination_ip("list"));
			let set = db.try_bind_rule_set("list").unwrap().unwrap();
			assert!(matches!(set, wind_geodata::BoundRuleSet::Mixed { .. }));
			assert!(set.needs_destination_ip());
			let sites = GeoSiteMap::new([(7, set.domains().unwrap())]).unwrap();
			let ips = GeoIpMap::new([(5, set.networks().unwrap())]).unwrap();
			for (domain, hit) in [
				("API7.test.", true),
				("api7.test", false),
				("API1234.test", false),
				("www.EXAMPLE.ORG", true),
			] {
				let key = GeoSiteDomain::new(domain);
				assert_eq!(db.try_rule_set_lookup("list", Some(domain), None).unwrap(), hit, "{domain}");
				assert_eq!(
					set.matches(&wind_rule::MatchContext {
						domain: Some(domain),
						..Default::default()
					}),
					hit,
					"{domain}"
				);
				assert_eq!(sites.first_before(&key, 8), hit.then_some(7), "{domain}");
				assert_eq!(sites.first_before(&key, 7), None);
			}
			for (ip, hit) in [
				("::ffff:192.0.2.1", true),
				("192.0.2.1", false),
				("198.51.100.1", true),
				("::ffff:198.51.100.1", true),
			] {
				let ip = ip.parse().unwrap();
				assert_eq!(db.try_rule_set_lookup("list", None, Some(ip)).unwrap(), hit, "{ip}");
				assert_eq!(
					set.matches(&wind_rule::MatchContext {
						dst_ip: Some(ip),
						..Default::default()
					}),
					hit,
					"{ip}"
				);
				assert_eq!(ips.first(ip), hit.then_some(5), "{ip}");
			}
		}
	}
}

#[cfg(any(feature = "clash-text", feature = "clash-yaml"))]
#[test]
fn only_independent_positive_destination_tests_can_be_split() {
	use std::sync::Arc;

	use wind_geodata::{BoundRuleSet, GeoDataError};

	for (line, resolve) in [
		("NOT,((DOMAIN,skip.test))", false),
		("AND,((DOMAIN,api.test),(IP-CIDR,192.0.2.0/24))", true),
		("OR,((SRC-IP-CIDR,192.0.2.0/24),(DOMAIN,api.test))", false),
		("IP-CIDR,192.0.2.0/24,no-resolve", false),
		("OR,((DOMAIN,api.test),(IP-CIDR,192.0.2.0/24)),no-resolve", false),
		("OR,((DOMAIN,api.test),(DST-PORT,80))", false),
		("GEOSITE,media", false),
		("GEOIP,media", true),
		("SRC-IP-ASN,64500", false),
	] {
		for (format, input) in classical_inputs(&[line]) {
			let db = Arc::new(import(format, input.as_bytes()));
			assert!(format.decode(input.as_bytes()).unwrap().into_set().is_err());
			assert!(
				matches!(db.try_rule_set_lookup("list", None, None), Err(GeoDataError::FlowContextRequired(name)) if name == "list"),
				"{input}"
			);
			assert!(!db.rule_set_lookup()("list", None, None), "{input}");
			assert_eq!(db.rule_set_needs_destination_ip("LIST"), resolve, "{input}");
			let set = db.try_bind_rule_set("list").unwrap().unwrap();
			assert!(matches!(set, BoundRuleSet::Program(_)), "{input}");
			assert_eq!(set.needs_destination_ip(), resolve, "{input}");
		}
	}
}

#[cfg(any(feature = "clash-text", feature = "clash-yaml"))]
#[test]
fn original_and_normalized_rows_keep_separate_fingerprints_and_priorities() {
	use std::sync::Arc;

	use wind_geodata::{GeoIpMap, GeoSiteDomain, GeoSiteMap, RuleSet};

	let lines = [r"DOMAIN-REGEX,^API[.]test$", "IP-CIDR6,::ffff:192.0.2.0/120"];
	for (format, input) in classical_inputs(&lines) {
		let dir = tempfile::tempdir().unwrap();
		let path = dir.path().join("geo.cache");
		let canonical = || {
			RuleSet::new()
				.domain_regex(r"^API[.]test$")
				.ip_cidr("::ffff:192.0.2.0/120".parse().unwrap())
		};
		let build = |rules| {
			Arc::new(
				GeoData::builder()
					.rule_set("list", rules)
					.rule_set(
						"ordinary",
						RuleSet::new().domain("api.test").ip_cidr("192.0.2.0/24".parse().unwrap()),
					)
					.open_or_build(&path)
					.unwrap(),
			)
		};
		let old = build(canonical());
		let special = || format.decode(input.as_bytes()).unwrap().into_set().unwrap();
		let mapped = "::ffff:192.0.2.1".parse().unwrap();
		for db in [build(special()), build(special())] {
			let list = db.try_bind_rule_set("list").unwrap().unwrap();
			let ordinary = db.try_bind_rule_set("ordinary").unwrap().unwrap();
			for (a, b) in [(1, 5), (5, 1)] {
				let sites = GeoSiteMap::new([(a, list.domains().unwrap()), (b, ordinary.domains().unwrap())]).unwrap();
				let ips = GeoIpMap::new([(a, list.networks().unwrap()), (b, ordinary.networks().unwrap())]).unwrap();
				for host in ["API.test.", "api.test", "other.test"] {
					let key = GeoSiteDomain::new(host);
					for end in [1, 2, 6] {
						let expected = [(a, &list), (b, &ordinary)]
							.into_iter()
							.filter(|(rank, set)| *rank < end && set.domains().unwrap().contains(&key))
							.map(|(rank, _)| rank)
							.min();
						assert_eq!(sites.first_before(&key, end), expected, "{host} {end}");
					}
				}
				assert_eq!(ips.first(mapped), Some(a.min(b)));
				assert_eq!(ips.first("192.0.2.1".parse().unwrap()), Some(b));
			}
			assert!(list.domains().unwrap().contains(&GeoSiteDomain::new("API.test")));
			assert!(list.networks().unwrap().contains(mapped));
		}
		// Rebuilding a different interpretation must leave the old mapping
		// alone.
		assert!(!old.try_rule_set_lookup("list", Some("API.test"), Some(mapped)).unwrap());
		let mixed = build(
			special()
				.domain_regex("^lower$")
				.ip_cidr("::ffff:198.51.100.0/120".parse().unwrap()),
		);
		assert!(mixed.try_rule_set_lookup("list", Some("LOWER"), None).unwrap());
		assert!(!mixed.try_rule_set_lookup("list", Some("api.test"), None).unwrap());
		assert!(
			!mixed
				.try_rule_set_lookup("list", None, Some("::ffff:198.51.100.1".parse().unwrap()))
				.unwrap()
		);
		assert!(mixed.try_rule_set_lookup("list", None, Some(mapped)).unwrap());
	}
}

#[cfg(any(feature = "clash-text", feature = "clash-yaml"))]
#[test]
fn classical_flow_predicates_share_the_nested_parser() {
	use std::sync::Arc;

	use wind_rule::{InboundType, MatchContext, Rule};
	for line in ["IN-PORT,8000", "IN-TYPE,SOCKS/HTTP", "IN-USER,u", "IN-NAME,gate", "DSCP,16"] {
		let rule = Rule::parse(&format!("{line},hit")).unwrap();
		let nested = format!("OR,(({line}),(DST-PORT,80))");
		for lines in [&[line][..], &[nested.as_str()][..]] {
			for (format, input) in classical_inputs(lines) {
				let db = Arc::new(import(format, input.as_bytes()));
				let bound = db.try_bind_rule_set("list").unwrap().unwrap();
				assert!(!bound.needs_destination_ip());
				for ctx in [
					MatchContext::default(),
					MatchContext {
						inbound_port: Some(8000),
						inbound_type: Some(InboundType::Http),
						inbound_user: Some("u"),
						inbound_name: Some("gate"),
						dscp: Some(16),
						..Default::default()
					},
				] {
					assert_eq!(bound.matches(&ctx), rule.matches(&ctx), "{format:?} {input}");
				}
			}
		}
	}
}

#[cfg(any(feature = "clash-text", feature = "clash-yaml"))]
#[test]
fn invalid_classical_entries_are_rejected_during_decode_with_source_and_position() {
	for line in [
		"DST-PORT,90-80",
		"IP-CIDR6,192.0.2.0/24",
		"IP-CIDR,192.0.2.1",
		"NETWORK,sctp",
		"DST-PORT,80,action",
		"RULE-SET,other",
	] {
		for entry in [line.to_string(), format!("OR,(({line}),(DST-PORT,443))")] {
			for (format, input) in classical_inputs(&["DOMAIN,ok.test", &entry]) {
				assert!(format.decode(input.as_bytes()).is_err(), "{input}");
				let Err(e) = GeoData::builder().rule_set_bytes("demo", format, input.as_bytes()).build() else {
					panic!("accepted {input}")
				};
				let msg = e.to_string();
				assert!(msg.contains("RULE-SET DEMO") && msg.contains("entry 2"), "{msg}");
				assert_eq!(msg.matches("failed to decode geodata").count(), 1, "{msg}");
			}
		}
	}
}
