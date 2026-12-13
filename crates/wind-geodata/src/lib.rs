#![cfg_attr(verus_only, feature(proc_macro_hygiene))]

use std::{io::ErrorKind, net::IpAddr, path::Path};

use rkyv::util::AlignedVec;

use crate::cache::Archive;

mod automata;
mod blocks;
pub mod builder;
mod cache;
mod error;
mod query;
mod ranges;
pub mod snapshot;

pub use error::GeoDataError;
pub use query::{
	GeoIp, GeoSite, GeoSiteDomain,
	ordered::{GeoIpMap, GeoSiteMap},
};

pub struct GeoData {
	blocks: blocks::Blocks,
	indexes: Option<cache::IndexCache>,
}

fn compile_regex(pattern: &str) -> Result<regex::Regex, GeoDataError> {
	regex::Regex::new(pattern).map_err(|e| GeoDataError::Validate(format!("invalid GeoSite regex: {e}")))
}

fn build_payload(geosite: &[u8], geoip: &[u8], source: &cache::Fingerprint) -> Result<AlignedVec, GeoDataError> {
	blocks::encode(builder::build_snapshot(geosite, geoip)?, source)
}

impl GeoData {
	/// Map a v2 snapshot and validate its header and directory. Binding
	/// validates the selected data blocks and may append DFA and ACL records.
	/// Replace by rename, never modify or truncate existing mapped bytes.
	pub fn open(cache_path: &Path) -> Result<Self, GeoDataError> {
		Archive::open(cache_path, None)
	}

	/// Compile the two .dat inputs into an owned, aligned archive without file
	/// I/O.
	pub fn from_bytes(geosite_bytes: &[u8], geoip_bytes: &[u8]) -> Result<Self, GeoDataError> {
		let source = cache::fingerprint(geosite_bytes, geoip_bytes);
		Self::memory(build_payload(geosite_bytes, geoip_bytes, &source)?)
	}

	/// Copy the directory and data blocks into owned, aligned storage.
	/// Rebuild optional indexes on demand instead of copying the append log.
	pub fn from_snapshot_bytes(bytes: &[u8]) -> Result<Self, GeoDataError> {
		let (_, end) = cache::bounds(bytes)?;
		let mut aligned = AlignedVec::with_capacity(end);
		aligned.extend_from_slice(&bytes[..end]);
		Self::memory(aligned)
	}

	fn memory(bytes: AlignedVec) -> Result<Self, GeoDataError> {
		let (blocks, _) = blocks::Blocks::open(Archive::Memory(bytes), None)?;
		Ok(Self { blocks, indexes: None })
	}

	/// Reuse matching inputs. A missing file, stale fingerprint or invalid
	/// header or directory triggers an atomic rebuild. Errors from individual
	/// data blocks surface at first use. Rebuild those with build_and_open.
	/// Use a dedicated cache path, separate from the source files.
	pub fn open_or_build(geosite_bytes: &[u8], geoip_bytes: &[u8], cache_path: &Path) -> Result<Self, GeoDataError> {
		let source = cache::fingerprint(geosite_bytes, geoip_bytes);
		match Archive::open(cache_path, Some(&source)) {
			Ok(geo) => Ok(geo),
			Err(GeoDataError::Io(e)) if e.kind() != ErrorKind::NotFound => Err(e.into()),
			Err(_) => cache::publish(cache_path, &source, build_payload(geosite_bytes, geoip_bytes, &source)?),
		}
	}

	/// Always rebuild and atomically replace the cache, even when inputs match.
	pub fn build_and_open(geosite_bytes: &[u8], geoip_bytes: &[u8], cache_path: &Path) -> Result<Self, GeoDataError> {
		let source = cache::fingerprint(geosite_bytes, geoip_bytes);
		cache::publish(cache_path, &source, build_payload(geosite_bytes, geoip_bytes, &source)?)
	}

	pub fn try_geoip_lookup(&self, country: &str, ip: IpAddr) -> Result<bool, GeoDataError> {
		Ok(self
			.country(country)?
			.is_some_and(|(_, block)| block.index().contains_at(0, ip)))
	}

	pub fn try_geosite_lookup(&self, selector: &str, domain: &str) -> Result<bool, GeoDataError> {
		Ok(self.site(selector)?.is_some_and(|(_, block)| {
			block
				.index()
				.contains_with(selector, domain, |range, host| block.regex_matches(range, host))
		}))
	}

	/// Boolean adapter. Use try_geoip_lookup to distinguish a bad block from a
	/// miss.
	pub fn geoip_lookup(&self) -> impl Fn(&str, IpAddr) -> bool + '_ {
		|country, ip| self.try_geoip_lookup(country, ip).unwrap_or(false)
	}

	/// A selector like `media@cn@ads` requires both keys on the same rule.
	/// Use try_geosite_lookup to distinguish a bad block from a miss.
	pub fn geosite_lookup(&self) -> impl Fn(&str, &str) -> bool + '_ {
		|category, domain| self.try_geosite_lookup(category, domain).unwrap_or(false)
	}
}

#[cfg(test)]
mod tests {
	use std::{
		net::IpAddr,
		sync::atomic::{AtomicUsize, Ordering},
	};

	use geosite_rs::{Cidr, Domain, GeoIp, GeoIpList, GeoSite, GeoSiteList, encode_geoip, encode_geosite};

	use super::*;
	use crate::{blocks::write_cache, cache::temp_cache_path};

	fn domain(r#type: i32, value: &str) -> Domain {
		Domain {
			r#type,
			value: value.to_string(),
			..Default::default()
		}
	}

	fn cidr_v4(octets: [u8; 4], prefix: u32) -> Cidr {
		Cidr {
			ip: octets.to_vec(),
			prefix,
		}
	}

	fn cidr_v6(addr: u128, prefix: u32) -> Cidr {
		Cidr {
			ip: addr.to_be_bytes().to_vec(),
			prefix,
		}
	}

	/// Synthetic geosite/geoip `.dat` bytes, exercising every match type and an
	/// overlapping-country case (CLOUDFLARE nested inside US).
	fn fixture() -> (Vec<u8>, Vec<u8>) {
		let geosite = GeoSiteList {
			entry: vec![
				GeoSite {
					country_code: "GOOGLE".to_string(),
					domain: vec![
						domain(2, "google.com"),  // Domain → suffix
						domain(3, "youtube.com"), // Full → exact
					],
				},
				GeoSite {
					country_code: "CATEGORY-ADS".to_string(),
					domain: vec![domain(0, "doubleclick")], // Plain → keyword
				},
			],
		};

		let geoip = GeoIpList {
			entry: vec![
				GeoIp {
					country_code: "US".to_string(),
					cidr: vec![cidr_v4([8, 8, 8, 0], 24), cidr_v4([104, 16, 0, 0], 12)],
					..Default::default()
				},
				GeoIp {
					// Overlaps US 104.16.0.0/12.
					country_code: "CLOUDFLARE".to_string(),
					cidr: vec![cidr_v4([104, 16, 0, 0], 13)],
					..Default::default()
				},
				GeoIp {
					country_code: "CN".to_string(),
					cidr: vec![cidr_v6(0x2400_3200_0000_0000_0000_0000_0000_0000, 32)],
					..Default::default()
				},
			],
		};

		(encode_geosite(geosite), encode_geoip(geoip))
	}

	fn open_fixture() -> (tempfile::TempPath, GeoData) {
		let (gs, gi) = fixture();
		let tmp = tempfile::NamedTempFile::new().unwrap().into_temp_path();
		let geo = GeoData::build_and_open(&gs, &gi, &tmp).unwrap();
		(tmp, geo)
	}

	#[test]
	fn geosite_suffix() {
		let (_tmp, geo) = open_fixture();
		let site = geo.geosite_lookup();
		assert!(site("google", "google.com")); // the value itself
		assert!(site("google", "mail.google.com")); // sub-label
		assert!(site("GOOGLE", "mail.google.com")); // category is case-insensitive
		assert!(site("google", "a.b.c.google.com"));
		assert!(site("google", "Mail.Google.Com."));
		assert!(site("google", "youtube.com."));
		assert!(!site("google", "google.com.."));
		assert!(!site("google", "notgoogle.com")); // not a label boundary
		assert!(!site("google", "google.com.evil.com"));
	}

	#[test]
	fn geosite_exact() {
		let (_tmp, geo) = open_fixture();
		let site = geo.geosite_lookup();
		assert!(site("google", "youtube.com"));
		assert!(site("google", "YouTube.COM")); // domain is case-insensitive
		assert!(!site("google", "www.youtube.com")); // exact: no subdomains
	}

	#[test]
	fn geosite_keyword() {
		let (_tmp, geo) = open_fixture();
		let site = geo.geosite_lookup();
		assert!(site("category-ads", "x.doubleclick.net"));
		assert!(site("category-ads", "doubleclick.com"));
		assert!(!site("category-ads", "example.com"));
	}

	#[test]
	fn geosite_attributes_filter_individual_rules_after_reopen() {
		use geosite_rs::domain::{Attribute, attribute::TypedValue};

		let tagged = |kind, value: &str, keys: &[&str]| Domain {
			attribute: keys
				.iter()
				.map(|key| Attribute {
					key: key.to_string(),
					typed_value: match *key {
						"CN" => Some(TypedValue::BoolValue(false)),
						"ads" => Some(TypedValue::IntValue(0)),
						_ => None,
					},
				})
				.collect(),
			..domain(kind, value)
		};
		let sites = encode_geosite(GeoSiteList {
			entry: vec![
				GeoSite {
					country_code: "Media".into(),
					domain: vec![
						domain(3, "bare.test"),
						tagged(3, "same.test", &["CN"]),
						tagged(2, "suffix.test.", &["ads", "CN", "ads"]),
						tagged(0, "banner", &["!cn"]),
						tagged(1, r"^cdn-\D+\.test$", &["CN", "ads"]),
					],
				},
				GeoSite {
					country_code: "MEDIA".into(),
					domain: vec![tagged(3, "same.test", &["ads"])],
				},
				GeoSite {
					country_code: "OTHER".into(),
					domain: vec![domain(1, "^other$")],
				},
			],
		});
		let path = tempfile::NamedTempFile::new().unwrap().into_temp_path();
		let built = GeoData::build_and_open(&sites, &[], &path).unwrap();
		let reopened = GeoData::open(&path).unwrap();
		let memory = GeoData::from_bytes(&sites, &[]).unwrap();
		let copied = GeoData::from_snapshot_bytes(&std::fs::read(&path).unwrap()).unwrap();
		for db in [&built, &reopened, &memory, &copied] {
			let lookup = db.geosite_lookup();
			for host in ["bare.test", "same.test", "a.suffix.test", "banner.test", "CDN-Edge.Test."] {
				assert!(lookup("media", host), "{host}");
			}
			assert!(lookup("media@CN", "same.test"));
			assert!(lookup("media@ADS", "same.test"));
			assert!(!lookup("media@ads@cn", "same.test"));
			assert!(!lookup("media@cn", "bare.test"));
			assert!(lookup("media@!cn", "banner.test"));
			assert!(!lookup("media@cn", "banner.test"));
			assert!(lookup("MEDIA@cn@ADS", "a.suffix.test"));
			assert!(lookup("media@ads@cn", "CDN-Edge.Test."));
			assert!(!lookup("media@ads", "cdn-123.test"));
			assert!(!lookup("media@missing", "cdn-edge.test"));
			assert!(!lookup("media", "other"));
			assert!(lookup("other", "other"));
			assert!(
				db.site("media")
					.unwrap()
					.unwrap()
					.1
					.index()
					.contains("media@cn", "cdn-edge.test")
			);
		}
		let db = std::sync::Arc::new(reopened);
		assert!(db.bind_geosite("unknown").is_none());
		assert!(db.bind_geosite("media@missing").is_none());
		for tag in ["media", "MEDIA@cn", "media@ads@cn", "media@!cn", "other"] {
			let bound = db.bind_geosite(tag).unwrap();
			for host in [
				"bare.test",
				"same.test",
				"banner.test",
				"x.suffix.test",
				"CDN-Edge.Test.",
				"other",
				"bare.test..",
			] {
				assert_eq!(
					bound.contains(&GeoSiteDomain::new(host)),
					db.geosite_lookup()(tag, host),
					"{tag} {host}"
				);
			}
		}
	}

	#[test]
	fn bound_categories_keep_their_own_snapshot_alive() {
		let (_path, db) = open_fixture();
		let db = std::sync::Arc::new(db);
		let site = db.bind_geosite("google").unwrap();
		let country = db.bind_geoip("us").unwrap();
		assert!(db.bind_geoip("missing").is_none());
		drop(db);
		assert!(site.contains(&GeoSiteDomain::new("Mail.Google.Com.")));
		assert!(country.contains("::ffff:8.8.8.8".parse().unwrap()));
		assert!(!country.contains("2001:db8::1".parse().unwrap()));
	}

	#[test]
	fn invalid_regex_does_not_replace_a_working_cache() {
		let sites = encode_geosite(GeoSiteList {
			entry: vec![GeoSite {
				country_code: "BAD".into(),
				domain: vec![domain(1, "[")],
			}],
		});
		let dir = tempfile::tempdir().unwrap();
		let path = dir.path().join("cache");
		let (gs, gi) = fixture();
		drop(GeoData::build_and_open(&gs, &gi, &path).unwrap());
		assert!(matches!(builder::build_snapshot(&sites, &[]), Err(GeoDataError::Validate(_))));
		assert!(matches!(GeoData::from_bytes(&sites, &[]), Err(GeoDataError::Validate(_))));
		assert!(matches!(
			GeoData::build_and_open(&sites, &[], &path),
			Err(GeoDataError::Validate(msg)) if msg.contains("invalid GeoSite regex")
		));
		assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
		assert!(GeoData::open(&path).unwrap().geosite_lookup()("google", "google.com"));
	}

	#[test]
	fn reverse_geoip_complements_each_entry_before_union() {
		let reverse = |name: &str, cidr| GeoIp {
			country_code: name.into(),
			cidr,
			reverse_match: true,
		};
		let ips = encode_geoip(GeoIpList {
			entry: vec![
				reverse(
					"outside",
					vec![
						cidr_v4([192, 0, 2, 0], 24),
						cidr_v4([192, 0, 2, 16], 28),
						cidr_v6(0, 128),
						cidr_v6(u128::MAX, 128),
					],
				),
				GeoIp {
					country_code: "OUTSIDE".into(),
					cidr: vec![cidr_v4([192, 0, 2, 1], 32)],
					..Default::default()
				},
				reverse("v6", vec![cidr_v4([0; 4], 0)]),
				reverse("none", vec![cidr_v4([0; 4], 0), cidr_v6(0, 0)]),
				reverse("all", vec![]),
			],
		});
		let path = tempfile::NamedTempFile::new().unwrap().into_temp_path();
		drop(GeoData::build_and_open(&[], &ips, &path).unwrap());
		let db = GeoData::open(&path).unwrap();
		let lookup = db.geoip_lookup();
		for (host, expected) in [
			("0.0.0.0", true),
			("192.0.1.255", true),
			("192.0.2.0", false),
			("192.0.2.1", true),
			("192.0.2.16", false),
			("192.0.2.255", false),
			("::ffff:192.0.2.2", false),
			("192.0.3.0", true),
			("255.255.255.255", true),
			("::", false),
			("::1", true),
			("ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe", true),
			("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false),
		] {
			let ip: IpAddr = host.parse().unwrap();
			assert_eq!(lookup("outside", ip), expected, "{host}");
			assert_eq!(lookup("v6", ip), ip.to_canonical().is_ipv6());
			assert!(!lookup("none", ip));
			assert!(lookup("all", ip));
			assert!(!lookup("unknown", ip));
		}
	}

	#[test]
	fn invalid_reverse_cidr_is_not_treated_as_an_empty_exclusion() {
		let ips = encode_geoip(GeoIpList {
			entry: vec![GeoIp {
				country_code: "TEST".into(),
				cidr: vec![Cidr {
					ip: vec![192, 0, 2],
					prefix: 24,
				}],
				reverse_match: true,
			}],
		});
		assert!(matches!(builder::build_snapshot(&[], &ips), Err(GeoDataError::Decode(_))));
	}

	#[test]
	fn first_access_rejects_invalid_regex_slices() {
		let (gs, gi) = fixture();
		let mut snapshot = builder::build_snapshot(&gs, &gi).unwrap();
		snapshot.geosite.categories[0].regex_len = 1;
		let invalid = write_cache(&snapshot);
		assert!(
			matches!(GeoData::open(invalid.path()).unwrap().site("category-ads"), Err(GeoDataError::Validate(msg)) if msg.contains("geosite regex"))
		);
	}

	#[test]
	fn geosite_miss_does_not_panic() {
		// Regression: a matched category with a domain that misses
		// exact/suffix/keyword used to walk past the end of the byte buffer
		// and panic.
		let (_tmp, geo) = open_fixture();
		let site = geo.geosite_lookup();
		assert!(!site("google", "example.org"));
		assert!(!site("google", "com"));
		assert!(!site("google", "x"));
		assert!(!site("nonexistent-category", "google.com"));
	}

	#[test]
	fn merged_country_lookup_uses_only_its_archived_slice() {
		let base = 0x2001_0db8_0000_0000_0000_0000_0000_0000u128;
		let geoip = GeoIpList {
			entry: vec![
				GeoIp {
					country_code: "A".into(),
					cidr: vec![cidr_v4([192, 0, 2, 9], 32), cidr_v6(base + 9, 128)],
					..Default::default()
				},
				GeoIp {
					country_code: "B".into(),
					cidr: vec![
						cidr_v4([192, 0, 2, 4], 30),
						cidr_v4([192, 0, 2, 0], 30),
						cidr_v4([192, 0, 2, 1], 32),
						cidr_v6(base + 4, 126),
						cidr_v6(base, 126),
						cidr_v6(base + 1, 128),
					],
					..Default::default()
				},
			],
		};
		let path = tempfile::NamedTempFile::new().unwrap().into_temp_path();
		let geo = GeoData::build_and_open(&[], &encode_geoip(geoip), &path).unwrap();
		let lookup = geo.geoip_lookup();
		for i in 0..=10 {
			for addr in [IpAddr::from([192, 0, 2, i]), IpAddr::V6((base + u128::from(i)).into())] {
				assert_eq!(lookup("A", addr), i == 9);
				assert_eq!(lookup("B", addr), i <= 7);
			}
		}
	}

	#[test]
	fn geoip_snapshot_lookups_match_cidr_prefix_bits() {
		let v4 = [192, 0, 2, 181];
		let v6 = 0x2001_0db8_1234_5678_9abc_def0_1357_2468u128;
		let prefixes = (0..=129).chain([u32::MAX]);
		let geoip = GeoIpList {
			entry: prefixes
				.clone()
				.map(|prefix| GeoIp {
					country_code: prefix.to_string(),
					cidr: vec![cidr_v4(v4, prefix), cidr_v6(v6, prefix)],
					..Default::default()
				})
				.collect(),
		};
		let tmp = tempfile::NamedTempFile::new().unwrap().into_temp_path();
		let geo = GeoData::build_and_open(&[], &encode_geoip(geoip), &tmp).unwrap();
		let lookup = geo.geoip_lookup();
		let addr4 = u32::from_be_bytes(v4);
		for prefix in prefixes {
			let country = prefix.to_string();
			for ip in (0..u32::BITS).map(|bit| addr4 ^ (1 << bit)).chain([addr4, 0, u32::MAX]) {
				let expected = (ip ^ addr4).leading_zeros() >= prefix.min(u32::BITS);
				assert_eq!(lookup(&country, IpAddr::V4(ip.into())), expected, "IPv4 /{prefix}, {ip:#x}");
			}
			for ip in (0..u128::BITS).map(|bit| v6 ^ (1 << bit)).chain([v6, 0, u128::MAX]) {
				let expected = (ip ^ v6).leading_zeros() >= prefix.min(u128::BITS);
				assert_eq!(lookup(&country, IpAddr::V6(ip.into())), expected, "IPv6 /{prefix}, {ip:#x}");
			}
		}
	}

	#[test]
	fn geoip_v4() {
		let (_tmp, geo) = open_fixture();
		let ip = geo.geoip_lookup();
		assert!(ip("US", "8.8.8.8".parse::<IpAddr>().unwrap()));
		assert!(ip("us", "8.8.8.8".parse::<IpAddr>().unwrap())); // case-insensitive
		assert!(!ip("US", "9.9.9.9".parse::<IpAddr>().unwrap()));
		assert!(!ip("US", "8.8.9.1".parse::<IpAddr>().unwrap())); // outside /24, outside /12
	}

	#[test]
	fn geoip_ipv4_mapped_ipv6_matches_embedded_ipv4() {
		let (_tmp, geo) = open_fixture();
		let ip = geo.geoip_lookup();

		for (native, mapped) in [("8.8.8.8", "::ffff:8.8.8.8"), ("9.9.9.9", "::ffff:9.9.9.9")] {
			let native = native.parse::<IpAddr>().unwrap();
			let mapped = mapped.parse::<IpAddr>().unwrap();
			for country in ["US", "CN"] {
				assert_eq!(
					ip(country, mapped),
					ip(country, native),
					"{mapped} must use the policy for {native}"
				);
			}
		}
	}

	#[test]
	fn geoip_overlapping_countries() {
		// Regression: 104.16.0.1 is in both US /12 and CLOUDFLARE /13. The old
		// first-match scan could report only one of them.
		let (_tmp, geo) = open_fixture();
		let ip = geo.geoip_lookup();
		let addr = "104.16.0.1".parse::<IpAddr>().unwrap();
		assert!(ip("US", addr));
		assert!(ip("CLOUDFLARE", addr));
		assert!(!ip("CN", addr));
	}

	#[test]
	fn geoip_v6() {
		let (_tmp, geo) = open_fixture();
		let ip = geo.geoip_lookup();
		assert!(ip("CN", "2400:3200::1".parse::<IpAddr>().unwrap()));
		assert!(!ip("CN", "2401:3200::1".parse::<IpAddr>().unwrap()));
		assert!(!ip("US", "2400:3200::1".parse::<IpAddr>().unwrap()));
	}

	#[test]
	fn duplicate_geosite_categories_are_merged() {
		// Regression: entries sharing a tag used to produce one `CategoryInfo`
		// per entry, so the by-name binary search could only ever reach one of
		// them (the other entry's domains were unreachable). Tags are compared
		// after uppercasing, so differently-cased spellings must merge too.
		let geosite = GeoSiteList {
			entry: vec![
				GeoSite {
					country_code: "google".to_string(),
					domain: vec![domain(3, "first.example")], // Full → exact
				},
				GeoSite {
					country_code: "GOOGLE".to_string(),
					domain: vec![domain(2, "second.example")], // Domain → suffix
				},
			],
		};
		let geoip = GeoIpList { entry: Vec::new() };
		let gs = encode_geosite(geosite);
		let gi = encode_geoip(geoip);

		let snapshot = crate::builder::build_snapshot(&gs, &gi).unwrap();
		assert_eq!(
			snapshot.geosite.categories.len(),
			1,
			"a repeated geosite tag must produce a single merged category"
		);
		assert_eq!(snapshot.geosite.categories[0].name, "GOOGLE");

		let tmp = tempfile::NamedTempFile::new().unwrap().into_temp_path();
		let geo = GeoData::build_and_open(&gs, &gi, &tmp).unwrap();
		let site = geo.geosite_lookup();
		assert!(site("google", "first.example"));
		assert!(site("google", "second.example"));
	}

	#[test]
	fn open_roundtrips_via_cache() {
		let (tmp, _geo) = open_fixture();
		let reopened = GeoData::open(&tmp).unwrap();
		assert!(reopened.geoip_lookup()("US", "8.8.8.8".parse::<IpAddr>().unwrap()));
		assert!(reopened.geosite_lookup()("google", "mail.google.com"));
	}

	#[test]
	fn open_or_build_reuses_only_the_same_pair_of_inputs() {
		let dir = tempfile::tempdir().unwrap();
		let path = dir.path().join("geo.cache");
		let (gs, gi) = fixture();
		drop(GeoData::open_or_build(&gs, &gi, &path).unwrap());

		// A fixed timestamp distinguishes a real hit from a byte-identical
		// rewrite.
		let stamp = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000);
		std::fs::File::options()
			.write(true)
			.open(&path)
			.unwrap()
			.set_modified(stamp)
			.unwrap();
		let original = GeoData::open_or_build(&gs, &gi, &path).unwrap();
		assert_eq!(path.metadata().unwrap().modified().unwrap(), stamp);

		let mut sites = geosite_rs::decode_geosite(&gs).unwrap();
		sites.entry[0].domain[0].value = "sample.com".into();
		let changed_gs = encode_geosite(sites);
		assert_eq!(changed_gs.len(), gs.len());
		let changed = GeoData::open_or_build(&changed_gs, &gi, &path).unwrap();
		assert!(changed.geosite_lookup()("google", "sample.com"));
		assert!(!changed.geosite_lookup()("google", "google.com"));
		assert!(original.geosite_lookup()("google", "google.com"));

		let mut ips = geosite_rs::decode_geoip(&gi).unwrap();
		ips.entry[0].cidr[0].ip[0] = 9;
		let changed_gi = encode_geoip(ips);
		assert_eq!(changed_gi.len(), gi.len());
		let latest = GeoData::open_or_build(&changed_gs, &changed_gi, &path).unwrap();
		let old = "8.8.8.8".parse().unwrap();
		assert!(changed.geoip_lookup()("US", old));
		assert!(!latest.geoip_lookup()("US", old));
		assert!(GeoData::open(&path).unwrap().geoip_lookup()("US", "9.8.8.8".parse().unwrap()));
		assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
	}

	#[test]
	fn v1_requires_rebuilding_from_inputs() {
		let (gs, gi) = fixture();
		let path = tempfile::NamedTempFile::new().unwrap().into_temp_path();
		let mut v1 = [0u8; 16];
		v1[..8].copy_from_slice(b"WINDGEO\0");
		v1[8..12].copy_from_slice(&1u32.to_le_bytes());
		std::fs::write(&path, v1).unwrap();
		assert!(matches!(GeoData::open(&path), Err(GeoDataError::UnsupportedVersion(1))));
		assert!(matches!(
			GeoData::from_snapshot_bytes(&v1),
			Err(GeoDataError::UnsupportedVersion(1))
		));
		let rebuilt = GeoData::open_or_build(&gs, &gi, &path).unwrap();
		assert!(rebuilt.geosite_lookup()("google", "mail.google.com"));
		let bytes = std::fs::read(&path).unwrap();
		assert_eq!(&bytes[8..12], &2u32.to_le_bytes());
		assert_eq!(&bytes[12..16], b"SHA2");
		assert!(GeoData::from_snapshot_bytes(&bytes).unwrap().geosite_lookup()(
			"google",
			"google.com"
		));
	}

	#[test]
	fn open_or_build_repairs_corruption_and_preserves_cache_on_failure() {
		let (gs, gi) = fixture();
		let (path, geo) = open_fixture();
		drop(geo);
		let valid = std::fs::read(&path).unwrap();
		let mut missing_marker = valid.clone();
		missing_marker[12..16].fill(0);
		let mut unknown_version = valid.clone();
		unknown_version[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
		let mut damaged = valid.clone();
		// Check the directory checksum before following any offset.
		damaged[96] ^= 1;
		for bytes in [
			&[][..],
			&valid[..16],
			&missing_marker,
			&unknown_version,
			&damaged,
			b"invalid cache file",
		] {
			std::fs::write(&path, bytes).unwrap();
			assert!(GeoData::open(&path).is_err());
			assert!(GeoData::from_snapshot_bytes(bytes).is_err());
			let geo = GeoData::open_or_build(&gs, &gi, &path).unwrap();
			assert!(geo.geosite_lookup()("google", "google.com"));
		}
		assert!(matches!(
			GeoData::open_or_build(&[0xff], &gi, &path),
			Err(GeoDataError::Decode(_))
		));
		assert_eq!(std::fs::read(&path).unwrap(), valid);
		let dir = tempfile::tempdir().unwrap();
		assert!(matches!(
			GeoData::open_or_build(&gs, &gi, &dir.path().join("absent/geo")),
			Err(GeoDataError::Io(_))
		));
	}

	#[test]
	fn owned_archives_outlive_unaligned_inputs_and_support_prebinding() {
		let (gs, gi) = fixture();
		let memory = GeoData::from_bytes(&gs, &gi).unwrap();
		let file = tempfile::NamedTempFile::new().unwrap().into_temp_path();
		let mapped = GeoData::open_or_build(&gs, &gi, &file).unwrap();
		let mut bytes = vec![0];
		bytes.extend(std::fs::read(&file).unwrap());
		let copied = GeoData::from_snapshot_bytes(&bytes[1..]).unwrap();
		drop((gs, gi, bytes));
		for db in [memory, copied, mapped] {
			let db = std::sync::Arc::new(db);
			let site = db.bind_geosite("google").unwrap();
			let country = db.bind_geoip("US").unwrap();
			drop(db);
			assert!(site.contains(&GeoSiteDomain::new("Mail.Google.Com.")));
			assert!(country.contains("::ffff:8.8.8.8".parse().unwrap()));
		}
		assert!(matches!(GeoData::from_bytes(&[], &[0xff]), Err(GeoDataError::Decode(_))));
	}

	#[test]
	fn concurrent_rebuilds_return_their_own_inputs() {
		let (gs, gi) = fixture();
		let dir = tempfile::tempdir().unwrap();
		let path = dir.path().join("geo.cache");
		let barrier = std::sync::Barrier::new(2);
		std::thread::scope(|scope| {
			for (sites, ips, has_site) in [(&gs[..], &[][..], true), (&[][..], &gi[..], false)] {
				let path = &path;
				let barrier = &barrier;
				scope.spawn(move || {
					barrier.wait();
					let db = GeoData::open_or_build(sites, ips, path).unwrap();
					assert_eq!(db.geosite_lookup()("google", "google.com"), has_site);
					assert_eq!(db.geoip_lookup()("US", "8.8.8.8".parse().unwrap()), !has_site);
				});
			}
		});
		let db = GeoData::open(&path).unwrap();
		assert_ne!(
			db.geosite_lookup()("google", "google.com"),
			db.geoip_lookup()("US", "8.8.8.8".parse().unwrap())
		);
	}

	#[test]
	fn open_rejects_garbage() {
		let tmp = tempfile::NamedTempFile::new().unwrap();
		std::fs::write(tmp.path(), b"this is definitely not a geodata cache file").unwrap();
		assert!(matches!(
			GeoData::open(tmp.path()),
			Err(GeoDataError::BadMagic | GeoDataError::Validate(_) | GeoDataError::UnsupportedVersion(_))
		));
	}

	#[test]
	fn open_rejects_tiny_file() {
		let tmp = tempfile::NamedTempFile::new().unwrap();
		std::fs::write(tmp.path(), b"hi").unwrap();
		assert!(matches!(GeoData::open(tmp.path()), Err(GeoDataError::Truncated)));
	}

	#[test]
	fn first_access_rejects_out_of_bounds_offsets() {
		use crate::snapshot::{CategoryInfo, CountryInfo, GeoDataSnapshot, GeoIpIndex, GeoSiteIndex};

		// Structurally valid rkyv archive, but a category claims exact domains
		// far beyond the (empty) exact_domains vector. Must be rejected, not
		// allowed to panic later during a query.
		let snapshot = GeoDataSnapshot {
			geosite: GeoSiteIndex {
				categories: vec![CategoryInfo {
					name: "EVIL".to_string(),
					exact_start: 5,
					exact_len: 100,
					suffix_start: 0,
					suffix_len: 0,
					keyword_start: 0,
					keyword_len: 0,
					..Default::default()
				}],
				exact_domains: Vec::new(),
				suffix_domains: Vec::new(),
				keyword_domains: Vec::new(),
				..Default::default()
			},
			geoip: GeoIpIndex {
				countries: Vec::<CountryInfo>::new(),
				v4_ranges: Vec::new(),
				v6_ranges: Vec::new(),
			},
		};
		let tmp = write_cache(&snapshot);
		assert!(matches!(
			GeoData::open(tmp.path()).unwrap().site("evil"),
			Err(GeoDataError::Validate(_))
		));
	}

	/// A snapshot with no geosite data and one country holding `v4_ranges`.
	fn geoip_snapshot(v4_ranges: Vec<crate::snapshot::RangeV4>) -> crate::snapshot::GeoDataSnapshot {
		use crate::snapshot::{CountryInfo, GeoDataSnapshot, GeoIpIndex, GeoSiteIndex};

		GeoDataSnapshot {
			geosite: GeoSiteIndex {
				categories: Vec::new(),
				exact_domains: Vec::new(),
				suffix_domains: Vec::new(),
				keyword_domains: Vec::new(),
				..Default::default()
			},
			geoip: GeoIpIndex {
				countries: vec![CountryInfo {
					name: "EVIL".to_string(),
					v4_start: 0,
					v4_len: v4_ranges.len() as u32,
					v6_start: 0,
					v6_len: 0,
				}],
				v4_ranges,
				v6_ranges: Vec::new(),
			},
		}
	}

	#[test]
	fn first_access_rejects_unsorted_domain_slice() {
		use crate::snapshot::{CategoryInfo, CountryInfo, GeoDataSnapshot, GeoIpIndex, GeoSiteIndex};

		// In bounds and structurally sound, but the category's exact-domain
		// slice is out of order. Every query binary-searches that slice, so a
		// cache like this would silently miss entries instead of being
		// rejected.
		let snapshot = GeoDataSnapshot {
			geosite: GeoSiteIndex {
				categories: vec![CategoryInfo {
					name: "EVIL".to_string(),
					exact_start: 0,
					exact_len: 2,
					suffix_start: 0,
					suffix_len: 0,
					keyword_start: 0,
					keyword_len: 0,
					..Default::default()
				}],
				exact_domains: vec!["b.example".to_string(), "a.example".to_string()],
				suffix_domains: Vec::new(),
				keyword_domains: Vec::new(),
				..Default::default()
			},
			geoip: GeoIpIndex {
				countries: Vec::<CountryInfo>::new(),
				v4_ranges: Vec::new(),
				v6_ranges: Vec::new(),
			},
		};

		let tmp = write_cache(&snapshot);
		assert!(matches!(
			GeoData::open(tmp.path()).unwrap().site("evil"),
			Err(GeoDataError::Validate(msg)) if msg.contains("geosite exact domains not sorted")
		));
	}

	#[test]
	fn first_access_rejects_overlapping_or_inverted_ranges() {
		use crate::snapshot::RangeV4;

		// Binary search relies on each country's intervals being ordered,
		// disjoint, and non-inverted.
		let cases: [(&str, Vec<RangeV4>); 3] = [
			(
				"overlapping",
				vec![RangeV4 { start: 10, end: 20 }, RangeV4 { start: 15, end: 25 }],
			),
			(
				"descending",
				vec![RangeV4 { start: 30, end: 40 }, RangeV4 { start: 10, end: 20 }],
			),
			("inverted", vec![RangeV4 { start: 20, end: 10 }]),
		];

		for (what, ranges) in cases {
			let tmp = write_cache(&geoip_snapshot(ranges));
			assert!(
				matches!(
					GeoData::open(tmp.path()).unwrap().country("evil"),
					Err(GeoDataError::Validate(_))
				),
				"{what} ranges must be rejected"
			);
		}
	}

	#[test]
	fn ipv6_lookup_checks_only_the_selected_country_intervals() {
		use crate::snapshot::RangeV6;

		let split = 1u128 << 64;
		let max = u128::MAX;
		let mut snapshot = geoip_snapshot(Vec::new());
		snapshot.geoip.countries[0].v6_start = 1;
		snapshot.geoip.countries[0].v6_len = 3;
		snapshot.geoip.v6_ranges = [(0, 1), (split - 2, split - 1), (split, split), (max - 1, max)]
			.into_iter()
			.map(|(start, end)| RangeV6 { start, end })
			.collect();
		let tmp = write_cache(&snapshot);
		let geo = GeoData::open(tmp.path()).unwrap();
		let lookup = geo.geoip_lookup();
		for ip in [0, 1, split - 3, split - 2, split - 1, split, split + 1, max - 2, max - 1, max] {
			let expected = snapshot.geoip.v6_ranges[1..].iter().any(|r| r.start <= ip && ip <= r.end);
			assert_eq!(lookup("EVIL", IpAddr::V6(ip.into())), expected);
		}

		snapshot.geoip.v6_ranges[2].start = split - 1;
		let invalid = write_cache(&snapshot);
		assert!(
			matches!(GeoData::open(invalid.path()).unwrap().country("evil"), Err(GeoDataError::Validate(msg)) if msg.contains("geoip v6 ranges not sorted/disjoint"))
		);
	}

	#[test]
	fn open_accepts_ordered_slices() {
		use crate::snapshot::{CategoryInfo, CountryInfo, GeoDataSnapshot, GeoIpIndex, GeoSiteIndex, RangeV4};

		// Positive control: the invariants the ordering checks demand (sorted
		// domains, ranges sorted by start and disjoint) must still open and
		// answer queries.
		let snapshot = GeoDataSnapshot {
			geosite: GeoSiteIndex {
				categories: vec![CategoryInfo {
					name: "GOOGLE".to_string(),
					exact_start: 0,
					exact_len: 2,
					suffix_start: 0,
					suffix_len: 1,
					keyword_start: 0,
					keyword_len: 1,
					..Default::default()
				}],
				exact_domains: vec!["a.example".to_string(), "b.example".to_string()],
				suffix_domains: vec!["c.example".to_string()],
				keyword_domains: vec!["d".to_string()],
				..Default::default()
			},
			geoip: GeoIpIndex {
				countries: vec![CountryInfo {
					name: "US".to_string(),
					v4_start: 0,
					v4_len: 2,
					v6_start: 0,
					v6_len: 0,
				}],
				v4_ranges: vec![RangeV4 { start: 1, end: 2 }, RangeV4 { start: 5, end: 9 }],
				v6_ranges: Vec::new(),
			},
		};

		let tmp = write_cache(&snapshot);
		let geo = GeoData::open(tmp.path()).unwrap();
		let site = geo.geosite_lookup();
		assert!(site("google", "a.example"));
		assert!(site("google", "sub.c.example"));
		assert!(site("google", "xxdxx"));
		assert!(!site("google", "z.example"));
		let ip = geo.geoip_lookup();
		assert!(ip("US", "0.0.0.5".parse::<IpAddr>().unwrap()));
		assert!(!ip("US", "0.0.0.3".parse::<IpAddr>().unwrap()));
	}

	#[test]
	fn temp_cache_paths_are_unique_per_call() {
		// Regression: the temp path was `<cache>.tmp.<pid>`, i.e. identical
		// for every builder inside one process. Two builders sharing a cache
		// path then staged their bytes to the same file.
		let dir = tempfile::tempdir().unwrap();
		let cache = dir.path().join("geodata.rkyv");

		let first = temp_cache_path(&cache);
		let second = temp_cache_path(&cache);

		assert_ne!(first, second, "two builders in one process must not share a temp file");
		// The rename into place only stays atomic while the temp file is on
		// the cache's own filesystem.
		assert_eq!(first.parent(), cache.parent());
		assert_eq!(second.parent(), cache.parent());
	}

	#[test]
	fn concurrent_builds_to_one_cache_path_all_succeed() {
		// End to end counterpart of `temp_cache_paths_are_unique_per_call`:
		// two real builders racing on one cache path must both keep a usable
		// handle, and the cache left behind must still be complete.
		let (gs, gi) = fixture();
		let dir = tempfile::tempdir().unwrap();
		let cache = dir.path().join("geodata.rkyv");
		let barrier = std::sync::Barrier::new(2);
		let built = AtomicUsize::new(0);
		let built = &built;

		std::thread::scope(|scope| {
			for _ in 0..2 {
				let gs = &gs;
				let gi = &gi;
				let cache = &cache;
				let barrier = &barrier;
				scope.spawn(move || {
					barrier.wait();
					let geo = GeoData::build_and_open(gs, gi, cache).expect("concurrent build must not lose its temp file");
					assert!(geo.geosite_lookup()("google", "mail.google.com"));
					assert!(geo.geoip_lookup()("US", "8.8.8.8".parse::<IpAddr>().unwrap()));
					built.fetch_add(1, Ordering::SeqCst);
				});
			}
		});

		assert_eq!(built.load(Ordering::SeqCst), 2);
		let reopened = GeoData::open(&cache).unwrap();
		assert!(reopened.geosite_lookup()("google", "youtube.com"));
		assert!(reopened.geoip_lookup()("CN", "2400:3200::1".parse::<IpAddr>().unwrap()));
	}

	#[test]
	fn single_file_indexes_survive_reopen_damage_and_replacement() {
		use std::{fs, sync::Arc};
		let dir = tempfile::tempdir().unwrap();
		let path = dir.path().join("geo");
		let (_, ips) = fixture();
		let sites = encode_geosite(GeoSiteList {
			entry: vec![
				GeoSite {
					country_code: "A".into(),
					domain: vec![
						domain(1, r"^cdn\d+\.test$"),
						domain(1, r"^img\.test$"),
						domain(2, "example.test"),
					],
				},
				GeoSite {
					country_code: "B".into(),
					domain: vec![domain(1, r"\bfoo\b"), domain(3, "x.example.test")],
				},
			],
		});
		let build_maps = |db: &Arc<GeoData>, priority: usize| {
			let a = db.bind_geosite("a").unwrap();
			let b = db.bind_geosite("b").unwrap();
			let site = GeoSiteMap::new([(priority, &a), (2, &b)]).unwrap();
			let ip = GeoIpMap::new([
				(priority, &db.bind_geoip("US").unwrap()),
				(2, &db.bind_geoip("CLOUDFLARE").unwrap()),
			])
			.unwrap();
			assert_eq!(
				site.first_before(&GeoSiteDomain::new("x.example.test"), 5),
				Some(priority.min(2))
			);
			assert_eq!(site.first_before(&GeoSiteDomain::new("CDN12.test."), 5), Some(priority));
			assert_eq!(site.first_before(&GeoSiteDomain::new("img.test"), priority), None);
			assert_eq!(site.first_before(&GeoSiteDomain::new("foo.test"), 5), Some(2));
			assert_eq!(ip.first("104.16.0.1".parse().unwrap()), Some(priority.min(2)));
			assert_eq!(ip.first("::ffff:8.8.8.8".parse().unwrap()), Some(priority));
		};

		let db = Arc::new(GeoData::build_and_open(&sites, &ips, &path).unwrap());
		let base = fs::read(&path).unwrap();
		let regex_start = base.len();
		assert_eq!(db.blocks.loaded(), (0, 0));
		let a = db.try_bind_geosite("a").unwrap().unwrap();
		let first = fs::read(&path).unwrap();
		assert_eq!(db.blocks.loaded(), (1, 0));
		assert_eq!(&first[regex_start + 56..regex_start + 64], b"REGEX001");
		assert_eq!(
			u64::from_le_bytes(first[regex_start + 48..regex_start + 56].try_into().unwrap()),
			(regex_start + 96) as u64
		);
		assert!(a.contains(&GeoSiteDomain::new("img.test")));
		assert!(db.try_geosite_lookup("a", "cdn12.test").unwrap());
		assert_eq!(fs::read(&path).unwrap(), first);
		assert!(db.try_bind_geosite("b").unwrap().is_some());
		let second = fs::read(&path).unwrap();
		assert!(second.starts_with(&first) && second.len() > first.len());
		assert_eq!(db.blocks.loaded(), (2, 0));
		build_maps(&db, 1);
		let full = fs::read(&path).unwrap();
		assert_eq!(&full[regex_start..regex_start + 8], b"WINDIDX1");
		assert!(full.starts_with(&base) && full.len() > base.len());
		build_maps(&db, 1);
		build_maps(&Arc::new(GeoData::open_or_build(&sites, &ips, &path).unwrap()), 1);
		build_maps(&Arc::new(GeoData::from_snapshot_bytes(&full).unwrap()), 3);
		assert_eq!(fs::read(&path).unwrap(), full);
		build_maps(&db, 3);
		assert!(fs::read(&path).unwrap().len() > full.len());
		assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);

		// Replace the file while the original is still in use.
		let mut damaged = full[..full.len() - 3].to_vec();
		damaged[regex_start + 96] ^= 1;
		let tmp = dir.path().join("replacement");
		fs::write(&tmp, &damaged).unwrap();
		fs::rename(tmp, &path).unwrap();
		let repaired = Arc::new(GeoData::open(&path).unwrap());
		build_maps(&repaired, 1);
		let bytes = fs::read(&path).unwrap();
		assert!(bytes.starts_with(&damaged) && bytes.len() > damaged.len());
		build_maps(&Arc::new(GeoData::open(&path).unwrap()), 1);
		assert_eq!(fs::read(&path).unwrap(), bytes);

		let latest = GeoData::build_and_open(&[], &ips, &path).unwrap();
		let replaced = fs::read(&path).unwrap();
		build_maps(&db, 4);
		assert_eq!(fs::read(&path).unwrap(), replaced);
		assert!(!latest.geosite_lookup()("a", "img.test"));
	}

	#[test]
	fn unused_corrupt_block_is_isolated_and_failed_validation_is_cached() {
		use std::{fs, sync::Arc};
		let (gs, gi) = fixture();
		let dir = tempfile::tempdir().unwrap();
		let path = dir.path().join("geo");
		drop(GeoData::build_and_open(&gs, &gi, &path).unwrap());
		let mut bytes = fs::read(&path).unwrap();
		let pos = bytes.windows(10).position(|w| w == b"google.com").unwrap();
		bytes[pos] = b'f';
		fs::write(&path, &bytes).unwrap();
		for geo in [
			GeoData::open(&path).unwrap(),
			GeoData::from_snapshot_bytes(&bytes).unwrap(),
			GeoData::open_or_build(&gs, &gi, &path).unwrap(),
		] {
			let db = Arc::new(geo);
			assert_eq!(db.blocks.loaded(), (0, 0));
			assert!(db.try_bind_geosite("unknown").unwrap().is_none());
			assert_eq!(db.blocks.loaded(), (0, 0));
			assert!(
				db.try_bind_geosite("category-ads")
					.unwrap()
					.unwrap()
					.contains(&GeoSiteDomain::new("doubleclick.test"))
			);
			assert!(db.try_bind_geoip("US").unwrap().unwrap().contains("8.8.8.8".parse().unwrap()));
			assert_eq!(db.blocks.loaded(), (1, 1));
			let error = db.try_bind_geosite("google").unwrap_err().to_string();
			assert!(error.contains("GOOGLE") && error.contains("checksum mismatch"));
			assert_eq!(error, db.try_geosite_lookup("google", "google.com").unwrap_err().to_string());
			assert_eq!(db.blocks.loaded(), (2, 1));
			assert!(db.try_geoip_lookup("US", "8.8.8.8".parse().unwrap()).unwrap());
		}
		assert_eq!(fs::read(&path).unwrap(), bytes);
		let repaired = GeoData::build_and_open(&gs, &gi, &path).unwrap();
		assert!(repaired.try_geosite_lookup("google", "google.com").unwrap());
	}

	#[test]
	fn concurrent_first_use_shares_verified_blocks() {
		let (_path, db) = open_fixture();
		assert_eq!(db.blocks.loaded(), (0, 0));
		let barrier = std::sync::Barrier::new(8);
		std::thread::scope(|scope| {
			let readers: Vec<_> = (0..8)
				.map(|_| {
					scope.spawn(|| {
						barrier.wait();
						(db.site("GOOGLE").unwrap().unwrap().1, db.country("us").unwrap().unwrap().1)
					})
				})
				.collect();
			for reader in readers {
				let (site, ip) = reader.join().unwrap();
				assert!(std::sync::Arc::ptr_eq(site, db.site("google").unwrap().unwrap().1));
				assert!(std::sync::Arc::ptr_eq(ip, db.country("US").unwrap().unwrap().1));
			}
		});
		assert_eq!(db.blocks.loaded(), (1, 1));
	}

	#[test]
	fn concurrent_index_writers_share_one_record() {
		let (path, initial) = open_fixture();
		let original = std::fs::read(&path).unwrap();
		let barrier = std::sync::Barrier::new(4);
		std::thread::scope(|scope| {
			for _ in 0..4 {
				scope.spawn(|| {
					let db = std::sync::Arc::new(GeoData::open(&path).unwrap());
					let country = db.bind_geoip("US").unwrap();
					barrier.wait();
					let index = GeoIpMap::new([(7, &country)]).unwrap();
					assert_eq!(index.first("8.8.8.8".parse().unwrap()), Some(7));
				});
			}
		});
		assert!(initial.geoip_lookup()("US", "8.8.8.8".parse().unwrap()));
		let bytes = std::fs::read(&path).unwrap();
		let start = original.len().next_multiple_of(16);
		assert_eq!(&bytes[start..start + 8], b"WINDIDX1");
		let len = u64::from_le_bytes(bytes[start + 8..start + 16].try_into().unwrap()) as usize;
		assert_eq!(bytes.len(), start + 96 + len + 16);
	}
}
