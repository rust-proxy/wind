use std::collections::BTreeMap;

#[cfg(feature = "dat")]
use geosite_rs::{decode_geoip, decode_geosite, domain::Type};

mod formats;
#[cfg(feature = "mmdb")]
mod mmdb;
mod plan;
mod program;
mod set;
mod sources;

pub use formats::*;
pub use set::RuleSet;
pub use sources::GeoDataBuilder;
pub(crate) use sources::valid_set_name;

use crate::{error::GeoDataError, snapshot::*};

#[cfg(feature = "dat")]
pub fn build_snapshot(geosite_bytes: &[u8], geoip_bytes: &[u8]) -> Result<GeoDataSnapshot, GeoDataError> {
	let mut sites = SiteGroups::new();
	let mut ips = BTreeMap::new();
	add_geosite(geosite_bytes, &mut sites)?;
	add_geoip(geoip_bytes, &mut ips)?;
	build_indexes(sites, ips)
}

type SiteGroups = BTreeMap<String, BTreeMap<Vec<String>, SiteDomains>>;

fn build_indexes(sites: SiteGroups, countries: BTreeMap<String, IpRanges>) -> Result<GeoDataSnapshot, GeoDataError> {
	let geosite = finish_sites(sites)?;
	// Reject invalid inputs before publication. DFA construction is deferred
	// until the corresponding category is bound.
	for pattern in &geosite.regex_domains {
		crate::compile_regex(pattern)?;
	}
	let geoip = finish_ips(countries)?;

	Ok(GeoDataSnapshot { geosite, geoip })
}

/// Convert a slice offset or length into the `u32` the snapshot layout stores.
///
/// `CategoryInfo`/`CountryInfo` describe their slice as `[start, start + len)`
/// with both parts typed `u32`, so a dataset with more than `u32::MAX` entries
/// in one of the backing vectors would wrap around: the recorded slice would
/// point at the wrong entries, and `validate_offsets` would then reject a cache
/// that this very builder had just written. Refuse to build such a snapshot
/// instead of truncating silently.
fn checked_index(value: usize, what: &str) -> Result<u32, GeoDataError> {
	u32::try_from(value).map_err(|_| {
		GeoDataError::IndexOverflow(format!(
			"{what} holds {value} entries; the snapshot index stores offsets and lengths as u32 (max {})",
			u32::MAX
		))
	})
}

/// Domains of one geosite category, split by the match type they compile to.
#[derive(Default)]
struct SiteDomains {
	exact: Vec<String>,
	suffix: Vec<String>,
	keyword: Vec<String>,
	regex: Vec<String>,
	original_regex: Vec<String>,
}

fn append_domains(mut domains: Vec<String>, dst: &mut Vec<String>, what: &str) -> Result<(u32, u32), GeoDataError> {
	domains.sort_unstable();
	domains.dedup();
	let start = checked_index(dst.len(), what)?;
	let len = checked_index(domains.len(), what)?;
	dst.extend(domains);
	Ok((start, len))
}

fn normalize_domain(value: &mut String) {
	if value.ends_with('.') {
		value.pop();
	}
	value.make_ascii_lowercase();
}

#[cfg(feature = "dat")]
fn add_geosite(bytes: &[u8], by_name: &mut SiteGroups) -> Result<(), GeoDataError> {
	let list = decode_geosite(bytes).map_err(|e| GeoDataError::Decode(e.to_string()))?;
	// Deduplicate only within one attribute set. Combining the keys of two
	// otherwise identical rules would create a spurious multi-key match.
	for mut site in list.entry {
		site.country_code.make_ascii_uppercase();
		let groups = by_name.entry(site.country_code).or_default();
		if site.domain.is_empty() {
			groups.entry(Vec::new()).or_default();
		}
		for domain in site.domain {
			let mut keys: Vec<_> = domain
				.attribute
				.into_iter()
				.map(|mut attr| {
					attr.key.make_ascii_lowercase();
					attr.key
				})
				.collect();
			keys.sort_unstable();
			keys.dedup();
			let group = groups.entry(keys).or_default();
			let mut value = domain.value;
			let target = match Type::try_from(domain.r#type) {
				Ok(Type::Plain) => {
					value.make_ascii_lowercase();
					&mut group.keyword
				}
				Ok(Type::Regex) => &mut group.regex,
				Ok(Type::Domain) => {
					normalize_domain(&mut value);
					&mut group.suffix
				}
				Ok(Type::Full) => {
					normalize_domain(&mut value);
					&mut group.exact
				}
				Err(_) => continue,
			};
			target.push(value);
		}
	}
	Ok(())
}

fn finish_sites(by_name: SiteGroups) -> Result<GeoSiteIndex, GeoDataError> {
	let mut index = GeoSiteIndex::default();
	for (name, groups) in by_name {
		for (attributes, domains) in groups {
			let (exact_start, exact_len) = append_domains(domains.exact, &mut index.exact_domains, "geosite exact domains")?;
			let (suffix_start, suffix_len) =
				append_domains(domains.suffix, &mut index.suffix_domains, "geosite suffix domains")?;
			let (keyword_start, keyword_len) =
				append_domains(domains.keyword, &mut index.keyword_domains, "geosite keyword domains")?;
			let (regex_start, regex_len) = append_domains(domains.regex, &mut index.regex_domains, "geosite regex domains")?;
			let (_, original_regex_len) =
				append_domains(domains.original_regex, &mut index.regex_domains, "original-case regexes")?;
			index.categories.push(CategoryInfo {
				name: name.clone(),
				attributes,
				exact_start,
				exact_len,
				suffix_start,
				suffix_len,
				keyword_start,
				keyword_len,
				regex_start,
				regex_len,
				original_regex_len,
			});
		}
	}
	Ok(index)
}

#[derive(Default)]
struct IpRanges {
	v4: Vec<(u32, u32)>,
	mapped: Vec<(u32, u32)>,
	v6: Vec<(u128, u128)>,
}

/// Emit the gaps of sorted disjoint closed intervals, including both ends
/// of the address space. An empty family therefore matches every address.
#[cfg(feature = "dat")]
fn complement<T>(merged: Vec<(T, T)>, max: T) -> Vec<(T, T)>
where
	T: Copy + Ord + From<u8> + std::ops::Add<Output = T> + std::ops::Sub<Output = T>,
{
	let mut gaps = Vec::new();
	let mut next = T::from(0);
	for (lo, hi) in merged {
		if next < lo {
			gaps.push((next, lo - T::from(1)));
		}
		if hi == max {
			return gaps;
		}
		next = hi + T::from(1);
	}
	gaps.push((next, max));
	gaps
}

#[cfg(feature = "dat")]
fn add_geoip(bytes: &[u8], by_country: &mut BTreeMap<String, IpRanges>) -> Result<(), GeoDataError> {
	let list = decode_geoip(bytes).map_err(|e| GeoDataError::Decode(e.to_string()))?;
	for mut geoip in list.entry {
		geoip.country_code.make_ascii_uppercase();
		let country = by_country.entry(geoip.country_code).or_default();
		// Invert each reverse entry before unioning duplicate country tags.
		let mut excluded = IpRanges::default();
		let ranges = if geoip.reverse_match { &mut excluded } else { &mut *country };
		for cidr in geoip.cidr {
			if let Ok(bytes) = <[u8; 4]>::try_from(cidr.ip.as_slice()) {
				ranges
					.v4
					.push(crate::ranges::v4::cidr_range(u32::from_be_bytes(bytes), cidr.prefix));
			} else if let Ok(bytes) = <[u8; 16]>::try_from(cidr.ip.as_slice()) {
				ranges
					.v6
					.push(crate::ranges::v6::cidr_range(u128::from_be_bytes(bytes), cidr.prefix));
			} else if geoip.reverse_match {
				return Err(GeoDataError::Decode(format!(
					"invalid reverse GeoIP address length {}",
					cidr.ip.len()
				)));
			}
		}
		if geoip.reverse_match {
			country.v4.extend(complement(crate::ranges::v4::merge(excluded.v4), u32::MAX));
			country
				.v6
				.extend(complement(crate::ranges::v6::merge(excluded.v6), u128::MAX));
		}
	}

	Ok(())
}

fn finish_ips(by_country: BTreeMap<String, IpRanges>) -> Result<GeoIpIndex, GeoDataError> {
	let mut countries: Vec<CountryInfo> = Vec::with_capacity(by_country.len());
	let mut v4_ranges: Vec<RangeV4> = Vec::new();
	let mut v6_ranges: Vec<RangeV6> = Vec::new();

	// BTreeMap iteration is sorted by key, so `countries` ends up sorted by
	// name.
	for (name, IpRanges { v4, mapped, v6 }) in by_country {
		let v4 = crate::ranges::v4::merge(v4);
		let mapped = crate::ranges::v4::merge(mapped);
		let v6 = crate::ranges::v6::merge(v6);

		let v4_start = checked_index(v4_ranges.len(), "geoip v4 ranges")?;
		let v4_len = checked_index(v4.len(), "geoip v4 ranges")?;
		let mapped_len = checked_index(mapped.len(), "geoip mapped ranges")?;
		let v6_start = checked_index(v6_ranges.len(), "geoip v6 ranges")?;
		let v6_len = checked_index(v6.len(), "geoip v6 ranges")?;

		v4_ranges.extend(v4.into_iter().chain(mapped).map(|(start, end)| RangeV4 { start, end }));
		v6_ranges.extend(v6.into_iter().map(|(start, end)| RangeV6 { start, end }));

		countries.push(CountryInfo {
			name,
			v4_start,
			v4_len,
			mapped_len,
			v6_start,
			v6_len,
		});
	}

	Ok(GeoIpIndex {
		countries,
		v4_ranges,
		v6_ranges,
	})
}

#[cfg(all(test, feature = "dat"))]
mod tests {
	use geosite_rs::{Cidr, Domain, GeoIp, GeoIpList, GeoSite, GeoSiteList, encode_geoip, encode_geosite};

	use super::*;

	fn domain(r#type: i32, value: &str) -> Domain {
		Domain {
			r#type,
			value: value.to_string(),
			..Default::default()
		}
	}

	/// The `[start, start + len)` slice a `CategoryInfo`/`CountryInfo` records,
	/// as strings/ranges. Asserts the slice really is inside its backing vector
	/// so a truncated or wrapped index surfaces here instead of silently
	/// returning different entries.
	fn strings(v: &[String], start: u32, len: u32) -> Vec<&str> {
		let start = start as usize;
		let end = start + len as usize;
		assert!(
			end <= v.len(),
			"slice [{start}, {end}) escapes a backing vector of len {}",
			v.len()
		);
		v[start..end].iter().map(String::as_str).collect()
	}

	fn v4_ranges(v: &[RangeV4], start: u32, len: u32) -> Vec<(u32, u32)> {
		let start = start as usize;
		let end = start + len as usize;
		assert!(
			end <= v.len(),
			"slice [{start}, {end}) escapes a backing vector of len {}",
			v.len()
		);
		v[start..end].iter().map(|r| (r.start, r.end)).collect()
	}

	#[test]
	fn offsets_that_do_not_fit_the_u32_index_are_rejected() {
		// Boundary: the largest representable index is still accepted.
		assert_eq!(checked_index(0, "geosite exact domains").unwrap(), 0);
		assert_eq!(checked_index(u32::MAX as usize, "geosite exact domains").unwrap(), u32::MAX);

		// `u32::MAX + 1` entries no longer fit; the old `len() as u32` wrapped
		// around to 0 instead of failing. Skipped on 32-bit hosts, where such a
		// count cannot be represented at all.
		let Ok(beyond) = usize::try_from(u64::from(u32::MAX) + 1) else {
			return;
		};
		let err = checked_index(beyond, "geosite exact domains").unwrap_err();
		let GeoDataError::IndexOverflow(message) = err else {
			panic!("an oversized index must be reported as GeoDataError::IndexOverflow, got {err:?}");
		};
		assert!(message.contains("geosite exact domains"), "{message}");
		assert!(message.contains(&beyond.to_string()), "{message}");
	}

	#[test]
	fn recorded_offsets_describe_the_stored_slices() {
		// The offsets are the only link between a category/country and its
		// domains/ranges, so pin that they index the vectors they claim to.
		let geosite = GeoSiteList {
			entry: vec![
				GeoSite {
					country_code: "GOOGLE".to_string(),
					domain: vec![domain(2, "google.com"), domain(3, "youtube.com")],
				},
				GeoSite {
					country_code: "ADS".to_string(),
					domain: vec![domain(0, "doubleclick"), domain(2, "ads.example")],
				},
			],
		};
		let geoip = GeoIpList {
			entry: vec![
				GeoIp {
					country_code: "US".to_string(),
					cidr: vec![Cidr {
						ip: vec![8, 8, 8, 0],
						prefix: 24,
					}],
					..Default::default()
				},
				GeoIp {
					country_code: "CN".to_string(),
					cidr: vec![Cidr {
						ip: 0x2400_3200u128.to_be_bytes().to_vec(),
						prefix: 32,
					}],
					..Default::default()
				},
			],
		};

		let snapshot = build_snapshot(&encode_geosite(geosite), &encode_geoip(geoip)).unwrap();

		let names: Vec<&str> = snapshot.geosite.categories.iter().map(|c| c.name.as_str()).collect();
		assert_eq!(names, ["ADS", "GOOGLE"], "categories must stay sorted by name");
		for category in &snapshot.geosite.categories {
			let exact = strings(&snapshot.geosite.exact_domains, category.exact_start, category.exact_len);
			let suffix = strings(&snapshot.geosite.suffix_domains, category.suffix_start, category.suffix_len);
			let keyword = strings(
				&snapshot.geosite.keyword_domains,
				category.keyword_start,
				category.keyword_len,
			);
			match category.name.as_str() {
				"ADS" => {
					assert!(exact.is_empty(), "{exact:?}");
					assert_eq!(suffix, ["ads.example"]);
					assert_eq!(keyword, ["doubleclick"]);
				}
				"GOOGLE" => {
					assert_eq!(exact, ["youtube.com"]);
					assert_eq!(suffix, ["google.com"]);
					assert!(keyword.is_empty(), "{keyword:?}");
				}
				other => panic!("unexpected category {other}"),
			}
		}

		let names: Vec<&str> = snapshot.geoip.countries.iter().map(|c| c.name.as_str()).collect();
		assert_eq!(names, ["CN", "US"], "countries must stay sorted by name");
		for country in &snapshot.geoip.countries {
			let v4 = v4_ranges(&snapshot.geoip.v4_ranges, country.v4_start, country.v4_len);
			match country.name.as_str() {
				"US" => {
					let network = u32::from(std::net::Ipv4Addr::new(8, 8, 8, 0));
					assert_eq!(v4, [(network, network | 0xff)]);
					assert_eq!(country.v6_len, 0);
				}
				"CN" => {
					assert!(v4.is_empty(), "{v4:?}");
					assert_eq!(country.v6_len, 1);
					// `v6_start`/`v6_len` are checked by the v6 counterpart
					// querying the same range, so only the index is verified
					// here.
					let start = country.v6_start as usize;
					let end = start + country.v6_len as usize;
					assert!(end <= snapshot.geoip.v6_ranges.len());
				}
				other => panic!("unexpected country {other}"),
			}
		}
	}
}
