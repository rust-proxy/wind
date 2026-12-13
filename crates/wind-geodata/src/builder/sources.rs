use std::{
	collections::{BTreeMap, BTreeSet},
	io::ErrorKind,
	path::Path,
};

use geosite_rs::{Cidr, Domain, GeoIp, GeoSite};
use ipnet::IpNet;
use rkyv::util::AlignedVec;
use sha2::{Digest, Sha256};

use super::{GeoIpList, GeoSiteList, Type, build_indexes, decode_geoip, decode_geosite, mmdb};
use crate::{
	GeoData, GeoDataError, blocks,
	cache::{self, Archive, Fingerprint},
};

/// A named union of destination domains and networks. Domain suffixes
/// include the apex. Use separate sets and ACL logic for intersections.
#[derive(Default)]
pub struct RuleSet {
	domains: Vec<Domain>,
	networks: Vec<Cidr>,
}

impl RuleSet {
	pub fn new() -> Self {
		Self::default()
	}

	fn push(mut self, kind: Type, value: impl Into<String>) -> Self {
		self.domains.push(Domain {
			r#type: kind as i32,
			value: value.into(),
			..Default::default()
		});
		self
	}

	pub fn domain(self, name: impl Into<String>) -> Self {
		self.push(Type::Full, name)
	}

	pub fn domain_suffix(self, name: impl Into<String>) -> Self {
		self.push(Type::Domain, name)
	}

	pub fn domain_keyword(self, word: impl Into<String>) -> Self {
		self.push(Type::Plain, word)
	}

	pub fn domain_regex(self, pattern: impl Into<String>) -> Self {
		self.push(Type::Regex, pattern)
	}

	pub fn ip_cidr(mut self, net: IpNet) -> Self {
		let ip = match net {
			IpNet::V4(v4) => v4.network().octets().to_vec(),
			IpNet::V6(v6) => v6.network().octets().to_vec(),
		};
		self.networks.push(Cidr {
			ip,
			prefix: net.prefix_len().into(),
		});
		self
	}
}

enum Source<'a> {
	Sites(&'a [u8]),
	Countries(&'a [u8]),
	CountryMmdb(&'a [u8]),
	AsnMmdb(&'a [u8]),
	Set(String, RuleSet),
}

/// Borrow source bytes only during construction. Repeated DAT/MMDB
/// sources are unioned by tag or ASN. Named sets have their own namespace.
#[derive(Default)]
pub struct GeoDataBuilder<'a> {
	sources: Vec<Source<'a>>,
}

impl<'a> GeoDataBuilder<'a> {
	pub fn geosite_dat(mut self, data: &'a [u8]) -> Self {
		self.sources.push(Source::Sites(data));
		self
	}

	pub fn geoip_dat(mut self, data: &'a [u8]) -> Self {
		self.sources.push(Source::Countries(data));
		self
	}

	pub fn geoip_mmdb(mut self, data: &'a [u8]) -> Self {
		self.sources.push(Source::CountryMmdb(data));
		self
	}

	pub fn asn_mmdb(mut self, data: &'a [u8]) -> Self {
		self.sources.push(Source::AsnMmdb(data));
		self
	}

	pub fn rule_set(mut self, name: impl Into<String>, rules: RuleSet) -> Self {
		self.sources.push(Source::Set(name.into().to_ascii_uppercase(), rules));
		self
	}

	/// Frame each field, including empty inputs. Changing a source's role,
	/// set name or matcher kind must invalidate a cached directory.
	fn fingerprint(&self) -> Fingerprint {
		let mut hash = Sha256::new();
		let mut field = |kind: u8, bytes: &[u8]| {
			hash.update([kind]);
			hash.update((bytes.len() as u64).to_le_bytes());
			hash.update(bytes);
		};
		for source in &self.sources {
			match source {
				Source::Sites(bytes) => field(1, bytes),
				Source::Countries(bytes) => field(2, bytes),
				Source::CountryMmdb(bytes) => field(3, bytes),
				Source::AsnMmdb(bytes) => field(4, bytes),
				Source::Set(name, set) => {
					field(5, name.as_bytes());
					for d in &set.domains {
						field(6, &d.r#type.to_le_bytes());
						field(7, d.value.as_bytes());
					}
					for c in &set.networks {
						field(8, &c.ip);
						field(9, &c.prefix.to_le_bytes());
					}
				}
			}
		}
		hash.finalize().into()
	}

	fn encode(self, fingerprint: &Fingerprint) -> Result<AlignedVec, GeoDataError> {
		let mut sites = GeoSiteList::default();
		let mut ips = GeoIpList::default();
		let mut countries = BTreeMap::new();
		let mut asns = BTreeMap::new();
		let mut names = BTreeSet::new();
		let mut set_sites = GeoSiteList::default();
		let mut set_ips = GeoIpList::default();
		for source in self.sources {
			match source {
				Source::Sites(bytes) => sites
					.entry
					.extend(decode_geosite(bytes).map_err(|e| GeoDataError::Decode(e.to_string()))?.entry),
				Source::Countries(bytes) => ips
					.entry
					.extend(decode_geoip(bytes).map_err(|e| GeoDataError::Decode(e.to_string()))?.entry),
				Source::CountryMmdb(bytes) => mmdb::countries(bytes, &mut countries)?,
				Source::AsnMmdb(bytes) => mmdb::asns(bytes, &mut asns)?,
				Source::Set(name, set) => {
					if !valid_set_name(&name) || !names.insert(name.clone()) {
						return Err(GeoDataError::Decode(format!("invalid or duplicate RULE-SET name {name:?}")));
					}
					if set.domains.is_empty() && set.networks.is_empty() {
						return Err(GeoDataError::Decode(format!("empty RULE-SET {name}")));
					}
					if set.domains.iter().any(|d| d.value.is_empty()) {
						return Err(GeoDataError::Decode(format!("empty domain matcher in RULE-SET {name}")));
					}
					if !set.domains.is_empty() {
						set_sites.entry.push(GeoSite {
							country_code: name.clone(),
							domain: set.domains,
						});
					}
					if !set.networks.is_empty() {
						set_ips.entry.push(GeoIp {
							country_code: name,
							cidr: set.networks,
							..Default::default()
						});
					}
				}
			}
		}
		let data = build_indexes(&sites, &ips, countries)?;
		let sets = build_indexes(&set_sites, &set_ips, BTreeMap::new())?;
		// At most 256 rows share one checksum and validation slot. Fixed-width
		// hex keeps numeric order and lets a lookup use a stack buffer.
		let mut rows = asns.into_iter().peekable();
		let buckets = std::iter::from_fn(|| {
			let bucket = rows.peek()?.0 >> 8;
			let entries = std::iter::from_fn(|| rows.next_if(|(asn, _)| asn >> 8 == bucket))
				.map(|(asn, ranges)| (format!("{asn:08X}"), ranges))
				.collect();
			Some(super::finish_ips(entries).map(|index| (format!("{bucket:06X}"), index)))
		});
		blocks::encode(data, sets, buckets, fingerprint)
	}

	/// Build a memory-only v3 snapshot.
	pub fn build(self) -> Result<GeoData, GeoDataError> {
		let fingerprint = self.fingerprint();
		GeoData::memory(self.encode(&fingerprint)?)
	}

	pub fn open_or_build(self, path: &Path) -> Result<GeoData, GeoDataError> {
		let source = self.fingerprint();
		match Archive::open(path, Some(&source)) {
			Ok(geo) => Ok(geo),
			Err(GeoDataError::Io(e)) if e.kind() != ErrorKind::NotFound => Err(e.into()),
			Err(_) => cache::publish(path, &source, self.encode(&source)?),
		}
	}

	/// Force an atomic rebuild, including previously damaged data blocks.
	pub fn build_and_open(self, path: &Path) -> Result<GeoData, GeoDataError> {
		let source = self.fingerprint();
		cache::publish(path, &source, self.encode(&source)?)
	}
}

pub(crate) fn valid_set_name(name: &str) -> bool {
	!name.is_empty() && name.trim() == name && !name.contains([',', '@'])
}
