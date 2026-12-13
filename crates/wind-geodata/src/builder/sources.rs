use std::{
	collections::{BTreeMap, BTreeSet},
	io::ErrorKind,
	path::Path,
};

use ipnet::IpNet;
use rkyv::util::AlignedVec;
use sha2::{Digest, Sha256};

#[cfg(feature = "mmdb")]
use super::mmdb;
use super::{IpRanges, RuleSetFormat, SiteDomains, SiteGroups, build_indexes};
use crate::{
	GeoData, GeoDataError, blocks,
	cache::{self, Archive, Fingerprint},
};

/// A named union of destination domains and networks. Domain suffixes
/// include the apex. Use separate sets and ACL logic for intersections.
#[derive(Default)]
pub struct RuleSet {
	pub(super) domains: SiteDomains,
	pub(super) networks: IpRanges,
}

impl SiteDomains {
	pub(super) fn lists(&self) -> [&Vec<String>; 4] {
		[&self.exact, &self.suffix, &self.keyword, &self.regex]
	}
}

impl RuleSet {
	pub fn new() -> Self {
		Self::default()
	}

	pub fn domain(mut self, name: impl Into<String>) -> Self {
		self.domains.exact.push(name.into());
		self
	}

	pub fn domain_suffix(mut self, name: impl Into<String>) -> Self {
		self.domains.suffix.push(name.into());
		self
	}

	pub fn domain_keyword(mut self, word: impl Into<String>) -> Self {
		self.domains.keyword.push(word.into());
		self
	}

	pub fn domain_regex(mut self, pattern: impl Into<String>) -> Self {
		self.domains.regex.push(pattern.into());
		self
	}

	pub fn ip_cidr(mut self, net: IpNet) -> Self {
		self.add_network(net);
		self
	}

	pub(super) fn add_network(&mut self, net: IpNet) {
		match net {
			IpNet::V4(net) => self
				.networks
				.v4
				.push(crate::ranges::v4::cidr_range(net.addr().into(), net.prefix_len().into())),
			IpNet::V6(net) => self
				.networks
				.v6
				.push(crate::ranges::v6::cidr_range(net.addr().into(), net.prefix_len().into())),
		}
	}

	pub fn has_networks(&self) -> bool {
		!self.networks.v4.is_empty() || !self.networks.v6.is_empty()
	}

	pub fn has_domains(&self) -> bool {
		self.domains.lists().iter().any(|items| !items.is_empty())
	}

	fn register(
		mut self,
		name: String,
		names: &mut BTreeSet<String>,
		sites: &mut SiteGroups,
		ips: &mut BTreeMap<String, IpRanges>,
	) -> Result<(), GeoDataError> {
		if !valid_set_name(&name) || !names.insert(name.clone()) {
			return Err(GeoDataError::Decode(format!("invalid or duplicate RULE-SET name {name:?}")));
		}
		self.normalize(&name)?;
		if self.has_domains() {
			sites.entry(name.clone()).or_default().insert(Vec::new(), self.domains);
		}
		if !self.networks.v4.is_empty() || !self.networks.v6.is_empty() {
			ips.insert(name, self.networks);
		}
		Ok(())
	}

	pub(super) fn normalize(&mut self, name: &str) -> Result<(), GeoDataError> {
		if !self.has_domains() && !self.has_networks() {
			return Err(GeoDataError::Decode(format!("empty RULE-SET {name}")));
		}
		if self.has_domains() {
			for value in self.domains.exact.iter_mut().chain(&mut self.domains.suffix) {
				if value.ends_with('.') {
					value.pop();
				}
				value.make_ascii_lowercase();
			}
			for word in &mut self.domains.keyword {
				word.make_ascii_lowercase();
			}
			if self.domains.lists().into_iter().flatten().any(|s| s.is_empty()) {
				return Err(GeoDataError::Decode(format!("empty domain matcher in RULE-SET {name}")));
			}
		}
		Ok(())
	}
}

enum Source<'a> {
	#[cfg(feature = "dat")]
	Sites(&'a [u8]),
	#[cfg(feature = "dat")]
	Countries(&'a [u8]),
	#[cfg(feature = "mmdb")]
	CountryMmdb(&'a [u8]),
	#[cfg(feature = "mmdb")]
	AsnMmdb(&'a [u8]),
	Set(String, RuleSet),
	File(String, RuleSetFormat, &'a [u8]),
}

/// Borrow source bytes only during construction. Repeated DAT/MMDB
/// sources are unioned by tag or ASN. Named sets have their own namespace.
#[derive(Default)]
pub struct GeoDataBuilder<'a> {
	sources: Vec<Source<'a>>,
}

impl<'a> GeoDataBuilder<'a> {
	#[cfg(feature = "dat")]
	pub fn geosite_dat(mut self, data: &'a [u8]) -> Self {
		self.sources.push(Source::Sites(data));
		self
	}

	#[cfg(feature = "dat")]
	pub fn geoip_dat(mut self, data: &'a [u8]) -> Self {
		self.sources.push(Source::Countries(data));
		self
	}

	#[cfg(feature = "mmdb")]
	pub fn geoip_mmdb(mut self, data: &'a [u8]) -> Self {
		self.sources.push(Source::CountryMmdb(data));
		self
	}

	#[cfg(feature = "mmdb")]
	pub fn asn_mmdb(mut self, data: &'a [u8]) -> Self {
		self.sources.push(Source::AsnMmdb(data));
		self
	}

	pub fn rule_set(mut self, name: impl Into<String>, rules: RuleSet) -> Self {
		self.sources.push(Source::Set(name.into().to_ascii_uppercase(), rules));
		self
	}

	/// Decode only on a cache miss. Compound predicates compile to a mapped
	/// rule program.
	pub fn rule_set_bytes(mut self, name: impl Into<String>, format: RuleSetFormat, bytes: &'a [u8]) -> Self {
		self.sources
			.push(Source::File(name.into().to_ascii_uppercase(), format, bytes));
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
				#[cfg(feature = "dat")]
				Source::Sites(bytes) => field(1, bytes),
				#[cfg(feature = "dat")]
				Source::Countries(bytes) => field(2, bytes),
				#[cfg(feature = "mmdb")]
				Source::CountryMmdb(bytes) => field(3, bytes),
				#[cfg(feature = "mmdb")]
				Source::AsnMmdb(bytes) => field(4, bytes),
				Source::Set(name, set) => {
					field(5, name.as_bytes());
					for (kind, items) in set.domains.lists().into_iter().enumerate() {
						for item in items {
							field(10 + kind as u8, item.as_bytes());
						}
					}
					for (start, end) in &set.networks.v4 {
						field(14, &start.to_be_bytes());
						field(15, &end.to_be_bytes());
					}
					for (start, end) in &set.networks.v6 {
						field(16, &start.to_be_bytes());
						field(17, &end.to_be_bytes());
					}
				}
				Source::File(name, format, bytes) => {
					field(18, name.as_bytes());
					field(19, format.id());
					field(20, bytes);
				}
			}
		}
		hash.finalize().into()
	}

	fn encode(self, fingerprint: &Fingerprint) -> Result<AlignedVec, GeoDataError> {
		#[cfg_attr(not(feature = "dat"), allow(unused_mut))]
		let mut sites = SiteGroups::new();
		#[cfg_attr(not(any(feature = "dat", feature = "mmdb")), allow(unused_mut))]
		let mut countries = BTreeMap::new();
		#[cfg_attr(not(feature = "mmdb"), allow(unused_mut))]
		let mut asns = BTreeMap::<u32, IpRanges>::new();
		let mut names = BTreeSet::new();
		let mut set_sites = SiteGroups::new();
		let mut set_ips = BTreeMap::new();
		let mut programs = BTreeMap::new();
		for source in self.sources {
			match source {
				#[cfg(feature = "dat")]
				Source::Sites(bytes) => super::add_geosite(
					&super::decode_geosite(bytes).map_err(|e| GeoDataError::Decode(e.to_string()))?,
					&mut sites,
				),
				#[cfg(feature = "dat")]
				Source::Countries(bytes) => super::add_geoip(
					&super::decode_geoip(bytes).map_err(|e| GeoDataError::Decode(e.to_string()))?,
					&mut countries,
				)?,
				#[cfg(feature = "mmdb")]
				Source::CountryMmdb(bytes) => mmdb::countries(bytes, &mut countries)?,
				#[cfg(feature = "mmdb")]
				Source::AsnMmdb(bytes) => mmdb::asns(bytes, &mut asns)?,
				Source::Set(name, set) => set.register(name, &mut names, &mut set_sites, &mut set_ips)?,
				Source::File(name, format, bytes) => {
					let context = |e| GeoDataError::Decode(format!("RULE-SET {name} ({format:?}): {e}"));
					match format.decode(bytes).map_err(context)? {
						super::RuleSetExpr::Destination(set) => set.register(name, &mut names, &mut set_sites, &mut set_ips)?,
						expr => {
							if !valid_set_name(&name) || !names.insert(name.clone()) {
								return Err(GeoDataError::Decode(format!("invalid or duplicate RULE-SET name {name:?}")));
							}
							let program = super::program::compile(expr).map_err(context)?;
							programs.insert(name, program);
						}
					}
				}
			}
		}
		let data = build_indexes(sites, countries)?;
		let sets = build_indexes(set_sites, set_ips)?;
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
		blocks::encode(data, sets, buckets, programs, fingerprint)
	}

	/// Build a memory-only v4 snapshot.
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
