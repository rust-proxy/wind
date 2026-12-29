use std::{collections::BTreeMap, io::ErrorKind, path::Path};

use sha2::{Digest, Sha256};

#[cfg(feature = "mmdb")]
use super::mmdb;
use super::{IpRanges, RuleSet, RuleSetFormat, SiteGroups, build_indexes, plan::Expr, program};
use crate::{
	GeoData, GeoDataError, blocks,
	cache::{self, Archive, Fingerprint},
};

// A name refers to a destination union or to a contextual program.
#[derive(Default)]
struct NamedSets {
	sites: SiteGroups,
	ips: BTreeMap<String, IpRanges>,
	programs: BTreeMap<String, crate::program::Program>,
}

impl NamedSets {
	fn check_name(&self, name: &str) -> Result<(), GeoDataError> {
		if !valid_set_name(name)
			|| self.sites.contains_key(name)
			|| self.ips.contains_key(name)
			|| self.programs.contains_key(name)
		{
			return Err(GeoDataError::Decode(format!("invalid or duplicate RULE-SET name {name:?}")));
		}
		Ok(())
	}

	fn insert(&mut self, name: String, expr: Expr) -> Result<(), GeoDataError> {
		self.check_name(&name)?;
		match expr {
			Expr::Destination(set) => {
				let (domains, networks) = set.into_parts(&name)?;
				if domains.is_empty() {
					self.ips.insert(name, networks);
				} else {
					if !networks.is_empty() {
						self.ips.insert(name.clone(), networks);
					}
					self.sites.entry(name).or_default().insert(Vec::new(), domains);
				}
			}
			other => {
				self.programs.insert(name, program::compile(other)?);
			}
		}
		Ok(())
	}

	fn import(&mut self, name: String, format: RuleSetFormat, bytes: &[u8]) -> Result<(), GeoDataError> {
		let context = format!("RULE-SET {name} ({format:?})");
		format
			.decode(bytes)
			.and_then(|expr| self.insert(name, expr.0))
			.map_err(|e| e.decode_context(context))
	}
}

fn set_name(name: impl Into<String>) -> String {
	let mut name = name.into();
	name.make_ascii_uppercase();
	name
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

macro_rules! byte_sources {
	($feature:literal, $($method:ident => $variant:ident),+ $(,)?) => {
		$(
			#[cfg(feature = $feature)]
			pub fn $method(mut self, data: &'a [u8]) -> Self {
				self.sources.push(Source::$variant(data));
				self
			}
		)+
	};
}

impl<'a> GeoDataBuilder<'a> {
	byte_sources!("dat", geosite_dat => Sites, geoip_dat => Countries);

	byte_sources!("mmdb", geoip_mmdb => CountryMmdb, asn_mmdb => AsnMmdb);

	pub fn rule_set(mut self, name: impl Into<String>, rules: RuleSet) -> Self {
		self.sources.push(Source::Set(set_name(name), rules));
		self
	}

	/// Decode only on a cache miss. Destination unions use the ordinary
	/// indexes. Only predicates that need a flow context require a program.
	pub fn rule_set_bytes(mut self, name: impl Into<String>, format: RuleSetFormat, bytes: &'a [u8]) -> Self {
		self.sources.push(Source::File(set_name(name), format, bytes));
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
					for (start, end) in &set.networks.mapped {
						field(15, &start.to_be_bytes());
						field(16, &end.to_be_bytes());
					}
					for (start, end) in &set.networks.v4 {
						field(17, &start.to_be_bytes());
						field(18, &end.to_be_bytes());
					}
					for (start, end) in &set.networks.v6 {
						field(19, &start.to_be_bytes());
						field(20, &end.to_be_bytes());
					}
				}
				Source::File(name, format, bytes) => {
					field(21, name.as_bytes());
					field(22, format.id());
					field(23, bytes);
				}
			}
		}
		hash.finalize().into()
	}

	fn encode(self, fingerprint: &Fingerprint) -> Result<Vec<u8>, GeoDataError> {
		#[cfg_attr(not(feature = "dat"), allow(unused_mut))]
		let mut sites = SiteGroups::new();
		#[cfg_attr(not(any(feature = "dat", feature = "mmdb")), allow(unused_mut))]
		let mut countries = BTreeMap::new();
		#[cfg_attr(not(feature = "mmdb"), allow(unused_mut))]
		let mut asns = BTreeMap::<u32, IpRanges>::new();
		let mut sets = NamedSets::default();
		for source in self.sources {
			match source {
				#[cfg(feature = "dat")]
				Source::Sites(bytes) => super::add_geosite(bytes, &mut sites)?,
				#[cfg(feature = "dat")]
				Source::Countries(bytes) => super::add_geoip(bytes, &mut countries)?,
				#[cfg(feature = "mmdb")]
				Source::CountryMmdb(bytes) => mmdb::countries(bytes, &mut countries)?,
				#[cfg(feature = "mmdb")]
				Source::AsnMmdb(bytes) => mmdb::asns(bytes, &mut asns)?,
				Source::Set(name, set) => sets.insert(name, Expr::destination(set))?,
				Source::File(name, format, bytes) => sets.import(name, format, bytes)?,
			}
		}
		let data = build_indexes(sites, countries)?;
		let NamedSets { sites, ips, programs } = sets;
		let sets = build_indexes(sites, ips)?;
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

	/// Build a memory-only v5 snapshot.
	pub fn build(self) -> Result<GeoData, GeoDataError> {
		let fingerprint = self.fingerprint();
		GeoData::from_snapshot_vec(self.encode(&fingerprint)?)
	}

	/// Reuse a matching snapshot or rebuild from the supplied sources.
	/// Supplying all original inputs here also replaces older snapshot
	/// versions. [GeoData::open] requires a v5 snapshot.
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
