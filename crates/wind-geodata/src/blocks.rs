//! Each directory entry owns one independent rkyv archive. Offsets are
//! relative to the aligned end of the directory, never to another block.
#![cfg_attr(verus_only, verifier::allow(unknown_automatic_derive))]

use std::sync::{Arc, OnceLock};

use rkyv::{Archive, Serialize, util::AlignedVec};
use sha2::{Digest, Sha256};

use crate::{
	GeoData, GeoDataError,
	automata::Regexes,
	cache::{self, Fingerprint},
	snapshot::{ArchivedGeoIpIndex, ArchivedGeoSiteIndex, GeoDataSnapshot, GeoIpIndex, GeoSiteIndex},
};

#[derive(Archive, Serialize, Default)]
struct Directory {
	sites: Vec<Entry>,
	ips: Vec<Entry>,
}

#[derive(Archive, Serialize)]
struct Entry {
	name: String,
	offset: u64,
	length: u64,
	checksum: Fingerprint,
}

#[derive(Default)]
struct Writer {
	directory: Directory,
	body: AlignedVec,
}

impl Writer {
	fn push(&mut self, name: String, bytes: AlignedVec, site: bool) {
		let entries = if site {
			&mut self.directory.sites
		} else {
			&mut self.directory.ips
		};
		entries.push(Entry {
			name,
			offset: self.body.len() as u64,
			length: bytes.len() as u64,
			checksum: Sha256::digest(bytes.as_slice()).into(),
		});
		self.body.extend_from_slice(&bytes);
		self.body.resize(self.body.len().next_multiple_of(16), 0);
	}

	fn site(&mut self, name: String, site: GeoSiteIndex) -> Result<(), GeoDataError> {
		self.push(name, rkyv::to_bytes::<rkyv::rancor::Error>(&site).map_err(serialize)?, true);
		Ok(())
	}

	fn country(&mut self, name: String, country: GeoIpIndex) -> Result<(), GeoDataError> {
		self.push(
			name,
			rkyv::to_bytes::<rkyv::rancor::Error>(&country).map_err(serialize)?,
			false,
		);
		Ok(())
	}

	fn finish(self, source: &Fingerprint) -> Result<AlignedVec, GeoDataError> {
		let directory = rkyv::to_bytes::<rkyv::rancor::Error>(&self.directory).map_err(serialize)?;
		Ok(cache::frame(source, &directory, &self.body))
	}
}

fn serialize(err: rkyv::rancor::Error) -> GeoDataError {
	GeoDataError::Serialize(err.to_string())
}

// The builder emits contiguous slices in category order. Move each
// string/range once and rebase offsets to its own block.
pub(super) fn encode(snapshot: GeoDataSnapshot, source: &Fingerprint) -> Result<AlignedVec, GeoDataError> {
	let mut writer = Writer::default();
	let site = snapshot.geosite;
	let mut exact = site.exact_domains.into_iter();
	let mut suffix = site.suffix_domains.into_iter();
	let mut keywords = site.keyword_domains.into_iter();
	let mut regex = site.regex_domains.into_iter();
	let mut groups = site.categories.into_iter().peekable();
	while let Some(first) = groups.peek() {
		let name = first.name.clone();
		let mut local = GeoSiteIndex::default();
		while let Some(mut group) = groups.next_if(|g| g.name == name) {
			group.exact_start = local.exact_domains.len() as u32;
			group.suffix_start = local.suffix_domains.len() as u32;
			group.keyword_start = local.keyword_domains.len() as u32;
			group.regex_start = local.regex_domains.len() as u32;
			local.exact_domains.extend(exact.by_ref().take(group.exact_len as usize));
			local.suffix_domains.extend(suffix.by_ref().take(group.suffix_len as usize));
			local
				.keyword_domains
				.extend(keywords.by_ref().take(group.keyword_len as usize));
			local.regex_domains.extend(regex.by_ref().take(group.regex_len as usize));
			local.categories.push(group);
		}
		writer.site(name, local)?;
	}
	let mut v4 = snapshot.geoip.v4_ranges.into_iter();
	let mut v6 = snapshot.geoip.v6_ranges.into_iter();
	for mut country in snapshot.geoip.countries {
		country.v4_start = 0;
		country.v6_start = 0;
		writer.country(
			country.name.clone(),
			GeoIpIndex {
				v4_ranges: v4.by_ref().take(country.v4_len as usize).collect(),
				v6_ranges: v6.by_ref().take(country.v6_len as usize).collect(),
				countries: vec![country],
			},
		)?;
	}
	writer.finish(source)
}

fn invalid(msg: impl ToString) -> GeoDataError {
	GeoDataError::Validate(msg.to_string())
}

type DirectoryView<'a> = &'a ArchivedDirectory;
self_cell::self_cell! {
	struct Catalog {
		owner: Arc<cache::Archive>,
		#[covariant]
		dependent: DirectoryView,
	}
}

pub(crate) struct SiteView<'a> {
	pub index: &'a ArchivedGeoSiteIndex,
	regexes: Option<Regexes>,
}

self_cell::self_cell! {
	pub(crate) struct SiteBlock {
		owner: Arc<cache::Archive>,
		#[covariant]
		dependent: SiteView,
	}
}

type IpView<'a> = &'a ArchivedGeoIpIndex;
self_cell::self_cell! {
	pub(crate) struct IpBlock {
		owner: Arc<cache::Archive>,
		#[covariant]
		dependent: IpView,
	}
}

impl SiteBlock {
	#[inline]
	pub fn index(&self) -> &ArchivedGeoSiteIndex {
		self.borrow_dependent().index
	}

	#[inline]
	pub fn regex_matches(&self, range: std::ops::Range<usize>, host: &str) -> bool {
		let view = self.borrow_dependent();
		view.regexes
			.as_ref()
			.is_some_and(|re| re.is_match(range, host, &view.index.regex_domains))
	}
}

impl IpBlock {
	#[inline]
	pub fn index(&self) -> &ArchivedGeoIpIndex {
		self.borrow_dependent()
	}
}

type Slot<T> = OnceLock<Result<Arc<T>, Box<str>>>;

pub(super) struct Blocks {
	catalog: Catalog,
	start: usize,
	sites: Box<[Slot<SiteBlock>]>,
	ips: Box<[Slot<IpBlock>]>,
}

impl Blocks {
	#[cfg(test)]
	pub(super) fn loaded(&self) -> (usize, usize) {
		(
			self.sites.iter().filter(|s| s.get().is_some()).count(),
			self.ips.iter().filter(|s| s.get().is_some()).count(),
		)
	}

	pub fn open(archive: cache::Archive, expected: Option<&Fingerprint>) -> Result<(Self, usize), GeoDataError> {
		let (range, end) = cache::directory_range(archive.payload(), expected)?;
		let start = range.end.next_multiple_of(16);
		let catalog = Catalog::try_new(Arc::new(archive), |owner| {
			let dir = rkyv::access::<ArchivedDirectory, rkyv::rancor::Error>(&owner.payload()[range]).map_err(invalid)?;
			let mut next = 0;
			for entries in [&dir.sites, &dir.ips] {
				if !entries.windows(2).all(|w| w[0].name.as_str() < w[1].name.as_str()) {
					return Err(invalid("duplicate or unordered directory entries"));
				}
				for entry in entries.iter() {
					let len = entry.length.to_native();
					if entry.offset.to_native() != next || len == 0 || entry.name.bytes().any(|b| b.is_ascii_lowercase()) {
						return Err(invalid("invalid category name, offset or length"));
					}
					next = next
						.checked_add(len)
						.and_then(|n| n.checked_next_multiple_of(16))
						.ok_or(GeoDataError::Truncated)?;
					if next > (end - start) as u64 {
						return Err(GeoDataError::Truncated);
					}
				}
			}
			if next != (end - start) as u64 {
				return Err(invalid("directory size mismatch"));
			}
			Ok(dir)
		})?;
		let dir = catalog.borrow_dependent();
		let sites = std::iter::repeat_with(OnceLock::new).take(dir.sites.len()).collect();
		let ips = std::iter::repeat_with(OnceLock::new).take(dir.ips.len()).collect();
		Ok((
			Self {
				catalog,
				start,
				sites,
				ips,
			},
			end,
		))
	}

	fn find(entries: &[ArchivedEntry], name: &str) -> Option<usize> {
		entries
			.binary_search_by(|e| crate::query::cmp_tag(e.name.as_str(), name))
			.ok()
	}

	fn load<'a, T>(
		&self,
		entry: &ArchivedEntry,
		slot: &'a Slot<T>,
		kind: &str,
		init: impl FnOnce(Arc<cache::Archive>, std::ops::Range<usize>) -> Result<T, GeoDataError>,
	) -> Result<&'a Arc<T>, GeoDataError> {
		slot.get_or_init(|| {
			let start = self.start + entry.offset.to_native() as usize;
			let range = start..start + entry.length.to_native() as usize;
			let owner = self.catalog.borrow_owner();
			let bytes = &owner.payload()[range.clone()];
			let hash: Fingerprint = Sha256::digest(bytes).into();
			let result = if hash != entry.checksum {
				Err(invalid("block checksum mismatch"))
			} else {
				init(owner.clone(), range)
			};
			result.map(Arc::new).map_err(|e| {
				format!(
					"{kind} {}: {e}. Rebuild with GeoData::build_and_open using the original .dat files",
					entry.name.as_str()
				)
				.into_boxed_str()
			})
		})
		.as_ref()
		.map_err(invalid)
	}
}

impl GeoData {
	pub(crate) fn site(&self, selector: &str) -> Result<Option<(usize, &Arc<SiteBlock>)>, GeoDataError> {
		let entries = &self.blocks.catalog.borrow_dependent().sites;
		let tag = selector.split('@').next().unwrap_or_default().trim();
		let Some(i) = Blocks::find(entries, tag) else {
			return Ok(None);
		};
		let entry = &entries[i];
		let block = self.blocks.load(entry, &self.blocks.sites[i], "GeoSite", |owner, range| {
			SiteBlock::try_new(owner, |archive| {
				let index =
					rkyv::access::<ArchivedGeoSiteIndex, rkyv::rancor::Error>(&archive.payload()[range]).map_err(invalid)?;
				index.validate_offsets().map_err(invalid)?;
				if index.categories.is_empty() || index.categories.iter().any(|c| c.name.as_str() != entry.name.as_str()) {
					return Err(invalid("GeoSite directory name mismatch"));
				}
				let regexes = if index.regex_domains.is_empty() {
					None
				} else {
					Some(Regexes::load(index, self.indexes.as_ref(), i)?)
				};
				Ok(SiteView { index, regexes })
			})
		})?;
		Ok(Some((i, block)))
	}

	pub(crate) fn country(&self, tag: &str) -> Result<Option<(usize, &Arc<IpBlock>)>, GeoDataError> {
		let entries = &self.blocks.catalog.borrow_dependent().ips;
		let Some(i) = Blocks::find(entries, tag) else {
			return Ok(None);
		};
		let entry = &entries[i];
		let block = self.blocks.load(entry, &self.blocks.ips[i], "GeoIP", |owner, range| {
			IpBlock::try_new(owner, |archive| {
				let index =
					rkyv::access::<ArchivedGeoIpIndex, rkyv::rancor::Error>(&archive.payload()[range]).map_err(invalid)?;
				index.validate_offsets().map_err(invalid)?;
				if index.countries.len() != 1 || index.countries[0].name.as_str() != entry.name.as_str() {
					return Err(invalid("GeoIP directory name mismatch"));
				}
				Ok(index)
			})
		})?;
		Ok(Some((i, block)))
	}
}

#[cfg(test)]
pub(super) fn write_cache(snapshot: &GeoDataSnapshot) -> tempfile::NamedTempFile {
	let mut writer = Writer::default();
	if let Some(tag) = snapshot.geosite.categories.first() {
		writer.push(
			tag.name.clone(),
			rkyv::to_bytes::<rkyv::rancor::Error>(&snapshot.geosite).unwrap(),
			true,
		);
	}
	if let Some(tag) = snapshot.geoip.countries.first() {
		writer.push(
			tag.name.clone(),
			rkyv::to_bytes::<rkyv::rancor::Error>(&snapshot.geoip).unwrap(),
			false,
		);
	}
	let bytes = writer.finish(&cache::fingerprint(&[], &[])).unwrap();
	let tmp = tempfile::NamedTempFile::new().unwrap();
	std::fs::write(tmp.path(), &bytes).unwrap();
	tmp
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn valid_checksums_do_not_bypass_structural_validation() {
		let source = cache::fingerprint(&[], &[]);
		let invalid_dir = cache::frame(&source, &[0xff; 8], &[]);
		assert!(GeoData::from_snapshot_bytes(&invalid_dir).is_err());

		let mut writer = Writer::default();
		let mut bad = AlignedVec::new();
		bad.extend_from_slice(&[0xff; 4]);
		writer.push("EVIL".into(), bad, true);
		let bytes = writer.finish(&source).unwrap();
		let db = GeoData::from_snapshot_bytes(&bytes).unwrap();
		assert_eq!(db.blocks.loaded(), (0, 0));
		assert!(matches!(db.site("EVIL"), Err(GeoDataError::Validate(_))));
	}

	#[test]
	fn reject_invalid_directory_extents_before_binding() {
		for (offset, length) in [(1, 16), (0, 0), (0, u64::MAX), (0, 17)] {
			let mut writer = Writer::default();
			writer.body.resize(16, 0);
			writer.directory.ips.push(Entry {
				name: "US".into(),
				offset,
				length,
				checksum: [0; 32],
			});
			let bytes = writer.finish(&cache::fingerprint(&[], &[])).unwrap();
			assert!(GeoData::from_snapshot_bytes(&bytes).is_err());
		}
	}
}
