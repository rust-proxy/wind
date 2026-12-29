//! Each directory entry owns one independent Vest block. Offsets are
//! relative to the aligned end of the directory, never to another block.

use std::sync::{Arc, OnceLock};

use sha2::{Digest, Sha256};

use crate::{
	GeoData, GeoDataError,
	automata::SiteView,
	cache::{self, Fingerprint},
	snapshot::{GeoDataSnapshot, GeoIpIndex, GeoSiteIndex, IpIndex, SiteIndex},
	wire::{self, DirectoryRow as Row, Pack, Table, Text, column, invalid, section},
};

#[derive(Default)]
struct Directory {
	sites: Vec<Entry>,
	ips: Vec<Entry>,
	programs: Vec<Entry>,
}

// Directory order is (namespace, name). A set may have one domain block
// and one IP block, independent of DAT tags.
const TAG: u8 = 0;
const SET: u8 = 1;
const ASN: u8 = 2;
// Program entries are sorted by name. Their kind records the DNS boundary,
// checked against the instructions before a policy can use the program.
const PROGRAM: u8 = 3;
const RESOLVING_PROGRAM: u8 = 4;

struct Entry {
	kind: u8,
	name: String,
	offset: u64,
	length: u64,
	checksum: Fingerprint,
}

#[derive(Default)]
struct Writer {
	directory: Directory,
	body: Vec<u8>,
}

impl Writer {
	fn push(&mut self, name: String, bytes: Vec<u8>, site: bool, kind: u8) {
		let entries = if matches!(kind, PROGRAM | RESOLVING_PROGRAM) {
			&mut self.directory.programs
		} else if site {
			&mut self.directory.sites
		} else {
			&mut self.directory.ips
		};
		entries.push(Entry {
			kind,
			name,
			offset: self.body.len() as u64,
			length: bytes.len() as u64,
			checksum: Sha256::digest(bytes.as_slice()).into(),
		});
		self.body.extend_from_slice(&bytes);
		self.body.resize(self.body.len().next_multiple_of(16), 0);
	}

	fn site(&mut self, kind: u8, name: String, site: GeoSiteIndex) -> Result<(), GeoDataError> {
		self.push(name, site.encode()?, true, kind);
		Ok(())
	}

	fn country(&mut self, kind: u8, name: String, country: GeoIpIndex) -> Result<(), GeoDataError> {
		self.push(name, country.encode()?, false, kind);
		Ok(())
	}

	fn finish(self, source: &Fingerprint) -> Result<Vec<u8>, GeoDataError> {
		let directory = self.directory.encode()?;
		Ok(cache::frame(source, &directory, &self.body))
	}
}

impl Directory {
	fn encode(&self) -> Result<Vec<u8>, GeoDataError> {
		let mut pool = Vec::new();
		let mut rows = |entries: &[Entry]| -> Result<Vec<_>, GeoDataError> {
			entries
				.iter()
				.map(|e| {
					Ok(Row {
						kind: e.kind,
						name: Text::push(&mut pool, &e.name)?,
						offset: e.offset,
						length: e.length,
						checksum: &e.checksum,
					}
					.pack())
				})
				.collect()
		};
		wire::Directory {
			sites: column(&rows(&self.sites)?)?,
			ips: column(&rows(&self.ips)?)?,
			programs: column(&rows(&self.programs)?)?,
			pool: section(&pool)?,
		}
		.encode()
	}
}

struct DirectoryView<'a> {
	sites: Table<'a, wire::DirectoryRowFmt>,
	ips: Table<'a, wire::DirectoryRowFmt>,
	programs: Table<'a, wire::DirectoryRowFmt>,
	pool: &'a str,
}

impl<'a> DirectoryView<'a> {
	fn parse(bytes: &'a [u8]) -> Result<Self, GeoDataError> {
		let dir = wire::Directory::parse(bytes)?;
		let view = Self {
			sites: dir.sites.rows()?,
			ips: dir.ips.rows()?,
			programs: dir.programs.rows()?,
			pool: dir.pool.text()?,
		};
		for row in view.sites.iter().chain(view.ips.iter()).chain(view.programs.iter()) {
			row.name.checked(view.pool)?;
		}
		Ok(view)
	}

	fn find(&self, entries: Table<'a, wire::DirectoryRowFmt>, kind: u8, name: &str) -> Option<usize> {
		entries
			.binary_search_by(|e| {
				e.kind
					.cmp(&kind)
					.then_with(|| crate::query::cmp_tag(e.name.get(self.pool), name))
			})
			.ok()
	}
}

// The builder emits contiguous slices in category order. Move each
// string/range once and rebase offsets to its own block.
pub(super) fn encode(
	data: GeoDataSnapshot,
	sets: GeoDataSnapshot,
	asns: impl Iterator<Item = Result<(String, GeoIpIndex), GeoDataError>>,
	programs: std::collections::BTreeMap<String, crate::program::Program>,
	source: &Fingerprint,
) -> Result<Vec<u8>, GeoDataError> {
	let mut writer = Writer::default();
	encode_sites(&mut writer, TAG, data.geosite)?;
	encode_sites(&mut writer, SET, sets.geosite)?;
	encode_ips(&mut writer, TAG, data.geoip)?;
	encode_ips(&mut writer, SET, sets.geoip)?;
	for bucket in asns {
		let (key, index) = bucket?;
		writer.country(ASN, key, index)?;
	}
	for (name, program) in programs {
		let kind = if program.needs_ip() { RESOLVING_PROGRAM } else { PROGRAM };
		writer.push(name, program.encode()?, false, kind);
	}
	writer.finish(source)
}

fn encode_sites(writer: &mut Writer, kind: u8, site: GeoSiteIndex) -> Result<(), GeoDataError> {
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
		writer.site(kind, name, local)?;
	}
	Ok(())
}

fn encode_ips(writer: &mut Writer, kind: u8, geoip: GeoIpIndex) -> Result<(), GeoDataError> {
	let mut v4 = geoip.v4_ranges.into_iter();
	let mut v6 = geoip.v6_ranges.into_iter();
	for mut country in geoip.countries {
		country.v4_start = 0;
		country.v6_start = 0;
		writer.country(
			kind,
			country.name.clone(),
			GeoIpIndex {
				v4_ranges: v4.by_ref().take(country.v4_len as usize).collect(),
				v6_ranges: v6.by_ref().take(country.v6_len as usize).collect(),
				countries: vec![country],
			},
		)?;
	}
	Ok(())
}

self_cell::self_cell! {
	struct Catalog {
		owner: Arc<cache::Archive>,
		#[covariant]
		dependent: DirectoryView,
	}
}

self_cell::self_cell! {
	pub(crate) struct SiteBlock {
		owner: Arc<cache::Archive>,
		#[covariant]
		dependent: SiteView,
	}
}

type IpView<'a> = IpIndex<'a>;
self_cell::self_cell! {
	pub(crate) struct IpBlock {
		owner: Arc<cache::Archive>,
		#[covariant]
		dependent: IpView,
	}
}

impl SiteBlock {
	#[inline]
	pub fn index(&self) -> &SiteIndex<'_> {
		&self.borrow_dependent().index
	}
}

/// A bound IP selector is identified by both the directory slot and
/// the row within the block. ASN selectors may share a slot.
pub(crate) struct IpSelection<'a> {
	pub index: usize,
	pub block: &'a Arc<IpBlock>,
	pub row: usize,
}

impl IpSelection<'_> {
	pub fn contains(&self, ip: std::net::IpAddr) -> bool {
		self.block.index().contains_at(self.row, ip)
	}
}

impl IpBlock {
	#[inline]
	pub fn index(&self) -> &IpIndex<'_> {
		self.borrow_dependent()
	}
}

type Slot<T> = OnceLock<Result<Arc<T>, Box<str>>>;

pub(super) struct Blocks {
	catalog: Catalog,
	start: usize,
	sites: Box<[Slot<SiteBlock>]>,
	ips: Box<[Slot<IpBlock>]>,
	programs: Box<[Slot<crate::program::ProgramBlock>]>,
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
			let dir = DirectoryView::parse(&owner.payload()[range])?;
			let mut next = 0;
			for (entries, max_kind) in [(dir.sites, SET), (dir.ips, ASN), (dir.programs, RESOLVING_PROGRAM)] {
				let program = max_kind == RESOLVING_PROGRAM;
				let mut previous = None;
				for entry in entries.iter() {
					let name = entry.name.get(dir.pool);
					let key = (if program { PROGRAM } else { entry.kind }, name);
					if previous.is_some_and(|prev| prev >= key) {
						return Err(invalid("duplicate or unordered directory entries"));
					}
					previous = Some(key);
					let len = entry.length;
					if program
						&& (entry.kind < PROGRAM
							|| dir.find(dir.sites, SET, name).is_some()
							|| dir.find(dir.ips, SET, name).is_some())
					{
						return Err(invalid("invalid or ambiguous program entry"));
					}
					if (program || entry.kind == SET) && !crate::builder::valid_set_name(name) {
						return Err(invalid("invalid RULE-SET name"));
					}
					if entry.kind > max_kind
						|| (entry.kind == ASN && (name.len() != 6 || !name.bytes().all(|b| b.is_ascii_hexdigit())))
					{
						return Err(invalid("invalid block kind or ASN bucket"));
					}
					if entry.offset != next || len == 0 || name.bytes().any(|b| b.is_ascii_lowercase()) {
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
		let programs = std::iter::repeat_with(OnceLock::new).take(dir.programs.len()).collect();
		Ok((
			Self {
				catalog,
				start,
				sites,
				ips,
				programs,
			},
			end,
		))
	}

	fn load<'a, T>(
		&self,
		entry: Row<'_>,
		slot: &'a Slot<T>,
		kind: &str,
		init: impl FnOnce(Arc<cache::Archive>, std::ops::Range<usize>) -> Result<T, GeoDataError>,
	) -> Result<&'a Arc<T>, GeoDataError> {
		slot.get_or_init(|| {
			let name = entry.name.get(self.catalog.borrow_dependent().pool);
			let start = self.start + entry.offset as usize;
			let range = start..start + entry.length as usize;
			let owner = self.catalog.borrow_owner();
			let bytes = &owner.payload()[range.clone()];
			let hash: Fingerprint = Sha256::digest(bytes).into();
			let result = if hash != entry.checksum {
				Err(invalid("block checksum mismatch"))
			} else {
				init(Arc::clone(owner), range)
			};
			result.map(Arc::new).map_err(|e| {
				format!(
					"{kind} {}: {e}. Rebuild with GeoDataBuilder::build_and_open using the original sources",
					name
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
		self.site_block(TAG, selector.split('@').next().unwrap_or_default().trim())
	}

	pub(crate) fn set_site(&self, name: &str) -> Result<Option<(usize, &Arc<SiteBlock>)>, GeoDataError> {
		self.site_block(SET, name)
	}

	fn site_block(&self, kind: u8, tag: &str) -> Result<Option<(usize, &Arc<SiteBlock>)>, GeoDataError> {
		let dir = self.blocks.catalog.borrow_dependent();
		let entries = dir.sites;
		let Some(i) = dir.find(entries, kind, tag) else {
			return Ok(None);
		};
		let entry = entries.at(i);
		let name = entry.name.get(dir.pool);
		let block = self.blocks.load(
			entry,
			&self.blocks.sites[i],
			if kind == SET { "RULE-SET domains" } else { "GeoSite" },
			|owner, range| {
				SiteBlock::try_new(owner, |archive| {
					let index = SiteIndex::parse(&archive.payload()[range])?;
					if index.categories.is_empty() || index.categories.iter().any(|c| index.name(&c) != name) {
						return Err(invalid("GeoSite directory name mismatch"));
					}
					SiteView::load(index, self.indexes.as_ref(), i)
				})
			},
		)?;
		Ok(Some((i, block)))
	}

	pub(crate) fn country(&self, tag: &str) -> Result<Option<IpSelection<'_>>, GeoDataError> {
		self.ip_block(TAG, tag)
	}

	pub fn has_rule_set(&self, name: &str) -> bool {
		let dir = self.blocks.catalog.borrow_dependent();
		dir.find(dir.sites, SET, name).is_some() || self.program_entry(name).is_some() || dir.find(dir.ips, SET, name).is_some()
	}

	/// Inspect only directory metadata when planning the ACL DNS boundary.
	pub fn rule_set_has_ip(&self, name: &str) -> bool {
		let dir = self.blocks.catalog.borrow_dependent();
		dir.find(dir.ips, SET, name).is_some() || self.program_entry(name).is_some_and(|(_, e)| e.kind == RESOLVING_PROGRAM)
	}

	fn program_entry(&self, name: &str) -> Option<(usize, Row<'_>)> {
		let dir = self.blocks.catalog.borrow_dependent();
		let entries = dir.programs;
		let i = entries
			.binary_search_by(|e| crate::query::cmp_tag(e.name.get(dir.pool), name))
			.ok()?;
		Some((i, entries.at(i)))
	}

	pub(crate) fn program(&self, name: &str) -> Result<Option<&Arc<crate::program::ProgramBlock>>, GeoDataError> {
		let Some((i, entry)) = self.program_entry(name) else {
			return Ok(None);
		};
		// Program-local regexes occupy slots after the ordinary site blocks.
		let block = self
			.blocks
			.load(entry, &self.blocks.programs[i], "RULE-SET program", |owner, range| {
				crate::program::ProgramBlock::load(
					owner,
					range,
					self.indexes.as_ref(),
					self.blocks.sites.len() + i,
					entry.kind == RESOLVING_PROGRAM,
				)
			})?;
		Ok(Some(block))
	}

	pub(crate) fn set_ip(&self, name: &str) -> Result<Option<IpSelection<'_>>, GeoDataError> {
		self.ip_block(SET, name)
	}

	pub(crate) fn asn(&self, number: u32) -> Result<Option<IpSelection<'_>>, GeoDataError> {
		use std::fmt::Write;
		let mut key = arrayvec::ArrayString::<8>::new();
		write!(key, "{number:08X}").expect("eight hex digits fit a u32");
		let Some(selection) = self.ip_block(ASN, &key[..6])? else {
			return Ok(None);
		};
		let index = selection.block.index();
		Ok(index
			.countries
			.binary_search_by(|row| row.name.get(index.pool).cmp(key.as_str()))
			.ok()
			.map(|row| IpSelection { row, ..selection }))
	}

	fn ip_block(&self, kind: u8, tag: &str) -> Result<Option<IpSelection<'_>>, GeoDataError> {
		let dir = self.blocks.catalog.borrow_dependent();
		let entries = dir.ips;
		let Some(i) = dir.find(entries, kind, tag) else {
			return Ok(None);
		};
		let entry = entries.at(i);
		let name = entry.name.get(dir.pool);
		let block = self.blocks.load(
			entry,
			&self.blocks.ips[i],
			match kind {
				ASN => "ASN bucket",
				SET => "RULE-SET IP",
				_ => "GeoIP",
			},
			|owner, range| {
				IpBlock::try_new(owner, |archive| {
					let index = IpIndex::parse(&archive.payload()[range])?;
					if kind == ASN {
						if index.countries.is_empty()
							|| !index
								.countries
								.iter()
								.is_sorted_by(|a, b| a.name.get(index.pool) < b.name.get(index.pool))
							|| index.countries.iter().any(|c| {
								let row = c.name.get(index.pool);
								row.len() != 8
									|| !row.starts_with(name)
									|| !row.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_lowercase())
							}) {
							return Err(invalid("invalid ASN bucket rows"));
						}
					} else if index.countries.len() != 1 || index.countries.at(0).name.get(index.pool) != name {
						return Err(invalid("GeoIP directory name mismatch"));
					}
					Ok(index)
				})
			},
		)?;
		Ok(Some(IpSelection { index: i, block, row: 0 }))
	}
}

#[cfg(all(test, feature = "dat"))]
pub(super) fn write_cache(snapshot: &GeoDataSnapshot) -> tempfile::NamedTempFile {
	let mut writer = Writer::default();
	if let Some(tag) = snapshot.geosite.categories.first() {
		writer.push(tag.name.clone(), snapshot.geosite.encode().unwrap(), true, TAG);
	}
	if let Some(tag) = snapshot.geoip.countries.first() {
		writer.push(tag.name.clone(), snapshot.geoip.encode().unwrap(), false, TAG);
	}
	let bytes = writer.finish(&[0; 32]).unwrap();
	let tmp = tempfile::NamedTempFile::new().unwrap();
	std::fs::write(tmp.path(), &bytes).unwrap();
	tmp
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn directory_domains_and_ip_rows_borrow_the_same_file_mapping() {
		let tmp = tempfile::tempdir().unwrap();
		let path = tmp.path().join("geo.cache");
		let set = crate::RuleSet::new()
			.domain("example.test")
			.ip_cidr("192.0.2.0/24".parse().unwrap())
			.ip_cidr("2001:db8::/32".parse().unwrap());
		drop(GeoData::builder().rule_set("demo", set).build_and_open(&path).unwrap());
		let db = GeoData::open(&path).unwrap();
		let catalog = &db.blocks.catalog;
		let cache::Archive::Mapped { map, .. } = catalog.borrow_owner().as_ref() else {
			panic!("expected mmap")
		};
		// The same fixture written by the original v5 codec at 7dc3e9c.
		let digest: Fingerprint = Sha256::digest(&map[..]).into();
		assert_eq!(
			digest,
			[
				0x25, 0x67, 0x06, 0x85, 0x80, 0x8c, 0x46, 0xe0, 0x55, 0xb3, 0x39, 0x24, 0xee, 0x26, 0xa1, 0x4d, 0xe2, 0x09,
				0x91, 0x40, 0x04, 0xd9, 0xa0, 0x30, 0x51, 0x4d, 0xdb, 0xb3, 0x5f, 0xd0, 0x26, 0x63
			]
		);
		let mapped = |bytes: &[u8]| {
			assert!(!bytes.is_empty());
			assert!(map.as_ptr_range().contains(&bytes.as_ptr()));
			assert!(bytes.as_ptr_range().end <= map.as_ptr_range().end);
		};
		mapped(catalog.borrow_dependent().sites.first_bytes());
		mapped(catalog.borrow_dependent().sites.at(0).checksum);
		let site = db.set_site("demo").unwrap().unwrap().1.index();
		mapped(site.categories.first_bytes());
		mapped(site.exact_domains.get(0).as_bytes());
		assert_eq!(site.exact_domains.get(0), "example.test");
		let ips = db.set_ip("demo").unwrap().unwrap().block.index();
		mapped(ips.countries.first_bytes());
		mapped(ips.v4_ranges.first_bytes());
		mapped(ips.v6_ranges.first_bytes());
	}

	#[test]
	fn owned_snapshot_reuses_the_supplied_allocation() {
		let bytes = Writer::default().finish(&[0; 32]).unwrap();
		let start = bytes.as_ptr();
		let db = GeoData::from_snapshot_vec(bytes).unwrap();
		assert_eq!(db.blocks.catalog.borrow_owner().payload().as_ptr(), start);
	}

	#[test]
	fn invalid_domain_offsets_are_rejected_even_with_a_valid_checksum() {
		let site = GeoSiteIndex {
			categories: vec![crate::snapshot::CategoryInfo {
				name: "A".into(),
				exact_len: 1,
				..Default::default()
			}],
			exact_domains: vec!["é".into()],
			..Default::default()
		}
		.encode()
		.unwrap();
		for offsets in [vec![], vec![1, 2], vec![3, 1], vec![1, u32::MAX]] {
			let mut b = wire::SiteBlock::parse(&site).unwrap();
			let offsets: Vec<_> = offsets.into_iter().map(Pack::pack).collect();
			#[rustfmt::skip]
			/* Corrupt the same domain offsets through the nested Vest record.
			 * Origin Rust: b.exact = column(&offsets).unwrap();
			 */
			let exact = column(&offsets).unwrap();
			b.domains.exact = exact;
			let mut writer = Writer::default();
			writer.push("A".into(), b.encode().unwrap(), true, TAG);
			let db = GeoData::from_snapshot_bytes(&writer.finish(&[0; 32]).unwrap()).unwrap();
			assert!(matches!(db.site("A"),Err(GeoDataError::Validate(msg)) if msg.contains("string offsets")));
		}
	}

	#[test]
	fn vest_blocks_reject_partial_rows_truncation_and_trailing_data() {
		let mut bytes = GeoIpIndex {
			countries: vec![],
			v4_ranges: vec![crate::snapshot::RangeV4 { start: 1, end: 2 }],
			v6_ranges: vec![],
		}
		.encode()
		.unwrap();
		for end in 0..bytes.len() {
			assert!(IpIndex::parse(&bytes[..end]).is_err());
		}
		let mut block = wire::IpBlock::parse(&bytes).unwrap();
		block.v4 = section(&[0u8; 7]).unwrap();
		assert!(IpIndex::parse(&block.encode().unwrap()).is_err());
		bytes.push(0);
		assert!(IpIndex::parse(&bytes).is_err());
	}

	#[test]
	fn valid_checksums_do_not_bypass_structural_validation() {
		let source = [0; 32];
		let invalid_dir = cache::frame(&source, &[0xff; 8], &[]);
		assert!(GeoData::from_snapshot_bytes(&invalid_dir).is_err());

		let mut writer = Writer::default();
		let mut bad = Vec::new();
		bad.extend_from_slice(&[0xff; 4]);
		writer.push("EVIL".into(), bad, true, TAG);
		let bytes = writer.finish(&source).unwrap();
		let db = GeoData::from_snapshot_bytes(&bytes).unwrap();
		assert_eq!(db.blocks.loaded(), (0, 0));
		assert!(matches!(db.site("EVIL"), Err(GeoDataError::Validate(_))));
	}

	#[test]
	fn valid_checksum_does_not_allow_asn_rows_in_the_wrong_bucket() {
		let mut writer = Writer::default();
		writer
			.country(
				ASN,
				"000001".into(),
				GeoIpIndex {
					countries: vec![crate::snapshot::CountryInfo {
						name: "00000200".into(),
						v4_start: 0,
						v4_len: 0,
						v6_start: 0,
						v6_len: 0,
					}],
					v4_ranges: vec![],
					v6_ranges: vec![],
				},
			)
			.unwrap();
		let bytes = writer.finish(&[0; 32]).unwrap();
		let db = GeoData::from_snapshot_bytes(&bytes).unwrap();
		assert_eq!(db.blocks.loaded(), (0, 0));
		assert!(matches!(db.asn(256), Err(GeoDataError::Validate(msg)) if msg.contains("invalid ASN bucket")));
	}

	#[test]
	fn reject_invalid_directory_extents_before_binding() {
		for (offset, length) in [(1, 16), (0, 0), (0, u64::MAX), (0, 17)] {
			let mut writer = Writer::default();
			writer.body.resize(16, 0);
			writer.directory.ips.push(Entry {
				kind: TAG,
				name: "US".into(),
				offset,
				length,
				checksum: [0; 32],
			});
			let bytes = writer.finish(&[0; 32]).unwrap();
			assert!(GeoData::from_snapshot_bytes(&bytes).is_err());
		}
	}

	#[test]
	fn program_validation_is_lazy_and_rejects_invalid_instructions_with_valid_checksums() {
		use crate::program::{Program, Step, Test};
		for (test, hit, kind) in [
			(Test::Always, 2, PROGRAM), // self-loop
			(Test::Always, u32::MAX, PROGRAM),
			(Test::Always, 1, RESOLVING_PROGRAM),
			(Test::External(0), 1, PROGRAM),
			(Test::Domain { row: 0, original: false }, 1, PROGRAM),
			(
				Test::Address {
					row: 0,
					source: true,
					classical: false,
				},
				1,
				PROGRAM,
			),
			(
				Test::Port {
					source: false,
					start: 2,
					end: 1,
				},
				1,
				PROGRAM,
			),
		] {
			let mut writer = Writer::default();
			let program = Program {
				steps: vec![Step {
					test,
					hit,
					miss: 0,
					resolve: false,
				}],
				data: GeoDataSnapshot {
					geosite: GeoSiteIndex::default(),
					geoip: GeoIpIndex {
						countries: vec![],
						v4_ranges: vec![],
						v6_ranges: vec![],
					},
				},
				selectors: vec![],
			};
			let bytes = program.encode().unwrap();
			writer.push("BAD".into(), bytes, false, kind);
			let mut truncated = Vec::new();
			truncated.extend_from_slice(&[0xff; 4]);
			writer.push("TRUNCATED".into(), truncated, false, PROGRAM);
			let db = GeoData::from_snapshot_bytes(&writer.finish(&[0; 32]).unwrap()).unwrap();
			assert!(db.has_rule_set("bad"));
			assert!(db.blocks.programs.iter().all(|s| s.get().is_none()));
			for _ in 0..2 {
				assert!(matches!(db.program("bad"), Err(GeoDataError::Validate(_))));
			}
			assert!(db.blocks.programs[0].get().unwrap().is_err());
			assert!(db.blocks.programs[1].get().is_none());
			assert!(matches!(db.program("truncated"), Err(GeoDataError::Validate(_))));
		}
	}
}
