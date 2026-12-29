//! Each directory entry owns one independent Vest block. Offsets are
//! relative to the aligned end of the directory, never to another block.

use std::sync::{Arc, OnceLock};

use sha2::{Digest, Sha256};

use crate::{
	GeoData, GeoDataError,
	automata::SiteView,
	cache::{self, Fingerprint},
	semantic::ResolvePolicy,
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

#[derive(Clone, Copy)]
#[repr(u8)]
enum SiteKind {
	Tag = TAG,
	Set = SET,
}

#[derive(Clone, Copy)]
#[repr(u8)]
enum IpKind {
	Tag = TAG,
	Set = SET,
	Asn = ASN,
}

enum Block {
	Site(SiteKind),
	Ip(IpKind),
	Program(ResolvePolicy),
}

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
	fn push(&mut self, name: String, bytes: Vec<u8>, block: Block) {
		let (entries, kind) = match block {
			Block::Site(kind) => (&mut self.directory.sites, kind as u8),
			Block::Ip(kind) => (&mut self.directory.ips, kind as u8),
			Block::Program(ResolvePolicy::Allow) => (&mut self.directory.programs, RESOLVING_PROGRAM),
			Block::Program(ResolvePolicy::NoResolve) => (&mut self.directory.programs, PROGRAM),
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

	fn site(&mut self, kind: SiteKind, name: String, site: GeoSiteIndex) -> Result<(), GeoDataError> {
		self.push(name, site.encode()?, Block::Site(kind));
		Ok(())
	}

	fn country(&mut self, kind: IpKind, name: String, country: GeoIpIndex) -> Result<(), GeoDataError> {
		self.push(name, country.encode()?, Block::Ip(kind));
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
	fn parse(bytes: &'a [u8], body_len: usize) -> Result<Self, GeoDataError> {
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
		view.validate(body_len)?;
		Ok(view)
	}

	fn validate(&self, body_len: usize) -> Result<(), GeoDataError> {
		let mut next = 0;
		for (entries, kinds) in [
			(self.sites, TAG..=SET),
			(self.ips, TAG..=ASN),
			(self.programs, PROGRAM..=RESOLVING_PROGRAM),
		] {
			let mut previous = None;
			for entry in entries.iter() {
				if !kinds.contains(&entry.kind) {
					return Err(invalid("invalid directory block kind"));
				}
				let name = entry.name.get(self.pool);
				// Both DNS policies share a single namespace and name order.
				let program = matches!(entry.kind, PROGRAM | RESOLVING_PROGRAM);
				let key = (if program { PROGRAM } else { entry.kind }, name);
				if previous.is_some_and(|prev| prev >= key) {
					return Err(invalid("duplicate or unordered directory entries"));
				}
				previous = Some(key);
				let len = entry.length;
				if program && (self.site(SiteKind::Set, name).is_some() || self.ip(IpKind::Set, name).is_some()) {
					return Err(invalid("invalid or ambiguous program entry"));
				}
				if (program || entry.kind == SET) && !crate::builder::valid_set_name(name) {
					return Err(invalid("invalid RULE-SET name"));
				}
				if entry.kind == ASN && (name.len() != 6 || !name.bytes().all(|b| b.is_ascii_hexdigit())) {
					return Err(invalid("invalid ASN bucket"));
				}
				if entry.offset != next || len == 0 || name.bytes().any(|b| b.is_ascii_lowercase()) {
					return Err(invalid("invalid category name, offset or length"));
				}
				next = next
					.checked_add(len)
					.and_then(|n| n.checked_next_multiple_of(16))
					.ok_or(GeoDataError::Truncated)?;
				if next > body_len as u64 {
					return Err(GeoDataError::Truncated);
				}
			}
		}
		if next != body_len as u64 {
			return Err(invalid("directory size mismatch"));
		}
		Ok(())
	}

	fn site(&self, kind: SiteKind, name: &str) -> Option<usize> {
		self.find(self.sites, kind as u8, name)
	}

	fn ip(&self, kind: IpKind, name: &str) -> Option<usize> {
		self.find(self.ips, kind as u8, name)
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
	encode_sites(&mut writer, SiteKind::Tag, data.geosite)?;
	encode_sites(&mut writer, SiteKind::Set, sets.geosite)?;
	encode_ips(&mut writer, IpKind::Tag, data.geoip)?;
	encode_ips(&mut writer, IpKind::Set, sets.geoip)?;
	for bucket in asns {
		let (key, index) = bucket?;
		writer.country(IpKind::Asn, key, index)?;
	}
	for (name, program) in programs {
		writer.push(name, program.encode()?, Block::Program(program.resolution()));
	}
	writer.finish(source)
}

fn encode_sites(writer: &mut Writer, kind: SiteKind, site: GeoSiteIndex) -> Result<(), GeoDataError> {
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
			local.regex_domains.extend(
				regex
					.by_ref()
					.take(group.regex_len as usize + group.original_regex_len as usize),
			);
			local.categories.push(group);
		}
		writer.site(kind, name, local)?;
	}
	Ok(())
}

fn encode_ips(writer: &mut Writer, kind: IpKind, geoip: GeoIpIndex) -> Result<(), GeoDataError> {
	let mut v4 = geoip.v4_ranges.into_iter();
	let mut v6 = geoip.v6_ranges.into_iter();
	for mut country in geoip.countries {
		country.v4_start = 0;
		country.v6_start = 0;
		writer.country(
			kind,
			country.name.clone(),
			GeoIpIndex {
				v4_ranges: v4
					.by_ref()
					.take(country.v4_len as usize + country.mapped_len as usize)
					.collect(),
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

// A slot in the directory is distinct from a row inside its block.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct BlockId(pub usize);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct GroupId(pub usize);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct CountryRow(pub usize);

/// A bound IP selector is identified by both the directory slot and
/// the row within the block. ASN selectors may share a slot.
pub(crate) struct IpSelection<'a> {
	pub index: BlockId,
	pub block: &'a Arc<IpBlock>,
	pub row: CountryRow,
}

impl IpSelection<'_> {
	pub fn contains(&self, ip: std::net::IpAddr) -> bool {
		self.block.index().contains_at(self.row.0, ip)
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
			DirectoryView::parse(&owner.payload()[range], end - start)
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
	pub(crate) fn site(&self, selector: &str) -> Result<Option<(BlockId, &Arc<SiteBlock>)>, GeoDataError> {
		self.site_block(SiteKind::Tag, selector.split('@').next().unwrap_or_default().trim())
	}

	pub(crate) fn set_site(&self, name: &str) -> Result<Option<(BlockId, &Arc<SiteBlock>)>, GeoDataError> {
		self.site_block(SiteKind::Set, name)
	}

	fn site_block(&self, kind: SiteKind, tag: &str) -> Result<Option<(BlockId, &Arc<SiteBlock>)>, GeoDataError> {
		let dir = self.blocks.catalog.borrow_dependent();
		let Some(i) = dir.site(kind, tag) else {
			return Ok(None);
		};
		let entry = dir.sites.at(i);
		let name = entry.name.get(dir.pool);
		let block = self.blocks.load(
			entry,
			&self.blocks.sites[i],
			match kind {
				SiteKind::Set => "RULE-SET domains",
				SiteKind::Tag => "GeoSite",
			},
			|owner, range| {
				SiteBlock::try_new(owner, |archive| {
					let index = SiteIndex::parse(&archive.payload()[range])?;
					if index.categories.is_empty() || index.categories.iter().any(|c| index.name(&c) != name) {
						return Err(invalid("GeoSite directory name mismatch"));
					}
					SiteView::load(index, self.indexes.as_ref(), BlockId(i))
				})
			},
		)?;
		Ok(Some((BlockId(i), block)))
	}

	pub(crate) fn country(&self, tag: &str) -> Result<Option<IpSelection<'_>>, GeoDataError> {
		self.ip_block(IpKind::Tag, tag)
	}

	pub fn has_rule_set(&self, name: &str) -> bool {
		let dir = self.blocks.catalog.borrow_dependent();
		dir.site(SiteKind::Set, name).is_some() || self.has_program(name) || dir.ip(IpKind::Set, name).is_some()
	}

	// Destination-only callbacks can reject a contextual query without
	// loading its program, selectors or regex tables.
	pub(crate) fn has_program(&self, name: &str) -> bool {
		self.program_entry(name).is_some()
	}

	/// Inspect the directory without loading a block. A source address or
	/// a destination test marked `no-resolve` does not request DNS.
	pub fn rule_set_needs_destination_ip(&self, name: &str) -> bool {
		let dir = self.blocks.catalog.borrow_dependent();
		dir.ip(IpKind::Set, name).is_some() || self.program_entry(name).is_some_and(|(_, e)| e.kind == RESOLVING_PROGRAM)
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
					BlockId(self.blocks.sites.len() + i),
					entry.kind == RESOLVING_PROGRAM,
				)
			})?;
		Ok(Some(block))
	}

	pub(crate) fn set_ip(&self, name: &str) -> Result<Option<IpSelection<'_>>, GeoDataError> {
		self.ip_block(IpKind::Set, name)
	}

	pub(crate) fn asn(&self, number: u32) -> Result<Option<IpSelection<'_>>, GeoDataError> {
		use std::fmt::Write;
		let mut key = arrayvec::ArrayString::<8>::new();
		write!(key, "{number:08X}").expect("eight hex digits fit a u32");
		let Some(selection) = self.ip_block(IpKind::Asn, &key[..6])? else {
			return Ok(None);
		};
		let index = selection.block.index();
		Ok(index
			.countries
			.binary_search_by(|row| row.name.get(index.pool).cmp(key.as_str()))
			.ok()
			.map(|row| IpSelection {
				row: CountryRow(row),
				..selection
			}))
	}

	fn ip_block(&self, kind: IpKind, tag: &str) -> Result<Option<IpSelection<'_>>, GeoDataError> {
		let dir = self.blocks.catalog.borrow_dependent();
		let Some(i) = dir.ip(kind, tag) else {
			return Ok(None);
		};
		let entry = dir.ips.at(i);
		let name = entry.name.get(dir.pool);
		let block = self.blocks.load(
			entry,
			&self.blocks.ips[i],
			match kind {
				IpKind::Asn => "ASN bucket",
				IpKind::Set => "RULE-SET IP",
				IpKind::Tag => "GeoIP",
			},
			|owner, range| {
				IpBlock::try_new(owner, |archive| {
					let index = IpIndex::parse(&archive.payload()[range])?;
					if matches!(kind, IpKind::Asn) {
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
		Ok(Some(IpSelection {
			index: BlockId(i),
			block,
			row: CountryRow(0),
		}))
	}
}

#[cfg(all(test, feature = "dat"))]
pub(super) fn write_cache(snapshot: &GeoDataSnapshot) -> tempfile::NamedTempFile {
	let mut writer = Writer::default();
	if let Some(tag) = snapshot.geosite.categories.first() {
		writer.push(
			tag.name.clone(),
			snapshot.geosite.encode().unwrap(),
			Block::Site(SiteKind::Tag),
		);
	}
	if let Some(tag) = snapshot.geoip.countries.first() {
		writer.push(tag.name.clone(), snapshot.geoip.encode().unwrap(), Block::Ip(IpKind::Tag));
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
		assert_eq!(&map[8..12], &5u32.to_le_bytes());
		// Pin the v5 directory, source fingerprint and row layout together.
		let digest: Fingerprint = Sha256::digest(&map[..]).into();
		assert_eq!(
			digest,
			[
				0xb4, 0x40, 0x7b, 0xe3, 0x3d, 0x25, 0xbe, 0x62, 0x12, 0x33, 0x47, 0x28, 0xf2, 0xd3, 0x55, 0xe7, 0x3f, 0x51,
				0xd7, 0x0e, 0x9c, 0x76, 0xa4, 0x58, 0x7a, 0x91, 0x71, 0x54, 0x46, 0xfc, 0x04, 0xce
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
			writer.push("A".into(), b.encode().unwrap(), Block::Site(SiteKind::Tag));
			let db = GeoData::from_snapshot_bytes(&writer.finish(&[0; 32]).unwrap()).unwrap();
			assert!(matches!(db.site("A"),Err(GeoDataError::Validate(msg)) if msg.contains("string offsets")));
		}
	}

	#[test]
	fn partition_boundaries_are_validated_before_querying() {
		use crate::snapshot::{CategoryInfo, CountryInfo, RangeV4};

		let mut site = GeoSiteIndex {
			categories: vec![CategoryInfo {
				name: "SITE".into(),
				regex_len: 1,
				original_regex_len: 2,
				..Default::default()
			}],
			// The second list can start before the first in lexical order.
			regex_domains: vec!["z".into(), "A".into(), "Z".into()],
			..Default::default()
		};
		let mut ip = GeoIpIndex {
			countries: vec![CountryInfo {
				name: "NET".into(),
				v4_start: 0,
				v4_len: 1,
				mapped_len: 2,
				v6_start: 0,
				v6_len: 0,
			}],
			// Intervals may overlap across the two lists.
			v4_ranges: vec![
				RangeV4 { start: 1, end: 10 },
				RangeV4 { start: 0, end: 2 },
				RangeV4 { start: 8, end: 10 },
			],
			v6_ranges: vec![],
		};
		SiteIndex::parse(&site.encode().unwrap()).unwrap();
		IpIndex::parse(&ip.encode().unwrap()).unwrap();

		for (len, reason) in [(3, "out of bounds"), (u32::MAX, "overflow")] {
			site.categories[0].original_regex_len = len;
			ip.countries[0].mapped_len = len;
			assert!(
				matches!(SiteIndex::parse(&site.encode().unwrap()), Err(GeoDataError::Validate(msg)) if msg.contains(reason))
			);
			assert!(matches!(IpIndex::parse(&ip.encode().unwrap()), Err(GeoDataError::Validate(msg)) if msg.contains(reason)));
		}
		site.categories[0].original_regex_len = 2;
		ip.countries[0].mapped_len = 2;
		site.regex_domains.swap(1, 2);
		ip.v4_ranges[2].start = 2;
		assert!(
			matches!(SiteIndex::parse(&site.encode().unwrap()), Err(GeoDataError::Validate(msg)) if msg.contains("original-case"))
		);
		assert!(
			matches!(IpIndex::parse(&ip.encode().unwrap()), Err(GeoDataError::Validate(msg)) if msg.contains("geoip mapped"))
		);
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
		writer.push("EVIL".into(), bad, Block::Site(SiteKind::Tag));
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
				IpKind::Asn,
				"000001".into(),
				GeoIpIndex {
					countries: vec![crate::snapshot::CountryInfo {
						name: "00000200".into(),
						v4_start: 0,
						v4_len: 0,
						mapped_len: 0,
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
		// Construct invalid cases at the wire boundary, including states
		// the typed compiler cannot emit (reversed ports and source DNS).
		let sites = GeoSiteIndex::default().encode().unwrap();
		let ips = GeoIpIndex {
			countries: vec![],
			v4_ranges: vec![],
			v6_ranges: vec![],
		}
		.encode()
		.unwrap();
		for (tag, flags, a, b, hit, kind) in [
			(10, 0, 0, 0, 2, ResolvePolicy::NoResolve), // self-loop
			(10, 0, 0, 0, u32::MAX, ResolvePolicy::NoResolve),
			(10, 0, 0, 0, 1, ResolvePolicy::Allow),
			(10, 1, 0, 0, 1, ResolvePolicy::NoResolve), // invalid constant flags
			(4, 0, 0, 0, 1, ResolvePolicy::NoResolve),  // missing external selector
			(0, 0, 0, 0, 1, ResolvePolicy::NoResolve),  // missing domain row
			(1, 1, 0, 0, 1, ResolvePolicy::NoResolve),  // missing address row
			(1, 3, 0, 0, 1, ResolvePolicy::NoResolve),
			(2, 0, 2, 1, 1, ResolvePolicy::NoResolve), // reversed port interval
			(2, 0, 0, 65536, 1, ResolvePolicy::NoResolve),
		] {
			let mut writer = Writer::default();
			let step = wire::Instruction {
				hit,
				miss: 0,
				predicate: wire::Operand { tag, flags, a, b },
			}
			.pack();
			let bytes = wire::ProgramBlock {
				steps: column(&[step]).unwrap(),
				selectors: section(&[]).unwrap(),
				pool: section(&[]).unwrap(),
				sites: section(&sites).unwrap(),
				ips: section(&ips).unwrap(),
			}
			.encode()
			.unwrap();
			writer.push("BAD".into(), bytes, Block::Program(kind));
			let mut truncated = Vec::new();
			truncated.extend_from_slice(&[0xff; 4]);
			writer.push("TRUNCATED".into(), truncated, Block::Program(ResolvePolicy::NoResolve));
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
