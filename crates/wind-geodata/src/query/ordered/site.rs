//! Hash-indexed exact and suffix matches with ranked pattern fallback.
use std::{collections::HashSet, sync::Arc};

use super::{Rank, RankedRow};
use crate::{
	GeoDataError,
	blocks::{GroupId, SiteBlock},
	cache,
	query::{GeoSite, GeoSiteDomain},
	snapshot::{Category, Strings},
	wire::{self, Pack, Table, column},
};

mapped_table!(SiteTable, SiteView, SiteIndex<'a>, SiteIndex::parse, sites);
impl cache::IndexIdentity for SiteTable {
	type Entry = RankedRow<GroupId>;

	const KIND: &'static [u8; 8] = b"ACLSITE2";

	fn words(entry: Self::Entry) -> [usize; 3] {
		[entry.block.0, entry.rank.0, entry.row.0]
	}
}

// A stable hash selects a contiguous bucket. Resolve collisions against
// the snapshot's strings, which need not be copied to the ACL cache.
#[inline]
fn bucket(name: &str, count: usize) -> usize {
	// Fixed 64-bit Fx mixing and little-endian words keep bucket selection
	// independent of the compiler's choice of default hasher.
	let mix = |hash: u64, word: u64| (hash.rotate_left(5) ^ word).wrapping_mul(0x517cc1b727220a95);
	let (words, tail) = name.as_bytes().as_chunks::<8>();
	let mut hash = words.iter().fold(0, |h, w| mix(h, u64::from_le_bytes(*w)));
	let (words, tail) = tail.as_chunks::<4>();
	if let Some(w) = words.first() {
		hash = mix(hash, u32::from_le_bytes(*w).into());
	}
	let (words, tail) = tail.as_chunks::<2>();
	if let Some(w) = words.first() {
		hash = mix(hash, u16::from_le_bytes(*w).into());
	}
	if let Some(&last) = tail.first() {
		hash = mix(hash, last.into());
	}
	hash as usize & (count - 1)
}

#[derive(Clone, Copy)]
enum NameKind {
	Exact,
	Suffix,
}

struct Names {
	min_len: u32,
	max_len: u32,
	buckets: Vec<wire::Packed<u32>>,
	// Group-local string offset and position in the run's rank table.
	entries: Vec<wire::Packed<[u32; 2]>>,
}

struct Group {
	block: Arc<SiteBlock>,
	group: GroupId,
}

impl Group {
	fn row(&self) -> Category {
		self.block.index().categories.at(self.group.0)
	}

	fn names(&self, kind: NameKind) -> Strings<'_> {
		let index = self.block.index();
		let row = self.row();
		let (names, start, len) = match kind {
			NameKind::Exact => (&index.exact_domains, row.exact_start, row.exact_len),
			NameKind::Suffix => (&index.suffix_domains, row.suffix_start, row.suffix_len),
		};
		let start = start as usize;
		names.slice(start..start + len as usize)
	}

	fn has_patterns(&self) -> bool {
		let row = self.row();
		row.keyword_len != 0 || row.regex_len != 0 || row.original_regex_len != 0
	}
}

impl Names {
	fn build(groups: &[Group], kind: NameKind) -> Result<Self, GeoDataError> {
		let len = groups
			.iter()
			.try_fold(0u32, |len, g| len.checked_add(g.names(kind).len() as u32))
			.ok_or_else(|| GeoDataError::IndexOverflow("GeoSite table too large".into()))? as usize;
		let count = len
			.checked_next_power_of_two()
			.ok_or_else(|| GeoDataError::IndexOverflow("GeoSite bucket count".into()))?;
		let mut buckets = vec![0u32; count + 1];
		let mut min_len = u32::MAX;
		let mut max_len = 0;
		for group in groups {
			for name in group.names(kind).iter() {
				min_len = min_len.min(name.len() as u32);
				max_len = max_len.max(name.len() as u32);
				buckets[bucket(name, count)] += 1;
			}
		}
		for i in 1..=count {
			buckets[i] += buckets[i - 1];
		}
		#[rustfmt::skip]
		/* Fill backwards so the first matching entry always has lowest rank.
		 * Let the packed word pair determine the index stride.
		 * Origin Rust: let mut entries = vec![[0; 8]; len];
		 */
		let mut entries = vec![wire::Packed::<[u32; 2]>::default(); len];
		for (rule, group) in groups.iter().enumerate().rev() {
			for (i, name) in group.names(kind).iter().enumerate() {
				let end = &mut buckets[bucket(name, count)];
				*end -= 1;
				entries[*end as usize] = [i as u32, rule as u32].pack();
			}
		}
		Ok(Self {
			min_len,
			max_len,
			buckets: buckets.into_iter().map(Pack::pack).collect(),
			entries,
		})
	}

	fn wire(&self) -> Result<wire::NameMap<'_>, GeoDataError> {
		Ok(wire::NameMap {
			min_len: self.min_len,
			max_len: self.max_len,
			buckets: column(&self.buckets)?,
			entries: column(&self.entries)?,
		})
	}
}

struct NameView<'a> {
	min_len: u32,
	max_len: u32,
	buckets: Table<'a, u32>,
	entries: Table<'a, [u32; 2]>,
}

impl<'a> NameView<'a> {
	fn parse(map: wire::NameMap<'a>) -> Result<Self, GeoDataError> {
		Ok(Self {
			min_len: map.min_len,
			max_len: map.max_len,
			buckets: map.buckets.rows()?,
			entries: map.entries.rows()?,
		})
	}

	fn valid(&self, groups: &[Group], kind: NameKind) -> bool {
		self.buckets.len() >= 2
			&& (self.buckets.len() - 1).is_power_of_two()
			&& self.buckets.at(0) == 0
			&& self.buckets.at(self.buckets.len() - 1) as usize == self.entries.len()
			&& self.buckets.iter().is_sorted()
			&& self.entries.iter().all(|e| {
				groups
					.get(e[1] as usize)
					.is_some_and(|g| (e[0] as usize) < g.names(kind).len())
			})
	}

	fn lookup(&self, groups: &[Group], kind: NameKind, key: &str) -> Option<usize> {
		if key.len() < self.min_len as usize || key.len() > self.max_len as usize {
			return None;
		}
		let b = bucket(key, self.buckets.len() - 1);
		let [start, end] = self.buckets.pair(b);
		self.entries.slice(start as usize..end as usize).iter().find_map(|e| {
			let rule = e[1] as usize;
			(groups[rule].names(kind).bytes(e[0] as usize) == key.as_bytes()).then_some(rule)
		})
	}
}

struct SiteIndex<'a> {
	exact: NameView<'a>,
	suffix: NameView<'a>,
	patterns: Table<'a, u32>,
	ranks: Table<'a, u64>,
}

impl<'a> SiteIndex<'a> {
	fn parse(bytes: &'a [u8]) -> Result<Self, GeoDataError> {
		let b = wire::SiteMap::parse(bytes)?;
		Ok(Self {
			exact: NameView::parse(b.exact)?,
			suffix: NameView::parse(b.suffix)?,
			patterns: b.patterns.rows()?,
			ranks: b.ranks.rows()?,
		})
	}

	fn build(groups: &[Group], ranks: Vec<wire::Packed<u64>>) -> Result<Vec<u8>, GeoDataError> {
		let patterns: Vec<_> = groups
			.iter()
			.enumerate()
			.filter_map(|(rule, g)| g.has_patterns().then_some((rule as u32).pack()))
			.collect();
		wire::SiteMap {
			exact: Names::build(groups, NameKind::Exact)?.wire()?,
			suffix: Names::build(groups, NameKind::Suffix)?.wire()?,
			patterns: column(&patterns)?,
			ranks: column(&ranks)?,
		}
		.encode()
	}
}

/// First matching GeoSite rule across validated category blocks.
pub struct GeoSiteMap {
	groups: Box<[Group]>,
	archive: Arc<SiteTable>,
}

impl GeoSiteMap {
	/// Returns `None` for empty input or mixed snapshots.
	pub fn new<'a>(sites: impl IntoIterator<Item = (usize, &'a GeoSite)>) -> Option<Self> {
		let mut sites: Vec<_> = sites.into_iter().collect();
		sites.sort_unstable_by_key(|&(rank, _)| rank);
		let db = &sites.first()?.1.db;
		let mut seen = HashSet::new();
		let mut groups = Vec::new();
		let mut keys = Vec::new();
		for (rank, site) in sites {
			if !Arc::ptr_eq(db, &site.db) {
				return None;
			}
			for &i in &site.groups {
				if seen.insert((site.index, i)) {
					keys.push(RankedRow {
						rank: Rank(rank),
						block: site.index,
						row: i,
					});
					groups.push(Group {
						block: Arc::clone(&site.block),
						group: i,
					});
				}
			}
		}
		let ranks = || keys.iter().map(|k| k.rank.0 as u64);
		let archive = SiteTable::load(
			Some(db),
			keys.iter().copied(),
			|| SiteIndex::build(&groups, ranks().map(Pack::pack).collect()),
			|table| {
				if !table.ranks.iter().eq(ranks())
					|| !table.exact.valid(&groups, NameKind::Exact)
					|| !table.suffix.valid(&groups, NameKind::Suffix)
					|| !table
						.patterns
						.iter()
						.map(|r| r as usize)
						.eq(groups.iter().enumerate().filter_map(|(i, g)| g.has_patterns().then_some(i)))
				{
					return Err(GeoDataError::Validate("invalid GeoSite rule index".into()));
				}
				Ok(())
			},
		)
		.ok()?;
		Some(Self {
			groups: groups.into(),
			archive,
		})
	}

	/// Return the lowest matching position below `end`. An earlier IP
	/// verdict can rule out more expensive pattern checks in the same run.
	pub fn first_before(&self, domain: &GeoSiteDomain<'_>, end: usize) -> Option<usize> {
		if end == 0 {
			return None;
		}
		let table = self.archive.borrow_dependent();
		let rank_of = |rule: usize| table.ranks.at(rule) as usize;
		let mut best = end;
		if let Some(host) = domain.normalized() {
			best = table
				.exact
				.lookup(&self.groups, NameKind::Exact, host)
				.map_or(end, rank_of)
				.min(end);
			let mut name = host;
			while best != 0 && name.len() >= table.suffix.min_len as usize {
				if let Some(rule) = table.suffix.lookup(&self.groups, NameKind::Suffix, name) {
					best = best.min(rank_of(rule));
				}
				let Some((_, parent)) = name.split_once('.') else { break };
				name = parent;
			}
		}
		for p in table.patterns.iter() {
			let rule = p as usize;
			let rank = rank_of(rule);
			if best <= rank {
				break;
			}
			let g = &self.groups[rule];
			if g.block.borrow_dependent().pattern_matches(g.group.0, domain) {
				return Some(rank);
			}
		}
		(best < end).then_some(best)
	}
}
