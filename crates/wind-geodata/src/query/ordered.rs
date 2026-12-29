//! First matching rule across a run of selectors. The priority is the
//! original rule position, independent of the specificity of a match.
use std::{
	collections::{BTreeMap, HashSet},
	net::IpAddr,
	sync::Arc,
};

use super::{GeoIp, GeoSite, GeoSiteDomain};
use crate::{
	GeoDataError,
	blocks::SiteBlock,
	cache,
	snapshot::{Category, Strings},
	wire::{self, Pack, Table, column, section},
};

// Each snapshot owns its validated tables. Keep the concrete types here
// so the file cache never needs to erase types or downcast on a hit.
#[derive(Default)]
pub(crate) struct Tables {
	sites: cache::Verified<SiteTable>,
	ips: cache::Verified<IpTable>,
	ports: cache::Verified<PortTable>,
}

macro_rules! mapped_table {
	($table:ident, $view:ident, $index:ty, $parse:path, $field:ident, $kind:literal) => {
		type $view<'a> = $index;
		self_cell::self_cell! {
			struct $table {
				owner: cache::Archive,
				#[covariant]
				dependent: $view,
			}
		}

		impl $table {
			fn load(
				db: Option<&crate::GeoData>,
				rules: impl Iterator<Item = (usize, usize, usize)>,
				build: impl FnOnce() -> Result<Vec<u8>, GeoDataError>,
				validate: impl Fn(&$view<'_>) -> Result<(), GeoDataError>,
			) -> Result<Arc<Self>, GeoDataError> {
				let cache = db.and_then(|db| Some((db.indexes.as_ref()?.key($kind, rules), &db.tables.$field)));
				cache::acl_index(cache, build, |archive| {
					Self::try_new(archive, |owner| {
						let index = $parse(owner.payload())?;
						validate(&index)?;
						Ok(index)
					})
				})
			}
		}
	};
}

mapped_table!(SiteTable, SiteView, SiteIndex<'a>, SiteIndex::parse, sites, b"ACLSITE2");
mapped_table!(IpTable, IpView, IpIndex<'a>, IpIndex::parse, ips, b"ACLIP001");
mapped_table!(PortTable, PortView, SpanView<'a, u16>, parse_ports, ports, b"ACLPORT1");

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

struct Names {
	min_len: u32,
	max_len: u32,
	buckets: Vec<wire::Packed<u32>>,
	// Group-local string offset and position in the run's rank table.
	entries: Vec<wire::Packed<[u32; 2]>>,
}

struct Group {
	block: Arc<SiteBlock>,
	group: usize,
}

impl Group {
	fn row(&self) -> Category {
		self.block.index().categories.at(self.group)
	}

	fn names(&self, suffix: bool) -> Strings<'_> {
		let index = self.block.index();
		let row = self.row();
		let (names, start, len) = if suffix {
			(&index.suffix_domains, row.suffix_start, row.suffix_len)
		} else {
			(&index.exact_domains, row.exact_start, row.exact_len)
		};
		let start = start as usize;
		names.slice(start..start + len as usize)
	}

	fn has_patterns(&self) -> bool {
		let row = self.row();
		row.keyword_len != 0 || row.regex_len != 0
	}
}

impl Names {
	fn build(groups: &[Group], suffix: bool) -> Result<Self, GeoDataError> {
		let len = groups
			.iter()
			.try_fold(0u32, |len, g| len.checked_add(g.names(suffix).len() as u32))
			.ok_or_else(|| GeoDataError::IndexOverflow("GeoSite table too large".into()))? as usize;
		let count = len
			.checked_next_power_of_two()
			.ok_or_else(|| GeoDataError::IndexOverflow("GeoSite bucket count".into()))?;
		let mut buckets = vec![0u32; count + 1];
		let mut min_len = u32::MAX;
		let mut max_len = 0;
		for group in groups {
			for name in group.names(suffix).iter() {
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
			for (i, name) in group.names(suffix).iter().enumerate() {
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

	fn valid(&self, groups: &[Group], suffix: bool) -> bool {
		self.buckets.len() >= 2
			&& (self.buckets.len() - 1).is_power_of_two()
			&& self.buckets.at(0) == 0
			&& self.buckets.at(self.buckets.len() - 1) as usize == self.entries.len()
			&& self.buckets.iter().is_sorted()
			&& self.entries.iter().all(|e| {
				groups
					.get(e[1] as usize)
					.is_some_and(|g| (e[0] as usize) < g.names(suffix).len())
			})
	}

	fn lookup(&self, groups: &[Group], suffix: bool, key: &str) -> Option<usize> {
		if key.len() < self.min_len as usize || key.len() > self.max_len as usize {
			return None;
		}
		let b = bucket(key, self.buckets.len() - 1);
		let [start, end] = self.buckets.pair(b);
		self.entries.slice(start as usize..end as usize).iter().find_map(|e| {
			let rule = e[1] as usize;
			(groups[rule].names(suffix).bytes(e[0] as usize) == key.as_bytes()).then_some(rule)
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
			exact: Names::build(groups, false)?.wire()?,
			suffix: Names::build(groups, true)?.wire()?,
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
					keys.push((rank, site.index, i));
					groups.push(Group {
						block: Arc::clone(&site.block),
						group: i,
					});
				}
			}
		}
		let ranks = || keys.iter().map(|k| k.0 as u64);
		let archive = SiteTable::load(
			Some(db),
			keys.iter().copied(),
			|| SiteIndex::build(&groups, ranks().map(Pack::pack).collect()),
			|table| {
				if !table.ranks.iter().eq(ranks())
					|| !table.exact.valid(&groups, false)
					|| !table.suffix.valid(&groups, true)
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
		let host = domain.normalized()?;
		let table = self.archive.borrow_dependent();
		let rank_of = |rule: usize| table.ranks.at(rule) as usize;
		let mut best = table.exact.lookup(&self.groups, false, host).map_or(end, rank_of).min(end);
		let mut name = host;
		while best != 0 && name.len() >= table.suffix.min_len as usize {
			if let Some(rule) = table.suffix.lookup(&self.groups, true, name) {
				best = best.min(rank_of(rule));
			}
			let Some((_, parent)) = name.split_once('.') else { break };
			name = parent;
		}
		for p in table.patterns.iter() {
			let rule = p as usize;
			let rank = rank_of(rule);
			if best <= rank {
				break;
			}
			let g = &self.groups[rule];
			if g.block.borrow_dependent().pattern_matches(g.group, host) {
				return Some(rank);
			}
		}
		(best < end).then_some(best)
	}
}

/// Disjoint spans storing the first applicable GeoIP rule on each address.
pub struct GeoIpMap {
	archive: Arc<IpTable>,
}

struct IpIndex<'a> {
	v4: SpanView<'a, u32>,
	v6: SpanView<'a, u128>,
}

// Every address is valid, including the last address of either family.
// Encode gaps in the rule column instead.
const NO_RULE: u32 = u32::MAX;

impl GeoIpMap {
	/// Build from (rule position, selector) pairs. Overlapping countries,
	/// including complements, are resolved by lowest position.
	///
	/// Returns [`GeoDataError::IndexOverflow`] for positions at or above
	/// `u32::MAX`, which is reserved for unmatched spans.
	pub fn new<'a>(countries: impl IntoIterator<Item = (usize, &'a GeoIp)>) -> Result<Self, GeoDataError> {
		let mut countries: Vec<_> = countries.into_iter().collect();
		countries.sort_unstable_by_key(|&(rank, _)| rank);
		if let Some(&(rank, _)) = countries.last()
			&& rank >= NO_RULE as usize
		{
			return Err(GeoDataError::IndexOverflow(format!(
				"GeoIP rule position {rank} must be below {NO_RULE}"
			)));
		}
		let mut seen = HashSet::new();
		countries.retain(|&(_, country)| seen.insert((Arc::as_ptr(&country.db), country.index, country.row)));
		// Mixed snapshots have no single cache owner.
		let db = countries
			.first()
			.filter(|(_, first)| countries.iter().all(|(_, c)| Arc::ptr_eq(&first.db, &c.db)))
			.map(|(_, first)| first.db.as_ref());
		let archive = IpTable::load(
			db,
			countries.iter().map(|&(rank, c)| (rank, c.index, c.row)),
			|| IpIndex::build(&countries),
			|index| {
				if index.v4.starts.len() != index.v4.ranks.len()
					|| index.v6.starts.len() != index.v6.ranks.len()
					|| !index.v4.starts.iter().is_sorted()
					|| !index.v6.starts.iter().is_sorted()
					|| !index
						.v4
						.ranks
						.iter()
						.chain(index.v6.ranks.iter())
						.all(|r| r == NO_RULE || countries.binary_search_by_key(&(r as usize), |&(rank, _)| rank).is_ok())
				{
					return Err(GeoDataError::Validate("invalid GeoIP rule index".into()));
				}
				Ok(())
			},
		)?;
		Ok(Self { archive })
	}

	/// Return the lowest matching rule position in one binary search.
	#[inline]
	pub fn first(&self, ip: IpAddr) -> Option<usize> {
		let index = self.archive.borrow_dependent();
		match ip.to_canonical() {
			IpAddr::V4(ip) => index.v4.first(ip.into()),
			IpAddr::V6(ip) => index.v6.first(ip.into()),
		}
	}
}

macro_rules! add_range {
	($events:expr, $lo:expr, $hi:expr, $rank:expr) => {{
		$events.push(($lo, Boundary::Start, $rank));
		if let Some(end) = $hi.checked_add(1) {
			$events.push((end, Boundary::End, $rank));
		}
	}};
}

impl<'a> IpIndex<'a> {
	fn parse(bytes: &'a [u8]) -> Result<Self, GeoDataError> {
		let b = wire::IpMap::parse(bytes)?;
		Ok(Self {
			v4: SpanView::parse(b.v4)?,
			v6: SpanView::parse(b.v6)?,
		})
	}

	fn build(countries: &[(usize, &GeoIp)]) -> Result<Vec<u8>, GeoDataError> {
		let mut v4 = Vec::new();
		let mut v6 = Vec::new();
		for &(rank, country) in countries {
			let rank = rank as u32;
			let index = country.block.index();
			let c = index.countries.at(country.row);
			let start = c.v4_start as usize;
			for range in index.v4_ranges.slice(start..start + c.v4_len as usize).iter() {
				add_range!(v4, range[0], range[1], rank);
			}
			let start = c.v6_start as usize;
			for range in index.v6_ranges.slice(start..start + c.v6_len as usize).iter() {
				add_range!(v6, range[0], range[1], rank);
			}
		}
		let v4 = Spans::build(v4);
		let v6 = Spans::build(v6);
		wire::IpMap {
			v4: v4.wire()?,
			v6: v6.wire()?,
		}
		.encode()
	}
}

struct SpanView<'a, T: wire::Fixed> {
	starts: Table<'a, T>,
	ranks: Table<'a, u32>,
}

impl<'a, T: wire::Fixed> SpanView<'a, T> {
	fn parse(b: wire::Spans<'a>) -> Result<Self, GeoDataError> {
		Ok(Self {
			starts: b.starts.rows()?,
			ranks: b.ranks.rows()?,
		})
	}
}

fn parse_ports(bytes: &[u8]) -> Result<SpanView<'_, u16>, GeoDataError> {
	SpanView::parse(wire::Spans::parse(bytes)?)
}

// Only the final lookup touches ranks. Separate, exact-length columns avoid
// padding each IPv6 boundary to the alignment of a (u128, u32) tuple.
struct Spans {
	starts: Vec<u8>,
	ranks: Vec<wire::Packed<u32>>,
}

// Derived ordering removes ending intervals before inserting new ones at
// the same boundary. A range ending at the type maximum stays active.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Boundary {
	End,
	Start,
}

impl<'a, T: for<'b> wire::Fixed<Value<'b> = T> + Ord> SpanView<'a, T> {
	#[inline]
	fn first(&self, value: T) -> Option<usize> {
		let end = self.starts.partition_point(|start| start <= value);
		let rank = self.ranks.at(end.checked_sub(1)?);
		(rank != NO_RULE).then_some(rank as usize)
	}
}

impl Spans {
	fn wire(&self) -> Result<wire::Spans<'_>, GeoDataError> {
		Ok(wire::Spans {
			starts: section(&self.starts)?,
			ranks: column(&self.ranks)?,
		})
	}

	fn build<T: Ord + Copy + Pack>(mut events: Vec<(T, Boundary, u32)>) -> Self {
		events.sort_unstable();
		let mut active = BTreeMap::new();
		let mut starts = Vec::new();
		let mut ranks = Vec::new();
		let mut previous = NO_RULE;
		for group in events.chunk_by(|a, b| a.0 == b.0) {
			for &(_, boundary, rank) in group {
				if boundary == Boundary::Start {
					*active.entry(rank).or_insert(0usize) += 1;
				} else if let Some(count) = active.get_mut(&rank) {
					*count -= 1;
					if *count == 0 {
						active.remove(&rank);
					}
				}
			}
			let winner = active.keys().next().copied().unwrap_or(NO_RULE);
			if winner != previous {
				starts.extend_from_slice(group[0].0.pack().as_ref());
				ranks.push(winner.pack());
				previous = winner;
			}
		}
		Self { starts, ranks }
	}
}

/// Lowest matching rule position for one endpoint's port. Overlapping
/// ranges use the same priority sweep as ordered GeoIP selectors.
pub struct PortMap {
	archive: Arc<PortTable>,
}

impl PortMap {
	/// Build from (position, inclusive start, inclusive end) triples. A mapped
	/// database can store the derived table alongside the other ACL indexes.
	pub fn new(db: Option<&crate::GeoData>, rules: impl IntoIterator<Item = (usize, u16, u16)>) -> Result<Self, GeoDataError> {
		let mut rules: Vec<_> = rules.into_iter().collect();
		rules.sort_unstable();
		if rules.last().is_some_and(|r| r.0 >= NO_RULE as usize) {
			return Err(GeoDataError::IndexOverflow(
				"port rule position exceeds the index limit".into(),
			));
		}
		if rules.iter().any(|&(_, lo, hi)| lo > hi) {
			return Err(GeoDataError::Validate("reversed port interval".into()));
		}
		let archive = PortTable::load(
			db,
			rules.iter().map(|&(rank, lo, hi)| (rank, lo as usize, hi as usize)),
			|| {
				let mut events = Vec::with_capacity(rules.len() * 2);
				for &(rank, lo, hi) in &rules {
					add_range!(events, lo, hi, rank as u32);
				}
				Spans::build(events).wire()?.encode()
			},
			|index| {
				if index.starts.len() != index.ranks.len()
					|| !index.starts.iter().is_sorted_by(|a, b| a < b)
					|| !index
						.ranks
						.iter()
						.all(|rank| rank == NO_RULE || rules.binary_search_by_key(&(rank as usize), |r| r.0).is_ok())
				{
					return Err(GeoDataError::Validate("invalid port rule index".into()));
				}
				Ok(())
			},
		)?;
		Ok(Self { archive })
	}

	#[inline]
	pub fn first(&self, port: u16) -> Option<usize> {
		self.archive.borrow_dependent().first(port)
	}
}
