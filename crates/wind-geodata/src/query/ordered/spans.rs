//! Ordered address and port indexes share an interval sweep and span lookup.
use std::{
	collections::{BTreeMap, HashSet},
	net::IpAddr,
	sync::Arc,
};

use super::{Rank, RankedRow};
use crate::{
	GeoDataError,
	blocks::CountryRow,
	cache,
	query::GeoIp,
	semantic::PortRange,
	wire::{self, Pack, Table, column, section},
};

mapped_table!(IpTable, IpView, IpIndex<'a>, IpIndex::parse, ips);
mapped_table!(PortTable, PortView, SpanView<'a, u16>, parse_ports, ports);

impl cache::IndexIdentity for IpTable {
	type Entry = RankedRow<CountryRow>;

	const KIND: &'static [u8; 8] = b"ACLIP001";

	fn words(entry: Self::Entry) -> [usize; 3] {
		[entry.block.0, entry.rank.0, entry.row.0]
	}
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct PortRule {
	rank: Rank,
	range: PortRange,
}

impl cache::IndexIdentity for PortTable {
	type Entry = PortRule;

	const KIND: &'static [u8; 8] = b"ACLPORT1";

	fn words(entry: Self::Entry) -> [usize; 3] {
		let (start, end) = entry.range.bounds();
		[usize::from(start), entry.rank.0, usize::from(end)]
	}
}

/// Disjoint spans storing the first applicable GeoIP rule on each address.
pub struct GeoIpMap {
	archive: Arc<IpTable>,
}

struct IpIndex<'a> {
	v4: SpanView<'a, u32>,
	mapped: SpanView<'a, u32>,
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
		// Mixed snapshots have no single cache owner.
		let db = countries
			.first()
			.filter(|(_, first)| countries.iter().all(|(_, c)| Arc::ptr_eq(&first.db, &c.db)))
			.map(|(_, first)| first.db.as_ref());
		let mut seen = HashSet::new();
		countries.retain(|(_, country)| seen.insert((Arc::as_ptr(&country.db), country.index, country.row)));
		let archive = IpTable::load(
			db,
			countries.iter().map(|&(rank, c)| RankedRow {
				rank: Rank(rank),
				block: c.index,
				row: c.row,
			}),
			|| IpIndex::build(&countries),
			|index| {
				if !index.v4.valid()
					|| !index.mapped.valid()
					|| !index.v6.valid()
					|| !index
						.v4
						.ranks
						.iter()
						.chain(index.mapped.ranks.iter())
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

	/// Return the lowest matching rule position across the address rows.
	#[inline]
	pub fn first(&self, ip: IpAddr) -> Option<usize> {
		let index = self.archive.borrow_dependent();
		match ip {
			IpAddr::V4(ip) => index.v4.first(ip.to_bits()),
			IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
				Some(v4) => {
					let key = v4.to_bits();
					index.v4.first(key).into_iter().chain(index.mapped.first(key)).min()
				}
				None => index.v6.first(ip.to_bits()),
			},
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
			mapped: SpanView::parse(b.mapped)?,
			v6: SpanView::parse(b.v6)?,
		})
	}

	fn build(countries: &[(usize, &GeoIp)]) -> Result<Vec<u8>, GeoDataError> {
		let mut v4 = Vec::new();
		let mut mapped = Vec::new();
		let mut v6 = Vec::new();
		for &(rank, country) in countries {
			let rank = rank as u32;
			let index = country.block.index();
			let c = index.countries.at(country.row.0);
			for (slice, events) in [(c.ipv4(), &mut v4), (c.mapped(), &mut mapped)] {
				for range in index.v4_ranges.slice(slice).iter() {
					add_range!(events, range[0], range[1], rank);
				}
			}
			let start = c.v6_start as usize;
			for range in index.v6_ranges.slice(start..start + c.v6_len as usize).iter() {
				add_range!(v6, range[0], range[1], rank);
			}
		}
		let v4 = Spans::build(v4);
		let mapped = Spans::build(mapped);
		let v6 = Spans::build(v6);
		wire::IpMap {
			v4: v4.wire()?,
			mapped: mapped.wire()?,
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
	fn valid(&self) -> bool {
		self.starts.len() == self.ranks.len() && self.starts.iter().is_sorted_by(|a, b| a < b)
	}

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
		let mut rules = rules
			.into_iter()
			.map(|(rank, lo, hi)| {
				if rank >= NO_RULE as usize {
					return Err(GeoDataError::IndexOverflow(
						"port rule position exceeds the index limit".into(),
					));
				}
				let range = PortRange::new(lo, hi).ok_or_else(|| GeoDataError::Validate("reversed port interval".into()))?;
				Ok(PortRule { rank: Rank(rank), range })
			})
			.collect::<Result<Vec<_>, _>>()?;
		rules.sort_unstable();
		let archive = PortTable::load(
			db,
			rules.iter().copied(),
			|| {
				let mut events = Vec::with_capacity(rules.len() * 2);
				for rule in &rules {
					let (lo, hi) = rule.range.bounds();
					add_range!(events, lo, hi, rule.rank.0 as u32);
				}
				Spans::build(events).wire()?.encode()
			},
			|index| {
				if !index.valid()
					|| !index
						.ranks
						.iter()
						.all(|rank| rank == NO_RULE || rules.binary_search_by_key(&Rank(rank as usize), |r| r.rank).is_ok())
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
