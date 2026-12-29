#[cfg(verus_only)]
use vstd::{
	laws_cmp::{group_laws_cmp, obeys_cmp},
	prelude::*,
};

#[cfg(verus_only)]
include!("model.rs");

type Interval = (Address, Address);

#[cfg_attr(verus_only, verus_spec(r =>
	ensures
		r.0 <= addr <= r.1,
		forall|ip: Address| (r.0 <= ip <= r.1) == #[trigger] same_prefix(addr, ip, prefix),
))]
pub(crate) fn cidr_range(addr: Address, prefix: u32) -> Interval {
	if prefix == 0 {
		return (0, Address::MAX);
	}
	if prefix >= Address::BITS {
		return (addr, addr);
	}
	let shift = Address::BITS - prefix;
	let mask = Address::MAX << shift;
	let start = addr & mask;
	let end = start | !mask;
	#[cfg(verus_only)]
	proof! {
		assert forall|ip: Address| (start <= ip <= end) == #[trigger] same_prefix(addr, ip, prefix) by {
			assert((start <= ip <= end) == ((ip >> shift) == (addr >> shift))) by(bit_vector)
				requires shift < Address::BITS, mask == Address::MAX << shift,
					start == addr & mask, end == start | !mask;
		}
		assert(same_prefix(addr, addr, prefix));
	}
	(start, end)
}

#[cfg_attr(verus_only, verus_spec(out =>
	requires forall|r: Interval| #[trigger] ranges@.contains(r) ==> r.0 <= r.1,
	ensures
		canonical(out@),
		forall|ip: Address| covers(out@, ip) == covers(ranges@, ip),
))]
pub(crate) fn merge(mut ranges: Vec<Interval>) -> Vec<Interval> {
	#[cfg(verus_only)]
	proof_decl! { let ghost input = ranges@; }
	#[cfg(verus_only)]
	proof! { broadcast use group_laws_cmp; assert(obeys_cmp::<Interval>()); }
	ranges.sort_unstable();
	#[cfg(verus_only)]
	proof! { broadcast use group_laws_cmp; lemma_permutation_preserves_coverage(input, ranges@); }
	let mut merged: Vec<Interval> = Vec::with_capacity(ranges.len());
	if ranges.is_empty() {
		return merged;
	}
	let mut current = ranges[0];
	let mut i = 1;
	#[cfg(verus_only)]
	proof! {
		assert(ranges@.contains(current));
		assert(ranges@[..1] == merged@.push(current));
		assert forall|ip: Address| #[trigger] covers(ranges@[..1], ip) == (covers(merged@, ip) || current.0 <= ip <= current.1)
			by { lemma_covers_push(merged@, current, ip); }
	}
	#[cfg_attr(verus_only, verus_spec(
		invariant
			1 <= i <= ranges.len(),
			forall|r: Interval| #[trigger] ranges@.contains(r) ==> r.0 <= r.1,
			forall|a: int, b: int| #![trigger ranges@[a], ranges@[b]]
				0 <= a < b < ranges.len() ==> ranges@[a].0 <= ranges@[b].0,
			forall|ip: Address| #[trigger] covers(ranges@, ip) == covers(input, ip),
			canonical(merged@),
			current.0 <= current.1,
			current.0 <= ranges@[i - 1].0,
			forall|k: int| 0 <= k < merged.len() ==> (#[trigger] merged@[k]).1 + 1 < current.0,
			forall|ip: Address| #[trigger] covers(ranges@[..i], ip)
				== (covers(merged@, ip) || current.0 <= ip <= current.1),
		decreases ranges.len() - i,
	))]
	while i < ranges.len() {
		let next = ranges[i];
		#[cfg(verus_only)]
		proof! {
			assert(ranges@.contains(next));
			assert(ranges@[..i + 1] == ranges@[..i].push(next));
			assert forall|ip: Address| #[trigger] covers(ranges@[..i + 1], ip)
				== (covers(merged@, ip) || current.0 <= ip <= current.1 || next.0 <= ip <= next.1)
				by { lemma_covers_push(ranges@[..i], next, ip); }
		}
		if next.0 <= current.1.saturating_add(1) {
			current.1 = current.1.max(next.1);
		} else {
			#[cfg(verus_only)]
			proof! {
				assert forall|ip: Address| #[trigger] covers(merged@.push(current), ip)
					== (covers(merged@, ip) || current.0 <= ip <= current.1)
					by { lemma_covers_push(merged@, current, ip); }
			}
			merged.push(current);
			current = next;
		}
		i += 1;
	}
	#[cfg(verus_only)]
	proof! {
		assert(ranges@[..i] == ranges@);
		assert forall|ip: Address| #[trigger] covers(merged@.push(current), ip) == covers(input, ip) by {
			lemma_covers_push(merged@, current, ip);
			assert(covers(ranges@[..i], ip) == (covers(merged@, ip) || current.0 <= ip <= current.1));
		}
	}
	merged.push(current);
	merged
}

#[cfg_attr(verus_only, verus_spec(result =>
	requires start <= end, readable(read, start, end),
	ensures
		result.is_ok() == ordered(read, start, end),
		result matches Err(error) ==> exists|i: usize| start <= i < end
			&& ordered(read, start, i) && #[trigger] reports_error(read, start, i, error),
))]
pub(crate) fn validate<F: Fn(usize) -> Interval>(start: usize, end: usize, read: F) -> Result<(), super::RangeError<Address>> {
	let mut i = start;
	let mut prev_end = 0;
	#[cfg_attr(verus_only, verus_spec(
		invariant
			start <= i <= end,
			readable(read, start, end),
			ordered(read, start, i),
			start < i ==> prev_end == decoded(read, (i - 1) as usize).1,
		decreases end - i,
	))]
	while i < end {
		#[cfg(verus_only)]
		proof! { assert(call_requires(read, (i,))); }
		let (low, high) = read(i);
		if low > high {
			#[cfg(verus_only)]
			proof! { assert(reports_error(read, start, i, super::RangeError::Inverted(low, high))); }
			return Err(super::RangeError::Inverted(low, high));
		}
		if i > start && low <= prev_end {
			#[cfg(verus_only)]
			proof! { assert(reports_error(read, start, i, super::RangeError::Overlap(low, prev_end))); }
			return Err(super::RangeError::Overlap(low, prev_end));
		}
		prev_end = high;
		i += 1;
	}
	Ok(())
}

/// Binary search of exactly one checked country slice. Adjacent intervals are
/// legal.
#[cfg_attr(verus_only, verus_spec(
	requires start <= end, readable(read, start, end), ordered(read, start, end),
	returns covers(country_slice(read, start, end), addr),
))]
pub(crate) fn contains<F: Fn(usize) -> Interval>(start: usize, end: usize, addr: Address, read: F) -> bool {
	let mut lo = start;
	let mut hi = end;
	#[cfg_attr(verus_only, verus_spec(
		invariant
			start <= lo <= hi <= end,
			readable(read, start, end),
			ordered(read, start, end),
			forall|i: usize| start <= i < lo ==> (#[trigger] decoded(read, i)).1 < addr,
			forall|i: usize| hi <= i < end ==> addr < (#[trigger] decoded(read, i)).0,
		decreases hi - lo,
	))]
	while lo < hi {
		let mid = lo + (hi - lo) / 2;
		#[cfg(verus_only)]
		proof! { assert(call_requires(read, (mid,))); }
		let (low, high) = read(mid);
		if addr < low {
			hi = mid;
		} else if addr > high {
			lo = mid + 1;
		} else {
			#[cfg(verus_only)]
			proof! { lemma_scan_membership(read, start, end, addr); }
			return true;
		}
	}
	false
}
