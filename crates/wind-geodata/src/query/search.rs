use std::{cmp::Ordering, ops::Range};

#[cfg(verus_only)]
use vstd::prelude::*;

#[cfg_attr(verus_only, verus_verify)]
pub(super) enum SliceError {
	Overflow,
	OutOfBounds(usize),
}

#[cfg_attr(verus_only, verus_spec(result =>
	ensures
		match result {
			Ok(r) => r.start == start && r.end == start + len && r.end <= total,
			Err(SliceError::Overflow) => start + len > usize::MAX,
			Err(SliceError::OutOfBounds(end)) => end == start + len && end > total,
		},
))]
pub(super) fn checked_slice(start: u32, len: u32, total: usize) -> Result<Range<usize>, SliceError> {
	let start = start as usize;
	match start.checked_add(len as usize) {
		None => Err(SliceError::Overflow),
		Some(end) if end > total => Err(SliceError::OutOfBounds(end)),
		Some(end) => Ok(start..end),
	}
}

#[cfg_attr(verus_only, verus_spec(result =>
	requires start <= end, sorted_comparisons(cmp, start, end),
	ensures
		match result {
			Some(i) => start <= i < end && comparison(cmp, i) == Ordering::Equal,
			None => forall|i: usize| start <= i < end ==> #[trigger] comparison(cmp, i) != Ordering::Equal,
		},
))]
pub(super) fn find<F: Fn(usize) -> Ordering>(start: usize, end: usize, cmp: F) -> Option<usize> {
	let mut lo = start;
	let mut hi = end;
	#[cfg_attr(verus_only, verus_spec(
		invariant
			start <= lo <= hi <= end,
			sorted_comparisons(cmp, start, end),
			forall|i: usize| start <= i < lo ==> #[trigger] comparison(cmp, i) == Ordering::Less,
			forall|i: usize| hi <= i < end ==> #[trigger] comparison(cmp, i) == Ordering::Greater,
		decreases hi - lo,
	))]
	while lo < hi {
		let mid = lo + (hi - lo) / 2;
		let order = cmp(mid);
		match order {
			Ordering::Less => lo = mid + 1,
			Ordering::Greater => hi = mid,
			Ordering::Equal => return Some(mid),
		}
	}
	None
}

#[cfg_attr(verus_only, verus_spec(found =>
	requires suffix_lookup(domain@, lookup),
	ensures
		found == (exists|i: usize| is_suffix_start(domain@, i) && #[trigger] suffix_matches(lookup, i)),
))]
pub(super) fn any_suffix<F: Fn(usize) -> bool>(domain: &[u8], lookup: F) -> bool {
	if lookup(0) {
		#[cfg(verus_only)]
		proof! { assert(suffix_matches(lookup, 0)); }
		return true;
	}
	let mut i = 0;
	#[cfg_attr(verus_only, verus_spec(
		invariant
			i <= domain.len(),
			suffix_lookup(domain@, lookup),
			forall|offset: usize| offset <= i && is_suffix_start(domain@, offset) ==> !(#[trigger] suffix_matches(lookup, offset)),
		decreases domain.len() - i,
	))]
	while i < domain.len() {
		if domain[i] == b'.' {
			let offset = i + 1;
			if lookup(offset) {
				#[cfg(verus_only)]
				proof! { assert(suffix_matches(lookup, offset)); }
				return true;
			}
		}
		i += 1;
	}
	false
}

#[cfg(verus_only)]
verus! {

pub(super) open spec fn comparison<F: Fn(usize) -> Ordering>(cmp: F, i: usize) -> Ordering {
	choose|o: Ordering| call_ensures(cmp, (i,), o)
}

pub(super) open spec fn sorted_comparisons<F: Fn(usize) -> Ordering>(cmp: F, start: usize, end: usize) -> bool {
	&&& forall|i: usize| start <= i < end ==> #[trigger] call_requires(cmp, (i,))
	&&& forall|i: usize, o: Ordering| start <= i < end && #[trigger] call_ensures(cmp, (i,), o)
		==> o == comparison(cmp, i)
	&&& forall|i: usize, j: usize| #![trigger comparison(cmp, i), comparison(cmp, j)]
		start <= i < j < end ==> {
			&&& comparison(cmp, j) == Ordering::Less ==> comparison(cmp, i) == Ordering::Less
			&&& comparison(cmp, i) == Ordering::Greater ==> comparison(cmp, j) == Ordering::Greater
		}
}

pub(super) open spec fn is_suffix_start(domain: Seq<u8>, offset: usize) -> bool {
	offset == 0 || (0 < offset <= domain.len() && domain[offset - 1] == b'.')
}

pub(super) open spec fn suffix_matches<F: Fn(usize) -> bool>(lookup: F, offset: usize) -> bool {
	call_ensures(lookup, (offset,), true)
}

pub(super) open spec fn suffix_lookup<F: Fn(usize) -> bool>(domain: Seq<u8>, lookup: F) -> bool {
	&&& forall|i: usize| is_suffix_start(domain, i) ==> #[trigger] call_requires(lookup, (i,))
	&&& forall|i: usize| is_suffix_start(domain, i) && #[trigger] call_ensures(lookup, (i,), false)
		==> !suffix_matches(lookup, i)
}

} // verus!
