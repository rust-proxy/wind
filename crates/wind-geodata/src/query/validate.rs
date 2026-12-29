//! Establish slice and ordering preconditions before exposing a queryable
//! index.
use std::ops::Range;

#[cfg(verus_only)]
use vstd::prelude::*;

use super::search;
use crate::{
	ranges,
	snapshot::{ParsedIpIndex, ParsedSiteIndex, Strings},
};

#[cfg(verus_only)]
mod lookup_order;

impl ParsedSiteIndex<'_> {
	pub(crate) fn validate_offsets(&self) -> Result<(), String> {
		let gs = self;
		let (ex, sf, kw) = (gs.exact_domains.len(), gs.suffix_domains.len(), gs.keyword_domains.len());
		let mut prev: Option<&str> = None;
		for c in gs.categories.iter() {
			check_slice(c.attr_start, c.attr_len, gs.attributes.len(), "geosite attributes")?;
			let exact = check_slice(c.exact_start, c.exact_len, ex, "geosite exact")?;
			#[rustfmt::skip]
			/* The archive adapter supplies the string comparator and formats the exact-domain error.
			 * Origin Rust: check_ascending(&gs.exact_domains, exact, "geosite exact domains")?;
			 */
			check_domain_order(&gs.exact_domains, exact, "geosite exact domains")?;
			let suffix = check_slice(c.suffix_start, c.suffix_len, sf, "geosite suffix")?;
			#[rustfmt::skip]
			/* The archive adapter supplies the string comparator and formats the suffix-domain error.
			 * Origin Rust: check_ascending(&gs.suffix_domains, suffix, "geosite suffix domains")?;
			 */
			check_domain_order(&gs.suffix_domains, suffix, "geosite suffix domains")?;
			let keyword = check_slice(c.keyword_start, c.keyword_len, kw, "geosite keyword")?;
			#[rustfmt::skip]
			/* The archive adapter supplies the string comparator and formats the keyword-domain error.
			 * Origin Rust: check_ascending(&gs.keyword_domains, keyword, "geosite keyword domains")?;
			 */
			check_domain_order(&gs.keyword_domains, keyword, "geosite keyword domains")?;
			check_partition(
				c.regex_start,
				c.regex_len,
				c.original_regex_len,
				gs.regex_domains.len(),
				"geosite regex",
			)?;
			check_domain_order(&gs.regex_domains, c.normalized_regexes(), "geosite regex domains")?;
			check_domain_order(&gs.regex_domains, c.original_regexes(), "original-case regexes")?;
			let name = gs.name(&c);
			if let Some(p) = prev
				&& p > name
			{
				return Err(format!("geosite categories not sorted: {p:?} before {name:?}"));
			}
			prev = Some(name);
		}

		Ok(())
	}
}

impl ParsedIpIndex<'_> {
	pub(crate) fn validate_offsets(&self) -> Result<(), String> {
		let gi = self;
		let (v4, v6) = (gi.v4_ranges.len(), gi.v6_ranges.len());
		let mut prev: Option<&str> = None;
		for c in gi.countries.iter() {
			check_partition(c.v4_start, c.v4_len, c.mapped_len, v4, "geoip v4")?;
			for (slice, label) in [(c.ipv4(), "geoip v4"), (c.mapped(), "geoip mapped")] {
				ranges::v4::validate(slice.start, slice.end, |i| {
					let [lo, hi] = gi.v4_ranges.at(i);
					(lo, hi)
				})
				.map_err(|e| e.message(label))?;
			}
			let v6_slice = check_slice(c.v6_start, c.v6_len, v6, "geoip v6")?;
			ranges::v6::validate(v6_slice.start, v6_slice.end, |i| {
				let [lo, hi] = gi.v6_ranges.at(i);
				(lo, hi)
			})
			.map_err(|e| e.message("geoip v6"))?;
			let name = c.name.get(gi.pool);
			if let Some(p) = prev
				&& p > name
			{
				return Err(format!("geoip countries not sorted: {p:?} before {name:?}"));
			}
			prev = Some(name);
		}
		Ok(())
	}
}

// Check both lists before computing their individual native-width ranges.
fn check_partition(start: u32, first: u32, second: u32, total: usize, what: &str) -> Result<(), String> {
	let len = first
		.checked_add(second)
		.ok_or_else(|| format!("{what} partition length overflow"))?;
	check_slice(start, len, total, what).map(|_| ())
}

/// Validate a `[start, start + len)` slice against a backing vector length and
/// return it as a `usize` range for the caller's ordering check.
fn check_slice(start: u32, len: u32, total: usize, what: &str) -> Result<Range<usize>, String> {
	search::checked_slice(start, len, total).map_err(|error| match error {
		search::SliceError::Overflow => format!("{what} slice offset overflow"),
		search::SliceError::OutOfBounds(end) => format!("{what} slice [{start}, {end}) out of bounds (backing len {total})"),
	})
}

/// Verify one category's slice of domain names is strictly ascending. The
/// builder sorts and dedups every list and the queries binary-search it, so an
/// out-of-order slice would silently miss entries instead of failing.
#[rustfmt::skip]
pub(super) fn check_domain_order(v: &Strings<'_>, slice: Range<usize>, what: &str) -> Result<(), String> {
	/* vstd has no model for pool access or diagnostic formatting. Supply Rust's strict comparison
	 * to the checked scan and format the same first offending pair at the archive boundary.
	 * Origin Rust:
	 * let mut prev: Option<&str> = None;
	 * for i in slice {
	 *     let cur = v.get(i);
	 *     if let Some(p) = prev && p >= cur {
	 *         return Err(format!("{what} not sorted: {p:?} before {cur:?}"));
	 *     }
	 *     prev = Some(cur);
	 * }
	 * Ok(())
	 */
	check_ascending(v.len(), slice, |i| v.get(i - 1) < v.get(i)).map_err(|i| {
		let p = v.get(i - 1);
		let cur = v.get(i);
		format!("{what} not sorted: {p:?} before {cur:?}")
	})
}

#[cfg(verus_only)]
verus! {

spec fn ascending_at<F: Fn(usize) -> bool>(less: F, i: int) -> bool {
	call_ensures(less, (i as usize,), true)
}

spec fn comparable<F: Fn(usize) -> bool>(less: F, start: usize, end: usize) -> bool {
	&&& forall|i: usize| start < i < end ==> #[trigger] call_requires(less, (i,))
	&&& forall|i: usize| start < i < end && #[trigger] call_ensures(less, (i,), false) ==> !call_ensures(less, (i,), true)
}

spec fn strictly_ascending<F: Fn(usize) -> bool>(less: F, start: usize, end: usize) -> bool {
	forall|i: int| start < i < end ==> #[trigger] ascending_at(less, i)
}

}

// The comparator reads keys i-1 and i from the same borrowed offset table.
#[cfg_attr(verus_only, verus_spec(result =>
	requires
		slice.start <= slice.end <= _len,
		comparable(less, slice.start, slice.end),
	ensures
		result.is_ok() == strictly_ascending(less, slice.start, slice.end),
		result matches Err(i) ==> {
			&&& slice.start < i < slice.end
			&&& strictly_ascending(less, slice.start, i)
			&&& !ascending_at(less, i as int)
		},
))]
fn check_ascending<F: Fn(usize) -> bool>(_len: usize, slice: Range<usize>, less: F) -> Result<(), usize> {
	#[cfg_attr(verus_only, verus_spec(
		invariant
			slice.start <= i <= slice.end <= _len,
			comparable(less, slice.start, slice.end),
			strictly_ascending(less, slice.start, i),
	))]
	for i in slice.start..slice.end {
		if i > slice.start && !less(i) {
			#[cfg(verus_only)]
			proof! { assert(!ascending_at(less, i as int)); }
			return Err(i);
		}
	}
	Ok(())
}

#[test]
fn snapshot_slice_checks_preserve_native_width_diagnostics() {
	assert_eq!(check_slice(3, 0, 3, "test"), Ok(3..3));
	assert_eq!(check_slice(1, 2, 3, "test"), Ok(1..3));
	assert_eq!(
		check_slice(4, 0, 3, "test").unwrap_err(),
		"test slice [4, 4) out of bounds (backing len 3)"
	);
	let end = u64::from(u32::MAX) + 1;
	if let Ok(end) = usize::try_from(end) {
		assert_eq!(check_slice(u32::MAX, 1, end, "test"), Ok(u32::MAX as usize..end));
	} else {
		assert_eq!(
			check_slice(u32::MAX, 1, usize::MAX, "test").unwrap_err(),
			"test slice offset overflow"
		);
	}
}
