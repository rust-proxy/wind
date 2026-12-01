//! GeoIP interval algorithms, instantiated at the native address width.
use vstd::prelude::*;

verus! {
	pub(crate) enum RangeError<T> {
		Inverted(T, T),
		Overlap(T, T),
	}
}

impl<T: std::fmt::Display> RangeError<T> {
	pub(super) fn message(self, what: &str) -> String {
		match self {
			Self::Inverted(start, end) => format!("{what} has an inverted range: {start} > {end}"),
			Self::Overlap(start, prev) => format!("{what} ranges not sorted/disjoint: {start} after {prev}"),
		}
	}
}

// Both integer widths compile and verify the same executable code and
// contracts.
pub(super) mod v4 {
	type Address = u32;
	include!("ranges/intervals.rs");
}

pub(super) mod v6 {
	type Address = u128;
	include!("ranges/intervals.rs");
}

#[cfg(test)]
mod tests {
	use super::{v4, v6};

	#[test]
	fn ipv4_merge_coalesces_touching_ranges_and_preserves_gaps() {
		let max = u32::MAX;
		assert_eq!(v4::merge(vec![]), vec![]);
		assert_eq!(
			v4::merge(vec![(max, max), (3, 7), (1, 4), (max - 1, max), (0, 0), (7, 7), (9, 9)]),
			vec![(0, 7), (9, 9), (max - 1, max)],
		);
		assert_eq!(v4::merge(vec![(max, max), (0, max - 1)]), vec![(0, max)]);
	}
	#[test]
	fn ipv6_merge_coalesces_across_word_boundaries() {
		let split = 1u128 << 64;
		let max = u128::MAX;
		let rows = vec![(max, max), (split, split + 1), (max - 1, max), (split - 1, split - 1), (0, 0)];
		assert_eq!(v6::merge(rows), vec![(0, 0), (split - 1, split + 1), (max - 1, max)]);
		assert_eq!(v6::merge(vec![(max, max), (0, max - 1)]), vec![(0, max)]);
	}
}
