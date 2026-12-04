#[cfg(verus_only)]
use vstd::{
	arithmetic::{
		div_mod::{lemma_fundamental_div_mod, lemma_mod_bound},
		mul::lemma_mul_inequality,
	},
	prelude::*,
};

/// Returns the fewest chunks of capacity `chunk_size` needed to hold `len`
/// items. Returns `None` if the capacity is zero or the count exceeds
/// `max_chunks`. With a positive capacity, an empty input needs zero chunks.
#[cfg_attr(verus_only, verus_spec(result =>
	ensures match result {
		Some(n) => {
			&&& chunk_size > 0 && n <= max_chunks
			&&& (n == 0) == (len == 0)
			&&& n > 0 ==> (n - 1) * chunk_size < len <= n * chunk_size
		},
		None => chunk_size == 0 || len > max_chunks * chunk_size,
	},
))]
pub fn bounded_chunk_count(len: usize, chunk_size: usize, max_chunks: usize) -> Option<usize> {
	if chunk_size == 0 {
		return None;
	}
	if len == 0 {
		return Some(0);
	}
	let before_last = (len - 1) / chunk_size;
	#[cfg(verus_only)]
	proof! { lemma_chunk_bounds(len - 1, chunk_size as int, max_chunks as int); }
	if before_last >= max_chunks {
		None
	} else {
		Some(before_last + 1)
	}
}

#[cfg(verus_only)]
verus! {
proof fn lemma_chunk_bounds(last: int, size: int, limit: int)
	requires last >= 0, size > 0,
	ensures
		(last / size) * size <= last < (last / size + 1) * size,
		last / size >= limit ==> limit * size <= last,
{
	let q = last / size;
	lemma_fundamental_div_mod(last, size);
	lemma_mod_bound(last, size);
	assert(q * size <= last < (q + 1) * size) by (nonlinear_arith)
		requires last == size * q + last % size, 0 <= last % size < size;
	if q >= limit {
		lemma_mul_inequality(limit, q, size);
	}
}
}

#[cfg(test)]
mod tests {
	use super::bounded_chunk_count;

	#[test]
	fn empty_exact_and_partial_chunks() {
		assert_eq!(bounded_chunk_count(0, 0, 1), None);
		assert_eq!(bounded_chunk_count(1, 0, 1), None);
		assert_eq!(bounded_chunk_count(0, 3, 0), Some(0));
		assert_eq!(bounded_chunk_count(1, 3, 0), None);
		assert_eq!(bounded_chunk_count(5, 3, 2), Some(2));
		assert_eq!(bounded_chunk_count(6, 3, 2), Some(2));
		assert_eq!(bounded_chunk_count(7, 3, 2), None);
	}

	#[test]
	fn maximum_lengths_do_not_overflow() {
		assert_eq!(bounded_chunk_count(usize::MAX, 1, usize::MAX), Some(usize::MAX));
		assert_eq!(bounded_chunk_count(usize::MAX, usize::MAX, 2), Some(1));
		assert_eq!(bounded_chunk_count(usize::MAX, 2, usize::MAX / 2), None);
	}
}
