//! Links the archive validator and binary search on the same slice of decoded
//! domain names.
use std::{cmp::Ordering, ops::Range};

use vstd::{prelude::*, relations::strict_total_ordering};

use super::{ascending_at, check_ascending, search};

verus! {

spec fn compare<K>(lt: spec_fn(K, K) -> bool, lhs: K, rhs: K) -> Ordering {
	if lt(lhs, rhs) { Ordering::Less } else if lhs == rhs { Ordering::Equal } else { Ordering::Greater }
}

proof fn ordered_pair<K>(keys: Seq<K>, lt: spec_fn(K, K) -> bool, i: int, j: int)
	requires
		0 <= i < j < keys.len(),
		strict_total_ordering(lt),
		forall|k: int| i < k <= j ==> lt(keys[k - 1], #[trigger] keys[k]),
	ensures lt(keys[i], keys[j]),
	decreases j - i,
{
	if i + 1 < j {
		ordered_pair(keys, lt, i, j - 1);
	}
}

proof fn validated_domain_lookup<T, K, L: Fn(&T, &T) -> bool, C: Fn(usize) -> Ordering>(
	names: &[T], slice: Range<usize>, less: L, cmp: C, keys: Seq<K>, needle: K, lt: spec_fn(K, K) -> bool,
	result: Option<usize>,
)
	requires
		slice.start <= slice.end <= names.len(), keys.len() == names.len(),
		call_ensures(check_ascending::<T, L>, (names, slice, less), Ok(())),
		strict_total_ordering(lt),
		forall|i: int| slice.start < i < slice.end ==>
			(#[trigger] ascending_at(names@, less, i)) == lt(keys[i - 1], keys[i]),
		forall|i: usize| slice.start <= i < slice.end ==> #[trigger] call_requires(cmp, (i,)),
		forall|i: usize, o: Ordering| slice.start <= i < slice.end ==>
			(#[trigger] call_ensures(cmp, (i,), o)) == (o == compare(lt, keys[i as int], needle)),
	ensures
		call_requires(search::find::<C>, (slice.start, slice.end, cmp)),
		call_ensures(search::find::<C>, (slice.start, slice.end, cmp), result)
			==> match result {
				Some(i) => slice.start <= i < slice.end && keys[i as int] == needle,
				None => forall|i: usize| slice.start <= i < slice.end ==> #[trigger] keys[i as int] != needle,
			},
{
	let start = slice.start;
	let end = slice.end;
	assert forall|k: int| start < k < end implies lt(keys[k - 1], #[trigger] keys[k]) by {
		assert(ascending_at(names@, less, k));
	}
	assert forall|i: usize| start <= i < end implies
		#[trigger] search::comparison(cmp, i) == compare(lt, keys[i as int], needle) by {
		let expected = compare(lt, keys[i as int], needle);
		assert(call_ensures(cmp, (i,), expected));
	}
	assert forall|i: usize, j: usize| #![trigger search::comparison(cmp, i), search::comparison(cmp, j)]
		start <= i < j < end implies {
			&&& search::comparison(cmp, j) == Ordering::Less ==> search::comparison(cmp, i) == Ordering::Less
			&&& search::comparison(cmp, i) == Ordering::Greater ==> search::comparison(cmp, j) == Ordering::Greater
		} by {
		ordered_pair(keys, lt, i as int, j as int);
	}
	assert(search::sorted_comparisons(cmp, start, end));
	if call_ensures(search::find::<C>, (start, end, cmp), result) {
		match result {
			Some(i) => { assert(search::comparison(cmp, i) == Ordering::Equal); }
			None => {
				assert forall|i: usize| start <= i < end implies #[trigger] keys[i as int] != needle by {
					assert(search::comparison(cmp, i) != Ordering::Equal);
				}
			}
		}
	}
}

}
