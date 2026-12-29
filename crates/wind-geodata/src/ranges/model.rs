use vstd::seq_lib::{lemma_seq_contains_after_push, to_multiset_contains};

verus! {

pub(crate) open spec fn same_prefix(addr: Address, ip: Address, prefix: u32) -> bool {
	if prefix == 0 { true }
	else if prefix >= Address::BITS { ip == addr }
	else { (ip >> (Address::BITS - prefix)) == (addr >> (Address::BITS - prefix)) }
}

pub(crate) open spec fn covers(ranges: Seq<Interval>, ip: Address) -> bool {
	exists|r: Interval| #[trigger] ranges.contains(r) && r.0 <= ip <= r.1
}

pub(crate) open spec fn canonical(ranges: Seq<Interval>) -> bool {
	&&& forall|i: int| 0 <= i < ranges.len() ==> (#[trigger] ranges[i]).0 <= ranges[i].1
	&&& forall|i: int, j: int| #![trigger ranges[i], ranges[j]]
		0 <= i < j < ranges.len() ==> ranges[i].1 + 1 < ranges[j].0
}

proof fn lemma_covers_push(s: Seq<Interval>, r: Interval, ip: Address)
	ensures covers(s.push(r), ip) == (covers(s, ip) || r.0 <= ip <= r.1),
{
	if covers(s.push(r), ip) {
		let w = choose|w: Interval| #[trigger] s.push(r).contains(w) && w.0 <= ip <= w.1;
		lemma_seq_contains_after_push(s, r, w);
	}
	if covers(s, ip) {
		let w = choose|w: Interval| #[trigger] s.contains(w) && w.0 <= ip <= w.1;
		lemma_seq_contains_after_push(s, r, w);
	}
	lemma_seq_contains_after_push(s, r, r);
}

proof fn lemma_permutation_preserves_coverage(input: Seq<Interval>, sorted: Seq<Interval>)
	requires input.to_multiset() == sorted.to_multiset(),
	ensures
		forall|r: Interval| #[trigger] sorted.contains(r) == input.contains(r),
		forall|ip: Address| #[trigger] covers(sorted, ip) == covers(input, ip),
{
	assert forall|r: Interval| #[trigger] sorted.contains(r) == input.contains(r) by {
		to_multiset_contains(input, r);
		to_multiset_contains(sorted, r);
	}

	assert forall|ip: Address| #[trigger] covers(sorted, ip) == covers(input, ip) by {
		if covers(input, ip) {
			let r = choose|r: Interval| #[trigger] input.contains(r) && r.0 <= ip <= r.1;
			assert(sorted.contains(r));
		}
		if covers(sorted, ip) {
			let r = choose|r: Interval| #[trigger] sorted.contains(r) && r.0 <= ip <= r.1;
			assert(input.contains(r));
		}
	}
}

// The archive adapter supplies the two native-endian fields at an index.
pub(crate) open spec fn decoded<F: Fn(usize) -> Interval>(read: F, i: usize) -> Interval {
	choose|r: Interval| call_ensures(read, (i,), r)
}

pub(crate) open spec fn readable<F: Fn(usize) -> Interval>(read: F, start: usize, end: usize) -> bool {
	forall|i: usize| start <= i < end ==> {
		&&& #[trigger] call_requires(read, (i,))
		&&& forall|r: Interval| #[trigger] call_ensures(read, (i,), r) ==> r == decoded(read, i)
	}
}

pub(crate) open spec fn ordered<F: Fn(usize) -> Interval>(read: F, start: usize, end: usize) -> bool {
	&&& forall|i: usize| start <= i < end ==> (#[trigger] decoded(read, i)).0 <= decoded(read, i).1
	&&& forall|i: usize, j: usize| #![trigger decoded(read, i), decoded(read, j)]
		start <= i < j < end ==> decoded(read, i).1 < decoded(read, j).0
}

pub(crate) open spec fn reports_error<F: Fn(usize) -> Interval>(
	read: F, start: usize, i: usize, error: super::RangeError<Address>,
) -> bool {
	let (low, high) = decoded(read, i);
	match error {
		super::RangeError::Inverted(a, b) => a == low && b == high && low > high,
		super::RangeError::Overlap(a, prev) => start < i && low <= high && a == low
			&& prev == decoded(read, (i - 1) as usize).1 && low <= prev,
	}
}

pub(crate) open spec fn country_slice<F: Fn(usize) -> Interval>(read: F, start: usize, end: usize)
	-> Seq<Interval>
{
	Seq::new((end - start) as nat, |k: int| decoded(read, (start + k) as usize))
}

proof fn lemma_scan_membership<F: Fn(usize) -> Interval>(read: F, start: usize, end: usize, ip: Address)
	requires start <= end,
	ensures covers(country_slice(read, start, end), ip) == (exists|i: usize| start <= i < end
		&& (#[trigger] decoded(read, i)).0 <= ip <= decoded(read, i).1),
{
	let rows = country_slice(read, start, end);
	if covers(rows, ip) {
		let r = choose|r: Interval| #[trigger] rows.contains(r) && r.0 <= ip <= r.1;
		let k = choose|k: int| 0 <= k < rows.len() && #[trigger] rows[k] == r;
		assert(decoded(read, (start + k) as usize) == r);
	}
	if exists|i: usize| start <= i < end && (#[trigger] decoded(read, i)).0 <= ip <= decoded(read, i).1 {
		let i = choose|i: usize| start <= i < end && (#[trigger] decoded(read, i)).0 <= ip <= decoded(read, i).1;
		assert(rows[i - start] == decoded(read, i));
		assert(rows.contains(decoded(read, i)));
	}
}

proof fn lemma_merged_country_lookup<F: Fn(usize) -> Interval>(
	input: Vec<Interval>, merged: Vec<Interval>, read: F, start: usize, end: usize, ip: Address,
	validation: Result<(), super::RangeError<Address>>, found: bool,
)
	requires
		forall|r: Interval| #[trigger] input@.contains(r) ==> r.0 <= r.1,
		call_ensures(merge, (input,), merged),
		start <= end, readable(read, start, end), country_slice(read, start, end) == merged@,
	ensures
		call_requires(validate::<F>, (start, end, read)),
		call_ensures(validate::<F>, (start, end, read), validation) ==> validation.is_ok(),
		call_requires(contains::<F>, (start, end, ip, read)),
		call_ensures(contains::<F>, (start, end, ip, read), found) ==> found == covers(input@, ip),
{
	assert forall|i: usize| start <= i < end implies (#[trigger] decoded(read, i)).0 <= decoded(read, i).1 by {
		assert(merged@[i - start] == decoded(read, i));
	}
	assert forall|i: usize, j: usize| #![trigger decoded(read, i), decoded(read, j)]
		start <= i < j < end implies decoded(read, i).1 < decoded(read, j).0 by {
		assert(merged@[i - start] == decoded(read, i));
		assert(merged@[j - start] == decoded(read, j));
	}
}

} // verus!
