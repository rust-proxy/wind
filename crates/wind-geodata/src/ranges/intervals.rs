use vstd::prelude::*;

#[rustfmt::skip]
verus! {

type Interval = (Address, Address);

pub(crate) open spec fn same_prefix(addr: Address, ip: Address, prefix: u32) -> bool {
    if prefix == 0 { true }
    else if prefix >= Address::BITS { ip == addr }
    else { (ip >> (Address::BITS - prefix)) == (addr >> (Address::BITS - prefix)) }
}

pub(crate) fn cidr_range(addr: Address, prefix: u32) -> (r: Interval)
    ensures
        r.0 <= addr <= r.1,
        forall|ip: Address| (r.0 <= ip <= r.1) == #[trigger] same_prefix(addr, ip, prefix),
{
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
    proof {
        assert forall|ip: Address| (start <= ip <= end) == #[trigger] same_prefix(addr, ip, prefix) by {
            assert((start <= ip <= end) == ((ip >> shift) == (addr >> shift))) by(bit_vector)
                requires shift < Address::BITS, mask == Address::MAX << shift,
                    start == addr & mask, end == start | !mask;
        }
        assert(same_prefix(addr, addr, prefix));
    }
    (start, end)
}

pub(crate) open spec fn covers(ranges: Seq<Interval>, ip: Address) -> bool {
    exists|r: Interval| #[trigger] ranges.contains(r) && r.0 <= ip <= r.1
}

pub(crate) open spec fn canonical(ranges: Seq<Interval>) -> bool {
    &&& forall|i: int| 0 <= i < ranges.len() ==> (#[trigger] ranges[i]).0 <= ranges[i].1
    &&& forall|i: int, j: int| #![trigger ranges[i], ranges[j]]
        0 <= i < j < ranges.len() ==> ranges[i].1 + 1 < ranges[j].0
}

proof fn covers_push(s: Seq<Interval>, r: Interval, ip: Address)
    ensures covers(s.push(r), ip) == (covers(s, ip) || r.0 <= ip <= r.1),
{
    if covers(s.push(r), ip) {
        let w = choose|w: Interval| #[trigger] s.push(r).contains(w) && w.0 <= ip <= w.1;
        vstd::seq_lib::lemma_seq_contains_after_push(s, r, w);
    }
    if covers(s, ip) {
        let w = choose|w: Interval| #[trigger] s.contains(w) && w.0 <= ip <= w.1;
        vstd::seq_lib::lemma_seq_contains_after_push(s, r, w);
    }
    vstd::seq_lib::lemma_seq_contains_after_push(s, r, r);
}

pub(crate) fn merge(mut ranges: Vec<Interval>) -> (out: Vec<Interval>)
    requires forall|r: Interval| #[trigger] ranges@.contains(r) ==> r.0 <= r.1,
    ensures
        canonical(out@),
        forall|ip: Address| covers(out@, ip) == covers(ranges@, ip),
{
    let ghost input = ranges@;
    broadcast use vstd::laws_cmp::group_laws_cmp;
    ranges.sort_unstable();
    proof {
        assert forall|r: Interval| #[trigger] ranges@.contains(r) == input.contains(r) by {
            vstd::seq_lib::to_multiset_contains(input, r);
            vstd::seq_lib::to_multiset_contains(ranges@, r);
        }
    }
    proof {
        assert forall|i: int, j: int| #![trigger ranges@[i], ranges@[j]]
            0 <= i < j < ranges.len() implies ranges@[i].0 <= ranges@[j].0 by {
            assert(vstd::std_specs::slice::cmp_le(ranges@[i], ranges@[j]));
        }
        assert forall|ip: Address| #[trigger] covers(ranges@, ip) == covers(input, ip) by {
            if covers(input, ip) {
                let r = choose|r: Interval| #[trigger] input.contains(r) && r.0 <= ip <= r.1;
                assert(ranges@.contains(r));
            }
            if covers(ranges@, ip) {
                let r = choose|r: Interval| #[trigger] ranges@.contains(r) && r.0 <= ip <= r.1;
                assert(input.contains(r));
            }
        }
    }
    let mut merged: Vec<Interval> = Vec::with_capacity(ranges.len());
    if ranges.is_empty() {
        return merged;
    }
    let mut current = ranges[0];
    let mut i = 1;
    proof {
        assert(ranges@.contains(current));
        assert(ranges@.take(1) =~= merged@.push(current));
        assert forall|ip: Address| #[trigger] covers(ranges@.take(1), ip) == (covers(merged@, ip) || current.0 <= ip <= current.1)
            by { covers_push(merged@, current, ip); }
    }
    while i < ranges.len()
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
            forall|ip: Address| #[trigger] covers(ranges@.take(i as int), ip)
                == (covers(merged@, ip) || current.0 <= ip <= current.1),
        decreases ranges.len() - i,
    {
        let next = ranges[i];
        proof {
            assert(ranges@.contains(next));
            assert(ranges@[i - 1].0 <= next.0);
            assert(ranges@.take(i + 1) =~= ranges@.take(i as int).push(next));
            assert forall|ip: Address| #[trigger] covers(ranges@.take(i + 1), ip)
                == (covers(merged@, ip) || current.0 <= ip <= current.1 || next.0 <= ip <= next.1)
                by { covers_push(ranges@.take(i as int), next, ip); }
        }
        if next.0 <= current.1.saturating_add(1) {
            current.1 = current.1.max(next.1);
        } else {
            proof {
                assert forall|ip: Address| #[trigger] covers(merged@.push(current), ip)
                    == (covers(merged@, ip) || current.0 <= ip <= current.1)
                    by { covers_push(merged@, current, ip); }
            }
            merged.push(current);
            current = next;
        }
        i += 1;
    }
    proof {
        assert(ranges@.take(i as int) =~= ranges@);
        assert forall|ip: Address| #[trigger] covers(merged@.push(current), ip) == covers(input, ip) by {
            covers_push(merged@, current, ip);
            assert(covers(ranges@.take(i as int), ip) == (covers(merged@, ip) || current.0 <= ip <= current.1));
            assert(covers(ranges@, ip) == covers(input, ip));
        }
    }
    merged.push(current);
    merged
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

pub(crate) fn validate<F: Fn(usize) -> Interval>(start: usize, end: usize, read: F)
    -> (result: Result<(), super::RangeError<Address>>)
    requires start <= end, readable(read, start, end),
    ensures result.is_ok() == ordered(read, start, end),
{
    let mut i = start;
    let mut prev_end = 0;
    while i < end
        invariant
            start <= i <= end,
            readable(read, start, end),
            ordered(read, start, i),
            start < i ==> prev_end == decoded(read, (i - 1) as usize).1,
        decreases end - i,
    {
        proof { assert(call_requires(read, (i,))); }
        let (low, high) = read(i);
        proof { assert((low, high) == decoded(read, i)); }
        if low > high {
            return Err(super::RangeError::Inverted(low, high));
        }
        if i > start && low <= prev_end {
            return Err(super::RangeError::Overlap(low, prev_end));
        }
        proof {
            assert forall|j: usize| start <= j < i implies (#[trigger] decoded(read, j)).1 < low by {
                if j < i - 1 {
                    assert(decoded(read, j).1 < decoded(read, (i - 1) as usize).0);
                }
            }
        }
        prev_end = high;
        i += 1;
    }
    Ok(())
}

pub(crate) open spec fn country_slice<F: Fn(usize) -> Interval>(read: F, start: usize, end: usize)
    -> Seq<Interval>
{
    Seq::new((end - start) as nat, |k: int| decoded(read, (start + k) as usize))
}

proof fn scan_membership<F: Fn(usize) -> Interval>(read: F, start: usize, end: usize, ip: Address)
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

/// Binary search of exactly one checked country slice. Adjacent intervals are legal.
pub(crate) fn contains<F: Fn(usize) -> Interval>(start: usize, end: usize, addr: Address, read: F)
    -> (found: bool)
    requires start <= end, readable(read, start, end), ordered(read, start, end),
    ensures found == covers(country_slice(read, start, end), addr),
{
    let mut lo = start;
    let mut hi = end;
    while lo < hi
        invariant
            start <= lo <= hi <= end,
            readable(read, start, end),
            ordered(read, start, end),
            forall|i: usize| start <= i < lo ==> (#[trigger] decoded(read, i)).1 < addr,
            forall|i: usize| hi <= i < end ==> addr < (#[trigger] decoded(read, i)).0,
        decreases hi - lo,
    {
        let mid = lo + (hi - lo) / 2;
        proof { assert(call_requires(read, (mid,))); }
        let (low, high) = read(mid);
        proof { assert((low, high) == decoded(read, mid)); }
        if addr < low {
            hi = mid;
        } else if addr > high {
            lo = mid + 1;
        } else {
            proof { scan_membership(read, start, end, addr); }
            return true;
        }
    }
    proof { scan_membership(read, start, end, addr); }
    false
}

} // verus!
