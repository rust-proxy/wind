//! Inclusive GeoIP intervals. The snapshot builder supplies valid CIDR bounds.
use vstd::prelude::*;

#[rustfmt::skip]
verus! {

type Interval = (u32, u32);

pub(super) open spec fn covers(ranges: Seq<Interval>, ip: u32) -> bool {
    exists|r: Interval| #[trigger] ranges.contains(r) && r.0 <= ip <= r.1
}

pub(super) open spec fn canonical(ranges: Seq<Interval>) -> bool {
    &&& forall|i: int| 0 <= i < ranges.len() ==> (#[trigger] ranges[i]).0 <= ranges[i].1
    &&& forall|i: int, j: int| #![trigger ranges[i], ranges[j]]
        0 <= i < j < ranges.len() ==> ranges[i].1 + 1 < ranges[j].0
}

proof fn covers_push(s: Seq<Interval>, r: Interval, ip: u32)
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

pub(super) fn merge_ranges_v4(mut ranges: Vec<Interval>) -> (out: Vec<Interval>)
    requires forall|r: Interval| #[trigger] ranges@.contains(r) ==> r.0 <= r.1,
    ensures
        canonical(out@),
        forall|ip: u32| covers(out@, ip) == covers(ranges@, ip),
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
        assert forall|ip: u32| #[trigger] covers(ranges@, ip) == covers(input, ip) by {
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
        assert forall|ip: u32| #[trigger] covers(ranges@.take(1), ip) == (covers(merged@, ip) || current.0 <= ip <= current.1)
            by { covers_push(merged@, current, ip); }
    }
    while i < ranges.len()
        invariant
            1 <= i <= ranges.len(),
            forall|r: Interval| #[trigger] ranges@.contains(r) ==> r.0 <= r.1,
            forall|a: int, b: int| #![trigger ranges@[a], ranges@[b]]
                0 <= a < b < ranges.len() ==> ranges@[a].0 <= ranges@[b].0,
            forall|ip: u32| #[trigger] covers(ranges@, ip) == covers(input, ip),
            canonical(merged@),
            current.0 <= current.1,
            current.0 <= ranges@[i - 1].0,
            forall|k: int| 0 <= k < merged.len() ==> (#[trigger] merged@[k]).1 + 1 < current.0,
            forall|ip: u32| #[trigger] covers(ranges@.take(i as int), ip)
                == (covers(merged@, ip) || current.0 <= ip <= current.1),
        decreases ranges.len() - i,
    {
        let next = ranges[i];
        proof {
            assert(ranges@.contains(next));
            assert(ranges@[i - 1].0 <= next.0);
            assert(ranges@.take(i + 1) =~= ranges@.take(i as int).push(next));
            assert forall|ip: u32| #[trigger] covers(ranges@.take(i + 1), ip)
                == (covers(merged@, ip) || current.0 <= ip <= current.1 || next.0 <= ip <= next.1)
                by { covers_push(ranges@.take(i as int), next, ip); }
        }
        if next.0 <= current.1.saturating_add(1) {
            current.1 = current.1.max(next.1);
        } else {
            proof {
                assert forall|ip: u32| #[trigger] covers(merged@.push(current), ip)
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
        assert forall|ip: u32| #[trigger] covers(merged@.push(current), ip) == covers(input, ip) by {
            covers_push(merged@, current, ip);
            assert(covers(ranges@.take(i as int), ip) == (covers(merged@, ip) || current.0 <= ip <= current.1));
            assert(covers(ranges@, ip) == covers(input, ip));
        }
    }
    merged.push(current);
    merged
}

} // verus!

#[cfg(test)]
mod tests {
	use super::merge_ranges_v4;

	#[test]
	fn ipv4_merge_coalesces_touching_ranges_and_preserves_gaps() {
		let max = u32::MAX;
		assert_eq!(merge_ranges_v4(vec![]), vec![]);
		assert_eq!(
			merge_ranges_v4(vec![(max, max), (3, 7), (1, 4), (max - 1, max), (0, 0), (7, 7), (9, 9)]),
			vec![(0, 7), (9, 9), (max - 1, max)],
		);
		assert_eq!(merge_ranges_v4(vec![(max, max), (0, max - 1)]), vec![(0, max)]);
	}
}
