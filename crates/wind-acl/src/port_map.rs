//! Compile a run of port rules into a map. A unique hit permits even a
//! nonterminal verdict: if it falls through, no later rule in the run matches.
use std::ops::{Bound, RangeBounds, RangeInclusive};

use vstd::prelude::*;

use crate::model::{IrRule, MapField, Match, Side, Verdict, VerdictMap};

#[cfg(verus_only)]
mod opaque {
	use vstd::prelude::*;

	// Fields of non-port leaves are carried intact and never inspected here.
	verus! {
		#[verifier::external_type_specification]
		#[verifier::external_body]
		pub struct OpaqueIpNet(ipnet::IpNet);
		#[verifier::external_type_specification]
		#[verifier::external_body]
		pub struct OpaqueProto(wind_rule::NetworkType);
		#[verifier::external_type_specification]
		#[verifier::external_body]
		pub struct OpaqueRule(wind_rule::Rule);
	}
}

#[rustfmt::skip]
verus! {

type Ports = RangeInclusive<u16>;

pub(crate) open spec fn hits(r: Ports, key: Option<u16>) -> bool {
    key matches Some(p) && !r@.exhausted && r@.start <= p <= r@.end
}

pub(crate) fn port_hit(range: &Ports, key: Option<u16>) -> (hit: bool)
    ensures hit == hits(*range, key),
{
    broadcast use vstd::laws_cmp::group_laws_cmp, vstd::std_specs::range::group_range_axioms;
    match key {
        Some(p) => range.contains(&p),
        None => false,
    }
}

pub(crate) open spec fn port(rule: IrRule) -> Ports {
    match rule.matches { Match::Port { range, .. } => range, _ => arbitrary() }
}

pub(crate) open spec fn separate(a: Ports, b: Ports) -> bool {
    a@.exhausted || a@.end < a@.start || b@.exhausted || b@.end < b@.start
        || a@.end < b@.start || b@.end < a@.start
}

fn disjoint(a: &Ports, b: &Ports) -> (yes: bool)
    ensures yes == separate(*a, *b),
{
    broadcast use vstd::laws_cmp::group_laws_cmp, vstd::std_specs::range::group_range_axioms;
    if a.is_empty() || b.is_empty() { return true; }
    match (a.start_bound(), b.start_bound()) {
        (Bound::Included(lo_a), Bound::Included(lo_b)) => !port_hit(a, Some(*lo_b)) && !port_hit(b, Some(*lo_a)),
        _ => false,
    }
}

pub(crate) open spec fn eligible_prefix(run: Seq<IrRule>, n: int, side: Side) -> bool {
    &&& forall|i: int| 0 <= i < n ==> {
        let rule = #[trigger] run[i];
        &&& rule.matches matches Match::Port { side: s, .. } && s == side
        &&& rule.stmts.len() == 0
    }
    &&& forall|i: int, j: int| #![trigger run[i], run[j]] 0 <= i < j < n
        ==> separate(port(run[i]), port(run[j]))
}

pub(crate) open spec fn eligible(run: Seq<IrRule>, side: Side) -> bool {
    run.len() > 0 && eligible_prefix(run, run.len() as int, side)
}

pub(crate) open spec fn represents(map: VerdictMap, run: Seq<IrRule>) -> bool {
    &&& eligible(run, map.side)
    &&& map.default.is_none()
    &&& map.entries.len() == run.len()
    &&& forall|i: int| 0 <= i < run.len() ==>
        (#[trigger] map.entries@[i]) == (port(run[i]), run[i].verdict)
}

pub(crate) fn same_side(a: Side, b: Side) -> (same: bool)
    ensures same == (a == b),
{
    matches!((a, b), (Side::Src, Side::Src) | (Side::Dst, Side::Dst))
}

fn eligible_run(run: &[IrRule]) -> (side: Option<Side>)
    ensures forall|s: Side| side == Some(s) <==> eligible(run@, s),
{
    if run.is_empty() { return None; }
    let Match::Port { side, .. } = run[0].matches else { return None; };
    let mut i = 0;
    while i < run.len()
        invariant
            i <= run.len(),
            run@[0].matches matches Match::Port { side: s, .. } && s == side,
            eligible_prefix(run@, i as int, side),
        decreases run.len() - i,
    {
        let rule = &run[i];
        let Match::Port { side: actual, range } = &rule.matches else { return None; };
        if !same_side(*actual, side) || !rule.stmts.is_empty() {
            proof { assert forall|s: Side| !eligible(run@, s) by {
                if eligible(run@, s) {
                    assert(run@[0].matches matches Match::Port { side: s0, .. } && s0 == s);
                    assert(run@[i as int].matches matches Match::Port { side: si, .. } && si == s);
                }
            } }
            return None;
        }
        let mut j = 0;
        while j < i
            invariant
                j <= i < run.len(),
                *range == port(run@[i as int]),
                eligible_prefix(run@, i as int, side),
                forall|k: int| 0 <= k < j ==> separate(port(#[trigger] run@[k]), *range),
            decreases i - j,
        {
            let Match::Port { range: other, .. } = &run[j].matches else { return None; };
            if !disjoint(other, range) {
                assert(!separate(port(run@[j as int]), port(run@[i as int])));
                proof { assert forall|s: Side| !eligible(run@, s) by {
                    if eligible(run@, s) { assert(separate(port(run@[j as int]), port(run@[i as int]))); }
                } }
                return None;
            }
            j += 1;
        }
        proof {
            assert(eligible_prefix(run@, i as int, side));
            assert(run@[i as int].matches matches Match::Port { side: s, .. } && s == side);
            assert(run@[i as int].stmts.len() == 0);
            assert forall|a: int, b: int| #![trigger run@[a], run@[b]] 0 <= a < b <= i implies
                separate(port(run@[a]), port(run@[b])) by {
                if b < i { assert(separate(port(run@[a]), port(run@[b]))); }
            }
        }
        i += 1;
    }
    Some(side)
}

pub(crate) fn try_port_vmap(run: &mut [IrRule], maps: &mut Vec<VerdictMap>) -> (result: Option<IrRule>)
    ensures
        result.is_some() == (exists|side: Side| eligible(old(run)@, side)),
        match result {
            Some(rule) => {
                &&& rule.matches is Always && rule.stmts.len() == 0
                &&& rule.verdict == Verdict::Map(old(maps).len())
                &&& final(maps)@ == old(maps)@.push(final(maps)@.last())
                &&& represents(final(maps)@.last(), old(run)@)
            },
            None => final(maps)@ == old(maps)@ && final(run)@ == old(run)@,
        },
{
    let Some(side) = eligible_run(run) else { return None; };
    let mut entries = Vec::with_capacity(run.len());
    let mut i = 0;
    while i < run.len()
        invariant
            i == entries.len() <= run.len() == old(run).len(),
            eligible(old(run)@, side),
            forall|j: int| i <= j < run.len() ==> (#[trigger] run@[j]) == old(run)@[j],
            forall|j: int| 0 <= j < i ==> (#[trigger] entries@[j]) == (port(old(run)@[j]), old(run)@[j].verdict),
        decreases run.len() - i,
    {
        // The optimizer discards this run on success. Move its ranges and
        // verdicts, including strings, without cloning.
        let mut source = IrRule { matches: Match::Always, stmts: Vec::new(), verdict: Verdict::Return };
        std::mem::swap(&mut source, &mut run[i]);
        let Match::Port { range, .. } = source.matches else { return None; };
        entries.push((range, source.verdict));
        i += 1;
    }
    let map_id = maps.len();
    maps.push(VerdictMap { side, field: MapField::Port, entries, default: None });
    Some(IrRule { matches: Match::Always, stmts: Vec::new(), verdict: Verdict::Map(map_id) })
}

// Also specifies hand-written ordered maps with overlapping entries or defaults.
pub(crate) open spec fn selected(map: VerdictMap, key: Option<u16>, v: Option<&Verdict>) -> bool {
    if exists|i: int| 0 <= i < map.entries.len() && hits((#[trigger] map.entries@[i]).0, key) {
        exists|i: int| 0 <= i < map.entries.len() && hits((#[trigger] map.entries@[i]).0, key)
            && v == Some(&map.entries@[i].1)
            && forall|j: int| 0 <= j < i ==> !hits((#[trigger] map.entries@[j]).0, key)
    } else { match map.default { Some(d) => v == Some(&d), None => v.is_none() } }
}

pub(crate) fn lookup(map: &VerdictMap, key: Option<u16>) -> (verdict: Option<&Verdict>)
    ensures selected(*map, key, verdict),
{
    if key.is_some() {
        let mut i = 0;
        while i < map.entries.len()
            invariant
                i <= map.entries.len(),
                forall|j: int| 0 <= j < i ==> !hits((#[trigger] map.entries@[j]).0, key),
            decreases map.entries.len() - i,
        {
            let (range, v) = &map.entries[i];
            if port_hit(range, key) { return Some(v); }
            i += 1;
        }
    }
    map.default.as_ref()
}

pub(crate) proof fn fold_equivalent(map: VerdictMap, run: Seq<IrRule>, key: Option<u16>, v: Option<&Verdict>)
    requires represents(map, run), selected(map, key, v),
    ensures
        v.is_none() == (forall|i: int| 0 <= i < run.len() ==> !hits(port(#[trigger] run[i]), key)),
        forall|i: int| 0 <= i < run.len() && hits(port(#[trigger] run[i]), key) ==>
            v == Some(&run[i].verdict) && (forall|j: int| 0 <= j < run.len() && i != j ==> !hits(port(#[trigger] run[j]), key)),
{
    assert forall|i: int| 0 <= i < run.len() && hits(port(#[trigger] run[i]), key) implies
        v == Some(&run[i].verdict) && (forall|j: int| 0 <= j < run.len() && i != j ==> !hits(port(#[trigger] run[j]), key)) by {
        assert(map.entries@[i] == (port(run[i]), run[i].verdict));
        let k = choose|k: int| 0 <= k < map.entries.len() && hits((#[trigger] map.entries@[k]).0, key)
            && v == Some(&map.entries@[k].1) && (forall|j: int| 0 <= j < k ==> !hits((#[trigger] map.entries@[j]).0, key));
        assert(k == i) by { assert(map.entries@[k] == (port(run[k]), run[k].verdict)); }
    }
}

} // verus!
