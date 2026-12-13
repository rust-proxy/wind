//! Compile a run of port rules into a map. A unique hit permits even a
//! nonterminal verdict: if it falls through, no later rule in the run matches.
use std::ops::{Bound, RangeBounds, RangeInclusive};

use vstd::prelude::*;

use crate::model::{IrRule, MapField, Match, Side, Verdict, VerdictMap};

#[cfg(test)]
thread_local! {
	pub(super) static CANDIDATE_CHECKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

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
		#[verifier::external_type_specification]
		#[verifier::external_body]
		pub struct OpaqueGeoSite(wind_geodata::GeoSite);
		#[verifier::external_type_specification]
		#[verifier::external_body]
		pub struct OpaqueGeoIp(wind_geodata::GeoIp);
		#[verifier::external_type_specification]
		#[verifier::external_body]
		pub struct OpaqueProgram(wind_geodata::BoundProgram);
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

pub(crate) open spec fn eligible_from(run: Seq<IrRule>, start: int, side: Side) -> bool {
    &&& forall|i: int| start <= i < run.len() ==> {
        let rule = #[trigger] run[i];
        &&& rule.matches matches Match::Port { side: s, .. } && s == side
        &&& rule.stmts.len() == 0
    }
    &&& forall|i: int, j: int| #![trigger run[i], run[j]] start <= i < j < run.len()
        ==> separate(port(run[i]), port(run[j]))
}

pub(crate) open spec fn eligible(run: Seq<IrRule>, side: Side) -> bool {
    run.len() > 0 && eligible_from(run, 0, side)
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

// Adding earlier rules cannot make an ineligible suffix eligible.
pub(crate) open spec fn blocked(run: Seq<IrRule>, until: int) -> bool {
    forall|k: int, side: Side| 0 <= k < until ==> !#[trigger] eligible_from(run, k, side)
}

// Scan backwards. Once a rule conflicts with the suffix, every candidate
// starting at or before it contains the same conflict. Return the first
// start worth trying so the optimizer can still fold buckets in the prefix.
fn eligible_run(run: &[IrRule]) -> (res: Result<Side, usize>)
    requires run.len() > 0,
    ensures match res {
        Ok(side) => eligible(run@, side),
        Err(n) => 0 < n <= run.len() && blocked(run@, n as int),
    },
{
    let last = run.len() - 1;
    let Match::Port { side: last_side, .. } = &run[last].matches else {
        assert(blocked(run@, run.len() as int));
        return Err(run.len());
    };
    let mut start = run.len();
    while start > 0
        invariant start <= run.len(), last + 1 == run.len(),
            run@[last as int].matches matches Match::Port { side: s, .. } && s == *last_side,
            eligible_from(run@, start as int, *last_side),
        decreases start,
    {
        let i = start - 1;
        let rule = &run[i];
        let Match::Port { side: actual, range: candidate } = &rule.matches else {
            assert(blocked(run@, start as int));
            return Err(start);
        };
        if !same_side(*actual, *last_side) || !rule.stmts.is_empty() {
            assert(blocked(run@, start as int));
            return Err(start);
        }
        let mut j = start;
        while j < run.len()
            invariant i + 1 == start <= j <= run.len(), *rule == run@[i as int],
                *candidate == port(*rule),
                eligible_from(run@, start as int, *last_side),
                forall|b: int| start <= b < j ==> separate(*candidate, port(#[trigger] run@[b])),
            decreases run.len() - j,
        {
            let Match::Port { range: other, .. } = &run[j].matches else { return Err(start); };
            if !disjoint(candidate, other) {
                assert(!separate(port(run@[i as int]), port(run@[j as int])));
                assert(blocked(run@, start as int));
                return Err(start);
            }
            j += 1;
        }
        assert forall|a: int, b: int| #![trigger run@[a], run@[b]] i <= a < b < run.len()
            implies separate(port(run@[a]), port(run@[b])) by {
            if a > i { assert(separate(port(run@[a]), port(run@[b]))); }
        }
        start = i;
    }
    Ok(*last_side)
}

pub(crate) fn try_port_vmap(run: &mut [IrRule], maps: &mut Vec<VerdictMap>) -> (result: Result<IrRule, usize>)
    requires old(run).len() > 0,
    ensures
        match result {
            Ok(rule) => {
                &&& rule.matches is Always && rule.stmts.len() == 0
                &&& rule.verdict == Verdict::Map(old(maps).len())
                &&& final(maps)@ == old(maps)@.push(final(maps)@.last())
                &&& represents(final(maps)@.last(), old(run)@)
            },
            Err(n) => final(maps)@ == old(maps)@ && final(run)@ == old(run)@
                && 0 < n <= old(run).len() && blocked(old(run)@, n as int),
        },
{
    #[cfg(test)]
    CANDIDATE_CHECKS.set(CANDIDATE_CHECKS.get() + 1);
    let side = eligible_run(run)?;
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
        let Match::Port { range: ports, .. } = source.matches else { return Err(run.len()); };
        entries.push((ports, source.verdict));
        i += 1;
    }
    let map_id = maps.len();
    maps.push(VerdictMap { side, field: MapField::Port, entries, default: None });
    Ok(IrRule { matches: Match::Always, stmts: Vec::new(), verdict: Verdict::Map(map_id) })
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
