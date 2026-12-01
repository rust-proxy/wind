//! Match evaluation uses one leaf dispatcher for scalar leaves and set members.
use std::{ops::RangeInclusive, sync::Arc};

use ipnet::IpNet;
use vstd::prelude::*;
use wind_rule::{NetworkType, Rule};

#[cfg(verus_only)]
use crate::model::DomainSet;
use crate::model::{DomainTest, Match, NamedSet, SetData, Side};

#[rustfmt::skip]
verus! {

pub(crate) enum Leaf<'a> {
    Exact(&'a String),
    Suffix(&'a String),
    Keyword(&'a String),
    Ip(Side, &'a IpNet),
    Port(Side, &'a RangeInclusive<u16>),
    Proto(NetworkType),
    Predicate(&'a Arc<Rule>),
}

#[cfg(verus_only)]
pub(crate) type Test<'a> = spec_fn(Leaf<'a>) -> bool;

pub(crate) open spec fn any<T>(items: Seq<T>, p: spec_fn(T) -> bool) -> bool {
    exists|i: int| 0 <= i < items.len() && p(#[trigger] items[i])
}

pub(crate) proof fn any_push<T>(items: Seq<T>, p: spec_fn(T) -> bool, x: T)
    ensures any(items.push(x), p) == (any(items, p) || p(x)),
{
    if any(items.push(x), p) {
        let i = choose|i: int| 0 <= i < items.push(x).len() && p(#[trigger] items.push(x)[i]);
        if i < items.len() { assert(items[i] == items.push(x)[i]); }
    }
    if any(items, p) {
        let i = choose|i: int| 0 <= i < items.len() && p(#[trigger] items[i]);
        assert(items[i] == items.push(x)[i]);
    }
    assert(items.push(x)[items.len() as int] == x);
}

pub(crate) open spec fn domain_leaf(test: &DomainTest) -> Leaf {
    match test {
        DomainTest::Exact(d) => Leaf::Exact(d),
        DomainTest::Suffix(s) => Leaf::Suffix(s),
        DomainTest::Keyword(k) => Leaf::Keyword(k),
    }
}

pub(crate) open spec fn domain_members(ds: DomainSet, p: Test) -> bool {
    any(ds.exact@, |d: String| p(Leaf::Exact(&d)))
        || any(ds.suffix@, |s: String| p(Leaf::Suffix(&s)))
        || any(ds.keyword@, |k: String| p(Leaf::Keyword(&k)))
}

pub(crate) open spec fn members(data: SetData, side: Side, p: Test) -> bool {
    match data {
        SetData::Domains(ds) => domain_members(ds, p),
        SetData::Ips(ns) => any(ns@, |n: IpNet| p(Leaf::Ip(side, &n))),
        SetData::Ports(rs) => any(rs@, |r: RangeInclusive<u16>| p(Leaf::Port(side, &r))),
    }
}

pub(crate) open spec fn valid(m: Match, count: int) -> bool
    decreases m,
{
    match m {
        Match::InSet { set, .. } => set < count,
        Match::Any(xs) => forall|i: int| 0 <= i < xs.len() ==> valid(#[trigger] xs@[i], count),
        Match::All(xs) => forall|i: int| 0 <= i < xs.len() ==> valid(#[trigger] xs@[i], count),
        Match::Not(x) => valid(*x, count),
        _ => true,
    }
}

pub(crate) open spec fn pure(m: Match) -> bool
    decreases m,
{
    match m {
        Match::Predicate(_) => false,
        Match::Any(xs) => forall|i: int| 0 <= i < xs.len() ==> pure(#[trigger] xs@[i]),
        Match::All(xs) => forall|i: int| 0 <= i < xs.len() ==> pure(#[trigger] xs@[i]),
        Match::Not(x) => pure(*x),
        _ => true,
    }
}

pub(crate) open spec fn truth(m: Match, sets: Seq<NamedSet>, p: Test) -> bool
    decreases m,
{
    match m {
        Match::Always => true,
        Match::Any(xs) => exists|i: int| 0 <= i < xs.len() && truth(#[trigger] xs@[i], sets, p),
        Match::All(xs) => forall|i: int| 0 <= i < xs.len() ==> truth(#[trigger] xs@[i], sets, p),
        Match::Not(x) => !truth(*x, sets, p),
        Match::InSet {side, set} => members(sets[set as int].data, side, p),
        Match::Ip {side, net} => p(Leaf::Ip(side, &net)),
        Match::Port {side, range} => p(Leaf::Port(side, &range)),
        Match::Domain(d) => p(domain_leaf(&d)),
        Match::Proto(n) => p(Leaf::Proto(n)),
        Match::Predicate(r) => p(Leaf::Predicate(&r)),
    }
}

pub(crate) open spec fn interp<'a, F: Fn(Leaf<'a>) -> bool>(f: &F) -> Test<'a> {
    |l: Leaf<'a>| call_ensures(*f, (l,), true)
}

// Context-backed typed fields are stable. A legacy Predicate can call a
// stateful lookup, so its return is deliberately unconstrained.
pub(crate) open spec fn fixed<'a, F: Fn(Leaf<'a>) -> bool>(f: &F) -> bool {
    forall|l: Leaf<'a>| {
        &&& #[trigger] call_requires(*f, (l,))
        &&& !(l is Predicate) && call_ensures(*f, (l,), false) ==> !call_ensures(*f, (l,), true)
    }
}

// Scan a concrete set field using exactly the leaf operation used by scalar matches.
#[verifier::loop_isolation(false)]
fn scan<'a, T, F: Fn(&'a T) -> bool>(
    items: &'a [T], f: F, Ghost(p): Ghost<spec_fn(T) -> bool>,
) -> (hit: bool)
    requires forall|i: int| 0 <= i < items.len() ==> {
        let x = #[trigger] items@[i];
        &&& call_requires(f, (&x,))
        &&& forall|b: bool| #[trigger] call_ensures(f, (&x,), b) ==> b == p(x)
    },
    ensures hit == any(items@, p),
{
    let mut i = 0;
    while i < items.len()
        invariant i <= items.len(), forall|j: int| 0 <= j < i ==> !p(#[trigger] items@[j]),
        decreases items.len() - i,
    {
        assert(call_requires(f, (&items@[i as int],)));
        let b = f(&items[i]);
        assert(b == p(items@[i as int]));
        if b { return true; }
        i += 1;
    }
    false
}

fn in_set<'a, F: Fn(Leaf<'a>) -> bool>(data: &'a SetData, side: Side, f: &F) -> (hit: bool)
    requires fixed(f),
    ensures hit == members(*data, side, interp(f)),
{
    match data {
        SetData::Domains(ds) => {
            scan(
                &ds.exact,
                |d: &'a String| -> (b: bool) ensures b == interp(f)(Leaf::Exact(d)) { leaf(Leaf::Exact(d), f) },
                Ghost(|d: String| interp(f)(Leaf::Exact(&d))),
            ) || scan(
                &ds.suffix,
                |s: &'a String| -> (b: bool) ensures b == interp(f)(Leaf::Suffix(s)) { leaf(Leaf::Suffix(s), f) },
                Ghost(|s: String| interp(f)(Leaf::Suffix(&s))),
            ) || scan(
                &ds.keyword,
                |k: &'a String| -> (b: bool) ensures b == interp(f)(Leaf::Keyword(k)) { leaf(Leaf::Keyword(k), f) },
                Ghost(|k: String| interp(f)(Leaf::Keyword(&k))),
            )
        },
        SetData::Ips(ns) => scan(
            ns,
            |n: &'a IpNet| -> (b: bool) ensures b == interp(f)(Leaf::Ip(side, n)) { leaf(Leaf::Ip(side, n), f) },
            Ghost(|n: IpNet| interp(f)(Leaf::Ip(side, &n))),
        ),
        SetData::Ports(rs) => scan(
            rs,
            |r: &'a RangeInclusive<u16>| -> (b: bool) ensures b == interp(f)(Leaf::Port(side, r)) {
                leaf(Leaf::Port(side, r), f)
            },
            Ghost(|r: RangeInclusive<u16>| interp(f)(Leaf::Port(side, &r))),
        ),
    }
}

fn leaf<'a, F: Fn(Leaf<'a>) -> bool>(l: Leaf<'a>, f: &F) -> (hit: bool)
    requires fixed(f), !(l is Predicate),
    ensures hit == interp(f)(l),
{
    assert(call_requires(*f, (l,)));
    let b = f(l);
    assert(call_ensures(*f, (l,), b));
    b
}

#[verifier::loop_isolation(false)]
pub(crate) fn evaluate<'a, F: Fn(Leaf<'a>) -> bool>(m: &'a Match, sets: &'a [NamedSet], f: &F) -> (hit: bool)
    requires valid(*m, sets.len() as int), fixed(f),
    ensures pure(*m) ==> hit == truth(*m, sets@, interp(f)),
    decreases *m,
{
    proof { reveal_with_fuel(valid, 2); reveal_with_fuel(truth, 2); reveal_with_fuel(pure, 2); }
    match m {
        Match::Any(xs) => {
            let mut i = 0;
            while i < xs.len()
                invariant i <= xs.len(), forall|j: int| pure(*m) && 0 <= j < i ==> !truth(#[trigger] xs@[j], sets@, interp(f)),
                decreases xs.len() - i,
            {
                if evaluate(&xs[i], sets, f) { return true; }
                i += 1;
            }
            false
        },
        Match::All(xs) => {
            let mut i = 0;
            while i < xs.len()
                invariant i <= xs.len(), forall|j: int| pure(*m) && 0 <= j < i ==> truth(#[trigger] xs@[j], sets@, interp(f)),
                decreases xs.len() - i,
            {
                assert(valid(xs@[i as int], sets.len() as int));
                if !evaluate(&xs[i], sets, f) { return false; }
                i += 1;
            }
            true
        },
        Match::Not(x) => !evaluate(x, sets, f),
        Match::Always => true,
        Match::Domain(DomainTest::Exact(d)) => leaf(Leaf::Exact(d), f),
        Match::Domain(DomainTest::Suffix(s)) => leaf(Leaf::Suffix(s), f),
        Match::Domain(DomainTest::Keyword(k)) => leaf(Leaf::Keyword(k), f),
        Match::Ip {side, net} => leaf(Leaf::Ip(*side, net), f),
        Match::Port {side, range} => leaf(Leaf::Port(*side, range), f),
        Match::Proto(n) => leaf(Leaf::Proto(*n), f),
        Match::Predicate(r) => f(Leaf::Predicate(r)),
        Match::InSet {side, set} => in_set(&sets[*set].data, *side, f),
    }
}

} // verus!
