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
    #[cfg(verus_only)]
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

// Field availability is sampled once from the same context as the leaf test.
pub(crate) struct TypedFields<F> {
    pub(crate) domain: bool,
    pub(crate) src_ip: bool,
    pub(crate) dst_ip: bool,
    pub(crate) src_port: bool,
    pub(crate) dst_port: bool,
    pub(crate) test: F,
}

impl<F> TypedFields<F> {
    fn has_ip(&self, side: Side) -> (present: bool)
        ensures present == (if side is Src { self.src_ip } else { self.dst_ip }),
    {
        match side { Side::Src => self.src_ip, Side::Dst => self.dst_ip }
    }

    fn has_port(&self, side: Side) -> (present: bool)
        ensures present == (if side is Src { self.src_port } else { self.dst_port }),
    {
        match side { Side::Src => self.src_port, Side::Dst => self.dst_port }
    }

    pub(crate) open spec fn available(&self, l: Leaf) -> bool {
        match l {
            Leaf::Exact(_) | Leaf::Suffix(_) | Leaf::Keyword(_) => self.domain,
            Leaf::Ip(Side::Src, _) => self.src_ip,
            Leaf::Ip(Side::Dst, _) => self.dst_ip,
            Leaf::Port(Side::Src, _) => self.src_port,
            Leaf::Port(Side::Dst, _) => self.dst_port,
            _ => true,
        }
    }
}

pub(crate) open spec fn interp<'a, F: Fn(Leaf<'a>) -> bool>(f: &TypedFields<F>) -> Test<'a> {
    |l: Leaf<'a>| f.available(l) && call_ensures(f.test, (l,), true)
}

// Context-backed typed fields are stable. The separate PredicateOracle owns
// the observable effects of consulting a caller-supplied lookup.
pub(crate) open spec fn fixed<'a, F: Fn(Leaf<'a>) -> bool>(f: &TypedFields<F>) -> bool {
    forall|l: Leaf<'a>| {
        &&& #[trigger] call_requires(f.test, (l,))
        &&& !(l is Predicate) && call_ensures(f.test, (l,), false) ==> !call_ensures(f.test, (l,), true)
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

fn in_set<'a, F: Fn(Leaf<'a>) -> bool>(data: &'a SetData, side: Side, f: &TypedFields<F>) -> (hit: bool)
    requires fixed(f),
    ensures hit == members(*data, side, interp(f)),
{
    match data {
        SetData::Domains(_) if !f.domain => false,
        SetData::Ips(_) if !f.has_ip(side) => false,
        SetData::Ports(_) if !f.has_port(side) => false,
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

fn leaf<'a, F: Fn(Leaf<'a>) -> bool>(l: Leaf<'a>, f: &TypedFields<F>) -> (hit: bool)
    requires fixed(f), !(l is Predicate), f.available(l),
    ensures hit == interp(f)(l),
{
    assert(call_requires(f.test, (l,)));
    let b = (f.test)(l);
    assert(call_ensures(f.test, (l,), b));
    b
}

#[cfg(verus_only)]
pub(crate) type Effect = spec_fn(Arc<Rule>, int) -> (bool, int);

// A legacy predicate can consult an external lookup. Equal environments return
// the same answer and next environment; successive calls need not agree.
pub(crate) trait PredicateOracle {
    spec fn state(&self) -> int;
    spec fn effect(&self) -> Effect;

    fn predicate(&mut self, rule: &Arc<Rule>) -> (hit: bool)
        ensures
            final(self).effect() == old(self).effect(),
            (hit, final(self).state()) == (old(self).effect())(*rule, old(self).state());
}

spec fn arity(m: Match) -> nat {
    match m { Match::All(xs) | Match::Any(xs) => xs@.len(), _ => 0 }
}

// Evaluation of the remaining children of an All/Any starts at i. For
// every other expression evaluation starts at its single node.
spec fn eval_from(m: Match, i: nat, sets: Seq<NamedSet>, p: Test, e: Effect, s: int) -> (bool, int)
    decreases m, arity(m) - i,
{
    match m {
        Match::All(xs) | Match::Any(xs) => {
            let all = m is All;
            if i >= xs.len() { (all, s) } else {
                let r = eval_from(xs@[i as int], 0, sets, p, e, s);
                if r.0 != all { r } else { eval_from(m, i + 1, sets, p, e, r.1) }
            }
        },
        Match::Not(x) => {
            let r = eval_from(*x, 0, sets, p, e, s);
            (!r.0, r.1)
        },
        Match::Predicate(rule) => e(rule, s),
        _ => (truth(m, sets, p), s),
    }
}

pub(crate) closed spec fn eval_effect(m: Match, sets: Seq<NamedSet>, p: Test, e: Effect, s: int) -> (bool, int) {
    eval_from(m, 0, sets, p, e, s)
}

// Existing valid set IDs still refer to the same entries after compilation.
proof fn extend_from(m: Match, i: nat, oldsets: Seq<NamedSet>, newsets: Seq<NamedSet>, p: Test, e: Effect, s: int)
    requires valid(m, oldsets.len() as int), oldsets.is_prefix_of(newsets),
    ensures eval_from(m, i, oldsets, p, e, s) == eval_from(m, i, newsets, p, e, s),
    decreases m, arity(m) - i,
{
    reveal_with_fuel(eval_from, 2);
    reveal_with_fuel(valid, 2);
    match m {
        Match::All(xs) | Match::Any(xs) => if i < xs.len() {
            let child = xs@[i as int];
            extend_from(child, 0, oldsets, newsets, p, e, s);
            extend_from(m, i + 1, oldsets, newsets, p, e, eval_from(child, 0, oldsets, p, e, s).1);
        },
        Match::Not(x) => extend_from(*x, 0, oldsets, newsets, p, e, s),
        Match::InSet { set, .. } => { assert(oldsets[set as int] == newsets[set as int]); },
        _ => {},
    }
}

pub(crate) proof fn extension(m: Match, oldsets: Seq<NamedSet>, newsets: Seq<NamedSet>, p: Test, e: Effect, s: int)
    requires valid(m, oldsets.len() as int), oldsets.is_prefix_of(newsets),
    ensures eval_effect(m, oldsets, p, e, s) == eval_effect(m, newsets, p, e, s),
{
    extend_from(m, 0, oldsets, newsets, p, e, s);
}

spec fn suffix_truth(m: Match, i: nat, sets: Seq<NamedSet>, p: Test) -> bool {
    match m {
        Match::Any(xs) => exists|j: int| i <= j < xs.len() && truth(#[trigger] xs@[j], sets, p),
        Match::All(xs) => forall|j: int| i <= j < xs.len() ==> truth(#[trigger] xs@[j], sets, p),
        _ => truth(m, sets, p),
    }
}

proof fn pure_from(m: Match, i: nat, sets: Seq<NamedSet>, p: Test, e: Effect, s: int)
    requires pure(m),
    ensures eval_from(m, i, sets, p, e, s) == (suffix_truth(m, i, sets, p), s),
    decreases m, arity(m) - i,
{
    reveal_with_fuel(eval_from, 2);
    reveal_with_fuel(pure, 2);
    reveal_with_fuel(truth, 2);
    match m {
        Match::All(xs) | Match::Any(xs) => if i < xs.len() {
            let child = xs@[i as int];
            pure_from(child, 0, sets, p, e, s);
            assert(suffix_truth(child, 0, sets, p) == truth(child, sets, p)) by {
                match child { Match::All(_) | Match::Any(_) => {}, _ => {} }
            }
            pure_from(m, i + 1, sets, p, e, s);
        },
        Match::Not(x) => {
            pure_from(*x, 0, sets, p, e, s);
            match *x { Match::All(_) | Match::Any(_) => {}, _ => {} }
        },
        _ => {},
    }
}

pub(crate) proof fn pure_effect(m: Match, sets: Seq<NamedSet>, p: Test, e: Effect, s: int)
    requires pure(m),
    ensures eval_effect(m, sets, p, e, s) == (truth(m, sets, p), s),
{
    pure_from(m, 0, sets, p, e, s);
    reveal_with_fuel(truth, 2);
    match m { Match::All(_) | Match::Any(_) => {}, _ => {} }
}

#[verifier::loop_isolation(false)]
pub(crate) fn evaluate<'a, F: Fn(Leaf<'a>) -> bool, O: PredicateOracle>(
    m: &'a Match, sets: &'a [NamedSet], f: &TypedFields<F>, oracle: &mut O,
) -> (hit: bool)
    requires valid(*m, sets.len() as int), fixed(f),
    ensures
        final(oracle).effect() == old(oracle).effect(),
        (hit, final(oracle).state()) == eval_effect(*m, sets@, interp(f), old(oracle).effect(), old(oracle).state()),
    decreases *m,
{
    proof {
        reveal_with_fuel(eval_from, 2);
        reveal_with_fuel(valid, 2);
        reveal_with_fuel(truth, 2);
    }
    match m {
        Match::Any(xs) | Match::All(xs) => {
            let all = matches!(m, Match::All(_));
            let mut i = 0;
            while i < xs.len()
                invariant
                    i <= xs.len(),
                    oracle.effect() == old(oracle).effect(),
                    eval_from(*m, i as nat, sets@, interp(f), oracle.effect(), oracle.state())
                        == eval_effect(*m, sets@, interp(f), old(oracle).effect(), old(oracle).state()),
                decreases xs.len() - i,
            {
                assert(valid(xs@[i as int], sets.len() as int));
                if evaluate(&xs[i], sets, f, oracle) != all { return !all; }
                i += 1;
            }
            all
        },
        Match::Not(x) => !evaluate(x, sets, f, oracle),
        Match::Always => true,
        Match::Domain(DomainTest::Exact(d)) => f.domain && leaf(Leaf::Exact(d), f),
        Match::Domain(DomainTest::Suffix(s)) => f.domain && leaf(Leaf::Suffix(s), f),
        Match::Domain(DomainTest::Keyword(k)) => f.domain && leaf(Leaf::Keyword(k), f),
        Match::Ip {side, net} => f.has_ip(*side) && leaf(Leaf::Ip(*side, net), f),
        Match::Port {side, range} => f.has_port(*side) && leaf(Leaf::Port(*side, range), f),
        Match::Proto(n) => leaf(Leaf::Proto(*n), f),
        Match::Predicate(r) => oracle.predicate(r),
        Match::InSet {side, set} => in_set(&sets[*set].data, *side, f),
    }
}

} // verus!

#[cfg(test)]
mod tests {
	use std::cell::Cell;

	use super::*;
	use crate::model::DomainSet;

	#[test]
	fn missing_fields_skip_all_set_members_on_the_selected_side() {
		let domains = SetData::Domains(DomainSet {
			exact: vec!["host.test".into()],
			suffix: vec!["test".into()],
			keyword: vec!["host".into()],
		});
		let ips = SetData::Ips(vec!["192.0.2.0/24".parse().unwrap()]);
		let ports = SetData::Ports(vec![80..=80, 443..=443]);
		let calls = Cell::new(0);
		let mut fields = TypedFields {
			domain: false,
			src_ip: true,
			dst_ip: false,
			src_port: false,
			dst_port: true,
			test: |_: Leaf<'_>| {
				calls.set(calls.get() + 1);
				false
			},
		};

		for (data, side) in [(&domains, Side::Dst), (&ips, Side::Dst), (&ports, Side::Src)] {
			assert!(!in_set(data, side, &fields));
		}
		assert_eq!(calls.get(), 0);

		assert!(!in_set(&ips, Side::Src, &fields));
		assert_eq!(calls.get(), 1);
		assert!(!in_set(&ports, Side::Dst, &fields));
		assert_eq!(calls.get(), 3);
		fields.domain = true;
		assert!(!in_set(&domains, Side::Dst, &fields));
		assert_eq!(calls.get(), 6);
	}
}
