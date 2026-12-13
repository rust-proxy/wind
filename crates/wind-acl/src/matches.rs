//! Match evaluation uses one leaf dispatcher for scalar leaves and set members.
use std::{ops::RangeInclusive, sync::Arc};

use ipnet::IpNet;
use vstd::prelude::*;
use wind_geodata::{GeoIp, GeoSite};
use wind_rule::{NetworkType, Rule};

use crate::model::{DomainTest, Match, NamedSet, SetData, Side};

#[cfg(verus_only)]
mod spec;
#[cfg(verus_only)]
pub(crate) use spec::*;

#[rustfmt::skip]
verus! {

pub(crate) enum Leaf<'a> {
    Exact(&'a String),
    Suffix(&'a String),
    Keyword(&'a String),
    Ip(Side, &'a IpNet),
    Port(Side, &'a RangeInclusive<u16>),
    Proto(NetworkType),
    GeoSite(&'a Arc<GeoSite>),
    Program(&'a Arc<wind_geodata::BoundProgram>),
    GeoIp(Side, &'a Arc<GeoIp>),
    #[cfg(verus_only)]
    Predicate(&'a Arc<Rule>),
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

pub(crate) closed spec fn eval_effect(m: Match, sets: Seq<NamedSet>, p: Test, e: Effect, s: int) -> (bool, int) {
    eval_from(m, 0, sets, p, e, s)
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
        Match::Never => false,
        Match::Program(program) => leaf(Leaf::Program(program), f),
        Match::GeoSite(site) => f.domain && leaf(Leaf::GeoSite(site), f),
        Match::GeoIp {side, country} => f.has_ip(*side) && leaf(Leaf::GeoIp(*side, country), f),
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
