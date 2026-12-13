use std::{ops::RangeInclusive, sync::Arc};

use ipnet::IpNet;
use vstd::prelude::*;
use wind_rule::Rule;

use super::{Leaf, TypedFields, eval_effect};
use crate::model::{DomainSet, DomainTest, Match, NamedSet, SetData, Side};

verus! {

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
		Match::Never => false,
		Match::Program(program) => p(Leaf::Program(&program)),
		Match::GeoSite(site) => p(Leaf::GeoSite(&site)),
		Match::GeoIp {side, country} => p(Leaf::GeoIp(side, &country)),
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

impl<F> TypedFields<F> {
	pub(crate) open spec fn available(&self, l: Leaf) -> bool {
		match l {
			Leaf::Exact(_) | Leaf::Suffix(_) | Leaf::Keyword(_) | Leaf::GeoSite(_) => self.domain,
			Leaf::Ip(Side::Src, _) | Leaf::GeoIp(Side::Src, _) => self.src_ip,
			Leaf::Ip(Side::Dst, _) | Leaf::GeoIp(Side::Dst, _) => self.dst_ip,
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

pub(crate) type Effect = spec_fn(Arc<Rule>, int) -> (bool, int);

pub(super) open spec fn arity(m: Match) -> nat {
	match m { Match::All(xs) | Match::Any(xs) => xs@.len(), _ => 0 }
}

// Evaluation of the remaining children of an All/Any starts at i. For
// every other expression evaluation starts at its single node.
pub(super) open spec fn eval_from(m: Match, i: nat, sets: Seq<NamedSet>, p: Test, e: Effect, s: int) -> (bool, int)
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

} // verus!
