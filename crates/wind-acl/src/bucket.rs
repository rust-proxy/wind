//! Group only typed, side-effect-free leaves. A legacy predicate (including
//! one nested in a compound) can call a user-supplied lookup; reordering its
//! evaluation relative to a short-circuiting match would be observable.
use std::ops::RangeInclusive;

use ipnet::IpNet;
use vstd::prelude::*;

#[cfg(verus_only)]
use crate::matches::{Leaf, Test, any, any_push, domain_members, members, truth};
use crate::model::{DomainSet, DomainTest, IrRule, Match, NamedSet, SetData, Side, Verdict};

#[rustfmt::skip]
verus! {

pub(crate) open spec fn typed(m: Match) -> bool {
    m is Domain || m is Ip || m is Port
}

pub(crate) fn bucketable(m: &Match) -> (yes: bool)
    ensures yes == typed(*m),
{
    matches!(m, Match::Domain(_) | Match::Ip { .. } | Match::Port { .. })
}

struct Buckets {
    domains: DomainSet,
    dst_ips: Vec<IpNet>,
    src_ips: Vec<IpNet>,
    dst_ports: Vec<RangeInclusive<u16>>,
    src_ports: Vec<RangeInclusive<u16>>,
}

impl Buckets {
    spec fn hit(&self, p: Test) -> bool {
        domain_members(self.domains, p)
            || members(SetData::Ips(self.dst_ips), Side::Dst, p)
            || members(SetData::Ips(self.src_ips), Side::Src, p)
            || members(SetData::Ports(self.dst_ports), Side::Dst, p)
            || members(SetData::Ports(self.src_ports), Side::Src, p)
    }

    fn empty() -> (b: Self)
        ensures forall|p: Test| !#[trigger] b.hit(p),
    {
        Self {
            domains: DomainSet { exact: Vec::new(), suffix: Vec::new(), keyword: Vec::new() },
            dst_ips: Vec::new(), src_ips: Vec::new(), dst_ports: Vec::new(), src_ports: Vec::new(),
        }
    }

    fn insert(&mut self, m: Match)
        requires typed(m),
        ensures forall|p: Test| #[trigger] final(self).hit(p) == (old(self).hit(p) || truth(m, Seq::empty(), p)),
    {
        match m {
            Match::Domain(DomainTest::Exact(s)) => self.domains.exact.push(s),
            Match::Domain(DomainTest::Suffix(s)) => self.domains.suffix.push(s),
            Match::Domain(DomainTest::Keyword(s)) => self.domains.keyword.push(s),
            Match::Ip {side: Side::Src, net} => self.src_ips.push(net),
            Match::Ip {side: Side::Dst, net} => self.dst_ips.push(net),
            Match::Port {side: Side::Src, range} => self.src_ports.push(range),
            Match::Port {side: Side::Dst, range} => self.dst_ports.push(range),
            _ => {},
        }
        proof {
            assert forall|p: Test| #[trigger] final(self).hit(p) == (old(self).hit(p) || truth(m, Seq::empty(), p)) by {
                match m {
                    Match::Domain(DomainTest::Exact(s)) =>
                        any_push(old(self).domains.exact@, |v: String| p(Leaf::Exact(&v)), s),
                    Match::Domain(DomainTest::Suffix(s)) =>
                        any_push(old(self).domains.suffix@, |v: String| p(Leaf::Suffix(&v)), s),
                    Match::Domain(DomainTest::Keyword(s)) =>
                        any_push(old(self).domains.keyword@, |v: String| p(Leaf::Keyword(&v)), s),
                    Match::Ip {side: Side::Src, net} =>
                        any_push(old(self).src_ips@, |n: IpNet| p(Leaf::Ip(Side::Src, &n)), net),
                    Match::Ip {side: Side::Dst, net} =>
                        any_push(old(self).dst_ips@, |n: IpNet| p(Leaf::Ip(Side::Dst, &n)), net),
                    Match::Port {side: Side::Src, range} =>
                        any_push(old(self).src_ports@, |r: RangeInclusive<u16>| p(Leaf::Port(Side::Src, &r)), range),
                    Match::Port {side: Side::Dst, range} =>
                        any_push(old(self).dst_ports@, |r: RangeInclusive<u16>| p(Leaf::Port(Side::Dst, &r)), range),
                    _ => {},
                }
            }
        }
    }
}

spec fn refs(alts: Seq<Match>, n: int) -> bool {
    forall|i: int| 0 <= i < alts.len() ==> ((#[trigger] alts[i]) matches Match::InSet {set, ..} && set < n)
}

spec fn alternatives(alts: Seq<Match>, sets: Seq<NamedSet>, p: Test) -> bool {
    any(alts, |m: Match| truth(m, sets, p))
}

fn emit(sets: &mut Vec<NamedSet>, alts: &mut Vec<Match>, side: Side, data: SetData)
    requires refs(old(alts)@, old(sets).len() as int),
    ensures
        old(sets)@.is_prefix_of(final(sets)@),
        refs(final(alts)@, final(sets).len() as int),
        forall|p: Test| #[trigger] alternatives(final(alts)@, final(sets)@, p)
            == (alternatives(old(alts)@, old(sets)@, p) || members(data, side, p)),
{
    let empty = match &data {
        SetData::Domains(ds) => ds.exact.is_empty() && ds.suffix.is_empty() && ds.keyword.is_empty(),
        SetData::Ips(ns) => ns.is_empty(),
        SetData::Ports(rs) => rs.is_empty(),
    };
    if empty { return; }
    let id = sets.len();
    let leaf = Match::InSet { side, set: id };
    sets.push(NamedSet { data });
    alts.push(leaf);
    proof {
        assert forall|p: Test| #[trigger] alternatives(alts@, sets@, p)
            == (alternatives(old(alts)@, old(sets)@, p) || members(data, side, p)) by {
            any_push(old(alts)@, |m: Match| truth(m, sets@, p), leaf);
            assert forall|i: int| 0 <= i < old(alts).len() implies
                truth(#[trigger] old(alts)@[i], sets@, p) == truth(old(alts)@[i], old(sets)@, p) by {};
        }
    }
}

pub(crate) open spec fn run_matches(run: Seq<IrRule>, sets: Seq<NamedSet>, p: Test) -> bool {
    any(run, |r: IrRule| truth(r.matches, sets, p))
}

#[verifier::loop_isolation(false)]
pub(crate) fn bucket_same_verdict(run: &mut [IrRule], sets: &mut Vec<NamedSet>) -> (rule: IrRule)
    requires
        old(run).len() > 0,
        forall|i: int| 0 <= i < old(run).len() ==> typed((#[trigger] old(run)@[i]).matches),
    ensures
        old(sets)@.is_prefix_of(final(sets)@),
        rule.stmts == old(run)@[0].stmts && rule.verdict == old(run)@[0].verdict,
        crate::matches::pure(rule.matches),
        crate::matches::valid(rule.matches, final(sets).len() as int),
        forall|p: Test| #[trigger] truth(rule.matches, final(sets)@, p) == run_matches(old(run)@, old(sets)@, p),
{
    let mut b = Buckets::empty();
    let mut i = 0;
    while i < run.len()
        invariant
            0 <= i <= run.len() == old(run).len(),
            run@[0].stmts == old(run)@[0].stmts && run@[0].verdict == old(run)@[0].verdict,
            forall|j: int| i <= j < run.len() ==> (#[trigger] run@[j]) == old(run)@[j],
            forall|p: Test| #[trigger] b.hit(p) == run_matches(old(run)@.take(i as int), old(sets)@, p),
        decreases run.len() - i,
    {
        assert(run@[i as int] == old(run)@[i as int]);
        let mut m = Match::Always;
        std::mem::swap(&mut m, &mut run[i].matches);
        b.insert(m);
        proof {
            let before = old(run)@.take(i as int);
            assert(old(run)@.take(i + 1) =~= before.push(old(run)@[i as int]));
            assert forall|p: Test| #[trigger] b.hit(p) == run_matches(old(run)@.take(i + 1), old(sets)@, p) by {
                assert(truth(m, Seq::empty(), p) == truth(m, old(sets)@, p));
                any_push(before, |r: IrRule| truth(r.matches, old(sets)@, p), old(run)@[i as int]);
            }
        }
        i += 1;
    }
    proof { assert(old(run)@.take(i as int) =~= old(run)@); }
    let mut alts = Vec::new();
    emit(sets, &mut alts, Side::Dst, SetData::Domains(b.domains));
    emit(sets, &mut alts, Side::Dst, SetData::Ips(b.dst_ips));
    emit(sets, &mut alts, Side::Src, SetData::Ips(b.src_ips));
    emit(sets, &mut alts, Side::Dst, SetData::Ports(b.dst_ports));
    emit(sets, &mut alts, Side::Src, SetData::Ports(b.src_ports));
    let ghost choices = alts@;
    proof {
        assert forall|p: Test| #[trigger] alternatives(choices, sets@, p) == b.hit(p) by {};
        assert forall|j: int| 0 <= j < choices.len() implies crate::matches::valid(#[trigger] choices[j], sets.len() as int)
            by { reveal_with_fuel(crate::matches::valid, 2); }
        assert forall|j: int| 0 <= j < choices.len() implies crate::matches::pure(#[trigger] choices[j]) by {};
    }
    let matches = if alts.len() == 1 { alts.pop().unwrap() } else { Match::Any(alts) };
    proof {
        reveal_with_fuel(truth, 2);
        reveal_with_fuel(crate::matches::valid, 2);
        assert forall|p: Test| #[trigger] truth(matches, sets@, p) == alternatives(choices, sets@, p) by {
            if choices.len() == 1 {
                assert(matches == choices[0]);
                if alternatives(choices, sets@, p) {
                    let i = choose|i: int| 0 <= i < choices.len() && truth(#[trigger] choices[i], sets@, p);
                    assert(i == 0);
                }
                if truth(matches, sets@, p) { assert(truth(choices[0], sets@, p)); }
            } else if let Match::Any(children) = matches {
                assert(children@ == choices);
                if alternatives(choices, sets@, p) {
                    let i = choose|i: int| 0 <= i < choices.len() && truth(#[trigger] choices[i], sets@, p);
                    assert(truth(children@[i], sets@, p));
                }
                if truth(matches, sets@, p) {
                    let i = choose|i: int| 0 <= i < choices.len() && truth(#[trigger] children@[i], sets@, p);
                    assert(truth(choices[i], sets@, p));
                }
            }
        }
    }
    let mut folded = IrRule { matches, stmts: Vec::new(), verdict: Verdict::Return };
    std::mem::swap(&mut folded.stmts, &mut run[0].stmts);
    std::mem::swap(&mut folded.verdict, &mut run[0].verdict);
    folded
}

} // verus!
