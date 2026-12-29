//! Compare the scan of each contiguous input block with its output rule,
//! then join blocks in order, threading the state of legacy callbacks through
//! every fallthrough. A returned or terminal verdict stops the scan.
use vstd::prelude::*;

use crate::{
	bucket::{run_matches, typed},
	equivalence::{block, bucket_block, partition},
	matches::{Effect, Test, eval_effect, extension, pure, pure_effect, truth, valid},
	model::{IrRule, Match, NamedSet, Side, Verdict, VerdictMap},
	optimize::same_terminal,
	port_map::{fold_equivalent, hits, port as range},
	routing::{Ports, Resolution, choice, port, same_resolution, scan},
};

#[rustfmt::skip]
verus! {

pub(crate) type Check = spec_fn(Match, int) -> (bool, int);
pub(crate) type Apply = spec_fn(Verdict, int) -> (Resolution, int);
pub(crate) type Outcome = (Resolution, int);

pub(crate) open spec fn same(a: Outcome, b: Outcome) -> bool {
    same_resolution(a.0, b.0) && a.1 == b.1
}

pub(crate) open spec fn check(sets: Seq<NamedSet>, p: Test, e: Effect) -> Check {
    |m: Match, s: int| eval_effect(m, sets, p, e, s)
}

// Typed port leaves and map lookups observe the same connection field.
pub(crate) open spec fn port_context(p: Test, ports: Ports) -> bool {
    forall|side: Side, r: std::ops::RangeInclusive<u16>| #[trigger] p(crate::matches::Leaf::Port(side, &r)) == hits(r, port(ports, side))
}

pub(crate) proof fn joined(a: Seq<IrRule>, b: Seq<IrRule>, s: int, t: Check, f: Apply)
    ensures ({
        let first = scan(a, s, t, f);
        scan(a+b, s, t, f) == if first.0 is Fallthrough { scan(b, first.1, t, f) } else { first }
    }),
    decreases a.len(),
{
    if a.len() > 0 {
        let r = a[0];
        let (hit, next) = t(r.matches, s);
        let z = if hit { f(r.verdict, next) } else { (Resolution::Fallthrough, next) };
        assert((a+b)[0] == r);
        assert((a+b).drop_first() == a.drop_first()+b);
        if z.0 is Fallthrough { joined(a.drop_first(), b, z.1, t, f); }
    } else { assert(a+b == b); }
}

proof fn skip_misses(rs: Seq<IrRule>, s: int, t: Check, f: Apply)
    requires forall|i: int| 0 <= i < rs.len() ==> t((#[trigger] rs[i]).matches, s) == (false, s),
    ensures scan(rs, s, t, f) == (Resolution::Fallthrough, s),
    decreases rs.len(),
{
    if rs.len() > 0 {
        assert forall|i: int| 0 <= i < rs.drop_first().len() implies t((#[trigger] rs.drop_first()[i]).matches, s) == (false, s)
            by { assert(rs.drop_first()[i] == rs[i + 1]); }
        skip_misses(rs.drop_first(), s, t, f);
    }
}

// The original run either stops on every match, or has at most one match.
// In the latter case its verdict may change state and fall through.
proof fn scan_static(rs: Seq<IrRule>, s: int, t: Check, f: Apply, h: spec_fn(IrRule) -> bool, z: Outcome)
    requires
        forall|i: int, n: int| 0 <= i < rs.len() ==> #[trigger] t(rs[i].matches, n) == (h(rs[i]), n),
        forall|i: int| 0 <= i < rs.len() && h(#[trigger] rs[i]) ==> same(f(rs[i].verdict, s), z),
        (forall|i: int| 0 <= i < rs.len() ==> !h(#[trigger] rs[i])) ==> z == (Resolution::Fallthrough, s),
        z.0 is Fallthrough ==> forall|i: int, j: int| #![trigger rs[i], rs[j]] 0 <= i < j < rs.len() ==> !(h(rs[i]) && h(rs[j])),
    ensures same(scan(rs, s, t, f), z),
    decreases rs.len(),
{
    if rs.len() > 0 {
        let tail = rs.drop_first();
        assert forall|i: int| 0 <= i < tail.len() implies (#[trigger] tail[i]) == rs[i + 1] by {};
        if h(rs[0]) {
            let out = f(rs[0].verdict, s);
            if out.0 is Fallthrough {
                assert forall|i: int| 0 <= i < tail.len() implies t((#[trigger] tail[i]).matches, out.1) == (false, out.1) by {
                    assert(!h(rs[i + 1]));
                }
                skip_misses(tail, out.1, t, f);
            }
        } else {
            if forall|i: int| 0 <= i < tail.len() ==> !h(#[trigger] tail[i]) {
                assert forall|i: int| 0 <= i < rs.len() implies !h(#[trigger] rs[i]) by {
                    if i > 0 { assert(tail[i - 1] == rs[i]); }
                }
            }
            assert forall|i: int, n: int| 0 <= i < tail.len() implies
                #[trigger] t(tail[i].matches, n) == (h(tail[i]), n) by {
                assert(tail[i] == rs[i + 1]);
                assert(t(rs[i + 1].matches, n) == (h(rs[i + 1]), n));
            }
            scan_static(tail, s, t, f, h, z);
        }
    }
}

pub(crate) open spec fn applies(rs: Seq<IrRule>, a: Apply, b: Apply) -> bool {
    forall|i: int, s: int| 0 <= i < rs.len() ==> #[trigger] same(a(rs[i].verdict, s), b(rs[i].verdict, s))
}

pub(crate) open spec fn terminals(a: Apply, b: Apply) -> bool {
    forall|v: Verdict, w: Verdict, s: int| #![trigger a(v, s), b(w, s)] same_terminal(v, w) ==>
        same(a(v, s), b(w, s)) && !(a(v, s).0 is Fallthrough)
}

pub(crate) type Permit = spec_fn(Verdict) -> bool;

pub(crate) open spec fn allows(src: Seq<IrRule>, permit: Permit) -> bool {
    forall|i: int| 0 <= i < src.len() ==> permit((#[trigger] src[i]).verdict)
}

pub(crate) open spec fn expands(maps: Seq<VerdictMap>, ports: Ports, f: Apply, permit: Permit) -> bool {
    forall|id: usize, s: int| #![trigger f(Verdict::Map(id), s)] id < maps.len()
        && (match choice(maps[id as int], ports) { Some(v) => permit(*v), None => true })
        ==> same(f(Verdict::Map(id), s),
        match choice(maps[id as int], ports) {
            Some(v) => f(*v, s),
            None => (Resolution::Fallthrough, s),
        })
}

pub(crate) open spec fn valid_matches(rs: Seq<IrRule>, sets: Seq<NamedSet>) -> bool {
    forall|i: int| 0 <= i < rs.len() ==> valid((#[trigger] rs[i]).matches, sets.len() as int)
}

proof fn one_block(run: Seq<IrRule>, r: IrRule, old: Seq<NamedSet>, new: Seq<NamedSet>, maps: Seq<VerdictMap>,
    p: Test, e: Effect, ports: Ports, s: int, a: Apply, b: Apply, permit: Permit)
    requires block(run, r, old, new, maps), old.is_prefix_of(new), valid_matches(run, old),
        port_context(p, ports), applies(run, a, b), terminals(a, b), allows(run, permit), expands(maps, ports, b, permit),
    ensures same(scan(run, s, check(old, p, e), a), scan(seq![r], s, check(new, p, e), b)),
{
    reveal_with_fuel(scan, 2);
    let t = check(old, p, e);
    let u = check(new, p, e);
    assert(seq![r].drop_first() == Seq::<IrRule>::empty());
    if run.len() == 1 && r == run[0] {
        assert(run.drop_first() == Seq::<IrRule>::empty());
        extension(r.matches, old, new, p, e, s);
        assert(same(a(r.verdict, t(r.matches, s).1), b(r.verdict, t(r.matches, s).1)));
        assert(same(scan(run, s, t, a), scan(seq![r], s, u, b)));
    } else if bucket_block(run, r, old, new) {
        let h = |v: IrRule| truth(v.matches, old, p);
        let hit = run_matches(run, old, p);
        pure_effect(r.matches, new, p, e, s);
        let z = if hit { b(r.verdict, s) } else { (Resolution::Fallthrough, s) };
        assert forall|i: int, n: int| 0 <= i < run.len() implies #[trigger] t(run[i].matches, n) == (h(run[i]), n) by {
            pure_effect(run[i].matches, old, p, e, n);
        }
        assert forall|i: int| 0 <= i < run.len() && h(#[trigger] run[i]) implies same(a(run[i].verdict, s), z) by {
            assert(hit);
            assert(same_terminal(run[i].verdict, r.verdict));
        }
        if hit {
            let i = choose|i: int| 0 <= i < run.len() && h(#[trigger] run[i]);
            assert(same_terminal(run[i].verdict, r.verdict));
            assert(!(a(run[i].verdict, s).0 is Fallthrough));
        }
        scan_static(run, s, t, a, h, z);
        assert(same(scan(seq![r], s, u, b), z));
        assert(same(scan(run, s, t, a), scan(seq![r], s, u, b)));
    } else if let Verdict::Map(id) = r.verdict {
        let map = maps[id as int];
        let key = port(ports, map.side);
        let v = choice(map, ports);
        crate::routing::choice_selected(map, ports);
        fold_equivalent(map, run, key, v);
        let h = |x: IrRule| hits(range(x), key);
        let z = match v { Some(v) => b(*v, s), None => (Resolution::Fallthrough, s) };
        if v.is_some() {
            let i = choose|i: int| 0 <= i < run.len() && hits(range(#[trigger] run[i]), key);
            assert(v == Some(&run[i].verdict));
            assert(permit(run[i].verdict));
        }
        assert(same(b(r.verdict, s), z));
        pure_effect(r.matches, new, p, e, s);
        assert forall|i: int, n: int| 0 <= i < run.len() implies #[trigger] t(run[i].matches, n) == (h(run[i]), n) by {
            let x = run[i];
            assert(x.matches matches Match::Port {side, ..} && side == map.side);
            pure_effect(x.matches, old, p, e, n);
        }
        assert forall|i: int| 0 <= i < run.len() && h(#[trigger] run[i]) implies same(a(run[i].verdict, s), z) by {
            assert(v == Some(&run[i].verdict));
            assert(same(a(run[i].verdict, s), b(run[i].verdict, s)));
        }
        scan_static(run, s, t, a, h, z);
        assert(same(scan(seq![r], s, u, b), z));
        assert(same(scan(run, s, t, a), scan(seq![r], s, u, b)));
    }
}

pub(crate) proof fn scan_equivalent(src: Seq<IrRule>, dst: Seq<IrRule>, cuts: Seq<int>, old: Seq<NamedSet>,
    new: Seq<NamedSet>, maps: Seq<VerdictMap>, p: Test, e: Effect, ports: Ports, s: int, a: Apply, b: Apply, permit: Permit)
    requires partition(src, dst, cuts, old, new, maps), old.is_prefix_of(new), valid_matches(src, old),
        port_context(p, ports), applies(src, a, b), terminals(a, b), allows(src, permit), expands(maps, ports, b, permit),
    ensures same(scan(src, s, check(old, p, e), a), scan(dst, s, check(new, p, e), b)),
{
    scan_from(src, dst, cuts, old, new, maps, p, e, ports, s, a, b, permit, 0);
    assert(src[0..] == src);
    assert(dst[0..] == dst);
}

proof fn scan_from(src: Seq<IrRule>, dst: Seq<IrRule>, cuts: Seq<int>, old: Seq<NamedSet>,
    new: Seq<NamedSet>, maps: Seq<VerdictMap>, p: Test, e: Effect, ports: Ports, s: int, a: Apply, b: Apply, permit: Permit, i: int)
    requires partition(src, dst, cuts, old, new, maps), old.is_prefix_of(new), valid_matches(src, old), 0 <= i <= dst.len(),
        port_context(p, ports), applies(src, a, b), terminals(a, b), allows(src, permit), expands(maps, ports, b, permit),
    ensures same(scan(src[cuts[i]..], s, check(old, p, e), a), scan(dst[i..], s, check(new, p, e), b)),
    decreases dst.len()-i,
{
    if i < dst.len() {
        let run = src[cuts[i]..cuts[i + 1]];
        let r = dst[i];
        assert forall|j: int| 0 <= j < run.len() implies (#[trigger] run[j]) == src[cuts[i]+j] by {};
        one_block(run, r, old, new, maps, p, e, ports, s, a, b, permit);
        let x = scan(run, s, check(old, p, e), a);
        let y = scan(seq![r], s, check(new, p, e), b);
        joined(run, src[cuts[i + 1]..], s, check(old, p, e), a);
        joined(seq![r], dst[i + 1..], s, check(new, p, e), b);
        assert(run+src[cuts[i + 1]..] == src[cuts[i]..]);
        assert(seq![r]+dst[i + 1..] == dst[i..]);
        if x.0 is Fallthrough { scan_from(src, dst, cuts, old, new, maps, p, e, ports, x.1, a, b, permit, i + 1); }
    }
}

pub(crate) proof fn unchanged(src: Seq<IrRule>, old: Seq<NamedSet>, new: Seq<NamedSet>, p: Test, e: Effect, s: int, a: Apply, b: Apply)
    requires old.is_prefix_of(new), valid_matches(src, old), applies(src, a, b),
    ensures same(scan(src, s, check(old, p, e), a), scan(src, s, check(new, p, e), b)),
    decreases src.len(),
{
    if src.len() > 0 {
        let r = src[0];
        extension(r.matches, old, new, p, e, s);
        let (hit, next) = check(old, p, e)(r.matches, s);
        let z = if hit { a(r.verdict, next) } else { (Resolution::Fallthrough, next) };
        assert(same(a(r.verdict, next), b(r.verdict, next)));
        if z.0 is Fallthrough {
            assert forall|i: int| 0 <= i < src.drop_first().len() implies (#[trigger] src.drop_first()[i]) == src[i + 1] by {};
            unchanged(src.drop_first(), old, new, p, e, z.1, a, b);
        }
    }
}

} // verus!
