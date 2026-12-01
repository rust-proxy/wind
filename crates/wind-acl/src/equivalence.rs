//! Composition of the checked rule folds into chain scan equivalence.
use vstd::prelude::*;

use crate::{
	bucket::{run_matches, typed},
	matches::{Test, pure, truth, valid},
	model::{IrRule, Match, NamedSet, Ruleset, Verdict, VerdictMap},
	port_map::represents,
};

#[rustfmt::skip]
verus! {

pub(crate) open spec fn stops(v: Verdict) -> bool {
    v is Forward || v is Reject || v is Drop || v is Return
}

pub(crate) open spec fn bucket_block(run: Seq<IrRule>, rule: IrRule, old_sets: Seq<NamedSet>, sets: Seq<NamedSet>) -> bool {
    &&& run.len() > 0 && stops(rule.verdict) && pure(rule.matches) && valid(rule.matches, sets.len() as int)
    &&& forall|i: int| 0 <= i < run.len() ==> {
        let r = #[trigger] run[i];
        typed(r.matches) && crate::optimize::same_terminal(rule.verdict, r.verdict)
            && crate::optimize::same_statements(rule.stmts@, r.stmts@)
    }
    &&& forall|p: Test| #[trigger] truth(rule.matches, sets, p) == run_matches(run, old_sets, p)
}

pub(crate) open spec fn block(run: Seq<IrRule>, rule: IrRule, old_sets: Seq<NamedSet>, sets: Seq<NamedSet>, maps: Seq<VerdictMap>) -> bool {
    ||| run.len() == 1 && rule == run[0]
    ||| bucket_block(run, rule, old_sets, sets)
    ||| rule.matches is Always && rule.stmts.len() == 0 && (rule.verdict matches Verdict::Map(id)
        && id < maps.len() && represents(maps[id as int], run))
}

// The optimizer records original rule offsets for the beginning and end
// of every output rule. They cover the source list once, in order.
pub(crate) open spec fn partition(src: Seq<IrRule>, dst: Seq<IrRule>, cuts: Seq<int>, old_sets: Seq<NamedSet>, sets: Seq<NamedSet>, maps: Seq<VerdictMap>) -> bool {
    &&& cuts.len() == dst.len() + 1 && cuts[0] == 0 && cuts.last() == src.len()
    &&& forall|j: int| 0 <= j < dst.len() ==> 0 <= (#[trigger] cuts[j]) < cuts[j + 1] <= src.len()
    &&& forall|j: int| 0 <= j < dst.len() ==>
        block(src.subrange(cuts[j], cuts[j + 1]), #[trigger] dst[j], old_sets, sets, maps)
}

pub(crate) open spec fn aligned(orig: Ruleset, compiled: Ruleset) -> bool {
    &&& orig.entry == compiled.entry
    &&& orig.sets@.is_prefix_of(compiled.sets@) && orig.maps@.is_prefix_of(compiled.maps@)
    &&& orig.chains.len() == compiled.chains.len()
    &&& forall|i: int| 0 <= i < orig.chains.len() ==> {
        let a = orig.chains@[i];
        let b = #[trigger] compiled.chains@[i];
        if i == orig.entry {
            &&& a.name == b.name && a.policy == b.policy
            &&& exists|cuts: Seq<int>| #[trigger] partition(a.rules@, b.rules@, cuts, orig.sets@, compiled.sets@, compiled.maps@)
        } else { a == b }
    }
}

pub closed spec fn compiles(orig: Ruleset, compiled: Ruleset) -> bool { aligned(orig, compiled) }

pub(crate) proof fn compile_contract(a: Ruleset, b: Ruleset)
    ensures compiles(a, b) == aligned(a, b),
{}

pub(crate) proof fn extend_truth(m: Match, a: Seq<NamedSet>, b: Seq<NamedSet>, p: Test)
    requires a.is_prefix_of(b), valid(m, a.len() as int),
    ensures truth(m, a, p) == truth(m, b, p), valid(m, b.len() as int),
    decreases m,
{
    match m {
        Match::Any(xs) => { assert forall|i: int| 0 <= i < xs.len() implies
            truth(#[trigger] xs@[i], a, p) == truth(xs@[i], b, p) && valid(xs@[i], b.len() as int) by {
            extend_truth(xs@[i], a, b, p);
        } },
        Match::All(xs) => { assert forall|i: int| 0 <= i < xs.len() implies
            truth(#[trigger] xs@[i], a, p) == truth(xs@[i], b, p) && valid(xs@[i], b.len() as int) by {
            extend_truth(xs@[i], a, b, p);
        } },
        Match::Not(x) => extend_truth(*x, a, b, p),
        _ => {},
    }
}

pub(crate) proof fn extend_block(run: Seq<IrRule>, rule: IrRule, old_sets: Seq<NamedSet>, sets: Seq<NamedSet>, maps: Seq<VerdictMap>, new_sets: Seq<NamedSet>, new_maps: Seq<VerdictMap>)
    requires block(run, rule, old_sets, sets, maps), sets.is_prefix_of(new_sets), maps.is_prefix_of(new_maps),
    ensures block(run, rule, old_sets, new_sets, new_maps),
{
    if bucket_block(run, rule, old_sets, sets) {
        assert forall|p: Test| #[trigger] truth(rule.matches, new_sets, p) == run_matches(run, old_sets, p) by {
            extend_truth(rule.matches, sets, new_sets, p);
        }
        extend_truth(rule.matches, sets, new_sets, arbitrary());
    }
}

// Scoped table references in original expressions still point into the same prefix.
// Appended map rules use Always; appended set rules carry their own validity proof.
proof fn valid_output(src: Seq<IrRule>, dst: Seq<IrRule>, cuts: Seq<int>, sets: Seq<NamedSet>,
    new_sets: Seq<NamedSet>, maps: Seq<VerdictMap>, i: int)
    requires partition(src, dst, cuts, sets, new_sets, maps), sets.is_prefix_of(new_sets), 0 <= i < dst.len(),
        forall|j: int| 0 <= j < src.len() ==> valid((#[trigger] src[j]).matches, sets.len() as int),
    ensures valid(dst[i].matches, new_sets.len() as int),
{
    let run = src.subrange(cuts[i], cuts[i+1]);
    let rule = dst[i];
    assert(block(run, rule, sets, new_sets, maps));
    if run.len() == 1 && rule == run[0] {
        assert(rule == src[cuts[i]]);
        extend_truth(rule.matches, sets, new_sets, arbitrary());
    }
}

pub(crate) proof fn compiled_matches(orig: Ruleset, compiled: Ruleset)
    requires aligned(orig, compiled), crate::routing::legal_matches(orig),
    ensures crate::routing::legal_matches(compiled),
{
    hide(partition);
    hide(block);
    hide(valid);
    assert forall|c: int, i: int| 0 <= c < compiled.chains.len() && 0 <= i < compiled.chains@[c].rules.len()
        implies valid(#[trigger] compiled.chains@[c].rules@[i].matches, compiled.sets.len() as int) by {
        let a = orig.chains@[c];
        let b = compiled.chains@[c];
        if c == orig.entry {
            let cuts = choose|cuts: Seq<int>| partition(a.rules@, b.rules@, cuts, orig.sets@, compiled.sets@, compiled.maps@);
            assert forall|j: int| 0 <= j < a.rules.len() implies valid((#[trigger] a.rules@[j]).matches, orig.sets.len() as int) by {
                assert(valid(orig.chains@[c].rules@[j].matches, orig.sets.len() as int));
            }
            valid_output(a.rules@, b.rules@, cuts, orig.sets@, compiled.sets@, compiled.maps@, i);
        } else {
            assert(valid(a.rules@[i].matches, orig.sets.len() as int));
            extend_truth(a.rules@[i].matches, orig.sets@, compiled.sets@, arbitrary());
        }
    }
}

} // verus!
