//! The order-preserving entry-chain optimizer (<https://rust-proxy.github.io/wind/en/design/acl-ir/> §8).
//!
//! * A contiguous run of typed leaves with identical statements and terminal
//!   verdicts becomes one set-backed disjunction. Termination matters because a
//!   later matching rule could repeat a callback after a jump returns.
//! * Port leaves on the same side can use a verdict map when their ranges are
//!   disjoint and the rules have no statements. At most one such rule can
//!   match, including when its verdict falls through.
//!
//! The certificate records the source interval covered by each output rule.
use vstd::prelude::*;

use crate::model::{IrRule, Match, NamedSet, Ruleset, Statement, Verdict, VerdictMap};
#[cfg(verus_only)]
use crate::{
	bucket::{run_matches, typed},
	equivalence::{aligned, block, extend_block, partition},
	matches::{Test, truth},
};

#[rustfmt::skip]
verus! {

pub(crate) open spec fn same_terminal(a: Verdict, b: Verdict) -> bool {
    match (a, b) {
        (Verdict::Forward(x), Verdict::Forward(y)) | (Verdict::Reject(x), Verdict::Reject(y)) => x@ == y@,
        (Verdict::Drop, Verdict::Drop) | (Verdict::Return, Verdict::Return) => true,
        _ => false,
    }
}

fn same_stop(a: &Verdict, b: &Verdict) -> (yes: bool)
    ensures yes == same_terminal(*a, *b),
{
    match (a, b) {
        (Verdict::Forward(x), Verdict::Forward(y)) | (Verdict::Reject(x), Verdict::Reject(y)) => x == y,
        (Verdict::Drop, Verdict::Drop) | (Verdict::Return, Verdict::Return) => true,
        _ => false,
    }
}

pub(crate) open spec fn same_statement(a: Statement, b: Statement) -> bool {
    match (a, b) {
        (Statement::Counter, Statement::Counter) => true,
        (Statement::Log(x), Statement::Log(y)) | (Statement::Dnat(x), Statement::Dnat(y)) => x@ == y@,
        (Statement::Mark(x), Statement::Mark(y)) => x == y,
        _ => false,
    }
}

pub(crate) open spec fn same_statements(a: Seq<Statement>, b: Seq<Statement>) -> bool {
    a.len() == b.len() && forall|i: int| 0 <= i < a.len() ==> same_statement(#[trigger] a[i], b[i])
}

fn statements_agree(a: &[Statement], b: &[Statement]) -> (yes: bool)
    ensures yes == same_statements(a@, b@),
{
    if a.len() != b.len() { return false; }
    let mut i = 0;
    while i < a.len()
        invariant i <= a.len() == b.len(), forall|k: int| 0 <= k < i ==> same_statement(#[trigger] a@[k], b@[k]),
        decreases a.len() - i,
    {
        let equal = match (&a[i], &b[i]) {
            (Statement::Counter, Statement::Counter) => true,
            (Statement::Log(x), Statement::Log(y)) | (Statement::Dnat(x), Statement::Dnat(y)) => x == y,
            (Statement::Mark(x), Statement::Mark(y)) => x == y,
            _ => false,
        };
        if !equal { return false; }
        i += 1;
    }
    true
}

pub(crate) open spec fn same_bucket(anchor: IrRule, rule: IrRule) -> bool {
    typed(rule.matches) && same_terminal(anchor.verdict, rule.verdict) && same_statements(anchor.stmts@, rule.stmts@)
}

// A nonterminal verdict can fall through. Folding its repeated execution into one
// could skip an observable callback in a jumped-to chain.
#[verifier::loop_isolation(false)]
fn bucket_end(rules: &[IrRule], i: usize) -> (end: usize)
    requires i < rules.len(),
    ensures i < end <= rules.len(),
        end > i + 1 ==> forall|k: int| i <= k < end ==> same_bucket(rules@[i as int], #[trigger] rules@[k]),
{
    let anchor = &rules[i];
    let mut j = i + 1;
    if !crate::bucket::bucketable(&anchor.matches) || !matches!(anchor.verdict,
        Verdict::Forward(_) | Verdict::Reject(_) | Verdict::Drop | Verdict::Return) {
        return j;
    }
    while j < rules.len()
        invariant i < j <= rules.len(),
            forall|k: int| i <= k < j ==> same_bucket(rules@[i as int], #[trigger] rules@[k]),
        decreases rules.len() - j,
    {
        let next = &rules[j];
        if !crate::bucket::bucketable(&next.matches) || !same_stop(&anchor.verdict, &next.verdict)
            || !statements_agree(&anchor.stmts, &next.stmts) { break; }
        assert(same_bucket(*anchor, *next));
        j += 1;
    }
    j
}

fn port_end(rules: &[IrRule], i: usize) -> (end: usize)
    requires i < rules.len(),
    ensures i < end <= rules.len(),
{
    let mut j = i + 1;
    let Match::Port { side: first_side, .. } = &rules[i].matches else { return j; };
    while j < rules.len()
        invariant i < j <= rules.len(),
        decreases rules.len() - j,
    {
        let Match::Port { side: next, .. } = &rules[j].matches else { break; };
        if !crate::port_map::same_side(*first_side, *next) { break; }
        j += 1;
    }
    j
}

// One verified step consumes a nonempty run. Failed map candidates leave the run intact.
#[verifier::loop_isolation(false)]
fn fold_next(rules: &mut [IrRule], i: usize, skip_ports_until: &mut usize, sets: &mut Vec<NamedSet>, maps: &mut Vec<VerdictMap>,
    Ghost(initial): Ghost<Seq<NamedSet>>) -> (result: (IrRule, usize))
    requires i < old(rules).len(), initial.is_prefix_of(old(sets)@),
    ensures
        i < result.1 <= old(rules).len() == final(rules).len(),
        final(rules)@.skip(result.1 as int) == old(rules)@.skip(result.1 as int),
        old(sets)@.is_prefix_of(final(sets)@), old(maps)@.is_prefix_of(final(maps)@),
        block(old(rules)@.subrange(i as int, result.1 as int), result.0, initial, final(sets)@, final(maps)@),
{
    let j = bucket_end(rules, i);
    if j - i >= 2 {
        let ghost input = rules@.subrange(i as int, j as int);
        proof {
            assert forall|k: int| 0 <= k < input.len() implies same_bucket(input[0], #[trigger] input[k]) by {
                assert(input[k] == rules@[i + k]);
            }
        }
        let rule = crate::bucket::bucket_same_verdict(&mut rules[i..j], sets);
        proof {
            assert forall|p: Test| #[trigger] truth(rule.matches, sets@, p) == run_matches(input, initial, p) by {
                assert forall|k: int| 0 <= k < input.len() implies
                    truth((#[trigger] input[k]).matches, initial, p) == truth(input[k].matches, old(sets)@, p) by {};
            }
            assert(rules@.skip(j as int) =~= old(rules)@.skip(j as int));
        }
        return (rule, j);
    }
    if i >= *skip_ports_until {
        let k = port_end(rules, i);
        if k - i >= 2 {
            match crate::port_map::try_port_vmap(&mut rules[i..k], maps) {
                Ok(rule) => {
                    assert(rules@.skip(k as int) =~= old(rules)@.skip(k as int));
                    return (rule, k);
                }
                Err(skip) => *skip_ports_until = i + skip,
            }
        }
    }
    let mut rule = IrRule { matches: Match::Always, stmts: Vec::new(), verdict: Verdict::Return };
    std::mem::swap(&mut rule, &mut rules[i]);
    assert(rules@.skip(i + 1) =~= old(rules)@.skip(i + 1));
    (rule, i + 1)
}

/// Append one certified fold, transporting earlier blocks over any new sets or maps.
proof fn append_block(
    orig: Seq<IrRule>, i: int, end: int, out: Seq<IrRule>, cuts: Seq<int>, rule: IrRule,
    initial: Seq<NamedSet>, old_sets: Seq<NamedSet>, sets: Seq<NamedSet>,
    old_maps: Seq<VerdictMap>, maps: Seq<VerdictMap>,
)
    requires
        0 <= i < end <= orig.len(),
        partition(orig.take(i), out, cuts, initial, old_sets, old_maps),
        old_sets.is_prefix_of(sets), old_maps.is_prefix_of(maps),
        block(orig.subrange(i, end), rule, initial, sets, maps),
    ensures partition(orig.take(end), out.push(rule), cuts.push(end), initial, sets, maps),
{
    let src = orig.take(end);
    let next = out.push(rule);
    let ends = cuts.push(end);
    assert forall|j: int| 0 <= j < next.len() implies 0 <= (#[trigger] ends[j]) < ends[j+1] <= src.len() by {
        if j < out.len() { assert(cuts[j+1] <= i); }
    }
    assert forall|j: int| 0 <= j < next.len() implies
        block(src.subrange(ends[j], ends[j+1]), #[trigger] next[j], initial, sets, maps) by {
        if j < out.len() {
            let run = orig.take(i).subrange(cuts[j], cuts[j+1]);
            assert(block(run, out[j], initial, old_sets, old_maps));
            assert(run =~= src.subrange(ends[j], ends[j+1]));
            extend_block(run, out[j], initial, old_sets, old_maps, sets, maps);
        } else {
            assert(cuts[j] == i);
            assert(src.subrange(i, end) =~= orig.subrange(i, end));
        }
    }
}

#[verifier::loop_isolation(false)]
fn optimize_rules(mut rules: Vec<IrRule>, sets: &mut Vec<NamedSet>, maps: &mut Vec<VerdictMap>) -> (res: (Vec<IrRule>, Ghost<Seq<int>>))
    ensures
        old(sets)@.is_prefix_of(final(sets)@), old(maps)@.is_prefix_of(final(maps)@),
        partition(rules@, res.0@, res.1@, old(sets)@, final(sets)@, final(maps)@),
{
    let ghost orig = rules@;
    let ghost initial = sets@;
    let ghost mut cuts = seq![0int];
    let mut out = Vec::new();
    let mut skip_ports_until = 0;
    let mut i = 0;
    while i < rules.len()
        invariant
            i <= rules.len() == orig.len(), orig.skip(i as int) == rules@.skip(i as int),
            old(sets)@.is_prefix_of(sets@), old(maps)@.is_prefix_of(maps@),
            partition(orig.take(i as int), out@, cuts, initial, sets@, maps@),
        decreases rules.len() - i,
    {
        let ghost before = rules@;
        let ghost old_sets = sets@;
        let ghost old_maps = maps@;
        let (rule, end) = fold_next(&mut rules, i, &mut skip_ports_until, sets, maps, Ghost(initial));
        proof {
            assert(before.subrange(i as int, end as int) =~= orig.subrange(i as int, end as int));
            assert(before.skip(end as int) =~= before.skip(i as int).skip(end - i));
            assert(orig.skip(end as int) =~= orig.skip(i as int).skip(end - i));
            append_block(orig, i as int, end as int, out@, cuts, rule, initial, old_sets, sets@, old_maps, maps@);
            cuts = cuts.push(end as int);
        }
        out.push(rule);
        i = end;
    }
    proof {
        assert(orig.take(i as int) =~= orig);
        assert(partition(orig, out@, cuts, initial, sets@, maps@));
    }
    (out, Ghost(cuts))
}

/// Optimize the entry chain. Preserve every other chain and the existing table indices.
pub fn compile(mut rs: Ruleset) -> (out: Ruleset)
    ensures crate::equivalence::compiles(rs, out),
{
    let ghost input = rs;
    let entry = rs.entry;
    let ghost mut witness = Seq::<int>::empty();
    if entry < rs.chains.len() {
        let chain = &mut rs.chains[entry];
        let mut rules = Vec::new();
        std::mem::swap(&mut chain.rules, &mut rules);
        let ghost original = rules@;
        let (updated, Ghost(cuts)) = optimize_rules(rules, &mut rs.sets, &mut rs.maps);
        proof {
            assert(partition(original, updated@, cuts, input.sets@, rs.sets@, rs.maps@));
            witness = cuts;
        }
        chain.rules = updated;
    }
    proof {
        assert forall|i: int| 0 <= i < input.chains.len() implies {
            let a = input.chains@[i];
            let b = #[trigger] rs.chains@[i];
            if i == input.entry {
                &&& a.name == b.name && a.policy == b.policy
                &&& exists|c: Seq<int>| #[trigger] partition(a.rules@, b.rules@, c, input.sets@, rs.sets@, rs.maps@)
            } else { a == b }
        } by {
            if i == input.entry { assert(partition(input.chains@[i].rules@, rs.chains@[i].rules@, witness, input.sets@, rs.sets@, rs.maps@)); }
        }
        assert(aligned(input, rs));
        crate::equivalence::compile_contract(input, rs);
    }
    rs
}

} // verus!

#[cfg(test)]
mod tests {
	use super::*;
	use crate::model::Side;

	#[test]
	fn late_overlap_skips_invalid_candidates_but_keeps_bucket_and_suffix_folds() {
		let port = |range, verdict| IrRule {
			matches: Match::Port { side: Side::Dst, range },
			stmts: Vec::new(),
			verdict,
		};
		let mut rules: Vec<_> = (1..=64)
			.map(|p| port(p..=p, if p % 2 == 0 { Verdict::Drop } else { Verdict::Return }))
			.collect();
		rules[2].verdict = Verdict::Drop; // A same-verdict bucket starts at rule 1.
		rules.push(port(1..=64, Verdict::Return));
		rules.push(port(100..=100, Verdict::Drop));
		let mut sets = Vec::new();
		let mut maps = Vec::new();
		assert!(matches!(crate::port_map::try_port_vmap(&mut rules, &mut maps), Err(64)));
		crate::port_map::CANDIDATE_CHECKS.set(0);
		let (out, _) = optimize_rules(rules, &mut sets, &mut maps);
		assert_eq!(
			crate::port_map::CANDIDATE_CHECKS.get(),
			2,
			"only the full run and the disjoint suffix should be checked"
		);
		assert_eq!(out.len(), 63);
		assert!(matches!(out[1].matches, Match::InSet { .. }));
		assert!(matches!(out[62].verdict, Verdict::Map(0)));
		assert_eq!(maps[0].entries[0].0, 1..=64);
		assert_eq!(maps[0].entries[1].0, 100..=100);
	}
}
