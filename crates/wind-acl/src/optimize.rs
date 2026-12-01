//! The order-preserving optimizer (<https://rust-proxy.github.io/wind/acl-ir/> §7).
//!
//! The ordered rule list is ground truth; sets and verdict maps are unordered
//! and are only introduced when provably order-invariant:
//!
//! * **Pass 1** — a contiguous run of typed domain, IP, or port leaves with
//!   identical `(stmts, verdict)` becomes one set-backed disjunction. Other
//!   leaves retain their position and short-circuit order.
//! * **Pass 2** — a contiguous run of single `Port` leaves on one side with
//!   *differing* verdicts becomes a verdict map, but only when the port ranges
//!   are pairwise disjoint (so at most one entry can match and order is
//!   unobservable).
//!
//! Anything not provably foldable stays an ordered rule, so the optimizer can
//! never change routing — at worst it folds less.

use crate::model::{Chain, IrRule, Match, NamedSet, Ruleset, VerdictMap};

/// Optimize a ruleset's entry chain. Other chains (none in the degenerate
/// embedding) are passed through unchanged.
pub fn compile(rs: Ruleset) -> Ruleset {
	let Ruleset {
		mut sets,
		mut maps,
		chains,
		entry,
	} = rs;

	let mut out_chains = Vec::with_capacity(chains.len());
	for (idx, chain) in chains.into_iter().enumerate() {
		if idx == entry {
			out_chains.push(optimize_chain(chain, &mut sets, &mut maps));
		} else {
			out_chains.push(chain);
		}
	}

	Ruleset {
		sets,
		maps,
		chains: out_chains,
		entry,
	}
}

fn optimize_chain(chain: Chain, sets: &mut Vec<NamedSet>, maps: &mut Vec<VerdictMap>) -> Chain {
	let mut rules = chain.rules;
	let mut out: Vec<IrRule> = Vec::new();
	let mut i = 0;

	while i < rules.len() {
		// Pass 1: longest contiguous run of identical (stmts, verdict).
		let j = run_end(&rules, i, |a, b| {
			crate::bucket::bucketable(&a.matches)
				&& crate::bucket::bucketable(&b.matches)
				&& a.stmts == b.stmts
				&& a.verdict == b.verdict
		});
		if j - i >= 2 {
			out.push(crate::bucket::bucket_same_verdict(&mut rules[i..j], sets));
			i = j;
			continue;
		}

		// Pass 2: longest contiguous run of single Port leaves on one side.
		let k = run_end(&rules, i, same_port_side_single_leaf);
		if k - i >= 2 {
			if let Some(rule) = crate::port_map::try_port_vmap(&mut rules[i..k], maps) {
				out.push(rule);
				i = k;
				continue;
			}
		}

		out.push(rules[i].clone());
		i += 1;
	}

	Chain {
		name: chain.name,
		policy: chain.policy,
		rules: out,
	}
}

/// Return the end index (exclusive) of the maximal run starting at `start` for
/// which `pred(rules[start], rules[m])` holds for every `m` in the run.
fn run_end(rules: &[IrRule], start: usize, pred: impl Fn(&IrRule, &IrRule) -> bool) -> usize {
	let anchor = &rules[start];
	let mut m = start + 1;
	while m < rules.len() && pred(anchor, &rules[m]) {
		m += 1;
	}
	m
}

fn same_port_side_single_leaf(a: &IrRule, b: &IrRule) -> bool {
	match (&a.matches, &b.matches) {
		(Match::Port { side: sa, .. }, Match::Port { side: sb, .. }) => crate::port_map::same_side(*sa, *sb),
		_ => false,
	}
}
