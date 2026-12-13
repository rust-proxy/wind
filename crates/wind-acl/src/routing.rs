//! Shared chain interpreter. Chain calls consume depth, while resolving a port
//! map consumes only map fuel. A finite map path visits each map at most once.
use vstd::prelude::*;

use crate::{
	matches::{self, Leaf, PredicateOracle, TypedFields},
	model::{Chain, Ruleset, Side, Verdict, VerdictMap},
	port_map::lookup,
};

#[cfg(verus_only)]
mod spec;
#[cfg(verus_only)]
pub(crate) use spec::*;

#[rustfmt::skip]
verus! {

pub(crate) const MAX_CHAIN_DEPTH: usize = 64;
pub(crate) type Ports = (Option<u16>, Option<u16>);

pub(crate) enum Resolution<T = String> {
    Forward(T),
    Reject(T),
    Drop,
    Fallthrough,
    Returned,
    InvalidMap,
}

pub(crate) fn key(ports: Ports, side: Side) -> (k: Option<u16>)
    ensures k == port(ports,side),
{
    match side { Side::Src => ports.0, Side::Dst => ports.1 }
}

} // verus!

#[cfg_attr(verus_only, verus_spec(result =>
	requires rs.entry < rs.chains.len(), legal_matches(*rs), matches::fixed(typed),
	ensures
		final(env).effect() == old(env).effect(),
		(owned(result), final(env).state()) == route_result(*rs, old(env).state(),
			evaluator(rs.sets@, matches::interp(typed), old(env).effect()), ports),
))]
pub(crate) fn route<'a, F: Fn(Leaf<'a>) -> bool, O: PredicateOracle>(
	rs: &'a Ruleset,
	ports: Ports,
	typed: &TypedFields<F>,
	env: &mut O,
) -> Resolution<&'a String> {
	match eval_chain(rs, rs.entry, MAX_CHAIN_DEPTH, ports, typed, env) {
		Resolution::Fallthrough | Resolution::Returned => {
			match eval_verdict(rs, &rs.chains[rs.entry].policy, MAX_CHAIN_DEPTH - 1, ports, typed, env) {
				result @ (Resolution::Forward(_) | Resolution::Reject(_) | Resolution::InvalidMap) => result,
				_ => Resolution::Fallthrough,
			}
		}
		other => other,
	}
}

#[cfg_attr(verus_only, verus_spec(r =>
	requires legal_matches(*rs), matches::fixed(typed),
	ensures
		final(env).effect() == old(env).effect(),
		(owned(r), final(env).state()) == verdict_result(*rs, *verdict, fuel as nat, old(env).state(),
			evaluator(rs.sets@, matches::interp(typed), old(env).effect()), ports),
	decreases fuel, 1int,
))]
fn eval_verdict<'a, F: Fn(Leaf<'a>) -> bool, O: PredicateOracle>(
	rs: &'a Ruleset,
	verdict: &'a Verdict,
	fuel: usize,
	ports: Ports,
	typed: &TypedFields<F>,
	env: &mut O,
) -> Resolution<&'a String> {
	let Ok(value) = resolve_maps(&rs.maps, verdict, ports) else {
		return Resolution::InvalidMap;
	};
	match value {
		Some(Verdict::Forward(outbound)) => Resolution::Forward(outbound),
		Some(Verdict::Reject(reason)) => Resolution::Reject(reason),
		Some(Verdict::Drop) => Resolution::Drop,
		Some(Verdict::Return) => Resolution::Returned,
		Some(Verdict::Jump(name)) => match find_chain(&rs.chains, name) {
			None => Resolution::Fallthrough,
			Some(chain) => match eval_chain(rs, chain, fuel, ports, typed, env) {
				Resolution::Returned => Resolution::Fallthrough,
				other => other,
			},
		},
		Some(Verdict::Goto(name)) => match find_chain(&rs.chains, name) {
			None => Resolution::Fallthrough,
			Some(chain) => eval_chain(rs, chain, fuel, ports, typed, env),
		},
		_ => Resolution::Fallthrough,
	}
}

#[rustfmt::skip]
verus! {

fn resolve_maps<'a>(maps: &'a [VerdictMap], original: &'a Verdict, ports: Ports) -> (out: Result<Option<&'a Verdict>, ()>)
    ensures
        out.is_ok() == bounded(maps@,*original,ports,maps@.len()),
        out matches Ok(value) ==> (match value {Some(v) => Some(*v), None => None}) == unmap(maps@,*original,ports,maps@.len()),
{
    let mut left = maps.len();
    let mut verdict = original;
    loop
        invariant
            unmap(maps@,*original,ports,maps@.len()) == unmap(maps@,*verdict,ports,left as nat),
            bounded(maps@,*original,ports,maps@.len()) == bounded(maps@,*verdict,ports,left as nat),
        decreases left,
    {
        let Verdict::Map(index) = verdict else { return Ok(Some(verdict)); };
        if left == 0 || *index >= maps.len() { return Err(()); }
        let map = &maps[*index];
        let key = key(ports,map.side);
        let chosen = lookup(map,key);
        proof { choice_selected(*map,ports); choice_unique(*map,key,chosen,choice(*map,ports)); }
        let Some(next) = chosen else { return Ok(None); };
        verdict = next;
        left -= 1;
    }
}

fn find_chain(chains: &[Chain], name: &String) -> (out: Option<usize>)
    ensures out == locate(chains@,*name,0),
{
    let mut i = 0;
    while i < chains.len()
        invariant i <= chains.len(), locate(chains@,*name,0) == locate(chains@,*name,i as int),
        decreases chains.len() - i,
    {
        if &chains[i].name == name { return Some(i); }
        i += 1;
    }
    None
}

#[verifier::loop_isolation(false)]
fn eval_chain<'a, F: Fn(Leaf<'a>) -> bool, O: PredicateOracle>(
    rs: &'a Ruleset, chain: usize, fuel: usize, ports: Ports, typed: &TypedFields<F>, env: &mut O,
) -> (r: Resolution<&'a String>)
    requires legal_matches(*rs), matches::fixed(typed),
    ensures
        final(env).effect() == old(env).effect(),
        (owned(r),final(env).state()) == chain_result(*rs,chain,fuel as nat,old(env).state(),
            evaluator(rs.sets@,matches::interp(typed),old(env).effect()),ports),
    decreases fuel, 0int,
{
    if fuel == 0 || chain >= rs.chains.len() { return Resolution::Fallthrough; }
    let rules = &rs.chains[chain].rules;
    let ghost test = evaluator(rs.sets@,matches::interp(typed),env.effect());
    let ghost apply = apply_at(*rs,(fuel-1) as nat,test,ports);
    let ghost pending = scan(rules@,env.state(),test,apply);
    proof {
        assert(rules@.skip(0) =~= rules@);
        reveal_with_fuel(chain_result, 2);
        assert(pending == chain_result(*rs,chain,fuel as nat,env.state(),test,ports));
    }
    let mut i = 0;
    while i < rules.len()
        invariant
            i <= rules.len(),
            env.effect() == old(env).effect(),
            scan(rules@.skip(i as int),env.state(),test,apply) == pending,
        decreases rules.len() - i,
    {
        let rule = &rules[i];
        let ghost state = env.state();
        proof {
            assert(rules@.skip(i as int).first() == *rule);
            assert(rules@.skip(i as int).drop_first() =~= rules@.skip(i+1));
            assert(matches::valid(rule.matches,rs.sets.len() as int));
        }
        if matches::evaluate(&rule.matches,&rs.sets,typed,env) {
            match eval_verdict(rs,&rule.verdict,fuel-1,ports,typed,env) {
                Resolution::Fallthrough => {},
                other => return other,
            }
        }
        i += 1;
    }
    Resolution::Fallthrough
}

} // verus!
