//! Shared chain interpreter. Chain calls consume depth, while resolving a port
//! map consumes only map fuel. A finite map path visits each map at most once.
use vstd::prelude::*;

use crate::{
	model::{Chain, Ruleset, Side, Verdict, VerdictMap},
	port_map::lookup,
};
#[cfg(verus_only)]
use crate::{
	model::{IrRule, Match},
	port_map::{hits, selected},
};

#[rustfmt::skip]
verus! {

pub(crate) const MAX_CHAIN_DEPTH: usize = 64;
pub(crate) type Ports = (Option<u16>, Option<u16>);
#[cfg(verus_only)]
pub(crate) type Test = spec_fn(Match, int) -> (bool, int);
#[cfg(verus_only)]
pub(crate) type Apply = spec_fn(Verdict, int) -> (Resolution, int);

pub(crate) enum Resolution {
    Forward(String),
    Reject(String),
    Drop,
    Fallthrough,
    Returned,
    InvalidMap,
}

pub(crate) open spec fn same_resolution(a: Resolution, b: Resolution) -> bool {
    match (a, b) {
        (Resolution::Forward(x), Resolution::Forward(y))
        | (Resolution::Reject(x), Resolution::Reject(y)) => x@ == y@,
        _ => a == b,
    }
}

pub(crate) open spec fn scan(rules: Seq<IrRule>, s: int, test: Test, apply: Apply) -> (Resolution, int)
    decreases rules.len(),
{
    if rules.len() == 0 {
        (Resolution::Fallthrough, s)
    } else {
        let rule = rules.first();
        let (hit, next) = test(rule.matches, s);
        let (verdict, after) = if hit { apply(rule.verdict, next) } else { (Resolution::Fallthrough, next) };
        if verdict is Fallthrough { scan(rules.drop_first(), after, test, apply) } else { (verdict, after) }
    }
}

pub(crate) open spec fn port(ports: Ports, side: Side) -> Option<u16> {
    match side { Side::Src => ports.0, Side::Dst => ports.1 }
}

pub(crate) fn key(ports: Ports, side: Side) -> (k: Option<u16>)
    ensures k == port(ports,side),
{
    match side { Side::Src => ports.0, Side::Dst => ports.1 }
}

pub(crate) open spec fn choice<'a>(map: VerdictMap, ports: Ports) -> Option<&'a Verdict> {
    choose|v: Option<&Verdict>| selected(map, port(ports, map.side), v)
}

proof fn choice_unique(map: VerdictMap, key: Option<u16>, a: Option<&Verdict>, b: Option<&Verdict>)
    requires selected(map, key, a), selected(map, key, b),
    ensures a == b,
{
    if exists|i: int| 0 <= i < map.entries.len() && hits((#[trigger] map.entries@[i]).0, key) {
        let i = choose|i:int| 0 <= i < map.entries.len() && hits((#[trigger] map.entries@[i]).0,key) &&
            a == Some(&map.entries@[i].1) && (forall|j:int| 0 <= j < i ==> !hits((#[trigger] map.entries@[j]).0,key));
        let j = choose|j:int| 0 <= j < map.entries.len() && hits((#[trigger] map.entries@[j]).0,key) &&
            b == Some(&map.entries@[j].1) && (forall|i:int| 0 <= i < j ==> !hits((#[trigger] map.entries@[i]).0,key));
        assert(i == j);
    }
}

proof fn first_hit(map: VerdictMap, key: Option<u16>, hit: int) -> (i:int)
    requires 0 <= hit < map.entries.len(), hits(map.entries@[hit].0,key),
    ensures 0 <= i <= hit, hits(map.entries@[i].0,key),
        forall|j:int| 0 <= j < i ==> !hits((#[trigger] map.entries@[j]).0,key),
    decreases hit,
{
    if exists|j:int| 0 <= j < hit && hits((#[trigger] map.entries@[j]).0,key) {
        first_hit(map,key,choose|j:int| 0 <= j < hit && hits((#[trigger] map.entries@[j]).0,key))
    } else { hit }
}

pub(crate) proof fn choice_selected(map: VerdictMap, ports: Ports)
    ensures selected(map, port(ports, map.side), choice(map, ports)),
{
    let key = port(ports, map.side);
    if exists|i: int| 0 <= i < map.entries.len() && hits((#[trigger] map.entries@[i]).0, key) {
        let some = choose|i:int| 0 <= i < map.entries.len() && hits((#[trigger] map.entries@[i]).0,key);
        let i = first_hit(map,key,some);
        assert(selected(map,key,Some(&map.entries@[i].1)));
    } else {
        let value = match map.default { Some(d) => Some(&d), None => None };
        assert(selected(map,key,value));
    }
}

pub(crate) open spec fn bounded(maps: Seq<VerdictMap>, v: Verdict, ports: Ports, fuel: nat) -> bool
    decreases fuel,
{
    match v {
        Verdict::Map(i) => fuel > 0 && i < maps.len() && match choice(maps[i as int],ports) {
            Some(next) => bounded(maps,*next,ports,(fuel-1) as nat),
            None => true,
        },
        _ => true,
    }
}

pub(crate) open spec fn unmap(maps: Seq<VerdictMap>, v: Verdict, ports: Ports, fuel: nat) -> Option<Verdict>
    decreases fuel,
{
    match v {
        Verdict::Map(i) => if fuel == 0 || i >= maps.len() { None } else {
            match choice(maps[i as int],ports) {
                Some(next) => unmap(maps,*next,ports,(fuel-1) as nat),
                None => None,
            }
        },
        _ => Some(v),
    }
}

pub(crate) proof fn unmap_extended(maps: Seq<VerdictMap>, more: Seq<VerdictMap>, v: Verdict, ports: Ports, n: nat, m: nat)
    requires maps.is_prefix_of(more), bounded(maps,v,ports,n), n <= m,
    ensures unmap(maps,v,ports,n) == unmap(more,v,ports,m), bounded(more,v,ports,m),
    decreases n,
{
    if let Verdict::Map(i) = v {
        assert(maps[i as int] == more[i as int]);
        if let Some(next) = choice(maps[i as int], ports) {
            unmap_extended(maps,more,*next,ports,(n-1) as nat,(m-1) as nat);
        }
    }
}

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

pub(crate) open spec fn locate(chains: Seq<Chain>, name: String, i: int) -> Option<usize>
    decreases chains.len() - i,
{
    if i < 0 || i >= chains.len() { None }
    else if chains[i].name@ == name@ { Some(i as usize) }
    else { locate(chains,name,i+1) }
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

pub(crate) open spec fn chain_result(rs: Ruleset, chain: usize, fuel: nat, s: int, test: Test, ports: Ports) -> (Resolution,int)
    decreases fuel, 0int,
{
    if fuel == 0 || chain >= rs.chains.len() { (Resolution::Fallthrough,s) } else {
        scan(rs.chains@[chain as int].rules@,s,test,apply_at(rs,(fuel-1) as nat,test,ports))
    }
}

pub(crate) open spec fn apply_at(rs: Ruleset, fuel: nat, test: Test, ports: Ports) -> Apply
    decreases fuel, 2int,
{
    |v,s| verdict_result(rs,v,fuel,s,test,ports)
}

pub(crate) open spec fn verdict_result(rs: Ruleset, v: Verdict, fuel: nat, s: int, test: Test, ports: Ports) -> (Resolution,int)
    decreases fuel, 1int,
{
    if !bounded(rs.maps@,v,ports,rs.maps@.len()) {
        (Resolution::InvalidMap,s)
    } else { match unmap(rs.maps@,v,ports,rs.maps@.len()) {
        Some(Verdict::Forward(n)) => (Resolution::Forward(n),s),
        Some(Verdict::Reject(n)) => (Resolution::Reject(n),s),
        Some(Verdict::Drop) => (Resolution::Drop,s),
        Some(Verdict::Return) => (Resolution::Returned,s),
        Some(Verdict::Jump(n)) => match locate(rs.chains@,n,0) {
            None => (Resolution::Fallthrough,s),
            Some(c) => {
                let (r,after) = chain_result(rs,c,fuel,s,test,ports);
                if r is Returned { (Resolution::Fallthrough,after) } else { (r,after) }
            },
        },
        Some(Verdict::Goto(n)) => match locate(rs.chains@,n,0) {
            None => (Resolution::Fallthrough,s),
            Some(c) => chain_result(rs,c,fuel,s,test,ports),
        },
        _ => (Resolution::Fallthrough,s),
    } }
}

pub(crate) open spec fn route_result(rs: Ruleset, s: int, test: Test, ports: Ports) -> (Resolution,int) {
    let (r,next) = chain_result(rs,rs.entry,MAX_CHAIN_DEPTH as nat,s,test,ports);
    if r is Fallthrough || r is Returned {
        let (policy,after) = verdict_result(rs,rs.chains@[rs.entry as int].policy,(MAX_CHAIN_DEPTH-1) as nat,next,test,ports);
        if policy is Forward || policy is Reject || policy is InvalidMap { (policy,after) } else { (Resolution::Fallthrough,after) }
    } else { (r,next) }
}

pub(crate) open spec fn legal_matches(rs: Ruleset) -> bool {
    forall|c:int,i:int| 0 <= c < rs.chains.len() && 0 <= i < rs.chains@[c].rules.len()
        ==> crate::matches::valid(#[trigger] rs.chains@[c].rules@[i].matches, rs.sets.len() as int)
}

pub(crate) open spec fn evaluator(sets: Seq<crate::model::NamedSet>, typed: crate::matches::Test, effect: crate::matches::Effect) -> Test {
    |m,s| crate::matches::eval_effect(m,sets,typed,effect,s)
}

#[verifier::loop_isolation(false)]
fn eval_chain<'a,F:Fn(crate::matches::Leaf<'a>)->bool,O:crate::matches::PredicateOracle>(
    rs: &'a Ruleset, chain: usize, fuel: usize, ports: Ports, typed: &crate::matches::TypedFields<F>, env: &mut O,
) -> (r: Resolution)
    requires legal_matches(*rs), crate::matches::fixed(typed),
    ensures
        final(env).effect() == old(env).effect(),
        (r,final(env).state()) == chain_result(*rs,chain,fuel as nat,old(env).state(),
            evaluator(rs.sets@,crate::matches::interp(typed),old(env).effect()),ports),
    decreases fuel, 0int,
{
    if fuel == 0 || chain >= rs.chains.len() { return Resolution::Fallthrough; }
    let rules = &rs.chains[chain].rules;
    let ghost test = evaluator(rs.sets@,crate::matches::interp(typed),env.effect());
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
            assert(crate::matches::valid(rule.matches,rs.sets.len() as int));
        }
        if crate::matches::evaluate(&rule.matches,&rs.sets,typed,env) {
            match eval_verdict(rs,&rule.verdict,fuel-1,ports,typed,env) {
                Resolution::Fallthrough => {},
                other => return other,
            }
        }
        i += 1;
    }
    Resolution::Fallthrough
}

fn eval_verdict<'a,F:Fn(crate::matches::Leaf<'a>)->bool,O:crate::matches::PredicateOracle>(
    rs: &'a Ruleset, verdict: &'a Verdict, fuel: usize, ports: Ports, typed: &crate::matches::TypedFields<F>, env: &mut O,
) -> (r: Resolution)
    requires legal_matches(*rs), crate::matches::fixed(typed),
    ensures
        final(env).effect() == old(env).effect(),
        (r,final(env).state()) == verdict_result(*rs,*verdict,fuel as nat,old(env).state(),
            evaluator(rs.sets@,crate::matches::interp(typed),old(env).effect()),ports),
    decreases fuel, 1int,
{
    let Ok(value) = resolve_maps(&rs.maps,verdict,ports) else {return Resolution::InvalidMap;};
    match value {
        Some(Verdict::Forward(o)) => Resolution::Forward(o.clone()),
        Some(Verdict::Reject(r)) => Resolution::Reject(r.clone()),
        Some(Verdict::Drop) => Resolution::Drop,
        Some(Verdict::Return) => Resolution::Returned,
        Some(Verdict::Jump(n)) => match find_chain(&rs.chains,n) {
            None => Resolution::Fallthrough,
            Some(c) => match eval_chain(rs,c,fuel,ports,typed,env) {
                Resolution::Returned => Resolution::Fallthrough,
                other => other,
            }
        },
        Some(Verdict::Goto(n)) => match find_chain(&rs.chains,n) {
            None => Resolution::Fallthrough,
            Some(c) => eval_chain(rs,c,fuel,ports,typed,env),
        },
        _ => Resolution::Fallthrough,
    }
}

pub(crate) fn route<'a,F:Fn(crate::matches::Leaf<'a>)->bool,O:crate::matches::PredicateOracle>(
    rs: &'a Ruleset, ports: Ports, typed: &crate::matches::TypedFields<F>, env: &mut O,
) -> (result: Resolution)
    requires rs.entry < rs.chains.len(), legal_matches(*rs), crate::matches::fixed(typed),
    ensures
        final(env).effect() == old(env).effect(),
        (result,final(env).state()) == route_result(*rs,old(env).state(),
            evaluator(rs.sets@,crate::matches::interp(typed),old(env).effect()),ports),
{
    match eval_chain(rs,rs.entry,MAX_CHAIN_DEPTH,ports,typed,env) {
        Resolution::Fallthrough | Resolution::Returned =>
            match eval_verdict(rs,&rs.chains[rs.entry].policy,MAX_CHAIN_DEPTH-1,ports,typed,env) {
                r @ Resolution::Forward(_) | r @ Resolution::Reject(_) | r @ Resolution::InvalidMap => r,
                _ => Resolution::Fallthrough,
            },
        other => other,
    }
}

} // verus!
