use vstd::prelude::*;

use super::{MAX_CHAIN_DEPTH, Ports, Resolution};
use crate::{
	model::{Chain, IrRule, Match, Ruleset, Side, Verdict, VerdictMap},
	port_map::{hits, selected},
};

verus! {

pub(crate) type Test = spec_fn(Match, int) -> (bool, int);
pub(crate) type Apply = spec_fn(Verdict, int) -> (Resolution, int);

// Relate the interpreter's borrowed strings to the value-based model.
pub(crate) open spec fn owned(r: Resolution<&String>) -> Resolution {
	match r {
		Resolution::Forward(s) => Resolution::Forward(*s),
		Resolution::Reject(s) => Resolution::Reject(*s),
		Resolution::Drop => Resolution::Drop,
		Resolution::Fallthrough => Resolution::Fallthrough,
		Resolution::Returned => Resolution::Returned,
		Resolution::InvalidMap => Resolution::InvalidMap,
	}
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

pub(crate) open spec fn choice<'a>(map: VerdictMap, ports: Ports) -> Option<&'a Verdict> {
	choose|v: Option<&Verdict>| selected(map, port(ports, map.side), v)
}

pub(super) proof fn choice_unique(map: VerdictMap, key: Option<u16>, a: Option<&Verdict>, b: Option<&Verdict>)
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

pub(crate) open spec fn locate(chains: Seq<Chain>, name: String, i: int) -> Option<usize>
	decreases chains.len() - i,
{
	if i < 0 || i >= chains.len() { None }
	else if chains[i].name@ == name@ { Some(i as usize) }
	else { locate(chains,name,i+1) }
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

} // verus!
