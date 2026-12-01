//! Whole-program induction. Each chain scan uses the compiler's partition,
//! and a Jump or Goto enters a chain with one less unit of depth.
use vstd::prelude::*;

use crate::{
	equivalence::{aligned, compile_contract, compiles, partition},
	matches::{Effect, Test},
	model::{Ruleset, Verdict},
	routing::{
		self, Ports, Resolution, bounded, chain_result, choice, evaluator, legal_matches, locate, route_result, unmap,
		unmap_extended, verdict_result,
	},
	scan_equivalence::{self as folds, same},
};

#[rustfmt::skip]
verus! {

// A legal map reference resolves along a finite path for these ports. A path
// may point forward or backward in the table, or end in a missing key.
pub(crate) open spec fn legal(rs: Ruleset, ports: Ports) -> bool {
    &&& rs.entry < rs.chains.len()
    &&& legal_matches(rs)
    &&& forall|id: usize| id < rs.maps.len() ==>
        #[trigger] bounded(rs.maps@, Verdict::Map(id), ports, rs.maps@.len())
    &&& forall|c: int| 0 <= c < rs.chains.len() ==>
        bounded(rs.maps@, (#[trigger] rs.chains@[c]).policy, ports, rs.maps@.len())
    &&& forall|c: int, i: int| 0 <= c < rs.chains.len() && 0 <= i < rs.chains@[c].rules.len() ==>
        bounded(rs.maps@, (#[trigger] rs.chains@[c].rules@[i]).verdict, ports, rs.maps@.len())
}

struct Comparison<'a> {
    before: Ruleset,
    after: Ruleset,
    typed: Test<'a>,
    effect: Effect,
    ports: Ports,
}

impl Comparison<'_> {
    spec fn valid(self) -> bool {
        aligned(self.before, self.after) && legal(self.before, self.ports)
            && folds::port_context(self.typed, self.ports)
    }

    spec fn test(self, rs: Ruleset) -> routing::Test {
        evaluator(rs.sets@, self.typed, self.effect)
    }

    spec fn apply(self, rs: Ruleset, depth: nat) -> routing::Apply {
        routing::apply_at(rs, depth, self.test(rs), self.ports)
    }

    spec fn chain(self, rs: Ruleset, id: usize, depth: nat, s: int) -> folds::Outcome {
        chain_result(rs, id, depth, s, self.test(rs), self.ports)
    }

    spec fn permitted(self, v: Verdict) -> bool {
        bounded(self.before.maps@, v, self.ports, self.before.maps@.len())
    }

    proof fn names(self, name: String, i: int)
        requires self.valid(), i >= 0,
        ensures locate(self.before.chains@, name, i) == locate(self.after.chains@, name, i),
        decreases self.before.chains.len() - i,
    {
        if i < self.before.chains.len() {
            assert(self.before.chains@[i].name == self.after.chains@[i].name);
            self.names(name, i + 1);
        }
    }

    // One added map lookup must consume no chain depth. The compiled table
    // has one extra slot of map fuel for each appended map.
    proof fn expand_maps(self, depth: nat)
        requires self.valid(),
        ensures folds::expands(self.after.maps@, self.ports, self.apply(self.after, depth), |v| self.permitted(v)),
    {
        let a = self.before.maps@;
        let b = self.after.maps@;
        let f = self.apply(self.after, depth);
        assert forall|id: usize, s: int| #![trigger f(Verdict::Map(id), s)]
            id < b.len() && (match choice(b[id as int], self.ports) {Some(v) => self.permitted(*v), None => true})
            implies same(f(Verdict::Map(id), s), match choice(b[id as int], self.ports) {
                Some(v) => f(*v, s), None => (Resolution::Fallthrough, s),
            }) by {
            if let Some(v) = choice(b[id as int], self.ports) {
                if id < a.len() {
                    assert(a[id as int] == b[id as int]);
                    assert(bounded(a, Verdict::Map(id), self.ports, a.len()));
                    unmap_extended(a, b, *v, self.ports, (a.len()-1) as nat, (b.len()-1) as nat);
                    unmap_extended(a, b, *v, self.ports, (a.len()-1) as nat, b.len());
                } else {
                    unmap_extended(a, b, *v, self.ports, a.len(), (b.len()-1) as nat);
                    unmap_extended(a, b, *v, self.ports, a.len(), b.len());
                }
                assert(unmap(b, Verdict::Map(id), self.ports, b.len()) == unmap(b, *v, self.ports, b.len()));
            }
        }
    }

    proof fn chain_agrees(self, id: usize, depth: nat, s: int)
        requires self.valid(),
        ensures same(self.chain(self.before, id, depth, s), self.chain(self.after, id, depth, s)),
        decreases depth, 0int,
    {
        if depth == 0 || id >= self.before.chains.len() { return; }
        let a = self.before;
        let b = self.after;
        let old = a.chains@[id as int];
        let new = b.chains@[id as int];
        let d = (depth-1) as nat;
        let f = self.apply(a,d);
        let g = self.apply(b,d);
        let permit = |v| self.permitted(v);
        assert forall|i:int,n:int| 0<=i<old.rules.len() implies
            #[trigger] same(f(old.rules@[i].verdict,n),g(old.rules@[i].verdict,n)) by {
            self.verdict_agrees(old.rules@[i].verdict,d,n);
        }
        if id == a.entry {
            let cuts = choose|cuts: Seq<int>| #[trigger] partition(old.rules@,new.rules@,cuts,a.sets@,b.sets@,b.maps@);
            self.expand_maps(d);
            assert forall|v: Verdict, w: Verdict, n: int| #![trigger f(v,n), g(w,n)]
                crate::optimize::same_terminal(v,w) implies same(f(v,n),g(w,n)) && !(f(v,n).0 is Fallthrough) by {
                match v { Verdict::Forward(_) | Verdict::Reject(_) | Verdict::Drop | Verdict::Return => {}, _ => {} }
            }
            folds::scan_equivalent(old.rules@,new.rules@,cuts,a.sets@,b.sets@,b.maps@,
                self.typed,self.effect,self.ports,s,f,g,permit);
        } else {
            assert(old == new);
            folds::unchanged(old.rules@,a.sets@,b.sets@,self.typed,self.effect,s,f,g);
        }
        assert(folds::check(a.sets@,self.typed,self.effect) =~= self.test(a));
        assert(folds::check(b.sets@,self.typed,self.effect) =~= self.test(b));
    }

    proof fn verdict_agrees(self, v: Verdict, depth: nat, s: int)
        requires self.valid(), self.permitted(v),
        ensures same(self.apply(self.before,depth)(v,s), self.apply(self.after,depth)(v,s)),
        decreases depth, 1int,
    {
        let a = self.before;
        let b = self.after;
        unmap_extended(a.maps@,b.maps@,v,self.ports,a.maps@.len(),b.maps@.len());
        match unmap(a.maps@,v,self.ports,a.maps@.len()) {
            Some(Verdict::Jump(name)) | Some(Verdict::Goto(name)) => {
                self.names(name,0);
                if let Some(id) = locate(a.chains@,name,0) {
                    self.chain_agrees(id,depth,s);
                }
            }
            _ => {},
        }
    }
}

// compile establishes compiles. The verified interpreter returns route_result;
// both the action (including its text) and the final callback state agree.
pub(crate) proof fn compiled_route(before: Ruleset, after: Ruleset, p: Test, e: Effect, ports: Ports, s: int)
    requires compiles(before, after), legal(before, ports), folds::port_context(p, ports),
    ensures
        routing::legal_matches(after),
        same(route_result(before,s,evaluator(before.sets@,p,e),ports),
             route_result(after,s,evaluator(after.sets@,p,e),ports)),
{
    compile_contract(before,after);
    crate::equivalence::compiled_matches(before,after);
    let pair = Comparison { before, after, typed: p, effect: e, ports };
    let depth = routing::MAX_CHAIN_DEPTH as nat;
    pair.chain_agrees(before.entry,depth,s);
    let a = pair.chain(before,before.entry,depth,s);
    if a.0 is Fallthrough || a.0 is Returned {
        assert(before.chains@[before.entry as int].policy == after.chains@[after.entry as int].policy);
        pair.verdict_agrees(before.chains@[before.entry as int].policy,(depth-1) as nat,a.1);
    }
}

} // verus!
