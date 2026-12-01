//! One lifetime of a fresh (association ID, packet ID), with no intervening
//! eviction. Every arrival comes from this packet's successful sender plan.
//! The arrival order can include duplicates before completion.
use vstd::prelude::*;

use super::open_vacant;
use crate::udp::{
	Bytes,
	send_plan::DatagramPlan,
	slots::update_target,
	spec::{empty_count, joined},
};

#[rustfmt::skip]
verus! {

spec fn expected<A>(plan: &DatagramPlan<A>, i: int) -> Seq<u8> {
    plan.payload@.subrange(plan.boundary(i), plan.boundary(i + 1))
}

proof fn join_planned_slots<A>(plan: &DatagramPlan<A>, parts: Seq<Option<Bytes>>, n: nat)
    requires
        n <= parts.len(),
        forall|i: int| 0 <= i < parts.len() ==> ((#[trigger] parts[i]) matches Some(b)
            && b@ == expected(plan, i)),
    ensures joined(parts, n) == plan.joined(n),
    decreases n,
{
    if n > 0 {
        join_planned_slots(plan, parts, (n - 1) as nat);
        assert(parts[n - 1].is_some());
    }
}

// The two packet readers substitute the same placeholder for an absent address.
// Address equality is abstract; this also covers the placeholder as a real target.
fn planned_roundtrip<'a, A>(
    plan: &DatagramPlan<'a, A>,
    order: &[u8],
    placeholder: &'a A,
    target_is_placeholder: bool,
) -> (out: Option<(Bytes, &'a A)>)
    requires
        plan.valid(),
        plan.joined(plan.total as nat) == plan.payload@,
        target_is_placeholder == (plan.target == placeholder),
        forall|j: int| 0 <= j < order.len() ==> (#[trigger] order@[j]) < plan.total,
        forall|id: u8| id < plan.total ==> order@.contains(id),
    ensures
        out matches Some((bytes, target)) && bytes@ == plan.payload@ && target == plan.target,
{
    let mut slots = open_vacant(plan.total);
    let mut target = placeholder;
    let mut pos = 0usize;
    while pos < order.len()
        invariant
            plan.valid(),
            plan.joined(plan.total as nat) == plan.payload@,
            target_is_placeholder == (plan.target == placeholder),
            forall|j: int| 0 <= j < order.len() ==> (#[trigger] order@[j]) < plan.total,
            pos <= order.len(),
            slots.parts.len() == plan.total,
            slots.missing == empty_count(slots.parts@, slots.parts@.len()),
            exists|id: int| 0 <= id < plan.total && (#[trigger] slots.parts@[id]).is_none(),
            forall|id: int| 0 <= id < plan.total ==> {
                let part = #[trigger] slots.parts@[id];
                &&& part.is_some() == order@.take(pos as int).contains(id as u8)
                &&& part matches Some(b) ==> b@ == expected(plan, id)
            },
            target == (if slots.parts@[0].is_some() { plan.target } else { placeholder }),
        decreases order.len() - pos,
    {
        let id = order[pos];
        let fragment = plan.fragment(id);
        let (incoming, absent_or_placeholder) = match fragment.target {
            Some(addr) => (addr, target_is_placeholder),
            None => (placeholder, true),
        };
        if pos == 0 {
            // The vacant map entry takes the first arrival's address.
            target = incoming;
        } else {
            update_target(&mut target, fragment.id, incoming, absent_or_placeholder);
        }
        let bytes = vstd::slice::slice_to_vec(fragment.payload);
        let complete = slots.insert(fragment.id, bytes);
        proof {
            let prefix = order@.take(pos as int);
            assert(order@.take(pos + 1) =~= prefix.push(id));
            assert forall|i: int| 0 <= i < plan.total implies {
                let part = #[trigger] slots.parts@[i];
                &&& part.is_some() == prefix.push(id).contains(i as u8)
                &&& part matches Some(b) ==> b@ == expected(plan, i)
            } by {
                vstd::seq_lib::lemma_seq_contains_after_push(prefix, id, i as u8);
            }
        }
        if complete {
            proof {
                assert forall|i: int| 0 <= i < slots.parts.len() implies
                    (#[trigger] slots.parts@[i]) matches Some(b) && b@ == expected(plan, i) by {};
                join_planned_slots(plan, slots.parts@, slots.parts@.len());
            }
            let mut packet = Vec::new();
            slots.append_to(&mut packet);
            return Some((packet, target));
        }
        pos += 1;
    }
    proof {
        assert(order@.take(pos as int) =~= order@);
        let missing = choose|i: int| 0 <= i < plan.total && (#[trigger] slots.parts@[i]).is_none();
        assert(order@.contains(missing as u8));
    }
    None
}

} // verus!
