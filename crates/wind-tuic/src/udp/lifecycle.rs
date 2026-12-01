//! One receiver's incomplete groups at the boundary of a mutex operation.
//! A history begins at the actual removal of an entry. It records local
//! arrivals; the wire header carries no sender generation.
use vstd::prelude::*;

mod roundtrip;

use super::{
	Bytes, Instant,
	eviction::within_lifetime,
	slots::FragmentSlots,
	spec::{empty_count, joined},
};

#[rustfmt::skip]
verus! {

type Key = (u16, u16);

type Arrival = (u8, Bytes);

struct Group {
    updated: Instant,
    parts: Seq<Option<Bytes>>,
}

type Table = Map<Key, Group>;

// Instant::elapsed saturates at zero and retain samples the clock per entry.
spec fn elapsed(sample: Instant, last_update: Instant) -> u128 {
    if sample >= last_update {
        (sample - last_update) as u128
    } else {
        0
    }
}

spec fn cleanup(groups: Table, sampled: spec_fn(Key) -> Instant, lifetime: u128) -> Table {
    Map::new(
        groups.dom().filter(
            |k: Key| within_lifetime(elapsed(sampled(k), groups[k].updated), lifetime),
        ),
        |k: Key| groups[k],
    )
}

pub(super) open spec fn oldest_from(
    best: Option<(Key, Instant)>,
    visits: Seq<(Key, Instant)>,
) -> Option<(Key, Instant)>
    decreases visits.len(),
{
    if visits.len() == 0 {
        best
    } else {
        let next = visits.first();
        let winner = match best {
            Some(prev) if prev.1 <= next.1 => best,
            _ => Some(next),
        };
        oldest_from(winner, visits.drop_first())
    }
}

proof fn minimum(best: Option<(Key, Instant)>, visits: Seq<(Key, Instant)>)
    requires
        best.is_some() || visits.len() > 0,
    ensures
        ({
            let out = oldest_from(best, visits);
            &&& out.is_some()
            &&& (out == best || visits.contains(out.unwrap()))
            &&& best.is_some() ==> out.unwrap().1 <= best.unwrap().1
            &&& forall|i: int| 0 <= i < visits.len() ==> out.unwrap().1 <= (#[trigger] visits[i]).1
        }),
    decreases visits.len(),
{
    if visits.len() > 0 {
        let next = visits.first();
        let winner = match best {
            Some(prev) if prev.1 <= next.1 => best,
            _ => Some(next),
        };
        minimum(winner, visits.drop_first());
        assert(visits =~= seq![next] + visits.drop_first());
    }
}

spec fn updates(groups: Table, order: Seq<Key>) -> Seq<(Key, Instant)> {
    order.map(|_i, k| (k, groups[k].updated))
}

// HashMap may present tied timestamps in either order.
spec fn oldest(groups: Table, order: Seq<Key>) -> Key
    recommends
        order.len() > 0,
{
    oldest_from(None, updates(groups, order)).unwrap().0
}

// From a bounded table and positive capacity, one removal suffices for a
// vacant key. Updating an existing key consumes no additional capacity.
spec fn make_room(groups: Table, incoming: Key, capacity: nat, order: Seq<Key>) -> Table {
    if !groups.contains_key(incoming) && groups.dom().len() >= capacity && order.len() > 0 {
        groups.remove(oldest(groups, order))
    } else {
        groups
    }
}

spec fn traversal(groups: Table, order: Seq<Key>) -> bool {
    order.to_set() == groups.dom() && order.no_duplicates()
}

proof fn capacity_step(groups: Table, incoming: Key, capacity: nat, order: Seq<Key>)
    requires
        traversal(groups, order),
        0 < capacity,
        groups.dom().len() <= capacity,
    ensures
        ({
            let next = make_room(groups, incoming, capacity, order);
            &&& (groups.contains_key(incoming) || groups.dom().len() < capacity) ==> next == groups
            &&& !groups.contains_key(incoming) ==> !next.contains_key(incoming) && next.dom().len()
                < capacity
            &&& (!groups.contains_key(incoming) && groups.dom().len() == capacity) ==> {
                let victim = oldest(groups, order);
                &&& groups.contains_key(victim)
                &&& next == groups.remove(victim)
                &&& forall|k: Key|
                    groups.contains_key(k) ==> groups[victim].updated <= (
                    #[trigger] groups[k]).updated
            }
        }),
{
    if !groups.contains_key(incoming) && groups.dom().len() == capacity {
        if order.len() == 0 {
            assert(order.to_set() =~= Set::empty());
        }
        let visits = updates(groups, order);
        minimum(None, visits);
        let chosen = oldest_from(None, visits).unwrap();
        let pos = choose|i: int| 0 <= i < visits.len() && visits[i] == chosen;
        let victim = oldest(groups, order);
        assert(order[pos] == victim);
        assert(groups.contains_key(victim));
        assert forall|k: Key| groups.contains_key(k) implies groups[victim].updated <= (
        #[trigger] groups[k]).updated by {
            let i = order.index_of(k);
            assert(visits[i] == (k, groups[k].updated));
        }
        assert(groups.remove(victim).dom() =~= groups.dom().remove(victim));
    }
}

spec fn empty_parts(total: u8) -> Seq<Option<Bytes>> {
    Seq::new(total as nat, |_: int| None)
}

// Mirrors the occupied/vacant entry decision after making room for a key.
spec fn starting_parts(groups: Table, key: Key, total: u8) -> Seq<Option<Bytes>> {
    if groups.contains_key(key) {
        groups[key].parts
    } else {
        empty_parts(total)
    }
}

proof fn reuse_after_timeout(
    groups: Table,
    sampled: spec_fn(Key) -> Instant,
    lifetime: u128,
    key: Key,
    total: u8,
)
    requires
        groups.contains_key(key),
        elapsed(sampled(key), groups[key].updated) >= lifetime,
    ensures
        !cleanup(groups, sampled, lifetime).contains_key(key),
        starting_parts(cleanup(groups, sampled, lifetime), key, total) == empty_parts(total),
        forall|k: Key| #[trigger]
            groups.contains_key(k) && elapsed(sampled(k), groups[k].updated) < lifetime ==> cleanup(
                groups,
                sampled,
                lifetime,
            ).contains_key(k) && cleanup(groups, sampled, lifetime)[k] == groups[k],
{
}

spec fn after_admission(evicted: Table, incoming: Key, admitted: Option<Group>) -> Table {
    match admitted {
        Some(g) => evicted.insert(incoming, g),
        None => evicted,
    }
}

// Between the two admissions the incoming key may stay incomplete or complete
// immediately. Readmitting the victim can itself require a second eviction.
proof fn reuse_after_capacity(
    groups: Table,
    incoming: Key,
    capacity: nat,
    order: Seq<Key>,
    admitted: Option<Group>,
    next_order: Seq<Key>,
    total: u8,
)
    requires
        traversal(groups, order),
        0 < capacity == groups.dom().len(),
        !groups.contains_key(incoming),
        traversal(
            after_admission(make_room(groups, incoming, capacity, order), incoming, admitted),
            next_order,
        ),
    ensures
        ({
            let victim = oldest(groups, order);
            let evicted = make_room(groups, incoming, capacity, order);
            let before_reuse = after_admission(evicted, incoming, admitted);
            let reopened = make_room(before_reuse, victim, capacity, next_order);
            &&& !before_reuse.contains_key(victim)
            &&& !reopened.contains_key(victim)
            &&& reopened.dom().len() < capacity
            &&& starting_parts(reopened, victim, total) == empty_parts(total)
        }),
{
    capacity_step(groups, incoming, capacity, order);
    let evicted = make_room(groups, incoming, capacity, order);
    let before_reuse = after_admission(evicted, incoming, admitted);
    if admitted.is_some() {
        assert(before_reuse.dom() =~= evicted.dom().insert(incoming));
    }
    capacity_step(before_reuse, oldest(groups, order), capacity, next_order);
}

// Independent oracle: the latest payload for each ID among arrivals since
// this group was opened. No entry in the previous incarnation is an input.
spec fn latest(history: Seq<Arrival>, id: int) -> Option<Bytes>
    decreases history.len(),
{
    if history.len() == 0 {
        None
    } else if history.last().0 == id {
        Some(history.last().1)
    } else {
        latest(history.drop_last(), id)
    }
}

spec fn matches_history(parts: Seq<Option<Bytes>>, history: Seq<Arrival>) -> bool {
    forall|i: int| 0 <= i < parts.len() ==> (#[trigger] parts[i]) == latest(history, i)
}

// Base and induction step call the production slot code, including its
// completion decision. The ghost history adds no sender-side assumption.
fn open_vacant(total: u8) -> (slots: FragmentSlots)
    ensures
        slots.parts@ == empty_parts(total),
        slots.missing == empty_count(slots.parts@, slots.parts@.len()),
        matches_history(slots.parts@, Seq::empty()),
{
    let slots = FragmentSlots::new(total);
    assert(slots.parts@ =~= empty_parts(total));
    slots
}

fn accept(
    slots: &mut FragmentSlots,
    id: u8,
    bytes: Bytes,
    Ghost(history): Ghost<Seq<Arrival>>,
) -> (complete: bool)
    requires
        id < old(slots).parts.len(),
        old(slots).missing == empty_count(old(slots).parts@, old(slots).parts@.len()),
        matches_history(old(slots).parts@, history),
    ensures
        final(slots).missing == empty_count(final(slots).parts@, final(slots).parts@.len()),
        matches_history(final(slots).parts@, history.push((id, bytes))),
        complete == (forall|i: int|
            0 <= i < final(slots).parts.len() ==> latest(history.push((id, bytes)), i).is_some()),
{
    let complete = slots.insert(id, bytes);
    assert(history.push((id, bytes)).drop_last() =~= history);
    let ghost next = history.push((id, bytes));
    assert(matches_history(slots.parts@, next));
    assert forall|i: int| 0 <= i < slots.parts.len() implies #[trigger] latest(next, i)
        == slots.parts@[i] by {};
    complete
}

// At delivery, every output byte is determined by this incarnation's arrivals.
fn deliver(slots: FragmentSlots, Ghost(history): Ghost<Seq<Arrival>>) -> (packet: Bytes)
    requires
        slots.missing == 0,
        slots.missing == empty_count(slots.parts@, slots.parts@.len()),
        matches_history(slots.parts@, history),
    ensures
        ({
            let n = slots.parts@.len();
            &&& forall|i: int| 0 <= i < n ==> (#[trigger] latest(history, i)).is_some()
            &&& packet@ == joined(Seq::new(n, |i: int| latest(history, i)), n)
        }),
{
    proof {
        super::spec::lemma_empty_slots(slots.parts@, slots.parts@.len());
        assert(slots.parts@ =~= Seq::new(slots.parts@.len(), |i: int| latest(history, i)));
        assert forall|i: int| 0 <= i < slots.parts.len() implies (#[trigger] latest(
            history,
            i,
        )).is_some() by {
            assert(slots.parts@[i].is_some());
        }
    }
    let mut packet = Vec::new();
    slots.append_to(&mut packet);
    packet
}

} // verus!
