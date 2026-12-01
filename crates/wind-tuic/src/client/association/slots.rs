//! Association IDs are scanned once per allocation. Slot decisions run inside
//! the cache's per-key compute operation; a busy key is skipped by the caller.
use vstd::prelude::*;

#[rustfmt::skip]
verus! {

pub(crate) const ID_COUNT: u32 = 65536;

pub(crate) struct IdScan {
    first: u16,
    offset: u32,
}

impl IdScan {
    pub(crate) closed spec fn start(&self) -> u16 { self.first }
    pub(crate) closed spec fn position(&self) -> u32 { self.offset }

    // The unique zero-based position of any ID in this scan, including across wrap.
    pub(crate) open spec fn rank(&self, id: u16) -> int {
        if id >= self.start() { id - self.start() } else { ID_COUNT + id - self.start() }
    }

    pub(crate) open spec fn visited(&self, id: u16) -> bool { self.rank(id) < self.position() }

    pub(crate) fn new(first: u16) -> (s: Self)
        ensures s.start() == first, s.position() == 0, forall|id: u16| !#[trigger] s.visited(id),
    {
        Self { first, offset: 0 }
    }

    pub(crate) fn next(&mut self) -> (id: Option<u16>)
        ensures
            final(self).start() == old(self).start(),
            id.is_some() == (old(self).position() < ID_COUNT),
            match id {
                Some(k) => {
                    &&& final(self).position() == old(self).position() + 1
                    &&& old(self).rank(k) == old(self).position()
                    &&& !old(self).visited(k)
                    &&& forall|x: u16| #[trigger] final(self).visited(x) == (old(self).visited(x) || x == k)
                },
                None => {
                    &&& *final(self) == *old(self)
                    &&& forall|x: u16| #[trigger] final(self).visited(x)
                },
            },
    {
        if self.offset >= ID_COUNT { return None; }
        let id = self.first.wrapping_add(self.offset as u16);
        self.offset += 1;
        Some(id)
    }
}

// One atomic Moka compute operation. Preserve the resident value, and construct
// the stream (and its queues) only if the slot is vacant.
pub(crate) open spec fn after_insertion<T>(slot: Option<&T>, put: Option<T>) -> Option<T> {
    match put {
        Some(v) => Some(v),
        None => match slot { Some(v) => Some(*v), None => None },
    }
}

pub(crate) fn insertion<T, F: FnOnce() -> T>(slot: Option<&T>, create: F) -> (put: Option<T>)
    requires slot.is_none() ==> call_requires(create, ()),
    ensures put.is_some() == slot.is_none(),
        slot matches Some(old) ==> after_insertion(slot, put) == Some(*old),
        put matches Some(v) ==> call_ensures(create, (), v),
{
    if slot.is_some() { None } else { Some(create()) }
}

pub(crate) enum Cleanup {
    Keep,
    Pending,
    Remove,
}

// Pending holds the single-key compute open; Keep returns Nop and Remove
// returns Op::Remove. The live Arc owner supplies an allocation identity.
pub(crate) open spec fn after_cleanup(slot: Option<usize>, action: Cleanup) -> Option<usize> {
    if action is Remove { None } else { slot }
}

pub(crate) fn poll_cleanup<F: FnOnce() -> bool>(slot: Option<usize>, owner: usize, poll_dissociate: F) -> (act: Cleanup)
    requires slot == Some(owner) ==> call_requires(poll_dissociate, ()),
    ensures
        (act is Keep) == (slot != Some(owner)),
        slot != Some(owner) ==> after_cleanup(slot, act) == slot,
        act is Pending ==> slot == Some(owner) && after_cleanup(slot, act) == Some(owner)
            && call_ensures(poll_dissociate, (), false),
        act is Remove ==> slot == Some(owner) && after_cleanup(slot, act) == None
            && call_ensures(poll_dissociate, (), true),
{
    if slot != Some(owner) { Cleanup::Keep }
    else if poll_dissociate() { Cleanup::Remove }
    else { Cleanup::Pending }
}

} // verus!
