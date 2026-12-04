//! Association IDs are scanned once per allocation. Slot decisions run inside
//! the cache's per-key compute operation; a busy key is skipped by the caller.

#[cfg(verus_only)]
use vstd::prelude::*;

#[cfg_attr(verus_only, verus_verify)]
pub(crate) const ID_COUNT: u32 = 65536;

#[cfg_attr(verus_only, verus_verify)]
pub(crate) struct IdScan {
	first: u16,
	offset: u32,
}

#[cfg_attr(verus_only, verus_verify)]
impl IdScan {
	#[cfg_attr(verus_only, verus_spec(s =>
		ensures s.start() == first, s.position() == 0, forall|id: u16| !#[trigger] s.visited(id),
	))]
	pub(crate) fn new(first: u16) -> Self {
		Self { first, offset: 0 }
	}

	#[cfg_attr(verus_only, verus_spec(id => ensures old(self).scan_step(*final(self), id)))]
	pub(crate) fn next(&mut self) -> Option<u16> {
		if self.offset >= ID_COUNT {
			return None;
		}
		let id = self.first.wrapping_add(self.offset as u16);
		self.offset += 1;
		Some(id)
	}
}

// One atomic Moka compute operation. Preserve the resident value, and construct
// the stream (and its queues) only if the slot is vacant.
#[cfg_attr(verus_only, verus_spec(put =>
	requires slot.is_none() ==> call_requires(create, ()),
	ensures put.is_some() == slot.is_none(),
		slot matches Some(old) ==> after_insertion(slot, put) == Some(*old),
		put matches Some(v) ==> call_ensures(create, (), v),
))]
pub(crate) fn insertion<T, F: FnOnce() -> T>(slot: Option<&T>, create: F) -> Option<T> {
	if slot.is_some() { None } else { Some(create()) }
}

#[cfg_attr(verus_only, verus_verify)]
pub(crate) enum Cleanup {
	Keep,
	Pending,
	Remove,
}

// Pending holds the single-key compute open; Keep returns Nop and Remove
// returns Op::Remove. The live Arc owner supplies an allocation identity.
#[cfg_attr(verus_only, verus_spec(act =>
	requires slot == Some(owner) ==> call_requires(poll_dissociate, ()),
	ensures
		(act is Keep) == (slot != Some(owner)),
		slot != Some(owner) ==> after_cleanup(slot, act) == slot,
		act is Pending ==> slot == Some(owner) && after_cleanup(slot, act) == Some(owner)
			&& call_ensures(poll_dissociate, (), false),
		act is Remove ==> slot == Some(owner) && after_cleanup(slot, act) == None
			&& call_ensures(poll_dissociate, (), true),
))]
pub(crate) fn poll_cleanup<F: FnOnce() -> bool>(slot: Option<usize>, owner: usize, poll_dissociate: F) -> Cleanup {
	if slot != Some(owner) {
		Cleanup::Keep
	} else if poll_dissociate() {
		Cleanup::Remove
	} else {
		Cleanup::Pending
	}
}

#[cfg(verus_only)]
verus! {

impl IdScan {
	pub(crate) closed spec fn start(&self) -> u16 { self.first }
	pub(crate) closed spec fn position(&self) -> u32 { self.offset }

	// The unique zero-based position of any ID in this scan, including across wrap.
	pub(crate) open spec fn rank(&self, id: u16) -> int {
		if id >= self.start() { id - self.start() } else { ID_COUNT + id - self.start() }
	}

	pub(crate) open spec fn visited(&self, id: u16) -> bool { self.rank(id) < self.position() }

	pub(crate) open spec fn scan_step(self, after: Self, id: Option<u16>) -> bool {
		&&& after.start() == self.start()
		&&& id.is_some() == (self.position() < ID_COUNT)
		&&& match id {
			Some(k) => {
				&&& after.position() == self.position() + 1
				&&& self.rank(k) == self.position()
				&&& !self.visited(k)
				&&& forall|x: u16| #[trigger] after.visited(x) == (self.visited(x) || x == k)
			},
			None => {
				&&& after == self
				&&& forall|x: u16| #[trigger] after.visited(x)
			},
		}
	}
}

pub(crate) open spec fn after_insertion<T>(slot: Option<&T>, put: Option<T>) -> Option<T> {
	match put {
		Some(v) => Some(v),
		None => match slot { Some(v) => Some(*v), None => None },
	}
}

pub(crate) open spec fn after_cleanup(slot: Option<usize>, action: Cleanup) -> Option<usize> {
	if action is Remove { None } else { slot }
}

} // verus!
