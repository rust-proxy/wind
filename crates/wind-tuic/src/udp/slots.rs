#[cfg(verus_only)]
use vstd::prelude::*;

#[cfg(verus_only)]
use super::spec::*;
use super::{Bytes, BytesMut};

/// A continuation or placeholder cannot overwrite an occupied group's target.
#[cfg_attr(verus_only, verus_verify)]
#[cfg_attr(verus_only, verus_spec(
	ensures *final(stored) == (if id == 0 && !placeholder { incoming } else { *old(stored) }),
))]
pub(super) fn update_target<A>(stored: &mut A, id: u8, incoming: A, placeholder: bool) {
	if id == 0 && !placeholder {
		*stored = incoming;
	}
}

/// Payload state for one live group. The caller validates fragment IDs before
/// insertion.
#[cfg_attr(verus_only, verus_verify)]
pub(super) struct FragmentSlots {
	pub(super) parts: Vec<Option<Bytes>>,
	pub(super) missing: usize,
}

#[cfg_attr(verus_only, verus_verify)]
impl FragmentSlots {
	#[cfg_attr(verus_only, verus_spec(slots =>
		ensures
			slots.parts.len() == total,
			forall|i: int| 0 <= i < total ==> (#[trigger] slots.parts@[i]).is_none(),
			slots.missing == empty_count(slots.parts@, total as nat),
	))]
	pub(super) fn new(total: u8) -> Self {
		let parts = vec![None; usize::from(total)];
		#[cfg(verus_only)]
		proof! { lemma_empty_slots(parts@, total as nat); }
		Self {
			parts,
			missing: usize::from(total),
		}
	}

	#[cfg_attr(verus_only, verus_spec(complete =>
		requires
			id < old(self).parts.len(),
			old(self).missing == empty_count(old(self).parts@, old(self).parts@.len()),
		ensures
			final(self).parts@ == old(self).parts@.update(id as int, Some(payload)),
			final(self).missing == empty_count(final(self).parts@, final(self).parts@.len()),
			complete == (forall|i: int| 0 <= i < final(self).parts.len() ==>
				(#[trigger] final(self).parts@[i]).is_some()),
	))]
	pub(super) fn insert(&mut self, id: u8, payload: Bytes) -> bool {
		#[cfg(verus_only)]
		proof! { lemma_fill(self.parts@, id as int, payload, self.parts@.len()); }
		let index = usize::from(id);
		if self.parts[index].is_none() {
			self.missing -= 1;
		}
		self.parts[index] = Some(payload);
		#[cfg(verus_only)]
		proof! { lemma_empty_slots(self.parts@, self.parts@.len()); }
		self.missing == 0
	}

	#[cfg_attr(verus_only, verus_spec(
		ensures final(buffer)@ == old(buffer)@ + joined(self.parts@, self.parts@.len()),
	))]
	pub(super) fn append_to(self, buffer: &mut BytesMut) {
		#[cfg_attr(verus_only, verus_spec(iter =>
			invariant buffer@ == old(buffer)@ + joined(self.parts@, iter.index() as nat),
		))]
		for part in self.parts {
			let Some(bytes) = part else { continue };
			buffer.extend_from_slice(&bytes);
		}
	}
}
