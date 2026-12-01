#[cfg(verus_only)]
use vstd::{prelude::*, std_specs::iter::IteratorSpec};

#[cfg(verus_only)]
use super::lifecycle::oldest_from;
use super::{Duration, Instant};

#[cfg_attr(verus_only, verus_verify(dual_spec, open))]
#[cfg_attr(verus_only, verus_spec)]
pub(super) fn within_lifetime(age: Duration, lifetime: Duration) -> bool {
	age < lifetime
}

/// Select the first group with the least recent update in map iteration order.
#[cfg_attr(verus_only, verus_spec(result =>
	requires updates.obeys_prophetic_iter_laws(), updates.decrease().is_some(),
	ensures result == oldest_from(None, updates.remaining()),
))]
pub(super) fn oldest_update<I: Iterator<Item = ((u16, u16), Instant)>>(updates: I) -> Option<((u16, u16), Instant)> {
	let mut oldest = None;
	let mut remaining = updates;
	#[cfg_attr(verus_only, verus_spec(
		invariant
			remaining.obeys_prophetic_iter_laws(), remaining.decrease().is_some(),
			oldest_from(oldest, remaining.remaining()) == oldest_from(None, updates.remaining()),
		decreases remaining.decrease().unwrap(),
	))]
	loop {
		let Some(candidate) = remaining.next() else { return oldest };
		match oldest {
			Some((_, earliest)) if earliest <= candidate.1 => {}
			_ => oldest = Some(candidate),
		}
	}
}
