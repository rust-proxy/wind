//! Run from the Wind root with the Verus version in the Verus CI workflow.
//!
//! ```sh
//! verus --crate-type lib --no-cheating crates/wind-tuic/proofs/udp_fragments.rs
//! ```
//!
//! Verify the production slot operations using byte vectors for `bytes::Bytes`
//! and `BytesMut`. The adapter relies on slice access preserving the bytes and
//! `extend_from_slice` appending them. The lifecycle proof models one group
//! table under its mutex and uses the same slot operations as the receiver.
//! Native tests cover the wiring to HashMap and Instant.
#![feature(proc_macro_hygiene)]

type Bytes = Vec<u8>;
type BytesMut = Vec<u8>;
// Ordered monotonic ticks for the eviction comparisons.
type Instant = u128;
type Duration = u128;

#[path = "../src/udp/eviction.rs"]
mod eviction;
mod lifecycle;
#[path = "../src/udp/slots.rs"]
mod slots;

#[rustfmt::skip]
mod spec {
	use vstd::prelude::*;

	use super::Bytes;

	verus! {

/// Number of unoccupied fragment IDs in the first n slots.
pub open spec fn empty_count(s: Seq<Option<Bytes>>, n: nat) -> nat
    recommends
        n <= s.len(),
    decreases n,
{
    if n == 0 {
        0
    } else {
        empty_count(s, (n - 1) as nat) + if s[n - 1].is_none() {
            1nat
        } else {
            0nat
        }
    }
}

pub proof fn lemma_empty_slots(s: Seq<Option<Bytes>>, n: nat)
    requires
        n <= s.len(),
    ensures
        empty_count(s, n) == 0 <==> (forall|i: int| 0 <= i < n ==> (#[trigger] s[i]).is_some()),
        (forall|i: int| 0 <= i < n ==> (#[trigger] s[i]).is_none()) ==> empty_count(s, n) == n,
    decreases n,
{
    if n > 0 {
        lemma_empty_slots(s, (n - 1) as nat);
    }
}

/// Filling a slot changes the count only if it was empty and lies in the prefix.
pub proof fn lemma_fill(s: Seq<Option<Bytes>>, id: int, payload: Bytes, n: nat)
    requires
        0 <= id < s.len(),
        n <= s.len(),
    ensures
        empty_count(s.update(id, Some(payload)), n) + (if id < n && s[id].is_none() {
            1nat
        } else {
            0nat
        }) == empty_count(s, n),
    decreases n,
{
    if n > 0 {
        lemma_fill(s, id, payload, (n - 1) as nat);
    }
}

/// Byte-level specification, in ascending fragment ID order.
pub open spec fn joined(s: Seq<Option<Bytes>>, n: nat) -> Seq<u8>
    recommends
        n <= s.len(),
    decreases n,
{
    if n == 0 {
        Seq::empty()
    } else {
        let prefix = joined(s, (n - 1) as nat);
        match s[n - 1] {
            None => prefix,
            Some(bytes) => prefix + bytes@,
        }
    }
}

} // verus!
	}
