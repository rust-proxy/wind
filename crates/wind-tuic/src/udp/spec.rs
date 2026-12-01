//! Verification models byte buffers as vectors and monotonic time as ordered
//! ticks. Native tests exercise Bytes/BytesMut, the clock and the group table
//! under its mutex.
use vstd::prelude::*;

pub(super) type Bytes = Vec<u8>;
pub(super) type BytesMut = Vec<u8>;
pub(super) type Duration = u128;
pub(super) type Instant = u128;

#[rustfmt::skip]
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
