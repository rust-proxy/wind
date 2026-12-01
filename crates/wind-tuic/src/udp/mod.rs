//! UDP fragment reassembly state machine for the TUIC native (datagram) UDP
//! relay mode.
//!
//! This is the receive-side counterpart to the per-backend send path. It is
//! fully backend-agnostic: it consumes already-decoded fragment metadata plus a
//! payload [`Bytes`] and yields a reassembled [`UdpPacket`] once every fragment
//! of a `(assoc_id, pkt_id)` group has arrived. The buffer is hardened against
//! attacker-controlled fragment fields (see
//! [`FragmentReassemblyBuffer::add_fragment`]).

#[cfg(not(verus_only))]
use std::time::{Duration, Instant};

#[cfg(not(verus_only))]
use bytes::{Bytes, BytesMut};

mod eviction;
mod slots;

#[cfg(not(verus_only))]
mod runtime;
#[cfg(not(verus_only))]
pub use runtime::{DEFAULT_FRAGMENT_TIMEOUT, FragmentInfo, FragmentReassemblyBuffer, MAX_FRAGMENTS};

#[cfg(verus_only)]
mod lifecycle;
#[cfg(verus_only)]
mod spec;
#[cfg(verus_only)]
use spec::{Bytes, BytesMut, Duration, Instant};
