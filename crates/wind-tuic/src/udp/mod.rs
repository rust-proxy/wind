//! TUIC native UDP fragment planning and reassembly.
//!
//! The sender plans datagrams against the connection's size limit. The receiver
//! yields a reassembled [`UdpPacket`] once all fragments of an association and
//! packet ID have arrived. The buffer is hardened against
//! attacker-controlled fragment fields (see
//! [`FragmentReassemblyBuffer::add_fragment`]).

#[cfg(not(verus_only))]
use std::time::{Duration, Instant};

#[cfg(not(verus_only))]
use bytes::{Bytes, BytesMut};

vstd::prelude::verus! {
	/// Maximum number of fragments allowed for a single packet.
	pub const MAX_FRAGMENTS: u8 = u8::MAX;
}

mod eviction;
#[cfg(any(verus_only, feature = "client", feature = "server"))]
pub(crate) mod send_plan;
mod slots;

#[cfg(not(verus_only))]
mod runtime;
#[cfg(all(not(verus_only), feature = "server"))]
pub(crate) use runtime::connection_budget;
#[cfg(not(verus_only))]
pub use runtime::{DEFAULT_FRAGMENT_TIMEOUT, FragmentInfo, FragmentReassemblyBuffer};

#[cfg(verus_only)]
mod lifecycle;
#[cfg(verus_only)]
mod spec;
#[cfg(verus_only)]
use spec::{Bytes, BytesMut, Duration, Instant};

// LinkedHashMap keeps removed nodes on a free list. Reclaim large bursts
// without reallocating on every short-lived association.
#[cfg(all(
	not(verus_only),
	any(feature = "server", all(feature = "client", any(feature = "quinn", feature = "quiche")))
))]
pub(crate) fn shrink_sessions<V>(sessions: &mut hashlink::LinkedHashMap<u16, V>) {
	if sessions.capacity() >= 64 && sessions.len() <= sessions.capacity() / 8 {
		sessions.shrink_to_fit();
	}
}
