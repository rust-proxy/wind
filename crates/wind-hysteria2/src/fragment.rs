#[cfg(verus_only)]
use vstd::prelude::*;
use wind_core::utils::chunks::bounded_chunk_count;

vstd::prelude::verus! {
	/* Verus requires constants in a public contract to be visible to callers.
	 * Origin Rust: pub(crate) const MAX_PAYLOAD: usize = 65535;
	 */
	pub const MAX_PAYLOAD: usize = 65535;
}

/// Payload capacity per fragment and number of fragments for a UDP message.
/// An empty datagram still carries its address and uses a single fragment.
#[cfg_attr(verus_only, verus_spec(result =>
	ensures match result {
		Some((stride, count)) => {
			&&& header + stride == mtu && payload <= MAX_PAYLOAD
			&&& count >= 1
			&&& payload == 0 ==> count == 1
			&&& payload > 0 ==> stride > 0 && (count - 1) * stride < payload <= count * stride
		}
		None => header > mtu || payload > MAX_PAYLOAD || payload > 255 * (mtu - header),
	},
))]
pub fn plan(payload: usize, header: usize, mtu: usize) -> Option<(usize, u8)> {
	if header > mtu || payload > MAX_PAYLOAD {
		return None;
	}
	let stride = mtu - header;
	if payload == 0 {
		return Some((stride, 1));
	}
	#[rustfmt::skip]
	/* Propagate an unrepresentable count directly, avoiding Clippy's manual_map.
	 * Origin Rust: match bounded_chunk_count(payload, stride, 255) {
	 *     Some(n) => Some((stride, n as u8)),
	 *     None => None,
	 * }
	 */
	let count = bounded_chunk_count(payload, stride, 255)?;
	Some((stride, count as u8))
}
