#[cfg(verus_only)]
use vest_lib::prelude::*;
use vest_lib::prelude::{ParseError, Parser, PreSerializeError, Prepare, SerializerExt};

#[cfg(verus_only)]
use super::generated::UdpHeaderSpec;
use super::generated::{Address, UdpHeader, UdpHeaderFmt};

#[cfg(verus_only)]
verus! {
pub(super) open spec fn datagram(bytes: Seq<u8>) -> Option<(UdpHeaderSpec, Seq<u8>)> {
	match UdpHeaderFmt.spec_parse(bytes) {
		Some((used, header)) => Some((header, bytes[used..])),
		None => None,
	}
}
}

#[rustfmt::skip]
/* Expose Vest's consumed length at the point where the payload is borrowed.
 * Origin Rust: let (used, header) = UdpHeaderFmt.parse(&bytes).map_err(|_| invalid())?;
 * Ok((header.frag, target(header.target)?, &bytes[used..]))
 */
#[cfg_attr(verus_only, verus_spec(result =>
	ensures match result {
		Ok((header, payload)) => datagram(bytes@) == Some((header.deep_view(), payload@)),
		Err(_) => datagram(bytes@).is_none(),
	},
))]
pub(super) fn split(bytes: &[u8]) -> Result<(UdpHeader<'_>, &[u8]), ParseError> {
	let (used, header) = UdpHeaderFmt.parse(&bytes)?;
	#[cfg(verus_only)]
	proof! { UdpHeaderFmt.lemma_parse_safe(bytes@); }
	Ok((header, &bytes[used..]))
}

#[rustfmt::skip]
/* The encode! macro constructs io::Error outside Vest's verified error type.
 * Origin Rust: encode!(UdpHeaderFmt, UdpHeader { reserved: 0, frag: 0, target })
 */
#[cfg_attr(verus_only, verus_spec(result =>
	ensures result matches Ok(bytes) ==> forall|payload: Seq<u8>|
		#[trigger] datagram(bytes@ + payload) == Some((UdpHeaderSpec {
			reserved: 0, frag: 0, target: target.deep_view(),
		}, payload)),
))]
pub(super) fn encode(target: Address<'_>) -> Result<Vec<u8>, PreSerializeError> {
	let header = UdpHeader {
		reserved: 0,
		frag: 0,
		target,
	};
	let len = UdpHeaderFmt.prepare(&header)?;
	let mut bytes = vec![0; len];
	UdpHeaderFmt.serialize(&header, &mut bytes);
	#[cfg(verus_only)]
	proof! {
		let h = header.deep_view();
		reveal(<UdpHeader as DeepView>::deep_view);
		assert forall|p: Seq<u8>| #[trigger] datagram(bytes@ + p) == Some((h, p)) by {
			UdpHeaderFmt.theorem_serialize_dps_parse_roundtrip(h, p);
			UdpHeaderFmt.lemma_serialize_equiv(h, p);
			assert((bytes@ + p)[bytes.len()..] =~= p);
		}
	}
	Ok(bytes)
}
