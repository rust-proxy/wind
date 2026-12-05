//! Checked entry points for the Vest frame formats.
#[cfg(verus_only)]
use vest_lib::prelude::*;
use vest_lib::prelude::{PreSerializeError, Prepare, SerializerExt};

#[cfg(verus_only)]
use crate::generated::{SessionIdFmt, UdpBodyFmt, UdpMessageSpec};
use crate::generated::{TcpRequest, TcpRequestFmt, UdpMessage, UdpMessageFmt};

#[cfg_attr(verus_only, verus_spec(result =>
	ensures result matches Ok(bytes) ==> forall|tail: Seq<u8>|
		#[trigger] TcpRequestFmt.spec_parse(bytes@ + tail) == Some((bytes.len() as int, request.deep_view())),
))]
pub(crate) fn encode_request(request: &TcpRequest<'_>) -> Result<Vec<u8>, PreSerializeError> {
	let len = TcpRequestFmt.prepare(request)?;
	let mut bytes = Vec::with_capacity(len);
	TcpRequestFmt.serialize_with_vec(request, &mut bytes);
	#[cfg(verus_only)]
	proof! {
		let r = request.deep_view();
		assert forall|tail: Seq<u8>| #[trigger] TcpRequestFmt.spec_parse(bytes@ + tail) == Some((len as int, r)) by {
			TcpRequestFmt.theorem_serialize_dps_parse_roundtrip(r, tail);
			TcpRequestFmt.lemma_serialize_equiv(r, tail);
		}
	}
	Ok(bytes)
}

#[cfg_attr(verus_only, verus_spec(result =>
	ensures result matches Ok(bytes) ==> {
		&&& UdpMessageFmt.spec_parse(bytes@) == Some((bytes.len() as int, message.deep_view()))
		&&& SessionIdFmt.spec_parse(bytes@) == Some((4, message.session))
		&&& UdpBodyFmt.spec_parse(bytes@[4..]) == Some((bytes.len() - 4, message.body.deep_view()))
	},
))]
pub(crate) fn encode_datagram(message: &UdpMessage<'_>) -> Result<Vec<u8>, PreSerializeError> {
	let len = UdpMessageFmt.prepare(message)?;
	let mut bytes = Vec::with_capacity(len);
	UdpMessageFmt.serialize_with_vec(message, &mut bytes);
	#[cfg(verus_only)]
	proof! {
		UdpMessageFmt.theorem_serialize_parse_roundtrip(message.deep_view());
		reveal(<UdpMessageFmt as SpecParser>::spec_parse);
		reveal(UdpMessageSpec::from_structural);
		reveal(<UdpMessage as DeepView>::deep_view);
		SessionIdFmt.lemma_parse_strict_consumption(bytes@);
		reveal(<SessionIdFmt as SpecByteLen>::byte_len);
	}
	Ok(bytes)
}
