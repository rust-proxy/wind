use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt};
use vest_lib::prelude::{Parser, Prepare};
use wind_core::types::TargetAddr;

use crate::{
	codec,
	generated::{
		Field, FieldBody, SessionIdFmt, TcpRequest, TcpResponseFmt, TwoByteField, UdpBody, UdpBodyFmt, UdpMessage,
		UdpMessageFmt,
	},
	varint,
};

const MAX_ADDRESS: usize = 2048;
const MAX_MESSAGE: usize = 2048;
const MAX_PADDING: usize = 4096;

fn address_field(address: &[u8]) -> eyre::Result<Field<'_>> {
	eyre::ensure!(address.len() <= MAX_ADDRESS, "Hysteria 2 destination too long");
	let len = address.len();
	Ok(if len < 64 {
		Field {
			first: len as u8,
			body: FieldBody::ShortField(address),
		}
	} else {
		Field {
			first: 64 + (len / 256) as u8,
			body: FieldBody::TwoByteField(TwoByteField {
				low: (len % 256) as u8,
				data: address,
			}),
		}
	})
}

fn field_data(field: Field<'_>) -> Option<&[u8]> {
	match field.body {
		FieldBody::ShortField(data) | FieldBody::MaximumField(data) => Some(data),
		FieldBody::TwoByteField(f) => Some(f.data),
		FieldBody::FourByteField(f) | FieldBody::EightByteField(f) => Some(f.data),
		FieldBody::Default(_) => None,
	}
}

pub(crate) fn tcp_request(target: &TargetAddr) -> eyre::Result<Vec<u8>> {
	let address = target.to_string();
	let request = TcpRequest {
		address: address_field(address.as_bytes())?,
		padding: Field {
			first: 0,
			body: FieldBody::ShortField(&[]),
		},
	};
	codec::encode_request(&request).map_err(|err| eyre::eyre!("invalid Hysteria 2 TCP request: {err}"))
}

// Read exactly one length-delimited field into the response frame. Its
// application limit is checked before resizing or waiting for the field body.
async fn read_field(input: &mut (impl AsyncRead + Unpin), frame: &mut Vec<u8>, limit: usize) -> eyre::Result<()> {
	let mut encoded = [0; 8];
	encoded[0] = input.read_u8().await?;
	let width = varint::width(encoded[0]);
	input.read_exact(&mut encoded[1..width]).await?;
	let (_, length) = varint::decode(&encoded[..width]).ok_or_else(|| eyre::eyre!("incomplete Hysteria 2 length"))?;
	eyre::ensure!(length <= limit as u64, "Hysteria 2 response field exceeds limit");
	frame.extend_from_slice(&encoded[..width]);
	let start = frame.len();
	frame.resize(start + length as usize, 0);
	if let Err(error) = input.read_exact(&mut frame[start..]).await {
		if error.kind() == std::io::ErrorKind::UnexpectedEof {
			eyre::bail!("truncated Hysteria 2 response");
		}
		return Err(error.into());
	}
	Ok(())
}

pub(crate) async fn tcp_response(input: &mut (impl AsyncRead + Unpin)) -> eyre::Result<()> {
	let mut frame = vec![input.read_u8().await?];
	read_field(input, &mut frame, MAX_MESSAGE).await?;
	read_field(input, &mut frame, MAX_PADDING).await?;
	let (_, response) = TcpResponseFmt
		.parse(&frame.as_slice())
		.map_err(|err| eyre::eyre!("invalid Hysteria 2 TCP response: {err}"))?;
	let status = response.status;
	eyre::ensure!(status == 0, "Hysteria 2 server rejected TCP request (status {status})");
	Ok(())
}

pub(crate) fn udp_header(session: u32, packet: u16, address: &str) -> eyre::Result<(usize, UdpMessage<'_>)> {
	let frame = UdpMessage {
		session,
		body: UdpBody {
			packet,
			index: 0,
			count: 1,
			address: address_field(address.as_bytes())?,
			payload: &[],
		},
	};
	let size = UdpMessageFmt
		.prepare(&frame)
		.map_err(|err| eyre::eyre!("invalid Hysteria 2 UDP header: {err}"))?;
	Ok((size, frame))
}

pub(crate) fn split_session(frame: Bytes) -> Option<(u32, Bytes)> {
	// Keep truncated fixed headers out of the per-session queue.
	if frame.len() < 8 {
		return None;
	}
	let (used, session) = SessionIdFmt.parse(&frame.as_ref()).ok()?;
	Some((session, frame.slice(used..)))
}

pub(crate) struct Fragment {
	pub packet: u16,
	pub index: u8,
	pub count: u8,
	pub target: TargetAddr,
	pub payload: Bytes,
}

pub(crate) fn decode_fragment(frame: Bytes) -> Option<Fragment> {
	use serde::{
		Deserialize,
		de::value::{Error, StrDeserializer},
	};
	let (_, body) = UdpBodyFmt.parse(&frame.as_ref()).ok()?;
	let address = field_data(body.address)?;
	if address.is_empty() || address.len() > MAX_ADDRESS {
		return None;
	}
	let host = std::str::from_utf8(address).ok()?;
	let target = TargetAddr::deserialize(StrDeserializer::<Error>::new(host)).ok()?;
	Some(Fragment {
		packet: body.packet,
		index: body.index,
		count: body.count,
		target,
		payload: frame.slice_ref(body.payload),
	})
}
