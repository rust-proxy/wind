use tokio::io::AsyncReadExt;
use wind_core::types::TargetAddr;

use super::{varint, wire};

#[test]
fn decodes_all_widths_and_leaves_trailing_bytes() {
	for (bytes, value) in [
		(&[0x3f][..], 63),
		(&[0x40, 0x25], 37),
		(&[0x80, 0, 0x40, 0], 16384),
		(&[0xff; 8], (1u64 << 62) - 1),
	] {
		for n in 0..bytes.len() {
			assert_eq!(varint::decode(&bytes[..n]), None);
		}
		let mut with_tail = bytes.to_vec();
		with_tail.push(255);
		assert_eq!(varint::decode(&with_tail), Some((bytes.len(), value)));
	}
}

#[tokio::test]
async fn tcp_framing_leaves_application_bytes_and_checks_limits() {
	let target = TargetAddr::IPv6("::1".parse().unwrap(), 443);
	assert_eq!(&wire::tcp_request(&target).unwrap()[..], b"\x44\x01\x09[::1]:443\x00");
	let mut response = &b"\x00\x40\x02ok\x01!payload"[..];
	wire::tcp_response(&mut response).await.unwrap();
	let mut tail = Vec::new();
	response.read_to_end(&mut tail).await.unwrap();
	assert_eq!(tail, b"payload");
	for mut invalid in [
		&b"\x01\x00\x00"[..],
		b"\x00\x48\x01",
		b"\x00\x00\x50\x01",
		b"\x00\x00\x02x",
		b"\x00\xc0",
	] {
		assert!(wire::tcp_response(&mut invalid).await.is_err());
	}
}

#[test]
fn fragment_capacity_includes_the_repeated_header() {
	use crate::fragment::plan;
	assert_eq!(plan(0, 10, 9), None);
	assert_eq!(plan(0, 10, 10), Some((0, 1)));
	assert_eq!(plan(1, 10, 10), None);
	assert_eq!(plan(2, 10, 12), Some((2, 1)));
	assert_eq!(plan(3, 10, 12), Some((2, 2)));
	assert_eq!(plan(510, 10, 12), Some((2, 255)));
	assert_eq!(plan(511, 10, 12), None);
	assert_eq!(plan(65536, 8, 1200), None);
}

#[test]
fn udp_wire_vectors_cover_all_address_length_widths() {
	use bytes::Bytes;

	use crate::codec;

	let address = b"[::1]:53";
	for prefix in [&[8][..], &[0x40, 8], &[0x80, 0, 0, 8], &[0xc0, 0, 0, 0, 0, 0, 0, 8]] {
		let mut packet = vec![0x12, 0x34, 0x56, 0x78, 0xab, 0xcd, 1, 3];
		packet.extend_from_slice(prefix);
		packet.extend_from_slice(address);
		packet.extend_from_slice(b"\x00\xff");
		let (session, rest) = wire::split_session(Bytes::from(packet.clone())).unwrap();
		let fragment = wire::decode_fragment(rest).unwrap();
		assert_eq!(
			(session, fragment.packet, fragment.index, fragment.count),
			(0x12345678, 0xabcd, 1, 3)
		);
		assert_eq!(fragment.target.to_string().as_bytes(), address);
		assert_eq!(fragment.payload.as_ref(), b"\x00\xff");
		if prefix.len() == 1 {
			let (header, mut value) = wire::udp_header(session, fragment.packet, "[::1]:53").unwrap();
			assert_eq!(header, packet.len() - 2);
			value.body.index = 1;
			value.body.count = 3;
			value.body.payload = &fragment.payload;
			assert_eq!(codec::encode_datagram(&value).unwrap(), packet);
		}
	}
}

#[test]
fn outgoing_addresses_use_shortest_length_and_enforce_limit() {
	for (len, prefix) in [
		(63, &[63][..]),
		(64, &[0x40, 64]),
		(255, &[0x40, 0xff]),
		(256, &[0x41, 0]),
		(2048, &[0x48, 0]),
	] {
		let target = TargetAddr::Domain("a".repeat(len - 2), 1);
		let text = target.to_string();
		let mut expected = Vec::from(&[0x44, 0x01][..]);
		expected.extend_from_slice(prefix);
		expected.extend_from_slice(text.as_bytes());
		expected.push(0);
		assert_eq!(wire::tcp_request(&target).unwrap(), expected);
		let (header, frame) = wire::udp_header(1, 2, &text).unwrap();
		assert_eq!(header, 8 + prefix.len() + len);
		let encoded = crate::codec::encode_datagram(&frame).unwrap();
		assert_eq!(&encoded[8..8 + prefix.len()], prefix);
	}
	assert!(wire::tcp_request(&TargetAddr::Domain("a".repeat(2047), 1)).is_err());
}

#[tokio::test]
async fn response_accepts_maximum_fields_without_consuming_the_next_byte() {
	for (message, padding) in [
		(&[0x48, 0][..], &[0x50, 0][..]),
		(&[0x80, 0, 8, 0], &[0xc0, 0, 0, 0, 0, 0, 16, 0]),
		(&[0xc0, 0, 0, 0, 0, 0, 8, 0], &[0x80, 0, 16, 0]),
	] {
		let mut frame = vec![0];
		frame.extend_from_slice(message);
		frame.resize(frame.len() + 2048, 1);
		frame.extend_from_slice(padding);
		frame.resize(frame.len() + 4096, 2);
		frame.push(42);
		let mut stream = frame.as_slice();
		wire::tcp_response(&mut stream).await.unwrap();
		assert_eq!(stream, &[42]);
	}
	for padding in [&[0x50, 1][..], &[0x81, 0, 0, 1], &[0xc0, 0, 0, 0, 1, 0, 0, 0]] {
		let mut frame = vec![0, 0];
		frame.extend_from_slice(padding);
		frame.push(42);
		let mut stream = frame.as_slice();
		assert!(wire::tcp_response(&mut stream).await.is_err());
		assert_eq!(stream, &[42]);
	}
}
