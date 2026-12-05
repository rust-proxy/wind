use bytes::BufMut;

use super::*;

fn fragment(index: u8, count: u8, address: &[u8], data: &[u8]) -> Bytes {
	let mut bytes = BytesMut::from(&[0, 7, index, count][..]);
	bytes.put_u8(address.len() as u8);
	bytes.extend_from_slice(address);
	bytes.extend_from_slice(data);
	bytes.freeze()
}

#[test]
fn reassembly_requires_distinct_fragments_of_the_same_live_packet() {
	let mut groups = Reassembly::default();
	let now = Instant::now();
	let first = fragment(0, 2, b"host:53", b"a");
	let last = fragment(1, 2, b"host:53", b"b");
	assert!(groups.receive(last.clone(), now).is_none());
	assert!(groups.receive(last.clone(), now).is_none());
	assert!(groups.receive(first.clone(), now + LIFETIME).is_none());
	assert!(groups.receive(fragment(1, 2, b"other:53", b"x"), now + LIFETIME).is_none());
	assert!(groups.receive(last, now + LIFETIME).is_none());
	let packet = groups.receive(first, now + LIFETIME).unwrap();
	assert_eq!(packet.target.to_string(), "host:53");
	assert_eq!(&packet.payload[..], b"ab");
}

#[test]
fn drops_invalid_datagrams_and_accepts_empty_singletons() {
	let mut groups = Reassembly::default();
	let now = Instant::now();
	for bad in [
		Bytes::from_static(&[0; 3]),
		fragment(0, 0, b"host:53", b""),
		fragment(2, 2, b"host:53", b""),
		fragment(0, 1, b"host", b""),
		fragment(0, 1, &[0xff], b""),
		Bytes::from_static(&[0, 1, 0, 1, 0xff]),
	] {
		assert!(groups.receive(bad, now).is_none());
	}
	let packet = groups.receive(fragment(255, 1, b"[::1]:53", b""), now).unwrap();
	assert!(packet.payload.is_empty());
}

#[test]
fn stale_session_id_cannot_receive_or_deliver_to_new_owner() {
	let sessions = Sessions::default();
	let (first, mut rx1) = sessions.register().unwrap();
	let (second, mut rx2) = sessions.register().unwrap();
	let frame = |id: u32| {
		let mut bytes = BytesMut::new();
		bytes.put_u32(id);
		bytes.extend_from_slice(b"data");
		bytes.freeze()
	};
	let stale = frame(first.id);
	sessions.dispatch(stale.clone());
	assert_eq!(&rx1.try_recv().unwrap()[..], b"data");
	drop(first);
	sessions.dispatch(stale);
	assert!(rx2.try_recv().is_err());
	sessions.dispatch(frame(second.id));
	assert_eq!(&rx2.try_recv().unwrap()[..], b"data");
}

#[test]
fn truncated_or_oversized_udp_address_never_reaches_reassembly() {
	let mut groups = Reassembly::default();
	let now = Instant::now();
	for prefix in [&[0x48, 1][..], &[0x80, 0, 8, 1], &[0xc0, 0, 0, 0, 0, 0, 8, 1]] {
		let mut frame = Vec::from([0, 7, 0, 2]);
		frame.extend_from_slice(prefix);
		frame.resize(frame.len() + 2047, b'a');
		frame.extend_from_slice(b":1");
		assert!(groups.receive(frame.into(), now).is_none());
		assert!(groups.0.is_empty());
	}
	let frame = fragment(0, 2, b"host:53", b"x");
	for end in 0..frame.len() - 1 {
		assert!(groups.receive(frame.slice(..end), now).is_none());
		assert!(groups.0.is_empty());
	}
}
