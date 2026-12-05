use std::{
	io::{self, Cursor, Read},
	net::Ipv6Addr,
	pin::Pin,
	task::{Context, Poll},
};

use tokio::io::{AsyncRead, ReadBuf};
use wind_core::types::TargetAddr;

use super::{encode_packet, encode_packet_into, encode_request, read_packet};

/// A stream that returns at most three bytes per read, including inside
/// fixed-width fields.
struct ShortReader<'a>(Cursor<&'a [u8]>);

impl AsyncRead for ShortReader<'_> {
	fn poll_read(mut self: Pin<&mut Self>, _: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
		let n = self.0.read(buf.initialize_unfilled_to(buf.remaining().min(3)))?;
		buf.advance(n);
		Poll::Ready(Ok(()))
	}
}

#[tokio::test]
async fn longest_domain_and_payload_end_exactly_before_empty_frame() -> io::Result<()> {
	let host = "界".repeat(85);
	let destination = TargetAddr::Domain(host.clone(), 0x1234);
	let payload: Vec<_> = (0..u16::MAX).map(|i| i as u8).collect();
	let mut stream = encode_packet(&destination, &payload)?;
	assert_eq!(&stream[..2], &[0x02, 0xff]);
	assert_eq!(&stream[2..257], host.as_bytes());
	assert_eq!(&stream[257..261], &[0x12, 0x34, 0xff, 0xff]);
	let second_start = stream.len();
	let second = TargetAddr::IPv6(Ipv6Addr::LOCALHOST, 0);
	encode_packet_into(&mut stream, &second, &[])?;

	let mut reader = ShortReader(Cursor::new(&stream));
	assert_eq!(read_packet(&mut reader).await?, (destination, payload));
	assert_eq!(reader.0.position(), second_start as u64);
	assert_eq!(read_packet(&mut reader).await?, (second, Vec::new()));
	assert_eq!(reader.0.position(), stream.len() as u64);
	Ok(())
}

#[test]
fn ipv6_request_and_packet_use_distinct_address_tags() -> io::Result<()> {
	let addr = TargetAddr::IPv6(Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 2, 3, 4, 0xffee), 0xabcd);
	let address_and_port = [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 1, 0, 2, 0, 3, 0, 4, 0xff, 0xee, 0xab, 0xcd];
	assert_eq!(encode_request(&addr)?, [[0, 0x04].as_slice(), &address_and_port].concat());
	assert_eq!(
		encode_packet(&addr, &[0x42])?,
		[[0x01].as_slice(), &address_and_port, &[0, 1, 0x42]].concat()
	);
	Ok(())
}

#[test]
fn rejected_append_preserves_the_coalesced_request() -> io::Result<()> {
	let addr = TargetAddr::Domain("example.test".into(), 53);
	let request = encode_request(&addr)?;
	let mut buf = request.clone();
	let long_domain = TargetAddr::Domain("é".repeat(128), 53);
	assert_eq!(encode_request(&long_domain).unwrap_err().kind(), io::ErrorKind::InvalidInput);
	for (destination, payload) in [(&long_domain, vec![]), (&addr, vec![0; usize::from(u16::MAX) + 1])] {
		assert_eq!(
			encode_packet_into(&mut buf, destination, &payload).unwrap_err().kind(),
			io::ErrorKind::InvalidInput
		);
		assert_eq!(buf, request);
	}
	Ok(())
}
