use bytes::{Buf, Bytes};
#[cfg(feature = "server")]
use eyre::WrapErr as _;
use eyre::{Result, eyre};
#[cfg(feature = "server")]
use tokio::io::{AsyncRead, AsyncReadExt as _};
use wind_core::types::TargetAddr;
use wind_tuic_wire as wire;

pub(crate) const VER: u8 = 5;

fn wire_error(err: wire::ParseError, context: &str) -> eyre::Report {
	match err.kind {
		wire::ParseErrorKind::UnexpectedEof => eyre!("Incomplete data in {context}"),
		_ => eyre!("Malformed data in {context}: {err}"),
	}
}

pub(crate) fn decode_header(buf: &mut impl Buf, context: &str) -> Result<wire::CommandTag> {
	let input = buf.chunk();
	let (n, header) = wire::parse_header(input).map_err(|err| match input {
		[version, _, ..] if *version != VER => {
			eyre!("Malformed data in {context}: Version mismatch: expected {VER}, got {version}")
		}
		[_, tag, ..] => eyre!("Malformed data in {context}: Unknown command type {tag}"),
		_ => wire_error(err, context),
	})?;
	buf.advance(n);
	Ok(header.command)
}

pub(crate) fn decode_address(buf: &mut impl Buf, context: &str) -> Result<Option<TargetAddr>> {
	let input = buf.chunk();
	let (n, address) = wire::parse_address(input).map_err(|err| match input.first() {
		Some(tag) if wire::parse_address_tag(input).is_err() => {
			eyre!("Malformed data in {context}: Unable to decode address due to type {tag}")
		}
		_ => wire_error(err, context),
	})?;
	let target = match address.body {
		wire::AddressBody::None(()) => None,
		wire::AddressBody::Ipv4(ip) => Some(TargetAddr::IPv4(<[u8; 4]>::try_from(ip.octets)?.into(), ip.port)),
		wire::AddressBody::Ipv6(ip) => Some(TargetAddr::IPv6(<[u8; 16]>::try_from(ip.octets)?.into(), ip.port)),
		wire::AddressBody::Domain(domain) => {
			let name = std::str::from_utf8(domain.name).map_err(|_| {
				eyre!(
					"Malformed data in {context}: Unable to decode domain {} as UTF-8",
					hex::encode(domain.name)
				)
			})?;
			Some(TargetAddr::Domain(name.to_owned(), domain.port))
		}
	};
	buf.advance(n);
	Ok(target)
}

fn decode_payload(size: u16, buf: &mut Bytes) -> Result<Bytes> {
	let (n, _) =
		wire::parse_payload(size, buf).map_err(|_| eyre!("datagram payload truncated: need {size}, have {}", buf.len()))?;
	Ok(buf.split_to(n))
}

pub(crate) fn decode_packet(buf: &mut Bytes) -> Result<(wire::Packet, Option<TargetAddr>, Bytes)> {
	let (n, packet) = wire::parse_packet(buf).map_err(|err| wire_error(err, "packet"))?;
	buf.advance(n);
	let addr = decode_address(buf, "packet address")?;
	let payload = decode_payload(packet.size, buf)?;
	Ok((packet, addr, payload))
}


#[cfg(feature = "server")]
pub(crate) async fn read_header_exact(recv: &mut (impl AsyncRead + Unpin), context: &str) -> Result<wire::CommandTag> {
	let mut bytes = [0; 2];
	recv.read_exact(&mut bytes)
		.await
		.wrap_err_with(|| format!("Failed to read {context} header"))?;
	decode_header(&mut bytes.as_slice(), context)
}

#[cfg(feature = "server")]
pub(crate) async fn read_address_exact<R: AsyncRead + Unpin>(recv: &mut R) -> eyre::Result<Option<TargetAddr>> {
	use wire::AddressTag;

	// Limit each read to address bytes. A Connect stream may already contain
	// TCP application data after the port.
	let mut raw = [0u8; wind_tuic_wire::MAX_ADDRESS_LEN];
	recv.read_exact(&mut raw[..1]).await.wrap_err("Failed to read address type")?;
	let (prefix, len) = match wire::parse_address_tag(&raw[..1])
		.map_err(|_| eyre::eyre!("Unable to decode address due to type {}", raw[0]))?
		.1
	{
		AddressTag::Domain => {
			recv.read_exact(&mut raw[1..2])
				.await
				.wrap_err("Failed to read domain length")?;
			(2, 2 + usize::from(raw[1]) + 2)
		}
		AddressTag::Ipv4 => (1, 1 + 4 + 2),
		AddressTag::Ipv6 => (1, 1 + 16 + 2),
		AddressTag::None => (1, 1),
	};
	recv.read_exact(&mut raw[prefix..len])
		.await
		.wrap_err("Failed to read address body")?;
	decode_address(&mut &raw[..len], "stream address")
}

#[cfg(feature = "server")]
pub(crate) async fn read_packet_exact(
	recv: &mut (impl AsyncRead + Unpin),
) -> Result<(wire::Packet, Option<TargetAddr>, Bytes)> {
	let mut bytes = [0; wire::PACKET_LEN];
	recv.read_exact(&mut bytes).await.wrap_err("Failed to read packet command")?;
	let (_, packet) = wire::parse_packet(&bytes).map_err(|err| wire_error(err, "uni stream packet"))?;
	let address = read_address_exact(recv)
		.await
		.wrap_err("Failed to read uni stream packet address")?;
	let mut payload = vec![0; usize::from(packet.size)];
	recv.read_exact(&mut payload)
		.await
		.wrap_err("Failed to read packet payload")?;
	Ok((packet, address, Bytes::from(payload)))
}

#[cfg(test)]
mod tests {
	use bytes::{Buf, Bytes};

	use super::*;

	#[cfg(any(feature = "server", feature = "client"))]
	#[test]
	fn payload_consumes_only_its_declared_size() {
		let mut buf = Bytes::from_static(b"abcNEXT");
		let ptr = buf.as_ptr();
		assert!(decode_payload(8, &mut buf).is_err());
		assert!(decode_payload(0, &mut buf).unwrap().is_empty());
		let payload = decode_payload(3, &mut buf).unwrap();
		assert_eq!(&payload[..], b"abc");
		assert_eq!(payload.as_ptr(), ptr);
		assert_eq!(&buf[..], b"NEXT");
	}

	#[cfg(feature = "server")]
	#[tokio::test]
	async fn stream_packet_consumes_only_its_declared_payload() {
		let mut input = &b"\x05\x02\x12\x34\xab\xcd\x02\x01\x00\x03\xffabcNEXT"[..];
		let mut datagram = Bytes::copy_from_slice(input);
		assert_eq!(read_header_exact(&mut input, "test").await.unwrap(), wire::CommandTag::Packet);
		assert_eq!(decode_header(&mut datagram, "test").unwrap(), wire::CommandTag::Packet);
		let packet = read_packet_exact(&mut input).await.unwrap();
		assert_eq!(packet, decode_packet(&mut datagram).unwrap());
		assert_eq!(&packet.2[..], b"abc");
		assert_eq!(input, b"NEXT");
		assert_eq!(&datagram[..], b"NEXT");
	}

	/// TUIC IPv4 address and big-endian port.
	fn ipv4_addr_frame() -> Vec<u8> {
		let mut v = Vec::new();
		v.push(1);
		v.extend_from_slice(&[127, 0, 0, 1]);
		v.extend_from_slice(&80u16.to_be_bytes());
		v
	}

	fn domain_addr_frame(name: &[u8]) -> Vec<u8> {
		assert!(name.len() <= u8::MAX as usize);
		let mut v = Vec::new();
		v.push(0);
		v.push(name.len() as u8);
		v.extend_from_slice(name);
		v.extend_from_slice(&443u16.to_be_bytes());
		v
	}

	/// `decode_address` must accept contiguous `Bytes` and produce the correct
	/// target.
	#[test]
	fn decode_address_contiguous_bytes() {
		let frame = domain_addr_frame(b"example.com");
		let mut buf = Bytes::from(frame);
		let parsed = decode_address(&mut buf, "contiguous").expect("contiguous parse must succeed");
		match parsed {
			Some(TargetAddr::Domain(domain, port)) => {
				assert_eq!(domain, "example.com");
				assert_eq!(port, 443);
			}
			other => panic!("expected Domain, got {other:?}"),
		}
		assert_eq!(buf.remaining(), 0, "all bytes should be consumed");
	}

	/// `decode_address` must handle IPv4 from contiguous `Bytes`.
	#[test]
	fn decode_address_ipv4_contiguous() {
		let frame = ipv4_addr_frame();
		let mut buf = Bytes::from(frame);
		let parsed = decode_address(&mut buf, "contiguous").expect("contiguous parse must succeed");
		match parsed {
			Some(TargetAddr::IPv4(ip, port)) => {
				assert_eq!(ip, std::net::Ipv4Addr::LOCALHOST);
				assert_eq!(port, 80);
			}
			other => panic!("expected IPv4, got {other:?}"),
		}
		assert_eq!(buf.remaining(), 0);
	}

	/// Truncated input must NOT panic — it must return an `Err` with the
	/// "Incomplete ..." context string from the caller.
	#[test]
	fn decode_address_truncated_returns_err() {
		// Just the ATYP byte for a domain — length byte and body are missing.
		let mut buf: &[u8] = &[0];
		let err = decode_address(&mut buf, "ctx").expect_err("must error on truncated input");
		assert!(format!("{err}").contains("Incomplete"));

		// ATYP + length but no payload.
		let mut buf: &[u8] = &[0, 0x05];
		let err = decode_address(&mut buf, "ctx").expect_err("must error on truncated payload");
		assert!(format!("{err}").contains("Incomplete"));

		// IPv4 missing the last port byte.
		let mut v = ipv4_addr_frame();
		v.pop();
		let mut buf: &[u8] = &v;
		let err = decode_address(&mut buf, "ctx").expect_err("must error on truncated v4");
		assert!(format!("{err}").contains("Incomplete"));
	}

	/// Regression (W36/W37): the free helpers are the production hot path, so
	/// `Malformed data in <context>` must also say *what* was malformed. Before
	/// the fix every parse failure was reported as `ErrorKind::Verify` and the
	/// reason never reached the caller.
	#[test]
	fn decode_header_reports_a_version_mismatch() {
		let mut buf: &[u8] = &[0x04, 1];

		let err = decode_header(&mut buf, "ctx").expect_err("a foreign version must fail");

		let message = format!("{err}");
		assert!(message.contains("Malformed data in ctx"), "unexpected message: {message}");
		assert!(
			message.contains("Version mismatch: expected 5, got 4"),
			"unexpected message: {message}"
		);
	}

	/// Regression (W36/W37): an unknown command type must be named, with the
	/// offending byte, on the production decode path as well.
	#[test]
	fn decode_header_reports_an_unknown_command_type() {
		let mut buf: &[u8] = &[VER, 0x09];

		let err = decode_header(&mut buf, "ctx").expect_err("an unknown command must fail");

		let message = format!("{err}");
		assert!(message.contains("Unknown command type 9"), "unexpected message: {message}");
	}

	/// Regression (W36/W37): an unknown address type must be named, with the
	/// offending byte, on the production decode path as well.
	#[test]
	fn decode_address_reports_an_unknown_address_type() {
		let mut buf: &[u8] = &[0x07];

		let err = decode_address(&mut buf, "ctx").expect_err("an unknown address type must fail");

		let message = format!("{err}");
		assert!(
			message.contains("Unable to decode address due to type 7"),
			"unexpected message: {message}"
		);
	}

	/// Regression (W36): a non-UTF-8 domain keeps a hex dump of the raw bytes
	/// in the error, so a malformed peer frame can still be diagnosed.
	#[test]
	fn decode_address_reports_a_non_utf8_domain() {
		let mut frame = vec![0, 2, 0xff, 0xfe];
		frame.extend_from_slice(&443u16.to_be_bytes());
		let mut buf: &[u8] = &frame;

		let err = decode_address(&mut buf, "ctx").expect_err("a non-UTF-8 domain must fail");

		let message = format!("{err}");
		assert!(
			message.contains("Unable to decode domain fffe as UTF-8"),
			"unexpected message: {message}"
		);
	}
}
