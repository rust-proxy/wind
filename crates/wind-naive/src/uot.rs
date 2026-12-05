//! UDP-over-TCP (UoT), protocol **version 2**.
//!
//! NaiveProxy's classic protocol only tunnels TCP (an HTTP `CONNECT` byte
//! stream). To carry UDP datagrams through it we layer sing-box's
//! "UDP over TCP" v2 framing on top of a single CONNECT tunnel: the tunnel is
//! opened to a *magic* authority ([`MAGIC_ADDRESS`]) that tells a compatible
//! server to treat the stream as a multiplexed UDP relay rather than a literal
//! TCP connection.
//!
//! Wire format (matches `github.com/sagernet/sing/common/uot`, version 2):
//!
//! ```text
//! request header (client → server, once):
//!     [1]   is_connect          (0x00 = false: per-packet addressing)
//!     [..]  destination addr    (SOCKS5 address, see below)
//!
//! packet (both directions, repeated), non-connect mode:
//!     [..]  address             (UoT address: remote peer)
//!     [2]   length              (u16, big-endian, = payload length)
//!     [..]  payload
//! ```
//!
//! SOCKS5 address encoding (same `ATYP` codepoints as RFC 1928):
//!
//! ```text
//!     [1]   ATYP   0x01 IPv4 | 0x03 domain | 0x04 IPv6
//!     IPv4:   [4] addr            + [2] port (big-endian)
//!     IPv6:   [16] addr           + [2] port (big-endian)
//!     domain: [1] len + [len] str + [2] port (big-endian)
//! ```
//!
//! Packet address types are 0x00 (IPv4), 0x01 (IPv6), 0x02 (domain); only
//! the initial request uses SOCKS5 types.
//!
//! We always use **non-connect** mode (`is_connect = false`) so a single tunnel
//! can fan out to many destinations: every packet carries its own address.

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt};
use wind_core::types::TargetAddr;

include!(concat!(env!("OUT_DIR"), "/uot.rs"));

/// Magic CONNECT authority that signals UoT **v2** to a compatible server.
pub const MAGIC_ADDRESS: &str = "sp.v2.udp-over-tcp.arpa";

/// Protocol version implemented by this module.
pub const VERSION: u8 = 2;

fn with_host<T>(addr: &TargetAddr, encode: impl FnOnce(generated::Host<'_>, u16) -> T) -> T {
	match addr {
		TargetAddr::IPv4(ip, port) => encode(generated::Host::V4(&ip.octets()), *port),
		TargetAddr::IPv6(ip, port) => encode(generated::Host::V6(&ip.octets()), *port),
		TargetAddr::Domain(host, port) => encode(generated::Host::Domain(host.as_bytes()), *port),
	}
}

fn domain_too_long() -> io::Error {
	io::Error::new(io::ErrorKind::InvalidInput, "UoT domain longer than 255 bytes")
}

/// Encode the one-shot request header (`is_connect = false` + `destination`).
///
/// In non-connect mode the destination is informational only — the server
/// routes each packet by its own per-packet address — but it must still be a
/// well-formed address, so we pass the first datagram's target.
pub fn encode_request(destination: &TargetAddr) -> io::Result<Vec<u8>> {
	with_host(destination, generated::request).ok_or_else(domain_too_long)
}

/// Encode a single packet frame: `address || u16 length || payload`.
///
/// Appends to `buf` so callers can coalesce the request header and the first
/// packet into one write.
pub fn encode_packet_into(buf: &mut Vec<u8>, destination: &TargetAddr, payload: &[u8]) -> io::Result<()> {
	with_host(destination, |host, port| generated::append(buf, host, port, payload)).map_err(|err| match err {
		generated::EncodeError::Domain => domain_too_long(),
		generated::EncodeError::Payload => io::Error::new(io::ErrorKind::InvalidInput, "UoT payload exceeds 65535 bytes"),
		generated::EncodeError::Capacity => io::Error::new(io::ErrorKind::InvalidInput, "UoT frame exceeds buffer capacity"),
	})
}

/// Encode a single packet frame into a fresh buffer.
#[cfg(test)]
pub fn encode_packet(destination: &TargetAddr, payload: &[u8]) -> io::Result<Vec<u8>> {
	let mut buf = Vec::new();
	encode_packet_into(&mut buf, destination, payload)?;
	Ok(buf)
}

/// Read a single packet frame: returns the remote peer address and payload.
///
/// A clean end-of-stream surfaces as [`io::ErrorKind::UnexpectedEof`].
pub async fn read_packet<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<(TargetAddr, Vec<u8>)> {
	use generated::{PacketHeaderHost, PacketTag};

	let mut buf = [0; generated::MAX_HEADER];
	r.read_exact(&mut buf[..1]).await?;
	let (_, tag) = generated::parse_tag(&buf[..1]).map_err(|_| {
		io::Error::new(
			io::ErrorKind::InvalidData,
			format!("UoT unknown address type {:#04x}", buf[0]),
		)
	})?;
	let is_domain = matches!(tag, PacketTag::Domain);
	let start = if is_domain {
		r.read_exact(&mut buf[1..2]).await?;
		2
	} else {
		1
	};
	let end = generated::header_len(tag, buf[1]);
	if is_domain {
		// Preserve the address error before consuming the following payload
		// length.
		r.read_exact(&mut buf[start..end - 2]).await?;
		std::str::from_utf8(&buf[2..end - 4]).map_err(|_| invalid_domain())?;
		r.read_exact(&mut buf[end - 2..end]).await?;
	} else {
		r.read_exact(&mut buf[start..end]).await?;
	}
	let (_, header) = generated::parse_header(&buf[..end]).map_err(|_| invalid_header())?;
	let addr = match header.host {
		PacketHeaderHost::V4(ip) => {
			let octets: [u8; 4] = ip.try_into().map_err(|_| invalid_header())?;
			TargetAddr::IPv4(octets.into(), header.port)
		}
		PacketHeaderHost::V6(ip) => {
			let octets: [u8; 16] = ip.try_into().map_err(|_| invalid_header())?;
			TargetAddr::IPv6(octets.into(), header.port)
		}
		PacketHeaderHost::Domain(domain) => {
			let host = String::from_utf8(domain.name.to_vec()).map_err(|_| invalid_domain())?;
			TargetAddr::Domain(host, header.port)
		}
	};
	let mut payload = vec![0; usize::from(header.length)];
	r.read_exact(&mut payload).await?;
	generated::parse_data(header.length, &payload).map_err(|_| invalid_header())?;
	Ok((addr, payload))
}

fn invalid_domain() -> io::Error {
	io::Error::new(io::ErrorKind::InvalidData, "UoT domain is not valid UTF-8")
}

fn invalid_header() -> io::Error {
	io::Error::new(io::ErrorKind::InvalidData, "Invalid UoT packet frame")
}

#[cfg(test)]
#[path = "uot/tests.rs"]
mod boundary_tests;

#[cfg(test)]
mod tests {
	use super::*;

	async fn roundtrip(addr: TargetAddr, payload: &[u8]) {
		let frame = encode_packet(&addr, payload).unwrap();
		let mut cursor = io::Cursor::new(frame);
		let (got_addr, got_payload) = read_packet(&mut cursor).await.unwrap();
		assert_eq!(got_addr, addr);
		assert_eq!(got_payload, payload);
		// The cursor must be fully consumed — no trailing bytes.
		assert_eq!(cursor.position() as usize, cursor.get_ref().len());
	}

	#[tokio::test]
	async fn packet_roundtrip_ipv4() {
		roundtrip(TargetAddr::IPv4("8.8.8.8".parse().unwrap(), 53), b"\x00\x01hello").await;
	}

	#[tokio::test]
	async fn packet_roundtrip_ipv6() {
		roundtrip(TargetAddr::IPv6("2001:db8::1".parse().unwrap(), 443), b"quic").await;
	}

	#[tokio::test]
	async fn packet_roundtrip_domain() {
		roundtrip(TargetAddr::Domain("dns.example.com".into(), 853), b"dot").await;
	}

	#[tokio::test]
	async fn packet_roundtrip_empty_payload() {
		roundtrip(TargetAddr::IPv4("1.1.1.1".parse().unwrap(), 53), b"").await;
	}

	#[test]
	fn request_header_is_non_connect() {
		let req = encode_request(&TargetAddr::IPv4("8.8.8.8".parse().unwrap(), 53)).unwrap();
		assert_eq!(req[0], 0, "is_connect must be false");
		assert_eq!(req[1], 0x01, "request uses SOCKS5 types, not UoT packet types");
		assert_eq!(&req[2..6], &[8, 8, 8, 8]);
		assert_eq!(u16::from_be_bytes([req[6], req[7]]), 53);
	}

	#[test]
	fn packet_matches_sing_uot_wire_format() {
		let addr = TargetAddr::IPv4("127.0.0.1".parse().unwrap(), 53);
		assert_eq!(
			encode_packet(&addr, b"hi").unwrap(),
			[0, 127, 0, 0, 1, 0, 53, 0, 2, b'h', b'i']
		);
		let domain = TargetAddr::Domain("a.test".into(), 443);
		assert_eq!(
			encode_packet(&domain, b"").unwrap(),
			[2, 6, b'a', b'.', b't', b'e', b's', b't', 1, 187, 0, 0]
		);
	}

	#[tokio::test]
	async fn two_packets_stream_back_to_back() {
		let a = TargetAddr::IPv4("9.9.9.9".parse().unwrap(), 53);
		let b = TargetAddr::Domain("example.org".into(), 80);
		let mut stream = encode_packet(&a, b"first").unwrap();
		encode_packet_into(&mut stream, &b, b"second").unwrap();

		let mut cursor = io::Cursor::new(stream);
		let (a1, p1) = read_packet(&mut cursor).await.unwrap();
		let (b1, p2) = read_packet(&mut cursor).await.unwrap();
		assert_eq!((a1, p1.as_slice()), (a, b"first".as_slice()));
		assert_eq!((b1, p2.as_slice()), (b, b"second".as_slice()));
	}

	#[tokio::test]
	async fn read_packet_reports_eof() {
		let mut empty = io::Cursor::new(Vec::<u8>::new());
		let err = read_packet(&mut empty).await.unwrap_err();
		assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
	}

	#[test]
	fn oversized_payload_rejected() {
		let big = vec![0u8; 65536];
		let err = encode_packet(&TargetAddr::IPv4("1.1.1.1".parse().unwrap(), 1), &big).unwrap_err();
		assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
	}
}
