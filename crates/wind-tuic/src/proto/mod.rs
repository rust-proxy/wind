//! TUIC wire protocol codecs and connection-coupled glue, backend-agnostic
//! over [`wind_quic::QuicConnection`].
//!
//! The on-wire codecs ([`HeaderCodec`], [`CmdCodec`], [`AddressCodec`]),
//! [`ProtoError`], and the pure decode helpers ([`decode_header`],
//! [`decode_command`], [`decode_address`], [`address_to_target`]) are defined
//! here and shared by both the quinn and quiche backends.
//! The connection-coupled glue ([`ClientProtoExt`], [`encode_and_send_uni`],
//! [`UdpStream`]) is gated on the `encode` feature.

mod error;
pub use error::*;

mod header;
pub use header::*;

mod cmd;
pub use cmd::*;

mod addr;
pub use addr::*;
use bytes::Buf;
use eyre::eyre;
use wind_core::types::TargetAddr;
use wind_tuic_wire as wire;

/// Local error alias for the free wire-helper decoders below.
///
/// The codecs return `Result<Option<Item>, ProtoError>` (the
/// `tokio_util::codec::Decoder` contract — `Ok(None)` means "need more bytes").
/// The free helpers return `Result<Item, eyre::Report>` instead: incomplete
/// input is an error rather than a request for more bytes.
pub type Error = eyre::Report;

pub const VER: u8 = 5;

#[cfg(feature = "encode")]
fn encode_error(error: wire::PreSerializeError) -> ProtoError {
	std::io::Error::new(std::io::ErrorKind::InvalidInput, error.to_string()).into()
}

type ParseResult<T> = Result<(usize, T), ParseError>;

pub(crate) fn parse_header(input: &[u8]) -> ParseResult<Header> {
	let (n, header) = wire::parse_header(input)?;
	if header.version != VER {
		return Err(ParseError::VersionMismatch {
			expect: VER,
			current: header.version,
		});
	}
	let command = CmdType::from(header.command);
	if let CmdType::Other(value) = command {
		return Err(ParseError::UnknownCommandType { value });
	}
	Ok((n, Header::new(command)))
}

fn octets<const N: usize>(bytes: &[u8]) -> Result<[u8; N], ParseError> {
	bytes.try_into().map_err(|_| ParseError::Verify)
}

fn parse_command_body(cmd_type: CmdType, input: &[u8]) -> ParseResult<Command> {
	let (n, body) = wire::parse_command(cmd_type.wire_tag()?, input)?;
	let cmd = match body {
		wire::CommandBody::Auth(auth) => Command::Auth {
			uuid: uuid::Uuid::from_bytes(octets(auth.uuid)?),
			token: octets(auth.token)?,
		},
		wire::CommandBody::Connect(()) => Command::Connect,
		wire::CommandBody::Packet(packet) => Command::Packet {
			assoc_id: packet.assoc_id,
			pkt_id: packet.pkt_id,
			frag_total: packet.frag_total,
			frag_id: packet.frag_id,
			size: packet.size,
		},
		wire::CommandBody::Dissociate(assoc_id) => Command::Dissociate { assoc_id },
		wire::CommandBody::Heartbeat(()) => Command::Heartbeat,
	};
	Ok((n, cmd))
}

fn parse_address(input: &[u8]) -> ParseResult<Address> {
	let (n, address) = wire::parse_address(input).map_err(|err| {
		if let Some(&tag) = input.first()
			&& let AddressType::Other(value) = AddressType::from(tag)
		{
			return ParseError::UnknownAddressType { value };
		}
		err.into()
	})?;
	let addr = match address.body {
		wire::AddressBody::None(()) => Address::None,
		wire::AddressBody::Ipv4(ip) => Address::IPv4(std::net::Ipv4Addr::from(octets::<4>(ip.octets)?), ip.port),
		wire::AddressBody::Ipv6(ip) => Address::IPv6(std::net::Ipv6Addr::from(octets::<16>(ip.octets)?), ip.port),
		wire::AddressBody::Domain(domain) => {
			let name = std::str::from_utf8(domain.name).map_err(|source| ParseError::FailParseDomain {
				raw: hex_encode(domain.name),
				source,
			})?;
			Address::Domain(name.to_owned(), domain.port)
		}
	};
	Ok((n, addr))
}

/// Hex dump for [`ParseError::FailParseDomain`]'s `raw` field.
///
/// `const-hex` is only a dev-dependency of this crate, so the (rare) failure
/// path spells the two nibbles out instead of taking a runtime dependency.
fn hex_encode(bytes: &[u8]) -> String {
	const HEX: &[u8; 16] = b"0123456789abcdef";
	let mut out = String::with_capacity(bytes.len() * 2);
	for byte in bytes {
		out.push(HEX[usize::from(byte >> 4)] as char);
		out.push(HEX[usize::from(byte & 0x0f)] as char);
	}
	out
}

// All production callers provide a contiguous chunk (Bytes, BytesMut or &[u8]).
fn decode_from_buf<T>(buf: &mut impl Buf, parser: impl FnOnce(&[u8]) -> ParseResult<T>) -> Result<Option<T>, ParseError> {
	match parser(buf.chunk()) {
		Ok((n, value)) => {
			buf.advance(n);
			Ok(Some(value))
		}
		Err(ParseError::Incomplete) => Ok(None),
		Err(err) => Err(err),
	}
}

fn decode_complete<T>(buf: &mut impl Buf, context: &str, parser: impl FnOnce(&[u8]) -> ParseResult<T>) -> Result<T, Error> {
	decode_from_buf(buf, parser)
		.map_err(|err| eyre!("Malformed data in {context}: {err}"))?
		.ok_or_else(|| eyre!("Incomplete data in {context}"))
}

/// Decode a TUIC header from the buffer.
pub fn decode_header(buf: &mut impl Buf, context: &str) -> Result<Header, Error> {
	decode_complete(buf, context, parse_header)
}

/// Decode a TUIC command body from the buffer, given the command type.
pub fn decode_command(cmd_type: CmdType, buf: &mut impl Buf, context: &str) -> Result<Command, Error> {
	decode_complete(buf, context, |input| parse_command_body(cmd_type, input))
}

/// Decode a TUIC address from the buffer.
pub fn decode_address(buf: &mut impl Buf, context: &str) -> Result<Address, Error> {
	decode_complete(buf, context, parse_address)
}

/// Split the declared UDP payload from an already buffered fragment without
/// copying.
#[cfg(any(feature = "client", feature = "server"))]
pub(crate) fn decode_payload(size: u16, buf: &mut bytes::Bytes) -> Result<bytes::Bytes, Error> {
	let (n, _) =
		wire::parse_payload(size, buf).map_err(|_| eyre!("datagram payload truncated: need {size}, have {}", buf.len()))?;
	Ok(buf.split_to(n))
}

/// Helper function to convert Address to TargetAddr
pub fn address_to_target(addr: Address) -> Result<TargetAddr, Error> {
	match addr {
		Address::Domain(domain, port) => Ok(TargetAddr::Domain(domain, port)),
		Address::IPv4(ip, port) => Ok(TargetAddr::IPv4(ip, port)),
		Address::IPv6(ip, port) => Ok(TargetAddr::IPv6(ip, port)),
		Address::None => Err(eyre!("Address::None cannot be converted to TargetAddr")),
	}
}

/// How outgoing `Packet` commands travel on the wire.
///
/// * `Native` — QUIC DATAGRAM frames (RFC 9221), fragmented to fit
///   `max_datagram_size`.
/// * `Quic` — one unidirectional QUIC stream per packet.
///
/// Defined in the backend-neutral `proto` module so both the quinn and quiche
/// front-ends can share it (the quinn module re-exports it at its historical
/// `quinn::UdpRelayMode` path).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UdpRelayMode {
	Native,
	Quic,
}

impl std::fmt::Display for UdpRelayMode {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Self::Native => write!(f, "native"),
			Self::Quic => write!(f, "quic"),
		}
	}
}

impl std::str::FromStr for UdpRelayMode {
	type Err = &'static str;

	fn from_str(s: &str) -> Result<Self, Self::Err> {
		if s.eq_ignore_ascii_case("native") {
			Ok(Self::Native)
		} else if s.eq_ignore_ascii_case("quic") {
			Ok(Self::Quic)
		} else {
			Err("invalid UDP relay mode")
		}
	}
}

// ---------------------------------------------------------------------------
// Connection-coupled glue (gated on `encode`).
// ---------------------------------------------------------------------------

#[cfg(feature = "encode")]
mod client_proto;
#[cfg(feature = "encode")]
mod udp_stream;

#[cfg(feature = "encode")]
pub use client_proto::*;
#[cfg(feature = "encode")]
pub use udp_stream::*;

// ---------------------------------------------------------------------------
// Regression tests for the wire-helper decoders.
// ---------------------------------------------------------------------------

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

	/// Build a SOCKS-style address frame for tests.
	fn ipv4_addr_frame() -> Vec<u8> {
		let mut v = Vec::new();
		v.push(u8::from(AddressType::IPv4));
		v.extend_from_slice(&[127, 0, 0, 1]);
		v.extend_from_slice(&80u16.to_be_bytes());
		v
	}

	fn domain_addr_frame(name: &[u8]) -> Vec<u8> {
		assert!(name.len() <= u8::MAX as usize);
		let mut v = Vec::new();
		v.push(u8::from(AddressType::Domain));
		v.push(name.len() as u8);
		v.extend_from_slice(name);
		v.extend_from_slice(&443u16.to_be_bytes());
		v
	}

	/// `decode_address` must accept contiguous `Bytes` and produce the correct
	/// result (zero-copy nom path).
	#[test]
	fn decode_address_contiguous_bytes() {
		let frame = domain_addr_frame(b"example.com");
		let mut buf = Bytes::from(frame);
		let parsed = decode_address(&mut buf, "contiguous").expect("contiguous parse must succeed");
		match parsed {
			Address::Domain(domain, port) => {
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
			Address::IPv4(ip, port) => {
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
		let mut buf: &[u8] = &[u8::from(AddressType::Domain)];
		let err = decode_address(&mut buf, "ctx").expect_err("must error on truncated input");
		assert!(format!("{err}").contains("Incomplete"));

		// ATYP + length but no payload.
		let mut buf: &[u8] = &[u8::from(AddressType::Domain), 0x05];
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
		let mut buf: &[u8] = &[0x04, u8::from(CmdType::Connect)];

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
		let mut frame = vec![u8::from(AddressType::Domain), 2, 0xff, 0xfe];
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
