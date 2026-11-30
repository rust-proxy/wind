use std::net::{Ipv4Addr, Ipv6Addr};

use num_enum::{FromPrimitive, IntoPrimitive};
use wind_core::types::TargetAddr;
use wind_tuic_wire as wire;

use crate::proto::ProtoError;

/// Codec for TUIC address encoding and decoding
#[derive(Debug, Clone, Copy)]
pub struct AddressCodec;

/// TUIC Address representation
#[derive(Debug, Clone, PartialEq)]
pub enum Address {
	/// No address
	None,
	/// Domain name and port
	Domain(String, u16),
	/// IPv4 address and port
	IPv4(Ipv4Addr, u16),
	/// IPv6 address and port
	IPv6(Ipv6Addr, u16),
}

/// Address type indicators as defined in TUIC protocol
#[derive(IntoPrimitive, FromPrimitive, Copy, Clone, Debug, PartialEq)]
#[repr(u8)]
pub enum AddressType {
	None = wire::AddressTag::None as u8,
	Domain = wire::AddressTag::Domain as u8,
	IPv4 = wire::AddressTag::Ipv4 as u8,
	IPv6 = wire::AddressTag::Ipv6 as u8,
	#[num_enum(catch_all)]
	Other(u8),
}

impl From<TargetAddr> for Address {
	fn from(value: TargetAddr) -> Self {
		match value {
			TargetAddr::Domain(s, port) => Self::Domain(s, port),
			TargetAddr::IPv4(addr, port) => Self::IPv4(addr, port),
			TargetAddr::IPv6(addr, port) => Self::IPv6(addr, port),
		}
	}
}

/// Implementation according to TUIC specification:
/// https://github.com/proxy-rs/wind/blob/main/crates/wind-tuic/SPEC.md#6-address-encoding
#[cfg(feature = "decode")]
impl tokio_util::codec::Decoder for AddressCodec {
	type Error = ProtoError;
	type Item = Address;

	fn decode(&mut self, src: &mut bytes::BytesMut) -> Result<Option<Self::Item>, Self::Error> {
		super::decode_from_buf(src, super::parse_address).map_err(Into::into)
	}

	fn decode_eof(&mut self, buf: &mut bytes::BytesMut) -> Result<Option<Self::Item>, Self::Error> {
		match self.decode(buf) {
			Ok(None) => super::BytesRemainingSnafu.fail(),
			v => v,
		}
	}
}

#[cfg(feature = "encode")]
impl tokio_util::codec::Encoder<Address> for AddressCodec {
	type Error = ProtoError;

	fn encode(&mut self, item: Address, dst: &mut bytes::BytesMut) -> Result<(), Self::Error> {
		fn append(dst: &mut bytes::BytesMut, tag: wire::AddressTag, body: wire::AddressBody<'_>) -> Result<(), ProtoError> {
			let mut scratch = [0; wire::MAX_ADDRESS_LEN];
			let n = wire::encode_address(&wire::Address { tag, body }, &mut scratch).map_err(super::encode_error)?;
			dst.extend_from_slice(&scratch[..n]);
			Ok(())
		}
		match item {
			Address::None => append(dst, wire::AddressTag::None, wire::AddressBody::None(())),
			Address::IPv4(ip, port) => append(
				dst,
				wire::AddressTag::Ipv4,
				wire::AddressBody::Ipv4(wire::Ipv4 {
					octets: &ip.octets(),
					port,
				}),
			),
			Address::IPv6(ip, port) => append(
				dst,
				wire::AddressTag::Ipv6,
				wire::AddressBody::Ipv6(wire::Ipv6 {
					octets: &ip.octets(),
					port,
				}),
			),
			Address::Domain(domain, port) => {
				let Ok(length) = u8::try_from(domain.len()) else {
					return super::DomainTooLongSnafu { domain }.fail();
				};
				append(
					dst,
					wire::AddressTag::Domain,
					wire::AddressBody::Domain(wire::Domain {
						length,
						name: domain.as_bytes(),
						port,
					}),
				)
			}
		}
	}
}

#[cfg(test)]
mod test {
	use std::net::{Ipv4Addr, Ipv6Addr};

	use futures_util::SinkExt as _;
	use tokio_stream::StreamExt as _;
	use tokio_util::codec::{Decoder as _, Encoder as _, FramedRead, FramedWrite};

	use super::{Address, AddressCodec, AddressType};
	use crate::proto::ProtoError;

	#[test]
	fn domain_length_uses_octets_and_checks_before_writing() {
		let mut dst = bytes::BytesMut::from(&b"prefix"[..]);
		let domain = format!("{}x", "é".repeat(127));
		AddressCodec
			.encode(Address::Domain(domain.clone(), 0xabcd), &mut dst)
			.unwrap();
		assert_eq!(&dst[6..8], &[0, 255]);
		assert_eq!(&dst[8..263], domain.as_bytes());
		assert_eq!(&dst[263..], &[0xab, 0xcd]);
		let before = dst.clone();
		let too_long = "é".repeat(128);
		assert!(matches!(
			AddressCodec.encode(Address::Domain(too_long, 1), &mut dst),
			Err(ProtoError::DomainTooLong { .. })
		));
		assert_eq!(dst, before);
	}

	/// Test complete encoding and decoding cycle for all address types
	#[test_log::test(tokio::test)]
	async fn test_addr_1() -> eyre::Result<()> {
		let buffer = Vec::with_capacity(128);
		let vars = vec![
			Address::None,
			Address::IPv4(Ipv4Addr::LOCALHOST, 80),
			Address::IPv6(Ipv6Addr::UNSPECIFIED, 12),
			Address::Domain(String::from("www.google.com"), 443),
		];

		let mut writer = FramedWrite::new(buffer, AddressCodec);
		let mut expect_len = 0;
		for var in &vars {
			match var {
				Address::None => expect_len += 1,
				Address::Domain(domain, _) => expect_len += 1 + 1 + domain.len() + 2,
				Address::IPv4(..) => expect_len += 1 + 4 + 2,
				Address::IPv6(..) => expect_len += 1 + 16 + 2,
			}
			writer.send(var.clone()).await?;
			assert_eq!(writer.get_ref().len(), expect_len);
		}

		let buffer = writer.get_ref();
		let mut reader = FramedRead::new(buffer.as_slice(), AddressCodec);
		for var in vars {
			let frame = reader.next().await.unwrap()?;
			assert_eq!(var, frame);
		}
		Ok(())
	}

	/// Test behavior with partial data (simulating streaming data arrival)
	#[test_log::test(tokio::test)]
	async fn test_addr_2() -> eyre::Result<()> {
		let vars = vec![
			Address::IPv4(Ipv4Addr::LOCALHOST, 80),
			Address::IPv6(Ipv6Addr::UNSPECIFIED, 12),
			Address::Domain(String::from("www.google.com"), 443),
		];

		for addr in vars {
			let buffer = Vec::with_capacity(128);
			let mut writer = FramedWrite::new(buffer, AddressCodec);
			writer.send(addr.clone()).await?;
			let mut buffer = writer.into_inner();

			// Split the encoded data in half to simulate partial data arrival
			let full_len = buffer.len();
			let mut half_b = buffer.split_off(full_len / 2_usize);
			let mut half_a = buffer;

			// First half should result in BytesRemaining error
			{
				let mut reader = FramedRead::new(half_a.as_slice(), AddressCodec);
				assert!(matches!(
					reader.next().await.unwrap().unwrap_err(),
					ProtoError::BytesRemaining
				));
			}

			// Recombined buffer should decode properly
			half_a.append(&mut half_b);
			let mut reader = FramedRead::new(half_a.as_slice(), AddressCodec);
			assert_eq!(reader.next().await.unwrap()?, addr);
		}

		Ok(())
	}

	/// Test to generate and inspect hex encoding (useful for debugging)
	#[test_log::test(tokio::test)]
	async fn hex_check() -> eyre::Result<()> {
		let mut buffer = Vec::new();
		let vars = [
			Address::None,
			Address::IPv4(Ipv4Addr::LOCALHOST, 80),
			Address::IPv6(Ipv6Addr::LOCALHOST, 12),
			Address::Domain(String::from("www.google.com"), 443),
		];

		// Encode the second address and print its hex representation
		FramedWrite::new(&mut buffer, AddressCodec).send(vars[1].clone()).await?;
		tracing::info!("{}", hex::encode(buffer));
		Ok(())
	}

	/// Regression (W36/W37): an address type byte outside the TUIC address set
	/// must be reported with its value instead of collapsing into
	/// `BytesRemaining`.
	#[test]
	fn unknown_address_type_reports_the_offending_byte() {
		let mut src = bytes::BytesMut::from(&[0x07u8][..]);

		let err = AddressCodec
			.decode(&mut src)
			.expect_err("an unknown address type must be rejected");

		match err {
			ProtoError::UnknownAddressType { value, .. } => assert_eq!(value, 0x07),
			other => panic!("expected UnknownAddressType, got {other:?}"),
		}
	}

	/// Regression (W36/W37): a domain that is not valid UTF-8 must be reported
	/// as `FailParseDomain`, keeping a hex dump of the peer's raw bytes for the
	/// log instead of discarding them behind a generic decode error.
	#[test]
	fn non_utf8_domain_is_reported_as_fail_parse_domain() {
		let mut frame = vec![u8::from(AddressType::Domain), 2, 0xff, 0xfe];
		frame.extend_from_slice(&443u16.to_be_bytes());
		let mut src = bytes::BytesMut::from(&frame[..]);

		let err = AddressCodec
			.decode(&mut src)
			.expect_err("a non-UTF-8 domain must be rejected");

		match err {
			ProtoError::FailParseDomain { raw, .. } => assert_eq!(raw, "fffe"),
			other => panic!("expected FailParseDomain, got {other:?}"),
		}
	}
}
