//! Vest codecs for the TUIC v5 wire formats.
include!(concat!(env!("OUT_DIR"), "/tuic.rs"));

pub(crate) use generated::{
	Address, AddressBody, AddressTag, Auth, CommandTag, Domain, FrameBody, Ipv4, Ipv6, MAX_ADDRESS_LEN, PACKET_LEN, Packet,
	PacketPrefix, address_size, encode_frame, parse_address, parse_address_tag, parse_header, parse_packet, parse_payload,
	payload_size,
};
#[cfg(feature = "server")]
pub(crate) use generated::{parse_auth, parse_dissociate};
pub(crate) use vest_lib::prelude::{ParseError, ParseErrorKind};

#[cfg(test)]
mod tests {
	use vest_lib::prelude::Parser as _;

	use super::*;

	#[test]
	fn command_prefixes_match_tuic_v5_and_leave_trailing_bytes() {
		let uuid = [0x11; 16];
		let token = [0x22; 32];
		let auth = [&[5, 0][..], &uuid, &token].concat();
		let connect = Address {
			tag: AddressTag::Ipv4,
			body: AddressBody::Ipv4(Ipv4 {
				octets: &[192, 0, 2, 1],
				port: 443,
			}),
		};
		let fragment = PacketPrefix {
			packet: Packet {
				assoc_id: 0x1234,
				pkt_id: 0xabcd,
				frag_total: 3,
				frag_id: 1,
				size: 0x0102,
			},
			address: Address {
				tag: AddressTag::None,
				body: AddressBody::None(()),
			},
		};
		for (body, expected) in [
			(
				FrameBody::Auth(Auth {
					uuid: &uuid,
					token: &token,
				}),
				auth,
			),
			(FrameBody::Connect(connect), vec![5, 1, 1, 192, 0, 2, 1, 1, 0xbb]),
			(
				FrameBody::Packet(fragment),
				vec![5, 2, 0x12, 0x34, 0xab, 0xcd, 3, 1, 1, 2, 0xff],
			),
			(FrameBody::Dissociate(0xabcd), vec![5, 3, 0xab, 0xcd]),
			(FrameBody::Heartbeat(()), vec![5, 4]),
		] {
			let mut out = [0xcc; 64];
			for cut in 0..expected.len() {
				assert!(encode_frame(body, &mut out[..cut]).is_err());
				assert!(generated::FrameFmt.parse(&&expected[..cut]).is_err());
			}
			assert_eq!(encode_frame(body, &mut out).unwrap(), expected.len());
			assert_eq!(&out[..expected.len()], expected);
			assert!(out[expected.len()..].iter().all(|b| *b == 0xcc));
			let (n, decoded) = generated::FrameFmt.parse(&&out[..]).unwrap();
			assert_eq!(n, expected.len());
			assert_eq!(decoded.body, body);
		}
	}
}
