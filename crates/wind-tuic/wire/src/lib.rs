//! Vest codecs for the TUIC v5 wire formats.
include!(concat!(env!("OUT_DIR"), "/tuic.rs"));

pub use generated::{
	Address, AddressBody, AddressTag, Auth, CommandBody, CommandTag, Domain, Header, Ipv4, Ipv6, MAX_ADDRESS_LEN,
	MAX_COMMAND_BODY_LEN, PACKET_LEN, Packet, encode_address, encode_command, encode_header, parse_address, parse_command,
	parse_header, parse_payload, payload_size,
};
pub use vest_lib::prelude::{ParseError, ParseErrorKind, PreSerializeError};
