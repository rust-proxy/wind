#[cfg(feature = "encode")]
use wind_tuic_wire as wire;

use crate::proto::header::CmdType;

#[derive(Debug, Clone, Copy)]
pub struct CmdCodec(pub CmdType);

#[derive(Debug, Clone, PartialEq)]
pub enum Command {
	Auth {
		uuid: uuid::Uuid,
		token: [u8; 32],
	},
	Connect,
	Packet {
		assoc_id: u16,
		pkt_id: u16,
		frag_total: u8,
		frag_id: u8,
		size: u16,
	},
	Dissociate {
		assoc_id: u16,
	},
	Heartbeat,
}

// https://github.com/proxy-rs/wind/blob/main/crates/wind-tuic/SPEC.md#5-command-definitions
#[cfg(feature = "decode")]
impl tokio_util::codec::Decoder for CmdCodec {
	type Error = crate::proto::ProtoError;
	type Item = Command;

	fn decode(&mut self, src: &mut bytes::BytesMut) -> Result<Option<Self::Item>, Self::Error> {
		super::decode_from_buf(src, |input| super::parse_command_body(self.0, input)).map_err(Into::into)
	}

	fn decode_eof(&mut self, buf: &mut bytes::BytesMut) -> Result<Option<Self::Item>, Self::Error> {
		match self.decode(buf) {
			Ok(None) => super::BytesRemainingSnafu.fail(),
			v => v,
		}
	}
}

#[cfg(feature = "encode")]
impl tokio_util::codec::Encoder<Command> for CmdCodec {
	type Error = crate::proto::ProtoError;

	fn encode(&mut self, item: Command, dst: &mut bytes::BytesMut) -> Result<(), Self::Error> {
		let tag = CmdType::from(&item).wire_tag()?;
		let body = match &item {
			Command::Auth { uuid, token } => wire::CommandBody::Auth(wire::Auth {
				uuid: uuid.as_bytes(),
				token,
			}),
			Command::Connect => wire::CommandBody::Connect(()),
			Command::Packet {
				assoc_id,
				pkt_id,
				frag_total,
				frag_id,
				size,
			} => wire::CommandBody::Packet(wire::Packet {
				assoc_id: *assoc_id,
				pkt_id: *pkt_id,
				frag_total: *frag_total,
				frag_id: *frag_id,
				size: *size,
			}),
			Command::Dissociate { assoc_id } => wire::CommandBody::Dissociate(*assoc_id),
			Command::Heartbeat => wire::CommandBody::Heartbeat(()),
		};
		let mut scratch = [0; wire::MAX_COMMAND_BODY_LEN];
		let n = wire::encode_command(tag, &body, &mut scratch).map_err(super::encode_error)?;
		dst.extend_from_slice(&scratch[..n]);
		Ok(())
	}
}

#[cfg(test)]
mod test {
	use futures_util::SinkExt as _;
	use tokio_stream::StreamExt as _;
	use tokio_util::codec::{FramedRead, FramedWrite};
	use uuid::Uuid;

	use super::Command;
	use crate::proto::{CmdCodec, ProtoError};

	#[cfg(all(feature = "encode", feature = "decode"))]
	#[test]
	fn packet_body_matches_the_wire_and_preserves_the_next_frame() {
		use bytes::BytesMut;
		use tokio_util::codec::{Decoder as _, Encoder as _};

		use crate::proto::{CmdType, decode_command};

		let body = [0x12, 0x34, 0xab, 0xcd, 0x03, 0x01, 0x01, 0x02];
		let command = Command::Packet {
			assoc_id: 0x1234,
			pkt_id: 0xabcd,
			frag_total: 3,
			frag_id: 1,
			size: 0x0102,
		};
		let mut codec = CmdCodec(CmdType::Packet);
		let mut encoded = BytesMut::from(&b"prefix"[..]);
		codec.encode(command.clone(), &mut encoded).unwrap();
		assert_eq!(&encoded[..6], b"prefix");
		assert_eq!(&encoded[6..], &body);

		for len in 0..body.len() {
			let mut partial = BytesMut::from(&body[..len]);
			assert_eq!(codec.decode(&mut partial).unwrap(), None);
			assert!(matches!(codec.decode_eof(&mut partial), Err(ProtoError::BytesRemaining)));
			assert_eq!(&partial[..], &body[..len]);
			let mut input = &body[..len];
			assert!(decode_command(CmdType::Packet, &mut input, "packet").is_err());
			assert_eq!(input, &body[..len]);
		}

		let mut frame = BytesMut::from(&body[..]);
		frame.extend_from_slice(b"tail");
		let mut input = &frame[..];
		assert_eq!(decode_command(CmdType::Packet, &mut input, "packet").unwrap(), command);
		assert_eq!(input, b"tail");
		assert_eq!(codec.decode(&mut frame).unwrap(), Some(command));
		assert_eq!(&frame[..], b"tail");
	}

	#[cfg(all(feature = "encode", feature = "decode"))]
	#[test]
	fn control_commands_match_fixed_wire_bytes() {
		use bytes::BytesMut;
		use tokio_util::codec::{Decoder as _, Encoder as _};

		use crate::proto::{CmdType, Header, HeaderCodec};

		let auth = Command::Auth {
			uuid: Uuid::from_bytes([0x11; 16]),
			token: [0x22; 32],
		};
		let mut auth_bytes = vec![5, 0];
		auth_bytes.extend([0x11; 16]);
		auth_bytes.extend([0x22; 32]);
		for (cmd, expected) in [
			(auth, auth_bytes),
			(Command::Connect, vec![5, 1]),
			(Command::Dissociate { assoc_id: 0xabcd }, vec![5, 3, 0xab, 0xcd]),
			(Command::Heartbeat, vec![5, 4]),
		] {
			let tag = CmdType::from(&cmd);
			let mut bytes = BytesMut::new();
			HeaderCodec.encode(Header::new(tag), &mut bytes).unwrap();
			CmdCodec(tag).encode(cmd.clone(), &mut bytes).unwrap();
			assert_eq!(&bytes[..], expected);
			bytes.extend_from_slice(b"tail");
			assert_eq!(HeaderCodec.decode(&mut bytes).unwrap(), Some(Header::new(tag)));
			assert_eq!(CmdCodec(tag).decode(&mut bytes).unwrap(), Some(cmd));
			assert_eq!(&bytes[..], b"tail");
		}
	}

	/// Usual test
	#[test_log::test(tokio::test)]
	async fn test_cmd_1() -> eyre::Result<()> {
		let vars = vec![
			Command::Auth {
				uuid: Uuid::parse_str("02f09a3f-1624-3b1d-8409-44eff7708208")?,
				token: [1; 32],
			},
			Command::Connect,
			Command::Packet {
				assoc_id: 123,
				pkt_id: 123,
				frag_total: 5,
				frag_id: 1,
				size: 8,
			},
			Command::Dissociate { assoc_id: 23 },
			Command::Heartbeat,
		];
		for cmd in vars {
			let buffer = Vec::with_capacity(128);
			let mut writer = FramedWrite::new(buffer, CmdCodec((&cmd).into()));
			let expect_len = match cmd {
				Command::Auth { .. } => 16 + 32,
				Command::Connect => 0,
				Command::Packet { .. } => 8,
				Command::Dissociate { .. } => 2,
				Command::Heartbeat => 0,
			};
			writer.send(cmd.clone()).await?;
			assert_eq!(writer.get_ref().len(), expect_len);
			let buffer = writer.get_ref();
			let mut reader = FramedRead::new(buffer.as_slice(), CmdCodec((&cmd).into()));

			let frame = reader.next().await.unwrap()?;
			assert_eq!(cmd, frame);
		}

		Ok(())
	}
	/// Data not fully arrive
	#[test_log::test(tokio::test)]
	async fn test_cmd_2() -> eyre::Result<()> {
		let vars = vec![
			Command::Auth {
				uuid: Uuid::parse_str("02f09a3f-1624-3b1d-8409-44eff7708208")?,
				token: [1; 32],
			},
			Command::Packet {
				assoc_id: 123,
				pkt_id: 123,
				frag_total: 5,
				frag_id: 1,
				size: 8,
			},
			Command::Dissociate { assoc_id: 23 },
		];
		for cmd in vars {
			let buffer = Vec::with_capacity(128);
			let mut writer = FramedWrite::new(buffer, CmdCodec((&cmd).into()));
			writer.send(cmd.clone()).await?;
			let mut buffer = writer.into_inner();
			let full_len = buffer.len();
			let mut half_b = buffer.split_off(full_len / 2_usize);
			let mut half_a = buffer;
			{
				let mut reader = FramedRead::new(half_a.as_slice(), CmdCodec((&cmd).into()));
				assert!(matches!(
					reader.next().await.unwrap().unwrap_err(),
					ProtoError::BytesRemaining
				));
			}
			half_a.append(&mut half_b);
			let mut reader = FramedRead::new(half_a.as_slice(), CmdCodec((&cmd).into()));
			assert_eq!(reader.next().await.unwrap()?, cmd);
		}

		Ok(())
	}
}
