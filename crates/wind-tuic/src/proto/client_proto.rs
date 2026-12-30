//! TUIC command writes over a QUIC connection.

use bytes::Bytes;
use eyre::{Result, eyre};
use tokio::io::AsyncWriteExt as _;
use wind_core::{SendFuture, types::TargetAddr};
use wind_quic::{QuicConnection, QuicError, QuicSendStream as _};

use crate::wire::{self, Address, AddressBody, AddressTag, FrameBody, Packet, PacketPrefix};

#[derive(Debug, thiserror::Error)]
#[error("UDP payload size {0} does not fit into its wire field")]
pub(crate) struct PayloadTooLarge(pub(crate) usize);

pub(crate) fn packet_payload_size(payload: &[u8]) -> Result<u16> {
	wire::payload_size(payload).ok_or_else(|| PayloadTooLarge(payload.len()).into())
}

fn with_address<T>(target: Option<&TargetAddr>, f: impl FnOnce(Address<'_>) -> Result<T>) -> Result<T> {
	match target {
		None => f(Address {
			tag: AddressTag::None,
			body: AddressBody::None(()),
		}),
		Some(TargetAddr::IPv4(ip, port)) => f(Address {
			tag: AddressTag::Ipv4,
			body: AddressBody::Ipv4(wire::Ipv4 {
				octets: &ip.octets(),
				port: *port,
			}),
		}),
		Some(TargetAddr::IPv6(ip, port)) => f(Address {
			tag: AddressTag::Ipv6,
			body: AddressBody::Ipv6(wire::Ipv6 {
				octets: &ip.octets(),
				port: *port,
			}),
		}),
		Some(TargetAddr::Domain(name, port)) => {
			let length = u8::try_from(name.len()).map_err(|_| eyre!("Domain name too long"))?;
			f(Address {
				tag: AddressTag::Domain,
				body: AddressBody::Domain(wire::Domain {
					length,
					name: name.as_bytes(),
					port: *port,
				}),
			})
		}
	}
}

pub(crate) fn packet_prefix_len(target: Option<&TargetAddr>) -> Result<usize> {
	with_address(target, |address| {
		Ok(2 + wire::PACKET_LEN + wire::address_size(&address).map_err(|e| eyre!("{e}"))?)
	})
}

fn encode<'a>(body: FrameBody<'_>, out: &'a mut [u8]) -> Result<&'a [u8]> {
	let n = wire::encode_frame(body, out).map_err(|e| eyre!("{e}"))?;
	Ok(&out[..n])
}

fn encode_packet_prefix<'a>(packet: Packet, target: Option<&TargetAddr>, out: &'a mut [u8]) -> Result<&'a [u8]> {
	with_address(target, |address| {
		encode(FrameBody::Packet(PacketPrefix { packet, address }), out)
	})
}

pub(crate) const MAX_PACKET_PREFIX: usize = 2 + wire::PACKET_LEN + wire::MAX_ADDRESS_LEN;

pub(crate) fn packet_datagram(packet: Packet, target: Option<&TargetAddr>, payload: &[u8]) -> Result<Bytes> {
	let mut scratch = [0; MAX_PACKET_PREFIX];
	let prefix = encode_packet_prefix(packet, target, &mut scratch)?;
	let mut frame = Vec::with_capacity(prefix.len() + payload.len());
	frame.extend_from_slice(prefix);
	frame.extend_from_slice(payload);
	Ok(Bytes::from(frame))
}

async fn send_uni<C: QuicConnection>(conn: &C, prefix: &[u8], payload: &[u8]) -> Result<()> {
	let mut send = conn.open_uni().await?;
	send.write_all(prefix).await?;
	if !payload.is_empty() {
		send.write_all(payload).await?;
	}
	match send.finish() {
		Ok(()) => Ok(()),
		// TUIC unidirectional commands are self-delimiting (`Auth`, `Packet`,
		// `Dissociate`, `Heartbeat`). A fast peer can read the complete frame
		// and drop its receive half before our `FIN` is submitted, causing the
		// transport to emit `STOP_SENDING(0)` (`QuicError::Reset(0)`). Once
		// every frame byte has been written, treat that benign race as success
		// while still surfacing non-zero resets and connection errors.
		Err(QuicError::Reset(0)) => Ok(()),
		Err(err) => Err(err.into()),
	}
}

pub(crate) fn encode_connect<'a>(addr: &TargetAddr, out: &'a mut [u8]) -> Result<&'a [u8]> {
	with_address(Some(addr), |address| encode(FrameBody::Connect(address), out))
}

pub async fn open_connect_stream<C: QuicConnection>(conn: &C, addr: &TargetAddr) -> Result<(C::SendStream, C::RecvStream)> {
	let mut scratch = [0; 2 + wire::MAX_ADDRESS_LEN];
	let prefix = encode_connect(addr, &mut scratch)?;
	let (mut send, recv) = conn.open_bi().await?;
	send.write_all(prefix).await?;
	Ok((send, recv))
}

pub(crate) fn encode_auth<'a>(uuid: &uuid::Uuid, token: &[u8; 32], scratch: &'a mut [u8; 50]) -> Result<&'a [u8]> {
	encode(
		FrameBody::Auth(wire::Auth {
			uuid: uuid.as_bytes(),
			token,
		}),
		scratch,
	)
}

pub trait ClientProtoExt: QuicConnection {
	fn send_auth(&self, uuid: &uuid::Uuid, secret: &[u8]) -> impl SendFuture<Result<()>>;
	fn send_heartbeat(&self) -> impl SendFuture<Result<()>>;
	fn send_udp(
		&self,
		assoc_id: u16,
		pkt_id: u16,
		addr: &TargetAddr,
		packet: Bytes,
		datagram: bool,
	) -> impl SendFuture<Result<()>>;
	fn drop_udp(&self, assoc_id: u16) -> impl SendFuture<Result<()>>;
}

impl<C: QuicConnection> ClientProtoExt for C {
	async fn send_auth(&self, uuid: &uuid::Uuid, secret: &[u8]) -> Result<()> {
		let mut token = [0; 32];
		self.export_keying_material(&mut token, uuid.as_bytes(), secret)
			.await
			.map_err(|e| eyre!("export_keying_material failed: {e}"))?;
		let mut scratch = [0; 50];
		let prefix = encode_auth(uuid, &token, &mut scratch)?;
		send_uni(self, prefix, &[]).await
	}

	async fn send_udp(&self, assoc_id: u16, pkt_id: u16, addr: &TargetAddr, payload: Bytes, datagram: bool) -> Result<()> {
		let packet = Packet {
			assoc_id,
			pkt_id,
			frag_total: 1,
			frag_id: 0,
			size: packet_payload_size(&payload)?,
		};
		if datagram {
			self.send_datagram(packet_datagram(packet, Some(addr), &payload)?)?;
		} else {
			let mut scratch = [0; MAX_PACKET_PREFIX];
			let prefix = encode_packet_prefix(packet, Some(addr), &mut scratch)?;
			send_uni(self, prefix, &payload).await?;
		}
		Ok(())
	}

	async fn drop_udp(&self, assoc_id: u16) -> Result<()> {
		let mut scratch = [0; 4];
		send_uni(self, encode(FrameBody::Dissociate(assoc_id), &mut scratch)?, &[]).await
	}

	async fn send_heartbeat(&self) -> Result<()> {
		let mut scratch = [0; 2];
		let frame = encode(FrameBody::Heartbeat(()), &mut scratch)?;
		if self.max_datagram_size().is_some_and(|limit| limit >= frame.len()) {
			self.send_datagram(Bytes::copy_from_slice(frame))?;
			Ok(())
		} else {
			send_uni(self, frame, &[]).await
		}
	}
}

#[cfg(test)]
mod tests {
	use std::{
		net::{Ipv4Addr, SocketAddr},
		pin::Pin,
		sync::{Arc, Mutex},
		task::{Context as TaskContext, Poll},
	};

	use bytes::Bytes;
	use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
	use wind_quic::{QuicConnection, QuicError, QuicRecvStream, QuicSendStream};

	use super::*;

	#[test]
	fn domain_prefix_counts_utf8_bytes() {
		let name = format!("{}x", "é".repeat(127));
		let addr = TargetAddr::Domain(name.clone(), 0xabcd);
		let packet = Packet {
			assoc_id: 0,
			pkt_id: 0,
			frag_total: 1,
			frag_id: 0,
			size: 0,
		};
		let bytes = packet_datagram(packet, Some(&addr), &[]).unwrap();
		assert_eq!(bytes.len(), packet_prefix_len(Some(&addr)).unwrap());
		assert_eq!(&bytes[10..12], &[0, 255]);
		assert_eq!(&bytes[12..267], name.as_bytes());
		assert_eq!(&bytes[267..], &[0xab, 0xcd]);
		let too_long = TargetAddr::Domain("é".repeat(128), 1);
		assert!(packet_datagram(packet, Some(&too_long), &[]).is_err());
	}

	/// A [`QuicConnection`] double that records what reached the two UDP send
	/// paths, so a test can assert that a refused packet wrote nothing.
	#[derive(Clone)]
	struct RecordingUdpConn {
		/// `Some` when the peer advertises DATAGRAM support (the `Native` relay
		/// path); `None` forces the unidirectional-stream path.
		max_datagram: Option<usize>,
		datagrams: Arc<Mutex<Vec<Bytes>>>,
		uni_streams: Arc<Mutex<Vec<Vec<u8>>>>,
	}

	impl RecordingUdpConn {
		fn new(max_datagram: Option<usize>) -> Self {
			Self {
				max_datagram,
				datagrams: Arc::new(Mutex::new(Vec::new())),
				uni_streams: Arc::new(Mutex::new(Vec::new())),
			}
		}

		fn datagrams(&self) -> Vec<Bytes> {
			self.datagrams.lock().unwrap().clone()
		}

		fn uni_streams(&self) -> Vec<Vec<u8>> {
			self.uni_streams.lock().unwrap().clone()
		}
	}

	/// Accumulates one unidirectional stream's writes and publishes them on
	/// `finish`, mirroring the `write_all` + `finish` sequence `send_udp` uses.
	struct RecordingSend {
		sink: Arc<Mutex<Vec<Vec<u8>>>>,
		buf: Vec<u8>,
	}

	impl AsyncWrite for RecordingSend {
		fn poll_write(mut self: Pin<&mut Self>, _cx: &mut TaskContext<'_>, data: &[u8]) -> Poll<std::io::Result<usize>> {
			self.buf.extend_from_slice(data);
			Poll::Ready(Ok(data.len()))
		}

		fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
			Poll::Ready(Ok(()))
		}

		fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
			Poll::Ready(Ok(()))
		}
	}

	impl QuicSendStream for RecordingSend {
		fn finish(&mut self) -> Result<(), QuicError> {
			self.sink.lock().unwrap().push(std::mem::take(&mut self.buf));
			Ok(())
		}

		fn reset(&mut self, _code: u64) {}

		fn id(&self) -> u64 {
			0
		}
	}

	/// Receive half placeholder: the send path never accepts streams.
	struct StubRecv;

	impl AsyncRead for StubRecv {
		fn poll_read(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>, _buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
			Poll::Ready(Ok(()))
		}
	}

	impl QuicRecvStream for StubRecv {
		fn stop(&mut self, _code: u64) {}

		fn id(&self) -> u64 {
			0
		}
	}

	impl QuicConnection for RecordingUdpConn {
		type RecvStream = StubRecv;
		type SendStream = RecordingSend;

		async fn open_bi(&self) -> Result<(Self::SendStream, Self::RecvStream), QuicError> {
			Err(QuicError::Other("open_bi is not part of the UDP send path".into()))
		}

		async fn accept_bi(&self) -> Result<(Self::SendStream, Self::RecvStream), QuicError> {
			Err(QuicError::Other("accept_bi is not part of the UDP send path".into()))
		}

		async fn open_uni(&self) -> Result<Self::SendStream, QuicError> {
			Ok(RecordingSend {
				sink: self.uni_streams.clone(),
				buf: Vec::new(),
			})
		}

		async fn accept_uni(&self) -> Result<Self::RecvStream, QuicError> {
			Err(QuicError::Other("accept_uni is not part of the UDP send path".into()))
		}

		fn send_datagram(&self, data: Bytes) -> Result<(), QuicError> {
			self.datagrams.lock().unwrap().push(data);
			Ok(())
		}

		async fn read_datagram(&self) -> Result<Bytes, QuicError> {
			Err(QuicError::Other("read_datagram is not part of the UDP send path".into()))
		}

		fn max_datagram_size(&self) -> Option<usize> {
			self.max_datagram
		}

		async fn export_keying_material(&self, _out: &mut [u8], _label: &[u8], _context: &[u8]) -> Result<(), QuicError> {
			Ok(())
		}

		fn close(&self, _code: u32, _reason: &[u8]) {}

		async fn closed(&self) {
			std::future::pending::<()>().await;
		}

		fn peer_addr(&self) -> Option<SocketAddr> {
			Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
		}
	}

	#[tokio::test]
	async fn heartbeat_uses_a_stream_when_the_datagram_cannot_fit() {
		let datagram = RecordingUdpConn::new(Some(2));
		datagram.send_heartbeat().await.unwrap();
		assert_eq!(datagram.datagrams(), [Bytes::from_static(&[5, 4])]);
		assert!(datagram.uni_streams().is_empty());

		for limit in [None, Some(1)] {
			let stream = RecordingUdpConn::new(limit);
			stream.send_heartbeat().await.unwrap();
			assert_eq!(stream.uni_streams(), [vec![5, 4]]);
			assert!(stream.datagrams().is_empty());
		}
	}

	/// The `size` field of a `Packet` command is a `u16`; a larger payload must
	/// be refused with the numeric overflow named rather than truncated into a
	/// frame whose `size` disagrees with the bytes that follow it. Regression
	/// for the `send_udp` route, which every public UDP send path reaches.
	#[tokio::test]
	async fn send_udp_refuses_a_payload_that_does_not_fit_the_size_field() {
		for max_datagram in [Some(1200usize), None] {
			let conn = RecordingUdpConn::new(max_datagram);
			let payload_len = u16::MAX as usize + 1;

			let err = conn
				.send_udp(
					7,
					1,
					&TargetAddr::IPv4(Ipv4Addr::new(127, 0, 0, 1), 8080),
					Bytes::from(vec![0xABu8; payload_len]),
					true,
				)
				.await
				.expect_err("a payload that does not fit `size` must be refused");

			assert_eq!(err.downcast_ref::<PayloadTooLarge>().unwrap().0, payload_len);
			assert!(
				conn.datagrams().is_empty(),
				"a refused packet must not be sent as a datagram (max_datagram={max_datagram:?})"
			);
			assert!(
				conn.uni_streams().is_empty(),
				"a refused packet must not be sent on a uni stream (max_datagram={max_datagram:?})"
			);
		}
	}

	/// Boundary control: the largest payload that does fit `size` still takes
	/// the requested send path, so the guard cannot silently drop valid
	/// traffic.
	#[tokio::test]
	async fn send_udp_accepts_the_largest_payload_that_fits_the_size_field() {
		let conn = RecordingUdpConn::new(Some(1200));
		let payload = vec![0xCDu8; u16::MAX as usize];

		conn.send_udp(
			7,
			1,
			&TargetAddr::IPv4(Ipv4Addr::new(127, 0, 0, 1), 8080),
			Bytes::from(payload.clone()),
			true,
		)
		.await
		.expect("a payload that fits `size` must be sent");

		let datagrams = conn.datagrams();
		assert_eq!(datagrams.len(), 1, "the accepted packet reached the wire");
		assert!(conn.uni_streams().is_empty(), "datagram mode must not open a uni stream");
		// 2 header + 8 command + 7 IPv4 address = 17 bytes of framing, then the
		// whole payload.
		let frame = &datagrams[0];
		assert_eq!(frame.len(), 17 + payload.len());
		assert_eq!(
			u16::from_be_bytes([frame[8], frame[9]]),
			u16::MAX,
			"`size` must name the payload"
		);
		assert_eq!(&frame[17..], &payload[..]);
	}

	/// A unidirectional send stream whose `finish` outcome (and optional error
	/// after the first write) is programmable, so tests can deterministically
	/// exercise the `STOP_SENDING` race without timing luck.
	struct ScriptedSend {
		sink: Arc<Mutex<Vec<Vec<u8>>>>,
		buf: Vec<u8>,
		writes: usize,
		second_write_err: Option<QuicError>,
		finish_result: Option<Result<(), QuicError>>,
	}

	impl AsyncWrite for ScriptedSend {
		fn poll_write(mut self: Pin<&mut Self>, _cx: &mut TaskContext<'_>, data: &[u8]) -> Poll<std::io::Result<usize>> {
			self.writes += 1;
			if self.writes >= 2
				&& let Some(err) = self.second_write_err.take()
			{
				return Poll::Ready(Err(std::io::Error::new(std::io::ErrorKind::ConnectionReset, err)));
			}
			self.buf.extend_from_slice(data);
			Poll::Ready(Ok(data.len()))
		}

		fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
			Poll::Ready(Ok(()))
		}

		fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
			Poll::Ready(Ok(()))
		}
	}

	impl QuicSendStream for ScriptedSend {
		fn finish(&mut self) -> Result<(), QuicError> {
			self.sink.lock().unwrap().push(std::mem::take(&mut self.buf));
			self.finish_result.take().unwrap_or(Ok(()))
		}

		fn reset(&mut self, _code: u64) {}

		fn id(&self) -> u64 {
			0
		}
	}

	#[derive(Clone)]
	struct ScriptedUniConn {
		uni_streams: Arc<Mutex<Vec<Vec<u8>>>>,
		second_write_err: Option<QuicError>,
		finish_result: Result<(), QuicError>,
	}

	impl QuicConnection for ScriptedUniConn {
		type RecvStream = StubRecv;
		type SendStream = ScriptedSend;

		async fn open_bi(&self) -> Result<(Self::SendStream, Self::RecvStream), QuicError> {
			Err(QuicError::Other("unused".into()))
		}

		async fn accept_bi(&self) -> Result<(Self::SendStream, Self::RecvStream), QuicError> {
			Err(QuicError::Other("unused".into()))
		}

		async fn open_uni(&self) -> Result<Self::SendStream, QuicError> {
			Ok(ScriptedSend {
				sink: self.uni_streams.clone(),
				buf: Vec::new(),
				writes: 0,
				second_write_err: self.second_write_err.clone(),
				finish_result: Some(self.finish_result.clone()),
			})
		}

		async fn accept_uni(&self) -> Result<Self::RecvStream, QuicError> {
			Err(QuicError::Other("unused".into()))
		}

		fn send_datagram(&self, _data: Bytes) -> Result<(), QuicError> {
			Err(QuicError::Other("unused".into()))
		}

		async fn read_datagram(&self) -> Result<Bytes, QuicError> {
			Err(QuicError::Other("unused".into()))
		}

		fn max_datagram_size(&self) -> Option<usize> {
			None
		}

		async fn export_keying_material(&self, out: &mut [u8], _label: &[u8], _context: &[u8]) -> Result<(), QuicError> {
			out.fill(0x55);
			Ok(())
		}

		fn close(&self, _code: u32, _reason: &[u8]) {}

		async fn closed(&self) {
			std::future::pending::<()>().await;
		}
	}

	#[tokio::test]
	async fn send_uni_ignores_zero_stop_sending_on_finish_after_complete_write() {
		let conn = ScriptedUniConn {
			uni_streams: Arc::new(Mutex::new(Vec::new())),
			second_write_err: None,
			finish_result: Err(QuicError::Reset(0)),
		};
		conn.send_auth(&uuid::Uuid::nil(), b"secret").await.unwrap();
		conn.send_udp(
			1,
			2,
			&TargetAddr::IPv4(Ipv4Addr::LOCALHOST, 53),
			Bytes::from_static(b"dns"),
			false,
		)
		.await
		.unwrap();
		conn.drop_udp(1).await.unwrap();
		conn.send_heartbeat().await.unwrap();

		let frames = conn.uni_streams.lock().unwrap();
		assert_eq!(frames.len(), 4);
		assert_eq!(frames[0].len(), 50);
		assert!(frames[1].ends_with(b"dns"));
		assert_eq!(frames[2].len(), 4);
		assert_eq!(frames[3], vec![5, 4]);
	}

	#[tokio::test]
	async fn send_uni_propagates_nonzero_reset_connection_loss_and_mid_frame_reset() {
		let nonzero = ScriptedUniConn {
			uni_streams: Arc::new(Mutex::new(Vec::new())),
			second_write_err: None,
			finish_result: Err(QuicError::Reset(7)),
		};
		let got = nonzero
			.send_auth(&uuid::Uuid::nil(), b"secret")
			.await
			.expect_err("non-zero reset on finish must fail");
		assert!(matches!(got.downcast_ref::<QuicError>(), Some(QuicError::Reset(7))));

		let lost = ScriptedUniConn {
			uni_streams: Arc::new(Mutex::new(Vec::new())),
			second_write_err: None,
			finish_result: Err(QuicError::ConnectionLost("gone".into())),
		};
		let got = lost
			.send_auth(&uuid::Uuid::nil(), b"secret")
			.await
			.expect_err("connection loss on finish must fail");
		assert!(matches!(got.downcast_ref::<QuicError>(), Some(QuicError::ConnectionLost(_))));

		// If STOP_SENDING(0) arrives before a non-empty payload is written,
		// write_all must still fail instead of silently reporting success.
		let mid_frame = ScriptedUniConn {
			uni_streams: Arc::new(Mutex::new(Vec::new())),
			second_write_err: Some(QuicError::Reset(0)),
			finish_result: Ok(()),
		};
		assert!(
			mid_frame
				.send_udp(
					1,
					2,
					&TargetAddr::IPv4(Ipv4Addr::LOCALHOST, 53),
					Bytes::from_static(b"dns"),
					false,
				)
				.await
				.is_err()
		);
	}
}
