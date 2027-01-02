use std::{
	ops::ControlFlow,
	sync::atomic::{AtomicU16, Ordering},
	time::Duration,
};

use bytes::Bytes;
#[cfg(any(test, all(feature = "client", any(feature = "quinn", feature = "quiche"))))]
use tokio::sync::mpsc;
use wind_core::{
	types::TargetAddr,
	udp::{UdpPacket, UdpSender},
};
use wind_quic::QuicConnection;

use crate::{
	proto::{ClientProtoExt as _, UdpRelayMode, packet_datagram, packet_payload_size, packet_prefix_len},
	udp::{
		DEFAULT_FRAGMENT_TIMEOUT, FragmentInfo, FragmentReassemblyBuffer,
		send_plan::{PlanError, plan_datagrams},
	},
	wire::Packet,
};

/// Per direction: a full queue of typical MTU-sized packets still fits.
/// Give requests and replies separate budgets to avoid circular waits.
#[cfg(any(feature = "server", feature = "quinn", feature = "quiche"))]
pub(crate) fn queue_budget() -> wind_core::udp::UdpQueueBudget {
	wind_core::udp::UdpQueueBudget::new(512 * 1024, 8 * 1024 * 1024)
}

/// A TUIC UDP association over any [`QuicConnection`].
///
/// The fragment **reassembly** state machine lives in
/// [`crate::udp::FragmentReassemblyBuffer`]; this type owns the
/// connection-coupled send path (datagram sizing, fragmentation, dispatch) and
/// bridges reassembled packets to a receive channel.
pub struct UdpStream<C: QuicConnection> {
	connection: C,
	assoc_id: u16,
	receive_tx: UdpSender,
	next_pkt_id: AtomicU16,
	/// Fragment reassembly state machine (backend-agnostic).
	fragment_buffer: FragmentReassemblyBuffer,
	/// How outgoing `Packet` commands are carried (datagrams or uni streams).
	relay_mode: UdpRelayMode,
}

impl<C: QuicConnection> UdpStream<C> {
	pub fn new(connection: C, assoc_id: u16, receive_tx: impl Into<UdpSender>) -> Self {
		Self {
			connection,
			assoc_id,
			receive_tx: receive_tx.into(),
			next_pkt_id: AtomicU16::new(0),
			fragment_buffer: FragmentReassemblyBuffer::new(DEFAULT_FRAGMENT_TIMEOUT),
			relay_mode: UdpRelayMode::Native,
		}
	}

	/// Select how outgoing packets are relayed: `Native` (the default) sends
	/// QUIC datagrams when the peer supports them, `Quic` opens one
	/// unidirectional stream per packet.
	pub fn with_relay_mode(mut self, mode: UdpRelayMode) -> Self {
		self.relay_mode = mode;
		self
	}

	/// Configure how long incomplete fragment groups are retained before
	/// [`collect_garbage`](Self::collect_garbage) evicts them.
	///
	/// The lifetime is applied by rebuilding the reassembly buffer: it is fixed
	/// when the buffer is created, so a lifetime that only reached
	/// `collect_garbage` could never take effect. Callers set it during
	/// construction, before any fragment arrives.
	pub fn with_gc_lifetime(mut self, lifetime: Duration) -> Self {
		self.fragment_buffer = FragmentReassemblyBuffer::new(lifetime);
		self
	}

	#[cfg(feature = "server")]
	pub(crate) fn with_fragment_budget(mut self, shared: std::sync::Arc<tokio::sync::Semaphore>) -> Self {
		self.fragment_buffer.shared = shared;
		self
	}

	pub async fn send_packet(&self, packet: UdpPacket) -> eyre::Result<()> {
		// The `size` field of a `Packet` command is a `u16`; refuse to send
		// anything that would silently truncate (reachable in QUIC relay mode,
		// where a stream carries an arbitrary-length payload). `send_udp`
		// applies the same guard, so both send routes fail identically.
		packet_payload_size(&packet.payload)?;

		// QUIC relay mode — or a peer that cannot receive DATAGRAM frames —
		// carries one unidirectional stream per packet, no fragmentation
		// (streams are flow-controlled, not MTU-bounded).
		let limit = match self.relay_mode {
			UdpRelayMode::Native => self.connection.max_datagram_size(),
			UdpRelayMode::Quic => None,
		};
		let Some(limit) = limit else {
			let pkt_id = self.next_pkt_id.fetch_add(1, Ordering::Relaxed);
			self.connection
				.send_udp(self.assoc_id, pkt_id, &packet.target, packet.payload, false)
				.await?;
			return Ok(());
		};

		let first_header = packet_prefix_len(Some(&packet.target))?;
		let later_header = packet_prefix_len(None)?;
		let plan =
			plan_datagrams(&packet.payload, &packet.target, limit, first_header, later_header).map_err(
				|error| match error {
					PlanError::HeaderTooLarge => eyre::eyre!(
						"max_datagram_size ({limit}) is too small for header overhead ({first_header} first / {later_header} \
						 subsequent)"
					),
					PlanError::TooManyFragments => {
						eyre::eyre!("Packet too large for fragmentation, exceeds maximum fragment count")
					}
				},
			)?;

		let pkt_id = self.next_pkt_id.fetch_add(1, Ordering::Relaxed);
		for id in 0..plan.total {
			let fragment = plan.fragment(id);
			let datagram = packet_datagram(
				Packet {
					assoc_id: self.assoc_id,
					pkt_id,
					frag_total: plan.total,
					frag_id: fragment.id,
					size: packet_payload_size(fragment.payload)?,
				},
				fragment.target,
				fragment.payload,
			)?;
			if plan.total > 1 {
				let size = datagram.len();
				if let Some(current_limit) = self.connection.max_datagram_size()
					&& size > current_limit
				{
					tracing::warn!(target: "udp", pkt_id, id, size, limit, current_limit, "Datagram limit shrank after planning");
				} else {
					tracing::debug!(target: "udp", "Sending fragment {}/{}: {} bytes", id + 1, plan.total, size);
				}
			}
			self.connection.send_datagram(datagram)?;
		}

		Ok(())
	}

	/// Process an incoming packet fragment
	#[allow(clippy::too_many_arguments)]
	pub async fn process_fragment(
		&self,
		assoc_id: u16,
		pkt_id: u16,
		frag_total: u8,
		frag_id: u8,
		payload: Bytes,
		source: Option<TargetAddr>,
		target: TargetAddr,
	) -> Option<UdpPacket> {
		// Add fragment to reassembly buffer and check if packet is complete
		self.fragment_buffer
			.add_fragment(
				FragmentInfo {
					assoc_id,
					pkt_id,
					frag_total,
					frag_id,
					source,
					target,
				},
				payload,
			)
			.await
	}

	/// Receive a complete packet from remote server
	/// This will forward the packet to the local receive channel
	pub async fn receive_packet(&self, packet: UdpPacket) -> eyre::Result<()> {
		self.receive_tx
			.send(packet)
			.await
			.map_err(|e| eyre::eyre!("Failed to send packet to receive channel: {:?}", e))
	}

	/// Drop the newest DATAGRAM when this association cannot keep up.
	#[cfg(all(feature = "client", any(feature = "quinn", feature = "quiche")))]
	pub(crate) fn try_receive_datagram(&self, packet: UdpPacket) -> eyre::Result<()> {
		use mpsc::error::TrySendError;
		match self.receive_tx.try_send(packet) {
			Ok(()) | Err(TrySendError::Full(_)) => Ok(()),
			Err(TrySendError::Closed(_)) => eyre::bail!("UDP receive channel closed"),
		}
	}

	pub async fn collect_garbage(&self) {
		self.fragment_buffer.cleanup_expired().await;
	}

	/// Number of incomplete fragment groups this session is tracking.
	///
	/// Test-only: how many groups a peer can pin is a resource-exhaustion
	/// property, and the tests assert it directly rather than through logs.
	#[cfg(test)]
	pub(crate) async fn incomplete_group_count(&self) -> usize {
		self.fragment_buffer.incomplete_group_count().await
	}

	/// As [`incomplete_group_count`](Self::incomplete_group_count), but without
	/// running eviction first — lets a test observe what the periodic GC alone
	/// achieved. Test-only.
	#[cfg(all(test, feature = "server"))]
	pub(crate) fn incomplete_group_count_without_cleanup(&self) -> usize {
		self.fragment_buffer.incomplete_group_count_without_cleanup()
	}

	pub async fn close(&mut self) -> Result<(), crate::Error> {
		self.connection.drop_udp(self.assoc_id).await
	}
}

/// Relay one locally-sourced packet to the peer, reporting whether the
/// association can keep running.
///
/// A send failure means this association's streams no longer reach the peer:
/// the connection it was created on may have been replaced by a reconnect (the
/// bridge holds the snapshot taken when the association was created), the peer
/// may have closed it, or the stream may have been reset. A failure is also how
/// a *stale* snapshot surfaces at all — the `closed()` watcher has not
/// necessarily resolved yet when the supervisor swaps in the replacement, so a
/// send can fail first.
///
/// Continuing after such a failure blackholes every later packet: the bridge
/// keeps pulling from the local socket, the peer receives nothing, and the
/// caller never learns it should rebuild the association on the live
/// connection. Returning [`ControlFlow::Break`] ends the bridge instead, which
/// drops both channel halves, removes the association from `udp_session`, and
/// lets the caller re-create it on the current connection.
///
/// Both backends use this so quinn and quiche cannot drift apart here.
pub(crate) async fn forward_remote_packet<C: QuicConnection>(
	stream: &UdpStream<C>,
	packet: UdpPacket,
	assoc_id: u16,
) -> ControlFlow<()> {
	let payload_len = packet.payload.len();
	match stream.send_packet(packet).await {
		Ok(()) => {
			tracing::info!(target: "tuic_out", "Sent UDP packet to remote ({payload_len} bytes, assoc {assoc_id:#06x})");
			ControlFlow::Continue(())
		}
		Err(e) => {
			tracing::warn!(target: "tuic_out", "Failed to send UDP packet to remote (assoc {assoc_id:#06x}): {e}");
			ControlFlow::Break(())
		}
	}
}

#[cfg(test)]
mod tests {
	use std::{
		net::Ipv4Addr,
		pin::Pin,
		sync::{Arc, Mutex},
		task::{Context as TaskContext, Poll},
	};

	use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
	use wind_quic::{QuicConnection, QuicError, QuicRecvStream, QuicSendStream};

	use super::*;

	// -----------------------------------------------------------------------
	// Send-path transport selection (F18): a peer that does not advertise
	// DATAGRAM support must receive `Packet` commands on unidirectional
	// streams, because `send_datagram` is rejected by the transport and the
	// frame is discarded — silently losing every UDP reply.
	// -----------------------------------------------------------------------

	/// A [`QuicConnection`] double that records the two UDP send paths so a
	/// test can assert which one a `Packet` took.
	#[derive(Clone)]
	struct RecordingConn {
		max_datagram: Option<usize>,
		/// When set, `send_datagram` fails the way a replaced or closed
		/// connection does — a caller must stop feeding the association.
		fail_datagrams: bool,
		datagrams: Arc<Mutex<Vec<Bytes>>>,
		uni_streams: Arc<Mutex<Vec<Vec<u8>>>>,
	}

	impl RecordingConn {
		fn new(max_datagram: Option<usize>) -> Self {
			Self {
				max_datagram,
				fail_datagrams: false,
				datagrams: Arc::new(Mutex::new(Vec::new())),
				uni_streams: Arc::new(Mutex::new(Vec::new())),
			}
		}

		/// A connection whose datagram path always fails, as it does once the
		/// QUIC connection behind an association is gone.
		fn with_failing_datagrams(max_datagram: Option<usize>) -> Self {
			Self {
				fail_datagrams: true,
				..Self::new(max_datagram)
			}
		}

		fn datagrams(&self) -> Vec<Bytes> {
			self.datagrams.lock().unwrap().clone()
		}

		fn uni_streams(&self) -> Vec<Vec<u8>> {
			self.uni_streams.lock().unwrap().clone()
		}
	}

	/// Records everything written to one locally-opened unidirectional stream.
	/// `send_udp` writes the header+command+address and (in stream relay mode)
	/// the payload as separate `write_all` calls before `finish`, so the buffer
	/// is accumulated locally and published on `finish`.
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

	impl QuicConnection for RecordingConn {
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
			if self.fail_datagrams {
				return Err(QuicError::Other("connection closed".into()));
			}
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
	}

	const TEST_ASSOC_ID: u16 = 0x1234;

	/// Build a `UdpStream` over `conn` with `mode` and a live receive channel.
	fn recording_stream(conn: &RecordingConn, mode: UdpRelayMode) -> UdpStream<RecordingConn> {
		let (tx, _rx) = mpsc::channel::<UdpPacket>(8);
		UdpStream::new(conn.clone(), TEST_ASSOC_ID, tx).with_relay_mode(mode)
	}

	/// F17 regression on the wiring layer: `with_gc_lifetime` must actually
	/// reach the reassembly buffer's per-group lifetime, otherwise
	/// `collect_garbage` is a no-op and incomplete groups are pinned for the
	/// association's lifetime.
	#[tokio::test]
	async fn collect_garbage_evicts_groups_past_the_configured_lifetime() {
		let conn = RecordingConn::new(Some(1200));
		let (tx, _rx) = mpsc::channel::<UdpPacket>(8);
		let lifetime = Duration::from_millis(100);
		let stream = UdpStream::new(conn, TEST_ASSOC_ID, tx).with_gc_lifetime(lifetime);
		let target = TargetAddr::IPv4(Ipv4Addr::new(127, 0, 0, 1), 5353);

		let incomplete = stream
			.process_fragment(TEST_ASSOC_ID, 7, 3, 0, Bytes::from_static(b"partial"), None, target)
			.await;
		assert!(incomplete.is_none(), "one fragment of three must not complete");
		assert_eq!(stream.incomplete_group_count().await, 1, "the incomplete group is tracked");

		tokio::time::sleep(lifetime * 2).await;
		stream.collect_garbage().await;

		assert_eq!(
			stream.incomplete_group_count().await,
			0,
			"collect_garbage must evict a group past its configured lifetime"
		);
	}

	/// Decode a complete wire frame into its command, optional target, and
	/// payload.
	fn decode_packet_frame(frame: &[u8]) -> (Packet, Option<TargetAddr>, Bytes) {
		let mut buf = Bytes::copy_from_slice(frame);
		assert_eq!(
			crate::proto::decode_header(&mut buf, "test").unwrap(),
			crate::wire::CommandTag::Packet
		);
		let (packet, addr, payload) = crate::proto::decode_packet(&mut buf).unwrap();
		assert!(buf.is_empty());
		(packet, addr, payload)
	}

	fn probe_packet(target: &TargetAddr, payload: &'static [u8]) -> UdpPacket {
		UdpPacket {
			source: None,
			target: target.clone(),
			payload: Bytes::from_static(payload),
		}
	}

	#[tokio::test]
	async fn mtu_boundary_changes_only_fragment_fields_address_and_payload() {
		let conn = RecordingConn::new(Some(20));
		let stream = recording_stream(&conn, UdpRelayMode::Native);
		let target = TargetAddr::IPv4([192, 0, 2, 1].into(), 0x1234);
		stream.send_packet(probe_packet(&target, b"abc")).await.unwrap();
		stream.send_packet(probe_packet(&target, b"abcdefghijklmn")).await.unwrap();
		let frames = conn.datagrams();
		let addressed = [1, 192, 0, 2, 1, 0x12, 0x34];
		let expected = [
			[&[5, 2, 0x12, 0x34, 0, 0, 1, 0, 0, 3][..], &addressed, b"abc"].concat(),
			[&[5, 2, 0x12, 0x34, 0, 1, 3, 0, 0, 3][..], &addressed, b"abc"].concat(),
			[&[5, 2, 0x12, 0x34, 0, 1, 3, 1, 0, 9, 0xff][..], b"defghijkl"].concat(),
			[&[5, 2, 0x12, 0x34, 0, 1, 3, 2, 0, 2, 0xff][..], b"mn"].concat(),
		];
		assert_eq!(frames, expected);
	}

	#[tokio::test]
	async fn planned_wire_fragments_reassemble_in_any_order() {
		let placeholder = TargetAddr::IPv4(Ipv4Addr::UNSPECIFIED, 0);
		for target in [TargetAddr::IPv4([192, 0, 2, 1].into(), 53), placeholder.clone()] {
			let conn = RecordingConn::new(Some(20));
			let stream = recording_stream(&conn, UdpRelayMode::Native);
			let payload = b"abcdefghijklmn";
			stream.send_packet(probe_packet(&target, payload)).await.unwrap();
			let frames = conn.datagrams();
			assert_eq!(frames.len(), 3);
			for [a, b, c] in [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]] {
				for (step, id) in [a, a, b, c].into_iter().enumerate() {
					let (meta, addr, chunk) = decode_packet_frame(&frames[id]);
					let result = stream
						.process_fragment(
							meta.assoc_id,
							meta.pkt_id,
							meta.frag_total,
							meta.frag_id,
							chunk,
							None,
							addr.unwrap_or_else(|| placeholder.clone()),
						)
						.await;
					if step < 3 {
						assert!(result.is_none());
					} else {
						let packet = result.expect("all three distinct fragments have arrived");
						assert_eq!(packet.target, target);
						assert_eq!(&packet.payload[..], payload);
					}
				}
			}
		}
	}

	#[tokio::test]
	async fn datagram_plan_boundaries_on_the_wire() {
		let target = TargetAddr::IPv4([192, 0, 2, 1].into(), 53);
		// The encoded IPv4 header is 17 bytes; a continuation header is 11.
		for (limit, len, expected_count) in [
			(16, 0, None),
			(17, 0, Some(1)),
			(17, 1, None),
			(18, 1, Some(1)),
			(18, 2, Some(2)),
			(18, 8, Some(2)),
			(18, 9, Some(3)),
			(18, 1779, Some(255)),
			(18, 1780, None),
		] {
			let conn = RecordingConn::new(Some(limit));
			let stream = recording_stream(&conn, UdpRelayMode::Native);
			let payload = Bytes::from((0..len).map(|i| (i % 251) as u8).collect::<Vec<_>>());
			let result = stream
				.send_packet(UdpPacket {
					source: None,
					target: target.clone(),
					payload: payload.clone(),
				})
				.await;
			let frames = conn.datagrams();
			assert!(conn.uni_streams().is_empty());
			let Some(total) = expected_count else {
				assert!(result.is_err(), "limit={limit}, len={len}");
				assert!(frames.is_empty(), "a rejected plan must emit no fragments");
				continue;
			};
			result.unwrap();
			assert_eq!(frames.len(), usize::from(total));
			let mut joined = Vec::new();
			for (id, frame) in (0..total).zip(frames) {
				assert!(frame.len() <= limit);
				let (packet, addr, chunk) = decode_packet_frame(&frame);
				assert_eq!((packet.assoc_id, packet.pkt_id), (TEST_ASSOC_ID, 0));
				assert_eq!((packet.frag_id, packet.frag_total), (id, total));
				assert_eq!(addr.as_ref(), (id == 0).then_some(&target));
				assert_eq!(usize::from(packet.size), chunk.len());
				joined.extend_from_slice(&chunk);
			}
			assert_eq!(joined, payload.as_ref(), "limit={limit}, len={len}");
		}
	}

	/// Control: a peer that advertises DATAGRAM support keeps the datagram path
	/// (one frame per packet, address + payload inline).
	#[tokio::test]
	async fn datagram_relay_used_when_peer_advertises() {
		let conn = RecordingConn::new(Some(1200));
		let stream = recording_stream(&conn, UdpRelayMode::Native);
		let target = TargetAddr::IPv4(Ipv4Addr::new(127, 0, 0, 1), 5353);
		let payload = b"datagram-probe";

		stream
			.send_packet(probe_packet(&target, payload))
			.await
			.expect("datagram send");

		let datagrams = conn.datagrams();
		assert_eq!(
			datagrams.len(),
			1,
			"peer advertises DATAGRAM support: one datagram per packet"
		);
		assert!(conn.uni_streams().is_empty(), "datagram path must not open uni streams");

		let (cmd, decoded_target, decoded_payload) = decode_packet_frame(&datagrams[0]);
		assert_eq!(decoded_target.as_ref(), Some(&target));
		assert_eq!(
			cmd,
			Packet {
				assoc_id: TEST_ASSOC_ID,
				pkt_id: 0,
				frag_total: 1,
				frag_id: 0,
				size: payload.len() as u16,
			}
		);
		assert_eq!(decoded_payload, &payload[..]);
	}

	/// F18 regression: a peer that does not advertise DATAGRAM support (e.g. a
	/// quiche client configured `udp_relay_mode = "quic"`) must receive every
	/// reply on a unidirectional stream. Before the fix the packet took the
	/// datagram branch, quiche rejected it (`InvalidState`), and the reply was
	/// dropped — a silent, total loss of server-to-client UDP.
	#[tokio::test]
	async fn peer_without_datagram_support_falls_back_to_uni_stream() {
		let conn = RecordingConn::new(None);
		let stream = recording_stream(&conn, UdpRelayMode::Native);
		let target = TargetAddr::IPv4(Ipv4Addr::new(127, 0, 0, 1), 5353);

		// A single-datagram-sized payload and one that would have to be
		// fragmented: stream relay mode never fragments (streams are
		// flow-controlled), so each packet is exactly one uni stream.
		let small = b"small";
		let large = vec![0xABu8; 4 * 1024];
		stream
			.send_packet(probe_packet(&target, small))
			.await
			.expect("stream send (small)");
		stream
			.send_packet(UdpPacket {
				source: None,
				target: target.clone(),
				payload: Bytes::from(large.clone()),
			})
			.await
			.expect("stream send (large)");

		assert!(
			conn.datagrams().is_empty(),
			"a peer without DATAGRAM support must never be sent a datagram"
		);
		let streams = conn.uni_streams();
		assert_eq!(streams.len(), 2, "one uni stream per reply, no fragmentation");

		let (cmd, decoded_target, decoded_payload) = decode_packet_frame(&streams[0]);
		assert_eq!(decoded_target.as_ref(), Some(&target));
		assert_eq!(
			cmd,
			Packet {
				assoc_id: TEST_ASSOC_ID,
				pkt_id: 0,
				frag_total: 1,
				frag_id: 0,
				size: small.len() as u16,
			}
		);
		assert_eq!(decoded_payload, &small[..]);

		let (cmd, decoded_target, decoded_payload) = decode_packet_frame(&streams[1]);
		assert_eq!(decoded_target.as_ref(), Some(&target));
		assert_eq!(
			cmd,
			Packet {
				assoc_id: TEST_ASSOC_ID,
				pkt_id: 1,
				frag_total: 1,
				frag_id: 0,
				size: large.len() as u16,
			}
		);
		assert_eq!(decoded_payload, &large[..]);
	}

	/// An explicit `Quic` relay mode keeps using uni streams even when the peer
	/// does advertise DATAGRAM support.
	#[tokio::test]
	async fn explicit_quic_relay_mode_uses_uni_streams() {
		let conn = RecordingConn::new(Some(1200));
		let stream = recording_stream(&conn, UdpRelayMode::Quic);
		let target = TargetAddr::IPv4(Ipv4Addr::new(127, 0, 0, 1), 5353);
		let payload = b"quic-relay-probe";

		stream.send_packet(probe_packet(&target, payload)).await.expect("stream send");

		assert!(conn.datagrams().is_empty(), "Quic relay mode must not send datagrams");
		let streams = conn.uni_streams();
		assert_eq!(streams.len(), 1);
		let (_, decoded_target, decoded_payload) = decode_packet_frame(&streams[0]);
		assert_eq!(decoded_target.as_ref(), Some(&target));
		assert_eq!(decoded_payload, &payload[..]);
	}

	// -----------------------------------------------------------------------
	// Oversize guard (W36/W42): the `size` field of a `Packet` command is a
	// `u16`. A larger payload must be refused with the numeric overflow named,
	// rather than truncated or sent as a frame whose `size` disagrees with the
	// bytes that follow it.
	// -----------------------------------------------------------------------

	/// Regression (W36): the guard reports an overflow error naming the
	/// offending field and value, and nothing reaches the wire.
	#[tokio::test]
	async fn oversized_payload_is_rejected_as_a_numeric_overflow() {
		let conn = RecordingConn::new(Some(1200));
		let stream = recording_stream(&conn, UdpRelayMode::Native);
		let target = TargetAddr::IPv4(Ipv4Addr::new(127, 0, 0, 1), 5353);
		let payload_len = u16::MAX as usize + 1;

		let err = stream
			.send_packet(UdpPacket {
				source: None,
				target,
				payload: Bytes::from(vec![0xABu8; payload_len]),
			})
			.await
			.expect_err("a payload that does not fit `size` must be refused");

		assert_eq!(err.downcast_ref::<crate::proto::PayloadTooLarge>().unwrap().0, payload_len);
		assert!(conn.datagrams().is_empty(), "a refused packet must not be sent as a datagram");
		assert!(
			conn.uni_streams().is_empty(),
			"a refused packet must not be sent on a uni stream"
		);
	}

	// -----------------------------------------------------------------------
	// Association bridge send path (W11): a packet the peer can no longer
	// receive must stop the bridge, not be logged and skipped. The caller only
	// learns the association is dead when the bridge ends and drops the
	// channels, so continuing would blackhole every later packet on a
	// connection that a reconnect has already replaced.
	// -----------------------------------------------------------------------

	/// Control: a reachable peer keeps the bridge running.
	#[tokio::test]
	async fn forwarded_packet_with_a_live_connection_continues_the_bridge() {
		let conn = RecordingConn::new(Some(1200));
		let stream = recording_stream(&conn, UdpRelayMode::Native);
		let target = TargetAddr::IPv4(Ipv4Addr::new(127, 0, 0, 1), 5353);

		let outcome = forward_remote_packet(&stream, probe_packet(&target, b"relayed"), TEST_ASSOC_ID).await;

		assert!(
			outcome.is_continue(),
			"a packet the transport accepted must leave the association alive"
		);
		assert_eq!(conn.datagrams().len(), 1, "the packet reached the wire");
	}

	/// A send failure on the association's snapshot connection (reconnect, peer
	/// close, reset stream) must end the bridge so the caller can rebuild the
	/// association on the live connection.
	#[tokio::test]
	async fn failed_remote_send_breaks_the_bridge_instead_of_blackholing() {
		let conn = RecordingConn::with_failing_datagrams(Some(1200));
		let stream = recording_stream(&conn, UdpRelayMode::Native);
		let target = TargetAddr::IPv4(Ipv4Addr::new(127, 0, 0, 1), 5353);

		let outcome = forward_remote_packet(&stream, probe_packet(&target, b"dropped"), TEST_ASSOC_ID).await;

		assert!(
			outcome.is_break(),
			"a send failure must end the association, not be warned about once per packet"
		);
		assert!(
			conn.datagrams().is_empty(),
			"the failing connection records nothing on the wire"
		);
	}
}
