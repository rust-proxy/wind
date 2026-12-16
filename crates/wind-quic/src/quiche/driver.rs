//! A protocol-agnostic [`ApplicationOverQuic`] that turns the sans-IO quiche
//! worker loop into the handle-based async [`QuicConnection`] surface.
//!
//! This generalizes `wind-tuiche`'s `TuicheDriver`: instead of decoding TUIC
//! inside the worker, it exposes *raw* QUIC streams and datagrams through
//! channels. A [`QuicheConnection`](crate::quiche::conn::QuicheConnection)
//! handle talks to this driver over control channels, per-stream byte channels
//! and a bounded datagram queue.
//!
//! ## Model
//!
//! tokio-quiche runs one worker task per connection and calls our methods
//! synchronously with `&mut quiche::Connection`:
//!
//! * [`process_reads`] drains readable streams / datagrams into per-stream
//!   inbound channels (and surfaces peer-initiated streams to the accept
//!   queues).
//! * [`process_writes`] services control requests and datagrams. Only streams
//!   with a channel event or restored credit get a write turn.
//! * [`wait_for_data`] parks until a handle sends a command or outbound stream
//!   data or datagrams are ready.
//!
//! [`process_reads`]: ApplicationOverQuic::process_reads
//! [`process_writes`]: ApplicationOverQuic::process_writes
//! [`wait_for_data`]: ApplicationOverQuic::wait_for_data
//! [`QuicConnection`]: crate::traits::QuicConnection

use std::{
	collections::{HashMap, HashSet, VecDeque},
	future::Future,
	net::SocketAddr,
	pin::Pin,
	sync::{
		Arc, Mutex, MutexGuard, OnceLock,
		atomic::{AtomicU32, AtomicUsize, Ordering},
	},
	task::{Context, Poll},
};

use bytes::{Buf, Bytes};
use futures_util::{FutureExt, StreamExt, stream::FuturesUnordered};
// 32-bit MIPS/PowerPC have no native 64-bit atomics.
use portable_atomic::AtomicU64;
use tokio::sync::{Notify, mpsc, mpsc::error::TrySendError, oneshot};
use tokio_quiche::{
	ApplicationOverQuic, QuicResult,
	metrics::Metrics,
	quic::{HandshakeInfo, QuicheConnection},
	quiche::{self, Shutdown},
};
use tokio_util::sync::CancellationToken;
use tracing::{Span, debug, trace, warn};

use crate::{
	QuicError,
	quiche::{
		conn::QuicheConnection as Handle,
		stream::{QuicheRecv, QuicheSend, SendProgress},
	},
};

/// Per-stream byte-channel capacity (chunks).
pub(crate) const STREAM_CHAN_CAP: usize = 64;
/// Worker scratch buffer size.
const READ_BUF_SIZE: usize = 64 * 1024;
/// Soft cap on buffered inbound bytes per stream before we stop draining the
/// QUIC stream (lets flow control back-pressure the peer).
const MAX_PENDING_IN: usize = 256 * 1024;
/// Soft cap on buffered *outbound* bytes per stream. Once `out_queue` reaches
/// this, the driver stops draining the handle's send back-channel until
/// `write_stream` flushes below the cap — so a slow/flow-controlled peer
/// back-pressures the local writer instead of letting `out_queue` grow without
/// bound (previously a single slow peer could OOM the process).
const MAX_PENDING_OUT: usize = 256 * 1024;
/// Hard cap on queued outbound datagrams. Datagrams are unreliable, so the
/// oldest are dropped at admission when the app outpaces the worker.
const MAX_OUT_DATAGRAMS: usize = 2048;
/// Hard cap on queued *inbound* datagrams, the mirror of
/// [`MAX_OUT_DATAGRAMS`]: the handle's receive channel is bounded and the
/// driver drops the datagram that would grow it past this. The peer controls
/// how many datagrams it sends, so without a cap a local application that
/// stops calling `read_datagram` (e.g. a busy UDP relay) would let this queue
/// grow for as long as the peer keeps sending.
const MAX_IN_DATAGRAMS: usize = 2048;

/// Sent separately so even a full data channel can preserve the buffered
/// tail and its terminal event when the worker exits.
pub(crate) struct ReceiveEnd {
	pub tail: VecDeque<Bytes>,
	pub result: crate::Result<()>,
}

/// Command channel sender from a handle to its driver.
pub(crate) type CmdTx = mpsc::UnboundedSender<DriverCommand>;
type AcceptBiTx = mpsc::UnboundedSender<(QuicheSend, QuicheRecv)>;
type AcceptUniTx = mpsc::UnboundedSender<QuicheRecv>;
type DgramInTx = mpsc::Sender<Bytes>;
/// A queued keying-material export request: `(out_len, label, context, reply)`.
type ExportReq = (usize, Vec<u8>, Vec<u8>, oneshot::Sender<Option<Vec<u8>>>);

/// A command issued by a [`QuicheConnection`](Handle) handle, executed by the
/// worker where it has `&mut quiche::Connection` access.
pub(crate) enum DriverCommand {
	/// Open a local bidirectional stream; reply with its halves.
	OpenBi(oneshot::Sender<(QuicheSend, QuicheRecv)>),
	/// Open a local unidirectional (send-only) stream; reply with its send
	/// half.
	OpenUni(oneshot::Sender<QuicheSend>),
	/// Export keying material (RFC 5705).
	Export {
		out_len: usize,
		label: Vec<u8>,
		context: Vec<u8>,
		reply: oneshot::Sender<Option<Vec<u8>>>,
	},
	/// Read the current TLS resumption session (may be `None` until the
	/// server's NewSessionTicket has arrived and been processed).
	Session(oneshot::Sender<Option<Vec<u8>>>),
	/// Shut down one direction of a stream with an error code.
	StreamShutdown { sid: u64, direction: Shutdown, code: u64 },
	/// Close the connection.
	Close { code: u32, reason: Vec<u8> },
	/// Wake the worker so it re-flushes a stream's buffered inbound bytes after
	/// the handle drained its recv channel. Without this, buffered inbound
	/// data (and the FIN that follows it) could stall until some unrelated
	/// event happened to wake the worker — e.g. on a pure-upload stream with
	/// no reverse traffic.
	FlushInbound(u64),
}

struct OutboundDatagrams {
	queue: VecDeque<Bytes>,
	limit: usize,
}

/// State shared between a driver and its handle(s).
pub(crate) struct Shared {
	/// RESET and connection close stay ordered with each other, independent
	/// of the backlog of ordinary commands.
	pub(super) terminal_tx: CmdTx,
	out_datagrams: Mutex<OutboundDatagrams>,
	datagram_ready: Notify,
	/// Max writable datagram length (0 == datagrams unavailable).
	pub max_dgram: AtomicUsize,
	/// Latched only after both final traffic counters have been published.
	pub closed: CancellationToken,
	cause: OnceLock<QuicError>,
	/// Cumulative wire bytes the local endpoint has sent (server→client =
	/// download). Refreshed each worker pass and finalized in `on_conn_close`,
	/// so handles can read it without a driver round-trip and the final count
	/// survives connection close.
	pub sent_bytes: AtomicU64,
	/// Cumulative wire bytes received from the peer (client→server = upload).
	/// See [`sent_bytes`](Self::sent_bytes).
	pub recv_bytes: AtomicU64,
	/// BoringSSL `SSL_early_data_reason` captured once the handshake completes
	/// (0 = not sent, 1 = rejected, 2 = accepted, ...). See
	/// [`quiche::Connection::early_data_reason`].
	pub early_data_reason: AtomicU32,
	/// Cumulative inbound datagrams dropped because the bounded receive queue
	/// was full. Peer-driven, so this counts loss the application never asked
	/// for; exposed so the drop is observable instead of silent.
	pub dropped_in_datagrams: AtomicU64,
}

impl Shared {
	fn outbound(&self) -> MutexGuard<'_, OutboundDatagrams> {
		self.out_datagrams.lock().unwrap_or_else(|err| err.into_inner())
	}

	pub(super) fn queue_datagram(&self, data: Bytes) -> crate::Result<()> {
		let mut out = self.outbound();
		// Serialize admission with the final purge, including worker
		// cancellation.
		if let Some(cause) = self.recorded_cause() {
			return Err(cause);
		}
		let wake = out.queue.is_empty();
		let evicted = if out.queue.len() == out.limit {
			out.queue.pop_front()
		} else {
			None
		};
		out.queue.push_back(data);
		drop(out);
		if wake {
			self.datagram_ready.notify_one();
		}
		// Bytes can have a user-provided owner. Release it outside the lock.
		drop(evicted);
		Ok(())
	}

	async fn wait_for_datagrams(&self) {
		// The queue is authoritative across cancelled waits and
		// quiche::Error::Done. notify_one retains a permit if a producer races
		// the empty check.
		while self.outbound().queue.is_empty() {
			self.datagram_ready.notified().await;
		}
	}

	pub fn recorded_cause(&self) -> Option<QuicError> {
		self.cause.get().cloned()
	}

	/// Only use the fallback when a driver channel has already disconnected.
	pub fn close_reason(&self) -> QuicError {
		self.recorded_cause()
			.unwrap_or_else(|| QuicError::ConnectionLost("QUIC driver stopped".into()))
	}
}

struct ReceiveHalf {
	tx: mpsc::Sender<Bytes>,
	end: oneshot::Sender<ReceiveEnd>,
	pending: VecDeque<Bytes>,
	pending_len: usize,
}

impl ReceiveHalf {
	fn new(sid: u64, cmd_tx: CmdTx) -> (Self, QuicheRecv) {
		let (tx, rx) = mpsc::channel(STREAM_CHAN_CAP);
		let (end, end_rx) = oneshot::channel();
		let half = Self {
			tx,
			end,
			pending: VecDeque::new(),
			pending_len: 0,
		};
		(half, QuicheRecv::new(sid, cmd_tx, rx, end_rx))
	}

	fn finish(self, result: crate::Result<()>) {
		// Publish the end before dropping tx, which wakes the reader.
		let _ = self.end.send(ReceiveEnd {
			tail: self.pending,
			result,
		});
	}
}

#[derive(Debug)]
enum SendPhase {
	Absent,
	Open,
	/// The driver owns the receiver until the outbound queue falls below the
	/// cap.
	Backpressured(mpsc::Receiver<Bytes>),
	Draining,
	Finished,
	Failed,
}

impl SendPhase {
	fn resume_below_limit(&mut self, queued: usize) -> Option<mpsc::Receiver<Bytes>> {
		if queued < MAX_PENDING_OUT
			&& matches!(self, Self::Backpressured(_))
			&& let Self::Backpressured(rx) = std::mem::replace(self, Self::Open)
		{
			return Some(rx);
		}
		None
	}

	fn writer_closed(&mut self) {
		if matches!(self, Self::Open | Self::Backpressured(_)) {
			*self = Self::Draining;
		}
	}

	fn is_terminal(&self) -> bool {
		matches!(self, Self::Absent | Self::Failed | Self::Finished)
	}
}

/// Per-stream bridge state held by the driver.
struct StreamIo {
	/// Driver → handle (peer's data). `None` once EOF/reset has been delivered.
	recv: Option<ReceiveHalf>,
	/// Handle → driver data awaiting `stream_send`.
	out_queue: VecDeque<Bytes>,
	/// Total bytes currently buffered in `out_queue` (for the outbound cap).
	out_queue_len: usize,
	send: SendPhase,
	progress: Option<Arc<SendProgress>>,
	/// True while queued for a turn, including while waiting for credit.
	scheduled: bool,
}

impl StreamIo {
	fn new(recv: Option<ReceiveHalf>, progress: Option<Arc<SendProgress>>) -> Self {
		Self {
			recv,
			out_queue: VecDeque::new(),
			out_queue_len: 0,
			send: if progress.is_some() {
				SendPhase::Open
			} else {
				SendPhase::Absent
			},
			progress,
			scheduled: false,
		}
	}

	fn with_sender(sid: u64, cmd: CmdTx, recv: Option<ReceiveHalf>) -> (Self, QuicheSend, WaitOut) {
		let (tx, rx) = mpsc::channel(STREAM_CHAN_CAP);
		let progress = Arc::new(SendProgress::default());
		let writer = QuicheSend::new(sid, cmd, tx, progress.clone());
		(Self::new(recv, Some(progress)), writer, WaitOut::new(sid, rx))
	}

	fn complete_send(&mut self, result: crate::Result<()>) {
		if let Some(progress) = self.progress.take() {
			let success = result.is_ok();
			// Publish the cause before dropping a parked receiver wakes
			// writers.
			progress.complete(result);
			self.send = if success { SendPhase::Finished } else { SendPhase::Failed };
			self.out_queue.clear();
			self.out_queue_len = 0;
			self.scheduled = false;
		}
	}
}

fn send_cause(err: quiche::Error) -> QuicError {
	match err {
		quiche::Error::StreamStopped(code) => QuicError::Reset(code),
		other => other.into(),
	}
}

/// Each direction has independent MAX_STREAMS credit and a FIFO of openers.
struct LocalStreams<T> {
	next_id: u64,
	pending: VecDeque<oneshot::Sender<T>>,
}

impl<T> LocalStreams<T> {
	fn new(first_id: u64) -> Self {
		Self {
			next_id: first_id,
			pending: VecDeque::new(),
		}
	}

	fn enqueue(&mut self, reply: oneshot::Sender<T>) {
		// Credit may stay at zero indefinitely. Reclaim cancelled waiters
		// behind a live head before growing the queue.
		if self.pending.len() == self.pending.capacity() {
			self.pending.retain(|sender| !sender.is_closed());
		}
		self.pending.push_back(reply);
	}

	fn process(
		&mut self,
		qconn: &mut QuicheConnection,
		mut deliver: impl FnMut(u64, oneshot::Sender<T>) -> bool,
	) -> QuicResult<()> {
		while let Some(reply) = self.pending.pop_front() {
			if reply.is_closed() {
				continue;
			}
			// Reserve credit in quiche before exposing the handle. An empty
			// non-FIN write creates the stream without sending a STREAM frame,
			// so an idle writer still counts against the peer's limit.
			match qconn.stream_send(self.next_id, b"", false) {
				Ok(_) => {
					// If cancellation raced the reservation, the next opener
					// can reuse this untouched stream.
					if deliver(self.next_id, reply) {
						self.next_id += 4;
					}
				}
				Err(quiche::Error::StreamLimit) => {
					self.pending.push_front(reply);
					break;
				}
				Err(err) => {
					// Keep the waiter alive until on_conn_close publishes the
					// cause.
					self.pending.push_front(reply);
					return Err(err.into());
				}
			}
		}
		Ok(())
	}
}

/// Future that resolves when a stream's outbound back-channel yields a chunk
/// (or closes), returning the receiver so the driver can re-arm it. Modeled on
/// `wind-tuiche`'s `WaitTcpBack`.
struct WaitOut {
	sid: u64,
	rx: Option<mpsc::Receiver<Bytes>>,
}

impl WaitOut {
	fn new(sid: u64, rx: mpsc::Receiver<Bytes>) -> Self {
		Self { sid, rx: Some(rx) }
	}
}

impl Future for WaitOut {
	type Output = (u64, Option<Bytes>, mpsc::Receiver<Bytes>);

	fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
		let sid = self.sid;
		let rx = self.rx.as_mut().expect("WaitOut polled after completion");
		match rx.poll_recv(cx) {
			Poll::Ready(data) => {
				let rx = self.rx.take().unwrap();
				Poll::Ready((sid, data, rx))
			}
			Poll::Pending => Poll::Pending,
		}
	}
}

enum HandshakeState {
	Negotiating { ready: oneshot::Sender<Handle>, handle: Handle },
	Established,
}

/// The protocol-agnostic quiche driver.
pub(crate) struct BridgeDriver {
	pub(crate) require_ech: bool,
	is_server: bool,
	span: Span,
	handshake: HandshakeState,
	buffer: Vec<u8>,

	streams: HashMap<u64, StreamIo>,
	waiters: FuturesUnordered<WaitOut>,
	ready: VecDeque<u64>,
	blocked: HashSet<u64>,
	#[cfg(test)]
	write_visits: Vec<u64>,
	local_bi: LocalStreams<(QuicheSend, QuicheRecv)>,
	local_uni: LocalStreams<QuicheSend>,

	cmd_rx: mpsc::UnboundedReceiver<DriverCommand>,
	terminal_rx: mpsc::UnboundedReceiver<DriverCommand>,
	cmd_tx_handles: CmdTx,
	accept_bi_tx: AcceptBiTx,
	accept_uni_tx: AcceptUniTx,
	dgram_in_tx: DgramInTx,

	/// Whether an unsendable datagram has already been reported at `warn` for
	/// this connection (subsequent drops stay at `trace` to avoid log spam).
	dgram_drop_warned: bool,
	/// Same, for inbound datagrams dropped by the receive-queue cap.
	dgram_in_drop_warned: bool,
	pending_exports: VecDeque<ExportReq>,
	pending_sessions: VecDeque<oneshot::Sender<Option<Vec<u8>>>>,
	pending_shutdowns: VecDeque<(u64, Shutdown, u64)>,
	pending_close: Option<(u32, Vec<u8>)>,

	shared: Arc<Shared>,
}

impl BridgeDriver {
	/// Build a driver and the receiver that yields the connection handle once
	/// the handshake completes.
	pub(crate) fn new(is_server: bool, peer_addr: SocketAddr, span: Span) -> (Self, oneshot::Receiver<Handle>) {
		let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
		let (terminal_tx, terminal_rx) = mpsc::unbounded_channel();
		let (accept_bi_tx, accept_bi_rx) = mpsc::unbounded_channel();
		let (accept_uni_tx, accept_uni_rx) = mpsc::unbounded_channel();
		let (dgram_in_tx, dgram_in_rx) = mpsc::channel(MAX_IN_DATAGRAMS);
		let shared = Arc::new(Shared {
			terminal_tx,
			out_datagrams: Mutex::new(OutboundDatagrams {
				queue: VecDeque::new(),
				limit: MAX_OUT_DATAGRAMS,
			}),
			datagram_ready: Notify::new(),
			max_dgram: AtomicUsize::new(0),
			closed: CancellationToken::new(),
			cause: OnceLock::new(),
			sent_bytes: AtomicU64::new(0),
			recv_bytes: AtomicU64::new(0),
			early_data_reason: AtomicU32::new(0),
			dropped_in_datagrams: AtomicU64::new(0),
		});
		let handle = Handle::new(
			cmd_tx.clone(),
			accept_bi_rx,
			accept_uni_rx,
			dgram_in_rx,
			shared.clone(),
			peer_addr,
		);
		let (est_tx, est_rx) = oneshot::channel();
		let driver = Self {
			require_ech: false,
			is_server,
			span,
			handshake: HandshakeState::Negotiating { ready: est_tx, handle },
			buffer: vec![0u8; READ_BUF_SIZE],
			streams: HashMap::new(),
			waiters: FuturesUnordered::new(),
			ready: VecDeque::new(),
			blocked: HashSet::new(),
			#[cfg(test)]
			write_visits: Vec::new(),
			// Bit 0 identifies the initiator, bit 1 the direction.
			local_bi: LocalStreams::new(u64::from(is_server)),
			local_uni: LocalStreams::new(u64::from(is_server) | 2),
			cmd_rx,
			terminal_rx,
			cmd_tx_handles: cmd_tx,
			accept_bi_tx,
			accept_uni_tx,
			dgram_in_tx,
			dgram_drop_warned: false,
			dgram_in_drop_warned: false,
			pending_exports: VecDeque::new(),
			pending_sessions: VecDeque::new(),
			pending_shutdowns: VecDeque::new(),
			pending_close: None,
			shared,
		};
		(driver, est_rx)
	}

	fn is_peer_initiated(&self, sid: u64) -> bool {
		let init = if self.is_server { 1 } else { 0 };
		(sid & 1) != init
	}

	fn finish_connection(&mut self, cause: QuicError) {
		let cause = self.shared.cause.get_or_init(|| cause);
		let discarded = std::mem::take(&mut self.shared.outbound().queue);
		drop(discarded);
		self.cmd_rx.close();
		self.terminal_rx.close();
		// Close can overtake ordinary commands. Drop their reply senders
		// after publishing the cause, even if the worker retains the driver.
		while self.cmd_rx.try_recv().is_ok() {}
		self.pending_exports.clear();
		self.pending_sessions.clear();
		self.ready.clear();
		self.blocked.clear();
		self.local_bi.pending.clear();
		self.local_uni.pending.clear();
		for (_, mut stream) in self.streams.drain() {
			stream.complete_send(Err(cause.clone()));
			if let Some(recv) = stream.recv {
				recv.finish(Err(cause.clone()));
			}
		}
		self.waiters.clear();
		self.shared.closed.cancel();
	}

	/// Queue one inbound datagram for the handle.
	///
	/// The receive channel is bounded ([`MAX_IN_DATAGRAMS`]), so the datagram
	/// that would grow it past the cap is dropped. Previously the channel was
	/// unbounded *and* [`process_reads`](ApplicationOverQuic::process_reads)
	/// drained every queued datagram into it, so a handle that stopped reading
	/// let peer-driven memory grow without bound. Datagrams are unreliable, so
	/// dropping is the accepted loss mode (the outbound queue drops its oldest
	/// past [`MAX_OUT_DATAGRAMS`] for the same reason); the counter keeps the
	/// loss observable.
	///
	/// Returns `false` when the datagram was dropped because the queue was
	/// full, so the caller can stop draining.
	fn accept_datagram(&mut self, data: Bytes) -> bool {
		match self.dgram_in_tx.try_send(data) {
			Ok(()) => true,
			Err(TrySendError::Full(_)) => {
				self.shared.dropped_in_datagrams.fetch_add(1, Ordering::Relaxed);
				if self.dgram_in_drop_warned {
					trace!("dropping inbound QUIC datagram: receive queue full");
				} else {
					self.dgram_in_drop_warned = true;
					warn!("dropping inbound QUIC datagrams: receive queue full; further drops at trace level");
				}
				false
			}
			// The handle is gone (connection teardown); nothing to deliver to.
			Err(TrySendError::Closed(_)) => false,
		}
	}

	fn open_local_streams(&mut self, qconn: &mut QuicheConnection) -> QuicResult<()> {
		self.local_bi.process(qconn, |sid, reply| {
			let (inbound, recv) = ReceiveHalf::new(sid, self.cmd_tx_handles.clone());
			let (stream, send, waiter) = StreamIo::with_sender(sid, self.shared.terminal_tx.clone(), Some(inbound));
			if reply.send((send, recv)).is_err() {
				return false;
			}
			self.streams.insert(sid, stream);
			self.waiters.push(waiter);
			true
		})?;
		self.local_uni.process(qconn, |sid, reply| {
			let (stream, send, waiter) = StreamIo::with_sender(sid, self.shared.terminal_tx.clone(), None);
			if reply.send(send).is_err() {
				return false;
			}
			self.streams.insert(sid, stream);
			self.waiters.push(waiter);
			true
		})
	}

	/// Register a newly-observed peer-initiated stream and surface it to the
	/// matching accept queue.
	fn ensure_incoming(&mut self, sid: u64) {
		if self.streams.contains_key(&sid) {
			return;
		}
		let uni = sid & 2 != 0;
		let (inbound, recv) = ReceiveHalf::new(sid, self.cmd_tx_handles.clone());
		if uni {
			self.streams.insert(sid, StreamIo::new(Some(inbound), None));
			let _ = self.accept_uni_tx.send(recv);
		} else {
			let (stream, send, waiter) = StreamIo::with_sender(sid, self.shared.terminal_tx.clone(), Some(inbound));
			self.streams.insert(sid, stream);
			self.waiters.push(waiter);
			let _ = self.accept_bi_tx.send((send, recv));
		}
	}

	fn read_stream(&mut self, qconn: &mut QuicheConnection, sid: u64) {
		let Some(st) = self.streams.get_mut(&sid) else { return };
		let Some(mut recv) = st.recv.take() else { return };
		while recv.pending_len < MAX_PENDING_IN {
			match qconn.stream_recv(sid, &mut self.buffer) {
				Ok((n, fin)) => {
					if n > 0 {
						recv.pending.push_back(Bytes::copy_from_slice(&self.buffer[..n]));
						recv.pending_len += n;
					}
					if fin {
						recv.finish(Ok(()));
						self.maybe_cleanup(sid);
						return;
					}
				}
				Err(quiche::Error::Done) => break,
				Err(e) => {
					trace!(stream = sid, "stream_recv error: {e}");
					let cause = match e {
						quiche::Error::StreamReset(code) => QuicError::Reset(code),
						other => other.into(),
					};
					recv.finish(Err(cause));
					self.maybe_cleanup(sid);
					return;
				}
			}
		}
		st.recv = Some(recv);
		self.flush_inbound(sid);
	}

	/// Move buffered inbound bytes into the handle's recv channel.
	fn flush_inbound(&mut self, sid: u64) {
		if let Some(st) = self.streams.get_mut(&sid)
			&& let Some(recv) = &mut st.recv
		{
			while let Some(chunk) = recv.pending.pop_front() {
				match recv.tx.try_reserve() {
					Ok(slot) => {
						recv.pending_len -= chunk.len();
						slot.send(chunk);
					}
					Err(TrySendError::Full(())) => {
						recv.pending.push_front(chunk);
						break;
					}
					Err(TrySendError::Closed(())) => {
						recv.pending.clear();
						recv.pending_len = 0;
						break;
					}
				}
			}
		}
		self.maybe_cleanup(sid);
	}

	fn handle_out(&mut self, (sid, data, rx): (u64, Option<Bytes>, mpsc::Receiver<Bytes>)) {
		let Some(st) = self.streams.get_mut(&sid) else { return };
		if !matches!(st.send, SendPhase::Open) {
			return;
		}
		if let Some(chunk) = data {
			st.out_queue_len += chunk.len();
			st.out_queue.push_back(chunk);
			if st.out_queue_len >= MAX_PENDING_OUT {
				st.send = SendPhase::Backpressured(rx);
			} else {
				self.waiters.push(WaitOut::new(sid, rx));
			}
		} else {
			st.send.writer_closed();
		}
		if !st.scheduled {
			st.scheduled = true;
			self.ready.push_back(sid);
		}
	}

	/// quiche's writable watermark uses a strict comparison, so a stream
	/// with exactly one byte of credit left can miss its notification.
	/// Only probe blocked writers on packet arrival or a local RESET, which
	/// can return connection credit without a packet. A capacity query also
	/// consumes STOP_SENDING, so dispatch errors to the writer too.
	fn check_last_byte(&mut self, qconn: &mut QuicheConnection) {
		let mut failed = Vec::new();
		self.blocked.retain(|&sid| {
			match qconn.stream_capacity(sid) {
				Ok(1) => self.ready.push_back(sid),
				Err(err) => failed.push((sid, err)),
				_ => return true,
			}
			false
		});
		for (sid, err) in failed {
			self.fail_writer(sid, err);
		}
	}

	fn fail_writer(&mut self, sid: u64, err: quiche::Error) {
		if let Some(st) = self.streams.get_mut(&sid) {
			st.complete_send(Err(send_cause(err)));
			self.maybe_cleanup(sid);
		}
	}

	/// Give each runnable writer one channel chunk per turn. quiche re-arms
	/// a short write on MAX_STREAM_DATA or restored connection capacity.
	fn write_stream(&mut self, qconn: &mut QuicheConnection, sid: u64) {
		let Some(st) = self.streams.get_mut(&sid).filter(|st| st.scheduled) else {
			return;
		};
		#[cfg(test)]
		self.write_visits.push(sid);

		let mut blocked = false;
		if let Some(front) = st.out_queue.front_mut() {
			match qconn.stream_send(sid, front, false) {
				Ok(n) => {
					if let Some(progress) = &st.progress {
						progress.accepted(n);
					}
					front.advance(n);
					st.out_queue_len -= n;
					if front.is_empty() {
						st.out_queue.pop_front();
					} else {
						blocked = true;
					}
				}
				Err(quiche::Error::Done) => blocked = true,
				Err(e) => {
					debug!(stream = sid, "stream_send error: {e}");
					st.complete_send(Err(send_cause(e)));
				}
			}
		}
		if matches!(st.send, SendPhase::Draining) && st.out_queue.is_empty() {
			match qconn.stream_send(sid, b"", true) {
				Ok(_) => st.complete_send(Ok(())),
				Err(quiche::Error::Done) => blocked = true,
				Err(e) => st.complete_send(Err(send_cause(e))),
			}
		}
		if blocked {
			self.blocked.insert(sid);
		} else if st.out_queue.is_empty() {
			st.scheduled = false;
		} else {
			self.ready.push_back(sid);
		}
		if let Some(rx) = st.send.resume_below_limit(st.out_queue_len) {
			self.waiters.push(WaitOut::new(sid, rx));
		}
		self.maybe_cleanup(sid);
	}

	fn maybe_cleanup(&mut self, sid: u64) {
		let done = if let Some(st) = self.streams.get(&sid) {
			let recv_done = st.recv.is_none();
			let send_done = st.send.is_terminal();
			recv_done && send_done
		} else {
			false
		};
		if done {
			self.streams.remove(&sid);
			self.blocked.remove(&sid);
		}
	}

	fn handle_cmd(&mut self, qconn: &mut QuicheConnection, cmd: DriverCommand) {
		match cmd {
			DriverCommand::OpenBi(reply) => self.local_bi.enqueue(reply),
			DriverCommand::OpenUni(reply) => self.local_uni.enqueue(reply),
			DriverCommand::FlushInbound(sid) => {
				self.flush_inbound(sid);
				// process_reads only runs on packet arrival. The last packet
				// may already be in quiche when the reader relieves
				// backpressure.
				if self.streams.get(&sid).and_then(|st| st.recv.as_ref()).is_some() && qconn.stream_readable(sid) {
					self.read_stream(qconn, sid);
				}
			}
			DriverCommand::Session(reply) => self.pending_sessions.push_back(reply),
			DriverCommand::Export {
				out_len,
				label,
				context,
				reply,
			} => self.pending_exports.push_back((out_len, label, context, reply)),
			DriverCommand::StreamShutdown { sid, direction, code } => self.pending_shutdowns.push_back((sid, direction, code)),
			DriverCommand::Close { code, reason } => self.pending_close = Some((code, reason)),
		}
	}
}

impl Drop for BridgeDriver {
	fn drop(&mut self) {
		// A cancelled worker may never enter on_conn_close.
		if !self.shared.closed.is_cancelled() {
			self.finish_connection(QuicError::ConnectionLost("QUIC driver stopped".into()));
		}
	}
}

fn close_reason(qconn: &QuicheConnection, result: &QuicResult<()>) -> QuicError {
	if qconn.is_timed_out() {
		return QuicError::TimedOut;
	}
	if let Some(error) = qconn.peer_error() {
		return if error.is_app {
			QuicError::ApplicationClosed { code: error.error_code }
		} else {
			QuicError::ConnectionLost(format!("peer transport error {}", error.error_code))
		};
	}
	if let Some(error) = qconn.local_error() {
		return if error.is_app {
			QuicError::LocallyClosed
		} else {
			QuicError::ConnectionLost(format!("local transport error {}", error.error_code))
		};
	}
	match result {
		Err(err) => QuicError::ConnectionLost(err.to_string()),
		Ok(()) => QuicError::ConnectionLost("QUIC connection ended".into()),
	}
}

/// Recompute keying material (RFC 5705) from the live BoringSSL session.
///
/// quiche exposes the underlying `boring::ssl::SslRef` via `impl AsMut<SslRef>
/// for Connection` (tokio-quiche enables `boringssl-boring-crate`). We call the
/// BoringSSL FFI directly because the safe wrapper takes the label as `&str`,
/// while callers may use raw (non-UTF-8) label bytes.
fn export_keying_material(qconn: &mut QuicheConnection, out_len: usize, label: &[u8], context: &[u8]) -> Option<Vec<u8>> {
	use foreign_types_shared::ForeignTypeRef as _;

	let ssl: &mut boring::ssl::SslRef = qconn.as_mut();
	let mut out = vec![0u8; out_len];
	let mut scratch = 0u8;
	let out_ptr = export_out_ptr(&mut out, &mut scratch);
	// SAFETY: `ssl.as_ptr()` yields a valid `SSL*` for the borrow; `out_ptr` /
	// `label` / `context` are passed as (ptr, len) of valid slices and
	// BoringSSL does not retain them past the call.
	let rc = unsafe {
		boring_sys::SSL_export_keying_material(
			ssl.as_ptr(),
			out_ptr,
			out.len(),
			label.as_ptr() as *const core::ffi::c_char,
			label.len(),
			context.as_ptr(),
			context.len(),
			1, // use_context = true
		)
	};
	(rc == 1).then_some(out)
}

/// The `out` pointer to hand `SSL_export_keying_material` for an export of
/// `out.len()` bytes.
///
/// BoringSSL takes `out` as a pointer valid for `out_len` bytes. A
/// zero-capacity `Vec` has no allocation, so its `as_mut_ptr` is a dangling —
/// merely non-null — pointer that must not reach the FFI. A zero-length export
/// is backed by `scratch` instead; the exporter writes nothing at that length,
/// so the observable output is unchanged.
fn export_out_ptr(out: &mut [u8], scratch: &mut u8) -> *mut u8 {
	if out.is_empty() {
		core::ptr::from_mut(scratch)
	} else {
		out.as_mut_ptr()
	}
}

impl ApplicationOverQuic for BridgeDriver {
	fn on_conn_established(&mut self, qconn: &mut QuicheConnection, _info: &HandshakeInfo) -> QuicResult<()> {
		// Fail before delivering a handle or permitting any application data.
		// BoringSSL may ignore a list containing only unsupported ECH versions.
		if self.require_ech && !qconn.as_mut().ech_accepted() {
			return Err("ECH was required but was not accepted".into());
		}
		let span = self.span.clone();
		let _enter = span.enter();
		self.shared
			.max_dgram
			.store(qconn.dgram_max_writable_len().unwrap_or(0), Ordering::Relaxed);
		// Capture the early-data verdict now that the handshake has completed
		// (BoringSSL reports whether 0-RTT was accepted/rejected once the
		// handshake settles).
		self.shared
			.early_data_reason
			.store(qconn.early_data_reason(), Ordering::Relaxed);
		debug!(trace = qconn.trace_id(), "wind-quic quiche connection established");
		if let HandshakeState::Negotiating { ready, handle } =
			std::mem::replace(&mut self.handshake, HandshakeState::Established)
		{
			let _ = ready.send(handle);
		}
		Ok(())
	}

	fn should_act(&self) -> bool {
		matches!(self.handshake, HandshakeState::Established)
	}

	async fn wait_for_data(&mut self, qconn: &mut QuicheConnection) -> QuicResult<()> {
		if self.shared.closed.is_cancelled() || qconn.is_closed() || qconn.is_draining() || qconn.local_error().is_some() {
			return std::future::pending().await;
		}
		tokio::select! {
			// Commands go first, but every write pass also polls the stream
			// waiters and services the datagram queue, even under command load.
			biased;
			Some(cmd) = self.terminal_rx.recv() => self.handle_cmd(qconn, cmd),
			Some(cmd) = self.cmd_rx.recv() => self.handle_cmd(qconn, cmd),
			Some(out) = self.waiters.next() => self.handle_out(out),
			_ = std::future::ready(()), if !self.ready.is_empty() => {},
			_ = self.shared.wait_for_datagrams(), if !qconn.is_dgram_send_queue_full() => {},
		}
		Ok(())
	}

	fn process_reads(&mut self, qconn: &mut QuicheConnection) -> QuicResult<()> {
		let span = self.span.clone();
		let _enter = span.enter();

		loop {
			match qconn.dgram_recv(&mut self.buffer) {
				Ok(n) => {
					// Bounded queue: the datagram that would overflow it is
					// dropped and the drain stops. Datagrams left unread stay
					// in quiche's own receive queue, so a handle that stops
					// reading no longer lets this path accumulate without
					// bound.
					if !self.accept_datagram(Bytes::copy_from_slice(&self.buffer[..n])) {
						break;
					}
				}
				Err(quiche::Error::Done) => break,
				Err(e) => {
					trace!("dgram_recv error: {e}");
					break;
				}
			}
		}
		self.shared
			.max_dgram
			.store(qconn.dgram_max_writable_len().unwrap_or(0), Ordering::Relaxed);

		while let Some(sid) = qconn.stream_readable_next() {
			if self.is_peer_initiated(sid) {
				self.ensure_incoming(sid);
			}
			self.read_stream(qconn, sid);
		}
		self.check_last_byte(qconn);
		Ok(())
	}

	fn process_writes(&mut self, qconn: &mut QuicheConnection) -> QuicResult<()> {
		let span = self.span.clone();
		let _enter = span.enter();

		// The worker also calls this on packet arrival without waiting for
		// application data. Respect the FIFO order of RESET followed by close.
		if self.pending_close.is_none()
			&& self.pending_shutdowns.is_empty()
			&& let Ok(cmd) = self.terminal_rx.try_recv()
		{
			self.handle_cmd(qconn, cmd);
		}
		// Connection close (terminal — do it first).
		if let Some((code, reason)) = self.pending_close.take() {
			let _ = qconn.close(true, code as u64, &reason);
		}
		if qconn.is_closed() || qconn.is_draining() || qconn.local_error().is_some() {
			return Ok(());
		}

		while let Some((out_len, label, context, reply)) = self.pending_exports.pop_front() {
			let res = export_keying_material(qconn, out_len, &label, &context);
			let _ = reply.send(res);
		}

		while let Some(reply) = self.pending_sessions.pop_front() {
			let _ = reply.send(qconn.session().map(|s| s.to_vec()));
		}

		// Cache cumulative wire byte counters into `shared` so handles read
		// them without a driver round-trip — and so the final counts survive
		// close.
		let stats = qconn.stats();
		self.shared.sent_bytes.store(stats.sent_bytes, Ordering::Relaxed);
		self.shared.recv_bytes.store(stats.recv_bytes, Ordering::Relaxed);

		self.open_local_streams(qconn)?;

		while let Some((sid, dir, code)) = self.pending_shutdowns.pop_front() {
			let reset_send = matches!(dir, Shutdown::Write);
			let _ = qconn.stream_shutdown(sid, dir, code);
			// A write-direction reset supersedes any pending FIN. Mark the send
			// side finished/failed so `write_stream` doesn't later emit a clean
			// FIN (which would race the RESET and could surface as a clean EOF
			// at the peer).
			if let Some(st) = self.streams.get_mut(&sid) {
				if reset_send {
					st.complete_send(Err(QuicError::Other("QUIC send stream reset locally".into())));
					self.blocked.remove(&sid);
				} else if let Some(recv) = st.recv.take() {
					recv.finish(Err(QuicError::Other("receive stream stopped".into())));
				}
				self.maybe_cleanup(sid);
			}
			if reset_send {
				self.check_last_byte(qconn);
			}
		}

		// FuturesUnordered polls only signalled receivers. Take one even if
		// a command or a network packet won the worker's select.
		if let Some(out) = self.waiters.next().now_or_never().flatten() {
			self.handle_out(out);
		}
		// reset() enqueues before closing the byte channel. Check *after*
		// observing that closure so a concurrent RESET cannot race a FIN.
		if !self.terminal_rx.is_empty() {
			return Ok(());
		}

		let ready = self.ready.len();
		while let Some(sid) = qconn.stream_writable_next() {
			if self.blocked.remove(&sid) {
				self.write_stream(qconn, sid);
			} else if self.streams.get(&sid).is_some_and(|st| st.progress.is_some())
				&& let Err(err) = qconn.stream_capacity(sid)
			{
				// STOP_SENDING also wakes idle writers. Save the code before
				// quiche collects the stopped stream.
				self.fail_writer(sid, err);
			}
		}
		// Requeued writers wait at the tail until the next pass.
		for _ in 0..ready {
			let Some(sid) = self.ready.pop_front() else { break };
			self.write_stream(qconn, sid);
		}

		// Bound each pass even if producers refill the queue during the drain.
		let pending = self.shared.outbound().queue.len();
		for _ in 0..pending {
			if !self.terminal_rx.is_empty() || qconn.is_dgram_send_queue_full() {
				break;
			}
			let mut out = self.shared.outbound();
			let Some(dg) = out.queue.front() else { break };
			let result = qconn.dgram_send(dg);
			if matches!(result, Err(quiche::Error::Done)) {
				break;
			}
			let sent = out.queue.pop_front();
			drop(out);
			drop(sent);
			if let Err(e) = result {
				// A permanent error must not block later frames. Warn once per
				// connection so a peer that keeps failing cannot spam the log.
				if self.dgram_drop_warned {
					trace!("dgram_send error: {e}");
				} else {
					self.dgram_drop_warned = true;
					warn!("dropping unsendable QUIC datagram ({e}); further drops at trace level");
				}
			}
		}

		Ok(())
	}

	fn on_conn_close<M: Metrics>(&mut self, qconn: &mut QuicheConnection, _metrics: &M, result: &QuicResult<()>) {
		for (side, error) in [("local", qconn.local_error()), ("peer", qconn.peer_error())] {
			if let Some(error) = error.filter(|error| error.error_code != 0) {
				warn!(parent: &self.span, trace = qconn.trace_id(), side, code = error.error_code,
					application = error.is_app, "QUIC connection closed with an error");
			}
		}
		if let Err(error) = result {
			warn!(parent: &self.span, trace = qconn.trace_id(), %error, "QUIC driver failed");
		}
		// Capture the final byte counts *before* waking `closed()` waiters: the
		// traffic sampler's close-path read runs after this worker loop has
		// exited, so this cached snapshot is its only source for the last
		// window.
		let stats = qconn.stats();
		self.shared.sent_bytes.store(stats.sent_bytes, Ordering::Relaxed);
		self.shared.recv_bytes.store(stats.recv_bytes, Ordering::Relaxed);
		self.finish_connection(close_reason(qconn, result));
	}
}

#[cfg(test)]
mod tests {
	use tokio::io::{AsyncReadExt, AsyncWriteExt};

	use super::*;
	use crate::{QuicConnection, QuicRecvStream, QuicSendStream};

	#[test]
	fn cancelled_opens_behind_a_blocked_waiter_do_not_grow_the_queue() {
		let mut streams = LocalStreams::<()>::new(2);
		let (first, _waiting) = oneshot::channel();
		streams.enqueue(first);
		let capacity = streams.pending.capacity();
		for _ in 0..capacity * 2 {
			let (sender, receiver) = oneshot::channel();
			streams.enqueue(sender);
			drop(receiver);
		}
		assert_eq!(streams.pending.capacity(), capacity);
		assert!(!streams.pending.front().unwrap().is_closed());
	}

	fn connected_pipe() -> quiche::test_utils::Pipe<tokio_quiche::buf_factory::BufFactory> {
		pipe_with_limits(64, 64, u64::MAX)
	}

	fn pipe_with_limits(
		connection: u64,
		stream: u64,
		send: u64,
	) -> quiche::test_utils::Pipe<tokio_quiche::buf_factory::BufFactory> {
		let dir = tempfile::tempdir().unwrap();
		let cert = rcgen::generate_simple_self_signed(vec!["quic.tech".into()]).unwrap();
		let cert_path = dir.path().join("cert.pem");
		let key_path = dir.path().join("key.pem");
		std::fs::write(&cert_path, cert.cert.pem()).unwrap();
		std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();
		let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
		config.load_cert_chain_from_pem_file(cert_path.to_str().unwrap()).unwrap();
		config.load_priv_key_from_pem_file(key_path.to_str().unwrap()).unwrap();
		config.verify_peer(false);
		config.set_application_protos(&[b"test"]).unwrap();
		config.set_initial_max_data(connection);
		config.set_send_window(send);
		config.set_initial_max_stream_data_uni(stream);
		config.set_initial_max_stream_data_bidi_local(stream);
		config.set_initial_max_stream_data_bidi_remote(stream);
		config.set_initial_max_streams_uni(8);
		config.set_initial_max_streams_bidi(1);
		config.enable_dgram(true, 4, 1);
		let mut pipe = quiche::test_utils::Pipe::with_config_and_buf(&mut config).unwrap();
		pipe.handshake().unwrap();
		pipe
	}

	fn open_stream<T>(
		driver: &mut BridgeDriver,
		qconn: &mut QuicheConnection,
		open: impl Future<Output = crate::Result<T>>,
	) -> T {
		let mut open = std::pin::pin!(open);
		assert!(open.as_mut().now_or_never().is_none());
		driver.wait_for_data(qconn).now_or_never().unwrap().unwrap();
		driver.process_writes(qconn).unwrap();
		open.now_or_never().unwrap().unwrap()
	}

	#[tokio::test]
	async fn only_ready_streams_get_one_turn_each() {
		let mut pipe = connected_pipe();
		let (mut driver, handle) = client_driver(&mut pipe.client);
		let mut writers = Vec::new();
		for _ in 0..6 {
			writers.push(open_stream(&mut driver, &mut pipe.client, handle.open_uni()));
		}
		assert!(driver.write_visits.is_empty());
		assert!(driver.wait_for_data(&mut pipe.client).now_or_never().is_none());
		for i in [1, 4] {
			writers[i].write_all(b"a").await.unwrap();
			writers[i].write_all(b"b").await.unwrap();
			writers[i].finish().unwrap();
		}
		// Multiple arrivals, including FIN, before a single write pass.
		for _ in 0..6 {
			driver.wait_for_data(&mut pipe.client).now_or_never().unwrap().unwrap();
		}
		assert_eq!(driver.ready.len(), 2);
		for _ in 0..2 {
			driver.process_writes(&mut pipe.client).unwrap();
			assert_eq!(std::mem::take(&mut driver.write_visits), [6, 18]);
		}
		driver.process_writes(&mut pipe.client).unwrap();
		assert!(driver.write_visits.is_empty());
		assert!(driver.wait_for_data(&mut pipe.client).now_or_never().is_none());
		assert_eq!(driver.streams.len(), 4);
		pipe.advance().unwrap();
		for sid in [6, 18] {
			let mut buf = [0; 2];
			assert_eq!(pipe.server.stream_recv(sid, &mut buf).unwrap(), (2, true));
			assert_eq!(&buf, b"ab");
		}
	}

	#[tokio::test]
	async fn send_contract_waits_for_local_data_and_fin_but_not_ack() {
		let mut pipe = connected_pipe();
		let (mut driver, handle) = client_driver(&mut pipe.client);
		let mut writer = open_stream(&mut driver, &mut pipe.client, handle.open_uni());
		writer.write_all(b"first").await.unwrap();
		assert!(writer.flush().now_or_never().is_none());
		driver.wait_for_data(&mut pipe.client).now_or_never().unwrap().unwrap();
		assert!(writer.flush().now_or_never().is_none());
		driver.process_writes(&mut pipe.client).unwrap();
		writer.flush().now_or_never().unwrap().unwrap();

		writer.write_all(b"tail").await.unwrap();
		assert!(writer.shutdown().now_or_never().is_none());
		writer.finish().unwrap();
		driver.process_writes(&mut pipe.client).unwrap();
		assert!(writer.shutdown().now_or_never().is_none());
		driver.process_writes(&mut pipe.client).unwrap();
		writer.shutdown().now_or_never().unwrap().unwrap();
		writer.shutdown().now_or_never().unwrap().unwrap();
		// No packets have crossed the pipe since opening this stream.
		pipe.advance().unwrap();
		let mut buf = [0; 9];
		assert_eq!(pipe.server.stream_recv(2, &mut buf).unwrap(), (9, true));
		assert_eq!(&buf, b"firsttail");
	}

	#[tokio::test]
	async fn send_contract_rejected_fin_is_terminal() {
		let mut pipe = connected_pipe();
		let (mut driver, handle) = client_driver(&mut pipe.client);
		let mut writer = open_stream(&mut driver, &mut pipe.client, handle.open_uni());
		writer.write_all(b"sent").await.unwrap();
		driver.process_writes(&mut pipe.client).unwrap();
		writer.flush().now_or_never().unwrap().unwrap();
		writer.finish().unwrap();
		driver.wait_for_data(&mut pipe.client).now_or_never().unwrap().unwrap();
		pipe.advance().unwrap();
		pipe.server.stream_shutdown(2, Shutdown::Read, 19).unwrap();
		pipe.advance().unwrap();
		// Force stream_send(FIN) itself to observe STOP before polling the
		// writable notification that would otherwise report it.
		driver.write_stream(&mut pipe.client, 2);
		assert!(driver.streams.is_empty());
		assert!(matches!(writer.finish(), Err(QuicError::Reset(19))));
		let error = writer.shutdown().now_or_never().unwrap().unwrap_err();
		assert!(matches!(QuicError::from(error), QuicError::Reset(19)));
	}

	#[tokio::test]
	async fn send_contract_cancelled_driver_wakes_shutdown_with_a_full_channel() {
		let mut pipe = connected_pipe();
		let (mut driver, handle) = client_driver(&mut pipe.client);
		let mut writer = open_stream(&mut driver, &mut pipe.client, handle.open_uni());
		for _ in 0..STREAM_CHAN_CAP {
			writer.write_all(b"x").await.unwrap();
		}
		assert!(writer.write(b"cancelled").now_or_never().is_none());
		assert!(writer.flush().now_or_never().is_none());
		let (started, waiting) = oneshot::channel();
		let shutdown = tokio::spawn(async move {
			// On this current-thread runtime the test resumes only once the
			// shutdown task has parked with its own waker.
			started.send(()).unwrap();
			writer.shutdown().await
		});
		waiting.await.unwrap();
		assert!(!shutdown.is_finished());
		drop(driver);
		let error = tokio::time::timeout(std::time::Duration::from_secs(1), shutdown)
			.await
			.unwrap()
			.unwrap()
			.unwrap_err();
		assert!(matches!(QuicError::from(error), QuicError::ConnectionLost(_)));
	}

	#[tokio::test]
	async fn send_contract_preserves_stop_while_blocked_or_idle() {
		for len in [32, 96] {
			let mut pipe = connected_pipe();
			let (mut driver, handle) = client_driver(&mut pipe.client);
			let mut writer = open_stream(&mut driver, &mut pipe.client, handle.open_uni());
			writer.write_all(&[7; 96][..len]).await.unwrap();
			driver.process_writes(&mut pipe.client).unwrap();
			assert_eq!(writer.flush().now_or_never().is_none(), len > 64);
			pipe.advance().unwrap();
			pipe.server.stream_shutdown(2, Shutdown::Read, 13).unwrap();
			pipe.advance().unwrap();
			driver.process_reads(&mut pipe.client).unwrap();
			driver.process_writes(&mut pipe.client).unwrap();
			for error in [
				writer.flush().now_or_never().unwrap().unwrap_err(),
				writer.shutdown().now_or_never().unwrap().unwrap_err(),
				writer.write(b"x").now_or_never().unwrap().unwrap_err(),
			] {
				assert!(matches!(QuicError::from(error), QuicError::Reset(13)));
			}
			assert!(matches!(writer.finish(), Err(QuicError::Reset(13))));
		}
	}

	#[tokio::test]
	async fn send_window_shared_by_copying_and_zero_copy_writes() {
		let mut pipe = pipe_with_limits(128, 128, 7);
		assert_eq!(pipe.client.stream_send(2, b"abc", false), Ok(3));
		let (n, rest) = pipe.client.stream_send_zc(6, Bytes::from_static(b"123456"), true).unwrap();
		assert_eq!(n, 4);
		assert_eq!(rest.as_deref(), Some(&b"56"[..]));
		assert_eq!(pipe.client.stream_capacity(2), Ok(0));
		assert_eq!(pipe.server.stream_send(3, b"reverse!", false), Ok(7));
		pipe.advance().unwrap();
		assert_eq!(pipe.client.stream_capacity(2), Ok(7));
		assert_eq!(pipe.server.stream_capacity(3), Ok(7));
		assert_eq!(pipe.client.stream_send_zc(6, rest.unwrap(), true).unwrap(), (2, None));
		pipe.advance().unwrap();
		let mut buf = [0; 6];
		assert_eq!(pipe.server.stream_recv(6, &mut buf), Ok((6, true)));
		assert_eq!(&buf, b"123456");
	}

	#[tokio::test]
	async fn blocked_writes_resume_on_stream_and_connection_credit_without_new_app_data() {
		for (connection, stream, send) in [(128, 64, 128), (64, 128, 128), (128, 128, 64)] {
			let mut pipe = pipe_with_limits(connection, stream, send);
			let (mut driver, handle) = client_driver(&mut pipe.client);
			let mut writer = open_stream(&mut driver, &mut pipe.client, handle.open_uni());
			writer.write_all(&[7; 96]).await.unwrap();
			writer.finish().unwrap();
			driver.wait_for_data(&mut pipe.client).now_or_never().unwrap().unwrap();
			driver.process_writes(&mut pipe.client).unwrap();
			assert_eq!(driver.streams[&2].out_queue_len, 32);
			assert!(writer.flush().now_or_never().is_none());
			assert!(writer.shutdown().now_or_never().is_none());
			assert!(driver.wait_for_data(&mut pipe.client).now_or_never().is_none());
			driver.process_writes(&mut pipe.client).unwrap();
			assert_eq!(driver.write_visits, [2]);

			pipe.advance().unwrap();
			let mut buf = [0; 96];
			assert_eq!(pipe.server.stream_recv(2, &mut buf).unwrap(), (64, false));
			pipe.advance().unwrap();
			driver.process_reads(&mut pipe.client).unwrap();
			driver.process_writes(&mut pipe.client).unwrap();
			assert_eq!(driver.write_visits, [2, 2]);
			writer.shutdown().now_or_never().unwrap().unwrap();
			assert!(driver.streams.is_empty());
			pipe.advance().unwrap();
			assert_eq!(pipe.server.stream_recv(2, &mut buf[64..]).unwrap(), (32, true));
			assert_eq!(buf, [7; 96]);
		}
	}

	#[tokio::test]
	async fn a_reset_can_restore_the_last_byte_of_connection_credit() {
		let mut pipe = connected_pipe();
		let (mut driver, handle) = client_driver(&mut pipe.client);
		let mut writer = open_stream(&mut driver, &mut pipe.client, handle.open_uni());
		pipe.client.stream_send(6, b"x", false).unwrap();
		writer.write_all(&[7; 64]).await.unwrap();
		writer.finish().unwrap();
		driver.wait_for_data(&mut pipe.client).now_or_never().unwrap().unwrap();
		driver.process_writes(&mut pipe.client).unwrap();
		assert_eq!(driver.streams[&2].out_queue_len, 1);
		driver.handle_cmd(
			&mut pipe.client,
			DriverCommand::StreamShutdown {
				sid: 6,
				direction: Shutdown::Write,
				code: 1,
			},
		);
		driver.process_writes(&mut pipe.client).unwrap();
		assert!(driver.streams.is_empty());
	}

	#[tokio::test]
	async fn credit_rearms_a_parked_receiver_and_reset_discards_its_backlog() {
		let mut pipe = connected_pipe();
		let (mut driver, handle) = client_driver(&mut pipe.client);
		let (mut writer, mut reader) = open_stream(&mut driver, &mut pipe.client, handle.open_bi());
		writer.write_all(&[0; 64]).await.unwrap();
		driver.wait_for_data(&mut pipe.client).now_or_never().unwrap().unwrap();
		driver.process_writes(&mut pipe.client).unwrap();
		writer.write_all(&vec![1; MAX_PENDING_OUT]).await.unwrap();
		writer.write_all(b"x").await.unwrap();
		for _ in 0..STREAM_CHAN_CAP {
			let Some(wait) = driver.wait_for_data(&mut pipe.client).now_or_never() else {
				break;
			};
			wait.unwrap();
			driver.process_writes(&mut pipe.client).unwrap();
		}
		assert!(driver.wait_for_data(&mut pipe.client).now_or_never().is_none());
		assert_eq!(driver.write_visits, [0, 0]);
		assert!(matches!(driver.streams[&0].send, SendPhase::Backpressured(_)));
		assert_eq!(driver.streams[&0].out_queue_len, MAX_PENDING_OUT);
		pipe.advance().unwrap();
		assert_eq!(pipe.server.stream_recv(0, &mut [0; 64]).unwrap(), (64, false));
		pipe.advance().unwrap();
		driver.process_reads(&mut pipe.client).unwrap();
		driver.process_writes(&mut pipe.client).unwrap();
		assert!(matches!(driver.streams[&0].send, SendPhase::Open));
		let remaining = driver.streams[&0].out_queue_len;
		assert!(remaining < MAX_PENDING_OUT);
		driver.wait_for_data(&mut pipe.client).now_or_never().unwrap().unwrap();
		assert_eq!(driver.streams[&0].out_queue_len, remaining + 1);
		assert!(writer.shutdown().now_or_never().is_none());
		writer.reset(7);
		assert!(writer.shutdown().now_or_never().unwrap().is_err());
		driver.process_writes(&mut pipe.client).unwrap();
		assert!(driver.blocked.is_empty());
		assert_eq!(driver.streams[&0].out_queue_len, 0);
		pipe.advance().unwrap();
		assert!(matches!(
			pipe.server.stream_recv(0, &mut [0]),
			Err(quiche::Error::StreamReset(7))
		));
		reader.stop(9);
		driver.wait_for_data(&mut pipe.client).now_or_never().unwrap().unwrap();
		driver.process_writes(&mut pipe.client).unwrap();
		assert!(driver.streams.is_empty());
		assert!(driver.wait_for_data(&mut pipe.client).now_or_never().is_none());
	}

	#[tokio::test]
	async fn ordinary_commands_do_not_starve_streams_or_datagrams() {
		let mut pipe = connected_pipe();
		let (mut driver, handle) = client_driver(&mut pipe.client);
		let (mut writer, mut reader) = open_stream(&mut driver, &mut pipe.client, handle.open_bi());
		writer.write_all(b"a").await.unwrap();
		writer.finish().unwrap();
		handle.send_datagram(Bytes::from_static(b"d")).unwrap();
		for _ in 0..3 {
			assert!(handle.session().now_or_never().is_none());
		}
		for remaining in [2, 1] {
			driver.wait_for_data(&mut pipe.client).now_or_never().unwrap().unwrap();
			driver.process_writes(&mut pipe.client).unwrap();
			assert_eq!(driver.cmd_rx.len(), remaining);
		}
		pipe.advance().unwrap();
		let mut buf = [0];
		assert_eq!(pipe.server.dgram_recv(&mut buf).unwrap(), 1);
		assert_eq!(&buf, b"d");
		assert_eq!(pipe.server.stream_recv(0, &mut buf).unwrap(), (1, true));
		assert_eq!(&buf, b"a");
		assert!(driver.streams.contains_key(&0));
		pipe.server.stream_send(0, b"b", true).unwrap();
		pipe.advance().unwrap();
		driver.process_reads(&mut pipe.client).unwrap();
		assert!(driver.streams.is_empty());
		assert_eq!(reader.read_u8().await.unwrap(), b'b');
		assert_eq!(reader.read(&mut buf).await.unwrap(), 0);
	}

	#[tokio::test]
	async fn outbound_datagrams_drop_oldest_and_resume_after_cancel_and_transport_backpressure() {
		let mut pipe = connected_pipe();
		let (mut driver, handle) = client_driver(&mut pipe.client);
		{
			let mut wait = std::pin::pin!(driver.wait_for_data(&mut pipe.client));
			assert!(wait.as_mut().now_or_never().is_none());
			handle.send_datagram(Bytes::from_static(b"a")).unwrap();
			// An incoming packet can cancel the worker's wait after
			// notification.
		}
		handle.clone().send_datagram(Bytes::from_static(b"b")).unwrap();
		handle.send_datagram(Bytes::from_static(b"c")).unwrap();
		assert_eq!(driver.shared.outbound().queue.len(), 2);
		assert!(driver.cmd_rx.is_empty());
		assert!(matches!(
			handle.send_datagram(Bytes::from(vec![0; 65536])),
			Err(QuicError::Datagram(_))
		));

		for expected in *b"bc" {
			driver.wait_for_data(&mut pipe.client).now_or_never().unwrap().unwrap();
			driver.process_writes(&mut pipe.client).unwrap();
			assert!(pipe.client.is_dgram_send_queue_full());
			assert!(driver.wait_for_data(&mut pipe.client).now_or_never().is_none());
			pipe.advance().unwrap();
			let mut buf = [0];
			assert_eq!(pipe.server.dgram_recv(&mut buf).unwrap(), 1);
			assert_eq!(buf, [expected]);
		}
		assert!(driver.wait_for_data(&mut pipe.client).now_or_never().is_none());
		let mut wait = std::pin::pin!(driver.wait_for_data(&mut pipe.client));
		assert!(wait.as_mut().now_or_never().is_none());
		handle.send_datagram(Bytes::from_static(b"d")).unwrap();
		wait.now_or_never().unwrap().unwrap();
	}

	fn client_driver(qconn: &mut QuicheConnection) -> (BridgeDriver, Handle) {
		let (mut driver, _ready) = BridgeDriver::new(false, quiche::test_utils::Pipe::server_addr(), Span::none());
		let HandshakeState::Negotiating { handle, .. } = std::mem::replace(&mut driver.handshake, HandshakeState::Established)
		else {
			unreachable!()
		};
		driver.shared.outbound().limit = 2;
		driver.process_reads(qconn).unwrap();
		(driver, handle)
	}

	#[tokio::test]
	async fn outbound_datagrams_evict_the_blocked_head_and_skip_permanent_errors() {
		let mut pipe = connected_pipe();
		let (mut driver, handle) = client_driver(&mut pipe.client);
		pipe.client.dgram_send(b"first").unwrap();
		handle.send_datagram(Bytes::from_static(b"blocked")).unwrap();
		driver.process_writes(&mut pipe.client).unwrap();
		assert_eq!(driver.shared.outbound().queue.len(), 1);

		// Simulate a datagram admitted before a reduction in the path MTU.
		driver.shared.queue_datagram(Bytes::from(vec![0; 65536])).unwrap();
		handle.send_datagram(Bytes::from_static(b"last")).unwrap();
		pipe.advance().unwrap();
		driver.process_writes(&mut pipe.client).unwrap();
		assert!(driver.dgram_drop_warned);
		assert!(driver.shared.outbound().queue.is_empty());
		pipe.advance().unwrap();
		let mut buf = [0; 8];
		for expected in [b"first".as_slice(), b"last"] {
			let n = pipe.server.dgram_recv(&mut buf).unwrap();
			assert_eq!(&buf[..n], expected);
		}
	}

	#[tokio::test]
	async fn outbound_datagrams_yield_to_open_reset_and_close() {
		let mut pipe = connected_pipe();
		let (mut driver, handle) = client_driver(&mut pipe.client);
		for _ in 0..5 {
			handle.send_datagram(Bytes::from_static(b"x")).unwrap();
		}
		let mut open = std::pin::pin!(handle.open_uni());
		assert!(open.as_mut().now_or_never().is_none());
		assert_eq!(driver.cmd_rx.len(), 1);
		driver.wait_for_data(&mut pipe.client).now_or_never().unwrap().unwrap();
		driver.process_writes(&mut pipe.client).unwrap();
		let mut send = open.now_or_never().unwrap().unwrap();
		pipe.advance().unwrap();
		assert!(!pipe.client.is_dgram_send_queue_full());
		let mut pending_open = std::pin::pin!(handle.open_bi());
		assert!(pending_open.as_mut().now_or_never().is_none());
		send.reset(17);
		drop(send);
		handle.close(42, b"done");
		driver.wait_for_data(&mut pipe.client).now_or_never().unwrap().unwrap();
		assert!(matches!(driver.pending_shutdowns.front(), Some((2, Shutdown::Write, 17))));
		driver.process_writes(&mut pipe.client).unwrap();
		assert!(!driver.streams.contains_key(&2));
		assert_eq!(pipe.client.dgram_send_queue_len(), 0);
		pipe.advance().unwrap();
		assert!(matches!(
			pipe.server.stream_recv(2, &mut [0]),
			Err(quiche::Error::StreamReset(17))
		));
		driver.wait_for_data(&mut pipe.client).now_or_never().unwrap().unwrap();
		driver.process_writes(&mut pipe.client).unwrap();
		assert_eq!(pipe.client.local_error().unwrap().error_code, 42);
		assert_eq!(pipe.client.dgram_send_queue_len(), 0);
		driver.finish_connection(QuicError::LocallyClosed);
		assert!(matches!(pending_open.now_or_never(), Some(Err(QuicError::LocallyClosed))));
		assert!(driver.shared.outbound().queue.is_empty());
		assert!(matches!(handle.send_datagram(Bytes::new()), Err(QuicError::LocallyClosed)));
	}

	#[tokio::test]
	async fn draining_buffered_data_resumes_quiche_without_another_packet() {
		use std::time::Duration;

		let mut pipe = connected_pipe();
		pipe.client.stream_send(2, b"tail", true).unwrap();
		pipe.advance().unwrap();

		let (mut driver, _ready) = BridgeDriver::new(true, quiche::test_utils::Pipe::client_addr(), Span::none());
		let (inbound, mut reader) = ReceiveHalf::new(2, driver.cmd_tx_handles.clone());
		let mut stream = StreamIo::new(Some(inbound), None);
		let recv = stream.recv.as_mut().unwrap();
		recv.pending.push_back(Bytes::from(vec![0; MAX_PENDING_IN]));
		recv.pending_len = MAX_PENDING_IN;
		driver.streams.insert(2, stream);
		driver.process_reads(&mut pipe.server).unwrap();
		assert!(pipe.server.stream_readable(2));

		reader.read_exact(&mut vec![0; MAX_PENDING_IN]).await.unwrap();
		tokio::time::timeout(Duration::from_secs(1), driver.wait_for_data(&mut pipe.server))
			.await
			.expect("draining the queue must wake the driver")
			.unwrap();
		driver.process_writes(&mut pipe.server).unwrap();
		let mut tail = Vec::new();
		tokio::time::timeout(Duration::from_secs(1), reader.read_to_end(&mut tail))
			.await
			.expect("the tail and FIN must arrive without another packet")
			.unwrap();
		assert_eq!(tail, b"tail");
	}

	#[test]
	fn a_backpressured_writer_resumes_once_below_the_cap() {
		let (tx, rx) = mpsc::channel(1);
		let mut phase = SendPhase::Backpressured(rx);
		assert!(phase.resume_below_limit(MAX_PENDING_OUT).is_none());
		let mut rx = phase.resume_below_limit(MAX_PENDING_OUT - 1).expect("parked receiver");
		assert!(matches!(phase, SendPhase::Open));
		assert!(phase.resume_below_limit(0).is_none());
		tx.try_send(Bytes::from_static(b"next")).unwrap();
		assert_eq!(rx.try_recv().unwrap().as_ref(), b"next");
	}

	#[tokio::test]
	async fn cancelled_driver_fails_unfinished_reads_and_wakes_closed() {
		let (mut driver, _ready) = BridgeDriver::new(true, quiche::test_utils::Pipe::client_addr(), Span::none());
		let HandshakeState::Negotiating { handle, .. } = &driver.handshake else {
			unreachable!()
		};
		let handle = handle.clone();
		assert!(handle.close_reason().is_none());
		driver.shared.max_dgram.store(1, Ordering::Relaxed);
		handle.send_datagram(Bytes::from_static(b"x")).unwrap();
		let shared = driver.shared.clone();
		driver.ensure_incoming(2);
		let mut reader = handle.accept_uni().await.unwrap();
		drop(driver);
		tokio::time::timeout(std::time::Duration::from_secs(1), handle.closed())
			.await
			.unwrap();
		assert!(matches!(handle.close_reason(), Some(QuicError::ConnectionLost(_))));
		assert!(shared.outbound().queue.is_empty());
		assert!(matches!(
			handle.send_datagram(Bytes::new()),
			Err(QuicError::ConnectionLost(_))
		));
		assert!(matches!(handle.accept_uni().await, Err(QuicError::ConnectionLost(_))));
		assert!(reader.read(&mut [0]).await.is_err());
	}

	#[tokio::test]
	async fn terminal_events_survive_a_full_channel_and_connection_close() {
		enum Event {
			Fin,
			Reset,
			Close,
			InvalidStream,
		}
		use Event::*;
		for event in [Fin, Reset, Close, InvalidStream] {
			let mut pipe = connected_pipe();
			let (mut driver, _ready) = BridgeDriver::new(true, quiche::test_utils::Pipe::client_addr(), Span::none());
			let (mut recv, mut reader) = ReceiveHalf::new(2, driver.cmd_tx_handles.clone());
			for _ in 0..STREAM_CHAN_CAP {
				recv.tx.try_send(Bytes::from_static(b"x")).unwrap();
			}
			recv.pending.push_back(Bytes::from_static(b"abc"));
			recv.pending_len = 3;
			driver.streams.insert(2, StreamIo::new(Some(recv), None));

			match event {
				Fin => {
					pipe.client.stream_send(2, b"", true).unwrap();
					pipe.advance().unwrap();
				}
				Reset => {
					pipe.client.stream_send(2, b"discarded", false).unwrap();
					pipe.client.stream_shutdown(2, Shutdown::Write, 17).unwrap();
					pipe.advance().unwrap();
				}
				Close | InvalidStream => {}
			}
			if !matches!(event, Close) {
				driver.read_stream(&mut pipe.server, 2);
			}
			driver.finish_connection(QuicError::ApplicationClosed { code: 42 });
			assert!(driver.cmd_tx_handles.is_closed());
			let mut payload = Vec::new();
			let result = reader.read_to_end(&mut payload).await;
			assert_eq!(payload, [vec![b'x'; STREAM_CHAN_CAP], b"abc".to_vec()].concat());
			if matches!(event, Fin) {
				assert_eq!(result.unwrap(), payload.len());
				assert_eq!(reader.read(&mut [0]).await.unwrap(), 0);
				continue;
			}
			let error = result.unwrap_err();
			let cause = error.get_ref().unwrap().downcast_ref::<QuicError>().unwrap();
			match event {
				Reset => assert!(matches!(cause, QuicError::Reset(17)), "{cause:?}"),
				Close => assert!(matches!(cause, QuicError::ApplicationClosed { code: 42 })),
				InvalidStream => assert!(matches!(cause, QuicError::Other(_)), "{cause:?}"),
				Fin => unreachable!(),
			}
			assert!(reader.read(&mut [0]).await.is_err());
		}
	}

	#[test]
	fn closing_the_writer_preserves_abort_and_failed_write_semantics() {
		let mut phase = SendPhase::Open;
		phase.writer_closed();
		assert!(matches!(phase, SendPhase::Draining));
		assert!(!phase.is_terminal());
		for mut phase in [SendPhase::Failed, SendPhase::Finished] {
			phase.writer_closed();
			assert!(phase.is_terminal());
		}
	}


	#[test]
	fn a_zero_length_export_does_not_pass_a_dangling_pointer() {
		// A zero-capacity `Vec` has no allocation, so `as_mut_ptr` is a
		// dangling (non-null) pointer; the pre-fix code handed exactly
		// that to `SSL_export_keying_material` whenever the caller
		// exported zero bytes.
		let mut out: Vec<u8> = Vec::new();
		let mut scratch = 0u8;
		let ptr = export_out_ptr(&mut out, &mut scratch);
		assert_eq!(
			ptr,
			core::ptr::from_mut(&mut scratch),
			"a zero-length export must hand BoringSSL a dereferenceable pointer"
		);
		assert_ne!(
			ptr,
			out.as_mut_ptr(),
			"the empty buffer's dangling pointer must never reach the FFI call"
		);
		// The pointer really is writable even though a zero-length export
		// writes nothing into it.
		unsafe { ptr.write(0xA5) };
		assert_eq!(scratch, 0xA5);
	}

	#[test]
	fn a_non_empty_export_still_uses_the_callers_own_buffer() {
		let mut out = [0u8; 32];
		let mut scratch = 0u8;
		assert_eq!(
			export_out_ptr(&mut out, &mut scratch),
			out.as_mut_ptr(),
			"a non-empty export must write into the caller's buffer"
		);
	}
}
