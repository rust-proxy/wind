//! The handle-based async QUIC trait family.
//!
//! Modeled on the `h3::quic` traits but narrowed to what proxy protocols such
//! as TUIC actually use. A backend provides a `Clone` connection handle plus
//! send/recv stream types; everything above the trait (the TUIC state machine,
//! relays, …) is written once against these traits.

use std::{future::Future, net::SocketAddr};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::error::QuicError;

/// A fallible QUIC operation that can move between executor threads.
pub trait QuicFuture<T> = Future<Output = crate::Result<T>> + Send;

#[cfg(any(feature = "quinn", feature = "quiche"))]
pub(crate) fn send_error(error: QuicError) -> std::io::Error {
	use std::io::ErrorKind;

	let kind = match error {
		QuicError::Reset(_) => ErrorKind::ConnectionReset,
		QuicError::TimedOut => ErrorKind::TimedOut,
		QuicError::ApplicationClosed { .. } | QuicError::LocallyClosed | QuicError::ConnectionLost(_) => {
			ErrorKind::ConnectionAborted
		}
		_ => ErrorKind::BrokenPipe,
	};
	std::io::Error::new(kind, error)
}

/// The send half of a QUIC stream.
///
/// A successful write transfers the reported prefix to the backend, which
/// may queue it. A pending write consumes nothing. [`AsyncWrite::poll_flush`]
/// waits for the local QUIC transport to accept those bytes and leaves an
/// open stream writable. [`AsyncWrite::poll_shutdown`] also requests FIN and
/// waits for local FIN acceptance. Either wait may need flow-control credit.
/// Cancelling a wait preserves queued bytes and any FIN already requested.
///
/// None of these operations waits for packet transmission, peer ACKs or
/// application reads. Keep the connection alive for delivery. Known failures
/// before local completion propagate to subsequent operations. Repeating
/// graceful shutdown after local success is harmless.
pub trait QuicSendStream: AsyncWrite + Unpin + Send + 'static {
	/// Stop accepting writes and request one FIN after queued bytes.
	/// Idempotent and synchronous. Success may precede transport acceptance.
	/// Use asynchronous shutdown to observe a later drain or FIN error.
	fn finish(&mut self) -> Result<(), QuicError>;

	/// Best-effort abort with the first supplied code, discarding queued
	/// data and superseding a pending FIN. Already transmitted data or FIN
	/// may still reach the peer. Writes, flush and graceful finish then fail.
	fn reset(&mut self, code: u64);

	/// The QUIC stream id of this send half.
	///
	/// Needed by protocol layers (e.g. the HTTP/3 masquerade's `h3::quic`
	/// adapter) that must report stream ids to the peer.
	fn id(&self) -> u64;
}

/// The receive half of a QUIC stream.
pub trait QuicRecvStream: AsyncRead + Unpin + Send + 'static {
	/// Ask the peer to stop sending, with error `code`.
	fn stop(&mut self, code: u64);

	/// The QUIC stream id of this recv half.
	fn id(&self) -> u64;
}

/// A cheaply-cloneable handle to an established QUIC connection.
///
/// All methods take `&self`; the handle is `Clone + Send + Sync` so it can be
/// shared across tasks. Dropping every clone does **not** necessarily close the
/// connection — use [`close`](QuicConnection::close) for a deterministic
/// shutdown.
pub trait QuicConnection: Clone + Send + Sync + 'static {
	/// The send-stream type produced by [`open_bi`](Self::open_bi) /
	/// [`open_uni`](Self::open_uni) / [`accept_bi`](Self::accept_bi).
	type SendStream: QuicSendStream;
	/// The recv-stream type produced by [`open_bi`](Self::open_bi) /
	/// [`accept_bi`](Self::accept_bi) / [`accept_uni`](Self::accept_uni).
	type RecvStream: QuicRecvStream;

	/// Wait for peer credit and open a bidirectional stream.
	fn open_bi(&self) -> impl QuicFuture<(Self::SendStream, Self::RecvStream)>;

	/// Accept the next inbound bidirectional stream.
	fn accept_bi(&self) -> impl QuicFuture<(Self::SendStream, Self::RecvStream)>;

	/// Wait for peer credit and open a unidirectional (send-only) stream.
	fn open_uni(&self) -> impl QuicFuture<Self::SendStream>;

	/// Accept the next inbound unidirectional (recv-only) stream.
	fn accept_uni(&self) -> impl QuicFuture<Self::RecvStream>;

	/// Send an unreliable datagram (RFC 9221).
	/// A peer that has not advertised support causes a synchronous
	/// [`QuicError::Datagram`] error on a live connection. Once the backend
	/// observes connection loss, it returns the connection error instead.
	fn send_datagram(&self, data: Bytes) -> Result<(), QuicError>;

	/// Receive the next unreliable datagram.
	fn read_datagram(&self) -> impl QuicFuture<Bytes>;

	/// The maximum datagram payload that can currently be sent, or `None`
	/// if the peer does not accept datagrams. Disabling local reception via
	/// [`TransportConfig::enable_datagram`](crate::TransportConfig::enable_datagram)
	/// also returns `None` on quinn. Quiche permits one-way sends.
	fn max_datagram_size(&self) -> Option<usize>;

	/// Derive replayable TLS 1.3 early material, if available. A successful
	/// export does not prove peer authentication or client-side 0-RTT
	/// acceptance.
	fn early_keying_material<const N: usize>(&self, _label: &[u8], _context: &[u8]) -> Result<Option<[u8; N]>, QuicError> {
		Ok(None)
	}

	/// Export keying material (RFC 5705) into `out`.
	///
	/// Async to accommodate the quiche backend, where the export is routed
	/// through the connection's driver task; the quinn backend resolves
	/// immediately.
	fn export_keying_material<'a>(&'a self, out: &'a mut [u8], label: &'a [u8], context: &'a [u8]) -> impl QuicFuture<()> + 'a;

	/// Close the connection with application error `code` and `reason`.
	fn close(&self, code: u32, reason: &[u8]);

	/// Return the observed connection error without waiting for closure.
	///
	/// Quinn and quiche return `None` while the connection is active and
	/// retain the cause after [`closed()`](Self::closed) resolves. A call to
	/// [`close()`](Self::close) may take effect asynchronously. Implementations
	/// that do not expose a cause return `None` by default.
	fn close_reason(&self) -> Option<QuicError> {
		None
	}

	/// Resolve once the connection has closed (for any reason).
	fn closed(&self) -> impl Future<Output = ()> + Send;

	/// Resolve once the TLS/QUIC handshake has completed.
	///
	/// Needed by protocols whose application-layer authentication is bound to
	/// the TLS keying-material exporter (RFC 5705), which backends may only
	/// expose after the handshake finishes — e.g. a server that accepted a
	/// connection at 0.5-RTT (`into_0rtt`) must wait before exporting.
	///
	/// Backends that yield connections only after the handshake (or that do not
	/// support 0-RTT) may keep the default, which resolves immediately.
	fn authenticated(&self) -> impl QuicFuture<()> {
		async { Ok(()) }
	}

	/// The peer's socket address, if known.
	fn peer_addr(&self) -> Option<SocketAddr> {
		None
	}

	/// Cumulative wire byte counters for this connection as `(sent, recv)`,
	/// or `None` if the backend doesn't expose them.
	///
	/// `sent` is bytes the local endpoint has put on the wire (server→client =
	/// download), `recv` is bytes received from the peer (client→server =
	/// upload). These are *wire* bytes (including QUIC framing / ACKs /
	/// retransmits), not relayed payload — used for lightweight per-connection
	/// traffic accounting. Async for trait uniformity; both backends resolve
	/// immediately — quiche reads counters its driver caches in shared atomics,
	/// quinn reads the connection handle directly.
	fn byte_stats(&self) -> impl Future<Output = Option<(u64, u64)>> + Send {
		async { None }
	}
}
