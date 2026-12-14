//! Channel-backed stream halves bridging the synchronous quiche worker to the
//! async [`QuicSendStream`] / [`QuicRecvStream`] surface.
//!
//! The [`BridgeDriver`](crate::quiche::driver::BridgeDriver) worker owns the
//! `quiche::Connection` and can only touch streams synchronously from inside
//! its `ApplicationOverQuic` callbacks. These handles let application code hold
//! an owned async stream: the recv half is fed by the worker (data the peer
//! sent), and the send half drains to the worker (data to send to the peer).
//!
//! Generalized from `wind-tuiche`'s `QuicheStream`, split into independent send
//! and recv halves so it fits the `(SendStream, RecvStream)` shape of the
//! [`QuicConnection`](crate::traits::QuicConnection) trait.

use std::{
	io,
	pin::Pin,
	task::{Context, Poll},
};

use bytes::Bytes;
use tokio::{
	io::{AsyncRead, AsyncWrite, ReadBuf},
	sync::{mpsc, oneshot},
};
use tokio_quiche::quiche::Shutdown;
use tokio_util::sync::PollSender;

use crate::{
	error::QuicError,
	quiche::driver::{CmdTx, DriverCommand, ReceiveEnd},
	traits::{QuicRecvStream, QuicSendStream},
};

/// Largest chunk handed to the worker per `poll_write`.
const WRITE_CHUNK: usize = 16 * 1024;

/// Send half of a quiche stream.
///
/// Completion is tracked where it is authoritative: the worker's per-stream
/// `StreamIo` send phase emits the FIN only after the queued
/// outbound bytes drain. The handle therefore keeps no "finished" flag of its
/// own — [`finish`](QuicSendStream::finish) and
/// [`poll_shutdown`](AsyncWrite::poll_shutdown) just close `tx` (closing is
/// idempotent), and [`reset`](QuicSendStream::reset) queues the shutdown
/// command before closing it. Once `tx` is closed, `poll_write` fails with
/// `BrokenPipe` so a writer cannot silently succeed into a discarded stream.
pub struct QuicheSend {
	sid: u64,
	cmd_tx: CmdTx,
	/// Target → peer payload, drained by the worker for `stream_send`.
	tx: PollSender<Bytes>,
}

impl QuicheSend {
	pub(crate) fn new(sid: u64, cmd_tx: CmdTx, tx: mpsc::Sender<Bytes>) -> Self {
		Self {
			sid,
			cmd_tx,
			tx: PollSender::new(tx),
		}
	}
}

impl AsyncWrite for QuicheSend {
	fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
		match self.tx.poll_reserve(cx) {
			Poll::Ready(Ok(())) => {
				let n = data.len().min(WRITE_CHUNK);
				match self.tx.send_item(Bytes::copy_from_slice(&data[..n])) {
					Ok(()) => Poll::Ready(Ok(n)),
					Err(_) => Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "quic stream closed"))),
				}
			}
			Poll::Ready(Err(_)) => Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "quic stream closed"))),
			Poll::Pending => Poll::Pending,
		}
	}

	fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
		Poll::Ready(Ok(()))
	}

	fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
		// Closing the sender makes the worker observe end-of-data on this
		// stream's back-channel and emit a FIN on the QUIC stream.
		self.tx.close();
		Poll::Ready(Ok(()))
	}
}

impl QuicSendStream for QuicheSend {
	fn finish(&mut self) -> Result<(), QuicError> {
		// Closing the channel signals the worker to flush a FIN. Idempotent.
		self.tx.close();
		Ok(())
	}

	fn reset(&mut self, code: u64) {
		// Best-effort: ask the worker to reset the stream's send side, then
		// drop the back-channel so no further data is queued.
		let _ = self.cmd_tx.send(DriverCommand::StreamShutdown {
			sid: self.sid,
			direction: Shutdown::Write,
			code,
		});
		self.tx.close();
	}

	fn id(&self) -> u64 {
		self.sid
	}
}

enum ReceivePhase {
	Open(oneshot::Receiver<ReceiveEnd>),
	End(ReceiveEnd),
}

/// Recv half of a quiche stream.
pub struct QuicheRecv {
	sid: u64,
	cmd_tx: CmdTx,
	rx: mpsc::Receiver<Bytes>,
	leftover: Bytes,
	phase: ReceivePhase,
}

impl QuicheRecv {
	pub(crate) fn new(sid: u64, cmd_tx: CmdTx, rx: mpsc::Receiver<Bytes>, end: oneshot::Receiver<ReceiveEnd>) -> Self {
		Self {
			sid,
			cmd_tx,
			rx,
			leftover: Bytes::new(),
			phase: ReceivePhase::Open(end),
		}
	}
}

impl AsyncRead for QuicheRecv {
	fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
		let this = self.get_mut();
		if this.leftover.is_empty() {
			if let ReceivePhase::Open(end) = &mut this.phase {
				let was_full = this.rx.capacity() == 0;
				match std::task::ready!(this.rx.poll_recv(cx)) {
					Some(chunk) => {
						this.leftover = chunk;
						// A full channel or the driver's byte cap may have
						// stalled reads even when no further packet will
						// arrive.
						if was_full || this.rx.is_empty() {
							let _ = this.cmd_tx.send(DriverCommand::FlushInbound(this.sid));
						}
					}
					None => {
						// The driver publishes the tail and outcome before it
						// drops the sender. A missing outcome is never a FIN.
						this.phase = ReceivePhase::End(end.try_recv().unwrap_or_else(|_| ReceiveEnd {
							tail: Default::default(),
							result: Err(QuicError::ConnectionLost("QUIC driver stopped".into())),
						}));
					}
				}
			}
			if let ReceivePhase::End(end) = &mut this.phase {
				let Some(chunk) = end.tail.pop_front() else {
					return Poll::Ready(end.result.clone().map_err(|err| {
						let kind = match err {
							QuicError::Reset(_) => io::ErrorKind::ConnectionReset,
							QuicError::TimedOut => io::ErrorKind::TimedOut,
							_ => io::ErrorKind::ConnectionAborted,
						};
						io::Error::new(kind, err)
					}));
				};
				this.leftover = chunk;
			}
		}
		let n = this.leftover.len().min(buf.remaining());
		let chunk = this.leftover.split_to(n);
		buf.put_slice(&chunk);
		Poll::Ready(Ok(()))
	}
}

impl QuicRecvStream for QuicheRecv {
	fn stop(&mut self, code: u64) {
		let _ = self.cmd_tx.send(DriverCommand::StreamShutdown {
			sid: self.sid,
			direction: Shutdown::Read,
			code,
		});
	}

	fn id(&self) -> u64 {
		self.sid
	}
}

#[cfg(test)]
mod tests {
	use std::{io, time::Duration};

	use tokio::io::AsyncWriteExt;

	use super::*;
	use crate::quiche::driver::STREAM_CHAN_CAP;

	/// A send half plus the two channels behind it: driver commands, and the
	/// outbound payload back-channel the worker drains for `stream_send`.
	fn send_half(sid: u64) -> (QuicheSend, mpsc::UnboundedReceiver<DriverCommand>, mpsc::Receiver<Bytes>) {
		let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
		let (tx, rx) = mpsc::channel(STREAM_CHAN_CAP);
		(QuicheSend::new(sid, cmd_tx, tx), cmd_rx, rx)
	}

	/// Assert the worker observes end-of-data as a closed back-channel. Bounded
	/// so a regression that leaves the handle open fails instead of hanging.
	async fn assert_back_channel_closed(rx: &mut mpsc::Receiver<Bytes>) {
		let item = tokio::time::timeout(Duration::from_secs(5), rx.recv())
			.await
			.expect("the worker never observed end-of-data on the back-channel");
		assert!(item.is_none(), "the back-channel must report closure, not another chunk");
	}

	#[tokio::test]
	async fn written_payload_reaches_the_worker_before_the_fin() {
		let (mut send, _cmd_rx, mut out_rx) = send_half(16);
		assert_eq!(send.id(), 16);

		send.write_all(b"payload").await.expect("write payload");
		send.finish().expect("finish");

		let chunk = out_rx.recv().await.expect("the worker drained the payload");
		assert_eq!(chunk, Bytes::from_static(b"payload"));
		assert_back_channel_closed(&mut out_rx).await;
	}

	#[tokio::test]
	async fn finish_is_idempotent_and_closes_the_back_channel() {
		let (mut send, _cmd_rx, mut out_rx) = send_half(4);

		send.finish().expect("first finish");
		send.finish().expect("a second finish is a no-op");

		assert_back_channel_closed(&mut out_rx).await;
	}

	#[tokio::test]
	async fn writing_after_finish_fails_with_broken_pipe() {
		let (mut send, _cmd_rx, _out_rx) = send_half(0);

		send.finish().expect("finish");

		let err = tokio::time::timeout(Duration::from_secs(5), send.write_all(b"late"))
			.await
			.expect("writing after finish must not hang")
			.expect_err("writing after finish must fail");
		assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
	}

	#[tokio::test]
	async fn shutdown_closes_the_back_channel() {
		let (mut send, _cmd_rx, mut out_rx) = send_half(12);

		tokio::time::timeout(Duration::from_secs(5), send.shutdown())
			.await
			.expect("shutdown must not hang")
			.expect("shutdown");

		assert_back_channel_closed(&mut out_rx).await;
	}

	#[tokio::test]
	async fn reset_asks_the_worker_to_shut_down_the_send_side() {
		let (mut send, mut cmd_rx, mut out_rx) = send_half(8);

		send.reset(0x2a);

		let cmd = cmd_rx.recv().await.expect("reset must notify the worker");
		assert!(
			matches!(&cmd, DriverCommand::StreamShutdown { sid, direction: Shutdown::Write, code } if *sid == 8 && *code == 0x2a),
			"reset must queue StreamShutdown {{ sid: 8, direction: Shutdown::Write, code: 0x2a }}"
		);
		assert_back_channel_closed(&mut out_rx).await;
	}
}
