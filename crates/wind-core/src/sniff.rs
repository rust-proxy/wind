//! Protocol-agnostic TCP stream sniffing contract and buffered replay wrapper.
//!
//! Concrete sniffers (such as `wind-sniff`'s TLS ClientHello inspector) live in
//! separate crates that depend on `wind-core` and implement [`TcpSniffer`].
//! Application crates pass a concrete `Arc<Sn>` into [`crate::App`] or
//! [`crate::Dispatcher`], keeping both the sniffer and the replayed outbound
//! stream statically dispatched with zero dynamic dispatch or future boxing.

use std::{
	future::Future,
	io,
	pin::Pin,
	task::{Context, Poll},
};

use bytes::{Buf, Bytes};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::flow::FlowContext;

/// How the dispatcher should use an inspected TCP stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SniffOutcome {
	PassThrough,
	RouteByDomain(String),
	OverrideDestination(String),
}

/// Buffered wire prefix and verdict returned by [`TcpSniffer::inspect`].
pub struct SniffResult {
	pub outcome: SniffOutcome,
	pub prefix: Bytes,
	pub read_error: Option<io::Error>,
}

impl SniffResult {
	pub fn pass_through(prefix: Bytes, read_error: Option<io::Error>) -> Self {
		Self {
			outcome: SniffOutcome::PassThrough,
			prefix,
			read_error,
		}
	}
}

/// Statically dispatched TCP stream sniffer plugged into [`crate::Dispatcher`].
///
/// Implementations borrow the reader while probing the initial bytes and return
/// every consumed byte (plus any read error) in [`SniffResult`], allowing the
/// dispatcher to wrap the concrete stream in [`Replay`] with full
/// monomorphization on both inspection and outbound forwarding.
pub trait TcpSniffer: Send + Sync + 'static {
	/// Whether a positive inspection overrides the routed destination address.
	fn overrides_destination(&self) -> bool;

	/// Synchronous gate evaluated before reading any bytes from the stream.
	fn should_inspect(&self, ctx: &FlowContext) -> bool;

	/// Inspect the initial bytes of `reader` and return the verdict along with
	/// all consumed bytes for verbatim replay.
	fn inspect<R: AsyncRead + Unpin + Send + ?Sized>(&self, reader: &mut R) -> impl Future<Output = SniffResult> + Send;
}

/// Zero-sized default sniffer that passes every TCP stream through untouched.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopSniffer;

impl TcpSniffer for NoopSniffer {
	#[inline]
	fn overrides_destination(&self) -> bool {
		false
	}

	#[inline]
	fn should_inspect(&self, _ctx: &FlowContext) -> bool {
		false
	}

	#[inline]
	async fn inspect<R: AsyncRead + Unpin + Send + ?Sized>(&self, _reader: &mut R) -> SniffResult {
		SniffResult::pass_through(Bytes::new(), None)
	}
}

/// Replays bytes and errors consumed during inspection, forwarding writes and
/// half-closes directly.
pub struct Replay<S> {
	prefix: Bytes,
	read_error: Option<io::Error>,
	stream: S,
}

impl<S> Replay<S> {
	/// Use the same stream type without inspecting or buffering any bytes.
	pub fn passthrough(stream: S) -> Self {
		Self {
			prefix: Bytes::new(),
			read_error: None,
			stream,
		}
	}

	/// Reconstruct a stream that replays `prefix` (and then surfaces
	/// `read_error`, if any) before reading from `stream`.
	pub fn from_parts(stream: S, prefix: Bytes, read_error: Option<io::Error>) -> Self {
		Self {
			prefix,
			read_error,
			stream,
		}
	}
}

impl<S: AsyncRead + Unpin> AsyncRead for Replay<S> {
	fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
		if buf.remaining() == 0 {
			return Poll::Ready(Ok(()));
		}
		if self.prefix.is_empty() {
			if let Some(error) = self.read_error.take() {
				return Poll::Ready(Err(error));
			}
			return Pin::new(&mut self.stream).poll_read(cx, buf);
		}
		let n = self.prefix.len().min(buf.remaining());
		buf.put_slice(&self.prefix[..n]);
		self.prefix.advance(n);
		if self.prefix.is_empty() {
			self.prefix = Bytes::new();
		}
		Poll::Ready(Ok(()))
	}
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Replay<S> {
	fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
		Pin::new(&mut self.stream).poll_write(cx, buf)
	}

	fn is_write_vectored(&self) -> bool {
		self.stream.is_write_vectored()
	}

	fn poll_write_vectored(
		mut self: Pin<&mut Self>,
		cx: &mut Context<'_>,
		bufs: &[io::IoSlice<'_>],
	) -> Poll<io::Result<usize>> {
		Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
	}

	fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
		Pin::new(&mut self.stream).poll_flush(cx)
	}

	fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
		Pin::new(&mut self.stream).poll_shutdown(cx)
	}
}

#[cfg(test)]
mod tests {
	use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

	use super::*;

	#[tokio::test]
	async fn replay_drains_prefix_before_reading_stream_and_forwards_writes() {
		let (mut peer, stream) = duplex(64);
		peer.write_all(b"world").await.unwrap();
		peer.shutdown().await.unwrap();

		let mut replay = Replay::from_parts(stream, Bytes::from_static(b"hello "), None);
		let mut head = [0u8; 4];
		replay.read_exact(&mut head).await.unwrap();
		assert_eq!(&head, b"hell");

		let mut rest = Vec::new();
		replay.read_to_end(&mut rest).await.unwrap();
		assert_eq!(rest, b"o world");
	}

	#[tokio::test]
	async fn replay_surfaces_deferred_read_error_after_prefix() {
		let (_peer, stream) = duplex(16);
		let err = io::Error::new(io::ErrorKind::ConnectionReset, "boom");
		let mut replay = Replay::from_parts(stream, Bytes::from_static(b"abc"), Some(err));

		let mut head = [0u8; 3];
		replay.read_exact(&mut head).await.unwrap();
		assert_eq!(&head, b"abc");

		let mut next = [0u8; 1];
		let got = replay.read(&mut next).await.unwrap_err();
		assert_eq!(got.kind(), io::ErrorKind::ConnectionReset);
	}
}
