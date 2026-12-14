//! Byte-counting stream wrapper for SOCKS5 traffic accounting.
//!
//! TUIC samples the QUIC connection's own byte counters (see the TUIC server
//! stats sampler), but SOCKS5 is plain TCP with no connection-level counters,
//! so we count at the IO point. When enabled, the wrapper increments the
//! shared [`StatsCollector`] on each read/write. `poll_flush`/`poll_shutdown`
//! are forwarded verbatim so half-close semantics (relied on by
//! `copy_bidirectional`) are preserved.

use std::{
	io,
	pin::Pin,
	sync::Arc,
	task::{Context, Poll},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::{StatsCollector, UserId};

pin_project_lite::pin_project! {
	/// Wraps a duplex stream, recording bytes read as upload (client→proxy) and
	/// bytes written as download (proxy→client) for `user`.
	pub struct CountingStream<S> {
		#[pin]
		inner: S,
		accounting: Option<(Arc<StatsCollector>, UserId)>,
	}
}

impl<S> CountingStream<S> {
	pub fn new(inner: S, stats: Arc<StatsCollector>, user: UserId) -> Self {
		Self {
			inner,
			accounting: Some((stats, user)),
		}
	}

	/// Forward I/O without allocating counters or recording any bytes.
	pub fn untracked(inner: S) -> Self {
		Self { inner, accounting: None }
	}
}

impl<S: AsyncRead> AsyncRead for CountingStream<S> {
	fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
		let this = self.project();
		let Some((stats, user)) = this.accounting else {
			return this.inner.poll_read(cx, buf);
		};
		let before = buf.filled().len();
		let res = this.inner.poll_read(cx, buf);
		if let Poll::Ready(Ok(())) = &res {
			let n = buf.filled().len() - before;
			if n > 0 {
				stats.record_upload(user, n as u64);
			}
		}
		res
	}
}

impl<S: AsyncWrite> AsyncWrite for CountingStream<S> {
	fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
		let this = self.project();
		let res = this.inner.poll_write(cx, buf);
		if let Poll::Ready(Ok(n)) = &res
			&& *n > 0
			&& let Some((stats, user)) = this.accounting
		{
			stats.record_download(user, *n as u64);
		}
		res
	}

	fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
		self.project().inner.poll_flush(cx)
	}

	fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
		self.project().inner.poll_shutdown(cx)
	}

	fn poll_write_vectored(self: Pin<&mut Self>, cx: &mut Context<'_>, bufs: &[io::IoSlice<'_>]) -> Poll<io::Result<usize>> {
		let this = self.project();
		let res = this.inner.poll_write_vectored(cx, bufs);
		if let Poll::Ready(Ok(n)) = &res
			&& *n > 0
			&& let Some((stats, user)) = this.accounting
		{
			stats.record_download(user, *n as u64);
		}
		res
	}

	fn is_write_vectored(&self) -> bool {
		self.inner.is_write_vectored()
	}
}

#[cfg(test)]
mod tests {
	use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

	use super::*;

	#[tokio::test]
	async fn vectored_writes_and_half_close_work_with_or_without_accounting() -> io::Result<()> {
		let stats = Arc::new(StatsCollector::new());
		let user = UserId::from("u1");
		for track in [false, true] {
			let (mut peer, stream) = tokio::io::duplex(64);
			let vectored = stream.is_write_vectored();
			let mut stream = if track {
				CountingStream::new(stream, stats.clone(), user.clone())
			} else {
				CountingStream::untracked(stream)
			};
			assert_eq!(stream.is_write_vectored(), vectored);
			let bufs = [io::IoSlice::new(b"abc"), io::IoSlice::new(b"def")];
			assert_eq!(stream.write_vectored(&bufs).await?, 6);
			stream.shutdown().await?;
			let mut bytes = Vec::new();
			peer.read_to_end(&mut bytes).await?;
			assert_eq!(bytes, b"abcdef");
			peer.write_u8(42).await?;
			assert_eq!(stream.read_u8().await?, 42);
			if track {
				let traffic = stats.snapshot_user(&user).unwrap();
				assert_eq!((traffic.upload, traffic.download), (1, 6));
			} else {
				assert!(stats.snapshot().is_empty());
			}
		}
		Ok(())
	}

	#[tokio::test]
	async fn counts_reads_as_upload_and_writes_as_download() {
		let (client, server) = tokio::io::duplex(1024);
		let stats = Arc::new(StatsCollector::new());
		let user = UserId::from("u1");
		let mut counted = CountingStream::new(server, stats.clone(), user.clone());

		// Peer writes 5 bytes → our wrapper reads them → counted as upload.
		let (mut c_rd, mut c_wr) = tokio::io::split(client);
		c_wr.write_all(b"hello").await.unwrap();
		let mut buf = [0u8; 5];
		counted.read_exact(&mut buf).await.unwrap();

		// Our wrapper writes 3 bytes → peer reads them → counted as download.
		counted.write_all(b"abc").await.unwrap();
		counted.flush().await.unwrap();
		let mut rbuf = [0u8; 3];
		c_rd.read_exact(&mut rbuf).await.unwrap();

		let s = stats.snapshot_user(&user).unwrap();
		assert_eq!(s.upload, 5);
		assert_eq!(s.download, 3);
	}
}
