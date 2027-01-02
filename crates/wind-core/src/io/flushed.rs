use std::{future::poll_fn, io, pin::Pin, task::Poll, time::Duration};

use bytes::BufMut;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio_util::io::poll_read_buf;

use super::{BUFFERS, STEPS_PER_POLL};

/// Relay one direction for protocols that require an explicit flush after
/// each chunk. Limit each read to the protocol's maximum write size. The
/// optional deadline covers each write plus flush, and the final shutdown.
/// Waiting for input has no deadline.
pub async fn copy_flushed(
	reader: impl AsyncRead + Unpin,
	writer: impl AsyncWrite + Unpin,
	chunk_limit: usize,
	write_timeout: Option<Duration>,
) -> io::Result<()> {
	copy_flushed_with_pool(reader, writer, chunk_limit, write_timeout, &BUFFERS).await
}

/// Like [`copy_flushed`], using a caller-owned pool. The protocol's chunk
/// limit applies to both the initial and bulk buffer sizes.
pub async fn copy_flushed_with_pool<const INITIAL: usize, const BULK: usize, const THRESHOLD: usize>(
	mut reader: impl AsyncRead + Unpin,
	mut writer: impl AsyncWrite + Unpin,
	chunk_limit: usize,
	write_timeout: Option<Duration>,
	pool: &buffer_lake::AdaptivePool<INITIAL, BULK, THRESHOLD>,
) -> io::Result<()> {
	if chunk_limit == 0 {
		return Err(io::ErrorKind::InvalidInput.into());
	}
	let mut direction = pool.direction();
	let mut buf = Vec::new();
	let mut written = 0usize;
	loop {
		for _ in 0..STEPS_PER_POLL {
			let n = poll_fn(|cx| {
				direction.prepare_spare(&mut buf, written);
				match poll_read_buf(Pin::new(&mut reader), cx, &mut (&mut buf).limit(chunk_limit)) {
					Poll::Ready(result) => Poll::Ready(result),
					Poll::Pending => {
						direction.recycle(std::mem::take(&mut buf));
						Poll::Pending
					}
				}
			})
			.await?;
			if n == 0 {
				direction.recycle(buf);
				return with_deadline(write_timeout, writer.shutdown()).await;
			}

			with_deadline(write_timeout, async {
				writer.write_all(&buf[..n]).await?;
				poll_fn(|cx| {
					let result = Pin::new(&mut writer).poll_flush(cx);
					if result.is_pending() {
						direction.recycle(std::mem::take(&mut buf));
					}
					result
				})
				.await
			})
			.await?;
			written = written.wrapping_add(n);
		}
		tokio::task::yield_now().await;
	}
}

async fn with_deadline(timeout: Option<Duration>, operation: impl Future<Output = io::Result<()>>) -> io::Result<()> {
	match timeout {
		Some(duration) => tokio::time::timeout(duration, operation).await?,
		None => operation.await,
	}
}

#[cfg(test)]
mod tests {
	use std::task::Context;

	use tokio::io::{AsyncReadExt, BufWriter, duplex};

	use super::*;

	#[derive(Default)]
	struct Recorder {
		chunks: Vec<usize>,
		flushes: usize,
		closed: bool,
	}

	impl AsyncWrite for Recorder {
		fn poll_write(mut self: Pin<&mut Self>, _: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
			self.chunks.push(bytes.len());
			Poll::Ready(Ok(bytes.len()))
		}

		fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
			self.flushes += 1;
			Poll::Ready(Ok(()))
		}

		fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
			self.closed = true;
			Poll::Ready(Ok(()))
		}
	}

	#[tokio::test]
	async fn custom_pool_respects_the_protocol_limit_after_growth() {
		let pool = buffer_lake::AdaptivePool::<4, 16, 8>::new(1, 1);
		let mut out = Recorder::default();
		copy_flushed_with_pool(&[1; 20][..], &mut out, 10, None, &pool).await.unwrap();
		assert_eq!(out.chunks, [4, 4, 10, 2]);
		assert_eq!(out.flushes, 4);
		assert!(out.closed);
		assert_eq!(pool.idle_bytes(), 4 + 16);
	}

	#[tokio::test]
	async fn zero_read_limit_is_rejected_before_polling() {
		let err = copy_flushed(tokio::io::empty(), tokio::io::sink(), 0, None)
			.await
			.unwrap_err();
		assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
	}

	#[tokio::test]
	async fn growth_respects_the_protocol_limit_and_flushes_every_chunk() {
		use buffer_lake::{GROW_AFTER, SMALL};
		let cap = u16::MAX as usize;
		let bytes = vec![1; GROW_AFTER + cap + 1];
		let mut out = Recorder::default();
		copy_flushed(&bytes[..], &mut out, cap, None).await.unwrap();
		let mut expected = vec![SMALL; GROW_AFTER / SMALL];
		expected.extend([cap, 1]);
		assert_eq!(out.chunks, expected);
		assert_eq!(out.flushes, expected.len());
		assert!(out.closed);
	}

	#[tokio::test]
	async fn flushed_relay_restarts_small_after_waiting_for_input() {
		use buffer_lake::{GROW_AFTER, LARGE, SMALL};

		let bytes = vec![1; GROW_AFTER + LARGE];
		let (mut source, reader) = duplex(bytes.len());
		let mut out = Recorder::default();
		source.write_all(&bytes).await.unwrap();
		{
			let mut relay = std::pin::pin!(copy_flushed(reader, &mut out, usize::MAX, None));
			let mut cx = Context::from_waker(std::task::Waker::noop());
			for _ in 0..=GROW_AFTER / SMALL / STEPS_PER_POLL {
				assert!(relay.as_mut().poll(&mut cx).is_pending());
			}
			source.write_all(&bytes[..SMALL + 1]).await.unwrap();
			source.shutdown().await.unwrap();
			relay.await.unwrap();
		}
		assert!(out.chunks.ends_with(&[LARGE, SMALL, 1]));
	}

	#[tokio::test(start_paused = true)]
	async fn write_deadline_includes_blocked_flush_but_excludes_idle_reads() {
		let (mut source, reader) = duplex(8);
		let (writer, mut sink) = duplex(1);
		let timeout = Duration::from_secs(1);
		let relay = copy_flushed(reader, BufWriter::new(writer), 8, Some(timeout));
		let exchange = async {
			tokio::time::sleep(timeout * 2).await;
			source.write_all(b"a").await.unwrap();
			assert_eq!(sink.read_u8().await.unwrap(), b'a');
			// Both bytes fit in the writer's scratch space. Only flush blocks.
			source.write_all(b"bc").await.unwrap();
		};
		let (result, ()) = tokio::time::timeout(timeout * 5, async { tokio::join!(relay, exchange) })
			.await
			.unwrap();
		assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
	}
}
