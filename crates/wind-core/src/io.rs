use std::{
	future::{Future, poll_fn},
	io,
	pin::Pin,
	sync::LazyLock,
	task::{Context, Poll},
	time::Duration,
};

use tokio::{
	io::{AsyncRead, AsyncWrite},
	time::{Instant, Sleep},
};
use tokio_util::io::poll_read_buf;

use crate::tcp::DuplexStream;

static BUFFERS: LazyLock<buffer_lake::Pool> = LazyLock::new(buffer_lake::Pool::default);

/// Drain already-ready I/O without letting a busy stream monopolize its worker.
const STEPS_PER_POLL: usize = 8;

mod direction;
mod flushed;
mod half_close;
pub use buffer_lake;
use direction::{CopyDirection, Endpoints, Fault};
pub use flushed::{copy_flushed, copy_flushed_with_pool};
use half_close::{Clock, ClockPoll, HalfCloseTimer};

struct TokioEndpoints<'io, 'task, D, R: ?Sized, W: ?Sized> {
	buffers: &'io mut D,
	reader: &'io mut R,
	writer: &'io mut W,
	cx: &'io mut Context<'task>,
}

fn completed<T>(poll: Poll<T>) -> Option<T> {
	match poll {
		Poll::Ready(value) => Some(value),
		Poll::Pending => None,
	}
}

impl<
	R: AsyncRead + Unpin + ?Sized,
	W: AsyncWrite + Unpin + ?Sized,
	const INITIAL: usize,
	const BULK: usize,
	const THRESHOLD: usize,
> Endpoints for TokioEndpoints<'_, '_, buffer_lake::Direction<'_, INITIAL, BULK, THRESHOLD>, R, W>
{
	type Error = io::Error;

	fn read(&mut self, buf: &mut Vec<u8>, written: usize) -> Option<io::Result<usize>> {
		// poll_read_buf treats spare capacity as uninitialized and advances
		// the vector by exactly the filled prefix, even on a pool hit.
		self.buffers.prepare_spare(buf, written);
		let result = completed(poll_read_buf(Pin::new(&mut *self.reader), self.cx, buf));
		if matches!(result, Some(Ok(0))) {
			// Release the drained buffer before shutdown can block.
			self.buffers.recycle(std::mem::take(buf));
		}
		result
	}

	fn write(&mut self, buf: &[u8]) -> Option<io::Result<usize>> {
		completed(Pin::new(&mut *self.writer).poll_write(self.cx, buf))
	}

	fn shutdown(&mut self) -> Option<io::Result<()>> {
		completed(Pin::new(&mut *self.writer).poll_shutdown(self.cx))
	}

	fn fault(kind: Fault) -> io::Error {
		match kind {
			Fault::ZeroWrite => io::ErrorKind::WriteZero.into(),
			Fault::InvalidCount => io::Error::new(io::ErrorKind::InvalidData, "stream reported more bytes than requested"),
		}
	}
}

/// Bidirectionally relay bytes between two duplex streams until BOTH sides
/// have closed. The counts include bytes successfully written in each
/// direction and wrap modulo `usize::MAX + 1`.
pub async fn copy_io<A, B>(a: &mut A, b: &mut B) -> (usize, usize, Option<std::io::Error>)
where
	A: DuplexStream + ?Sized,
	B: DuplexStream + ?Sized,
{
	copy_bidirectional(a, b, Duration::ZERO).await
}

/// Like [`copy_io`], using a caller-owned pool shared across connections.
pub async fn copy_io_with_pool<
	A: DuplexStream + ?Sized,
	B: DuplexStream + ?Sized,
	const INITIAL: usize,
	const BULK: usize,
	const THRESHOLD: usize,
>(
	a: &mut A,
	b: &mut B,
	pool: &buffer_lake::AdaptivePool<INITIAL, BULK, THRESHOLD>,
) -> (usize, usize, Option<io::Error>) {
	copy_bidirectional_with_pool(a, b, Duration::ZERO, pool).await
}

struct TokioClock<'a, 'task> {
	timeout: Duration,
	cx: &'a mut Context<'task>,
}

impl Clock for TokioClock<'_, '_> {
	type Sleep = Pin<Box<Sleep>>;

	fn arm(&mut self) -> Self::Sleep {
		Box::pin(tokio::time::sleep(self.timeout))
	}

	fn renew(&mut self, timer: &mut Self::Sleep) {
		timer.as_mut().reset(Instant::now() + self.timeout);
	}

	fn ready(&mut self, timer: &mut Self::Sleep) -> bool {
		timer.as_mut().poll(self.cx).is_ready()
	}
}

/// Bidirectional relay with a half-close idle reaper. After either read half
/// reaches EOF, the timeout also covers pending writes and shutdowns. A zero
/// timeout disables the reaper. Counts include successfully written bytes and
/// wrap modulo `usize::MAX + 1`.
pub async fn copy_bidirectional<A, B>(
	a: &mut A,
	b: &mut B,
	half_close_timeout: Duration,
) -> (usize, usize, Option<std::io::Error>)
where
	A: DuplexStream + ?Sized,
	B: DuplexStream + ?Sized,
{
	copy_bidirectional_with_pool(a, b, half_close_timeout, &BUFFERS).await
}

/// Like [`copy_bidirectional`], using a caller-owned pool. Each direction
/// grows independently. Reuse the pool for subsequent connections.
///
/// ```
/// use std::time::Duration;
///
/// use wind_core::io::{buffer_lake::AdaptivePool, copy_bidirectional_with_pool};
///
/// # async fn example(a: &mut tokio::io::DuplexStream, b: &mut tokio::io::DuplexStream) {
/// // Start at 32 KiB and grow to 64 KiB after 256 KiB of continuous writes.
/// let pool = AdaptivePool::<32768, 65536, 262144>::new(1024, 512);
/// let timeout = Duration::from_secs(30);
/// let result = copy_bidirectional_with_pool(a, b, timeout, &pool).await;
/// # }
/// ```
pub async fn copy_bidirectional_with_pool<
	A: DuplexStream + ?Sized,
	B: DuplexStream + ?Sized,
	const INITIAL: usize,
	const BULK: usize,
	const THRESHOLD: usize,
>(
	a: &mut A,
	b: &mut B,
	half_close_timeout: Duration,
	pool: &buffer_lake::AdaptivePool<INITIAL, BULK, THRESHOLD>,
) -> (usize, usize, Option<io::Error>) {
	let (mut upload, mut download) = (pool.direction(), pool.direction());
	let mut a2b = CopyDirection::new();
	let mut b2a = CopyDirection::new();
	let mut last_err = None;
	let mut reaper = HalfCloseTimer::new(half_close_timeout.is_zero());

	poll_fn(|cx| {
		let mut active = (false, false);
		let result = 'poll: {
			for _ in 0..STEPS_PER_POLL {
				let forward = a2b.poll_step(
					&mut TokioEndpoints {
						buffers: &mut upload,
						reader: a,
						writer: b,
						cx,
					},
					&mut last_err,
				);
				active = match forward.and_then(|forward| {
					b2a.poll_step(
						&mut TokioEndpoints {
							buffers: &mut download,
							reader: b,
							writer: a,
							cx,
						},
						&mut last_err,
					)
					.map(|backward| (forward, backward))
				}) {
					Ok(progress) => progress,
					Err(error) => {
						last_err = Some(error);
						break 'poll Poll::Ready(());
					}
				};
				let progress = active.0 || active.1;
				if a2b.is_done() && b2a.is_done() {
					break 'poll Poll::Ready(());
				}

				// Keep the reaper active while a FIN is pending too: shutdown
				// can encounter backpressure just like a write.
				let mut clock = ClockPoll::new(TokioClock {
					timeout: half_close_timeout,
					cx,
				});
				if reaper.expired(&mut clock, a2b.read_ended() || b2a.read_ended(), progress) {
					break 'poll Poll::Ready(());
				}
				if !progress {
					break 'poll Poll::Pending;
				}
			}
			cx.waker().wake_by_ref();
			Poll::Pending
		};
		// A cooperative yield is not an idle wait. Keep only the direction
		// still making progress. take_spare protects any pending write.
		if result.is_ready() || !active.0 {
			upload.recycle(a2b.take_spare());
		}
		if result.is_ready() || !active.1 {
			download.recycle(b2a.take_spare());
		}
		result
	})
	.await;

	(a2b.transferred(), b2a.transferred(), last_err)
}

#[cfg(test)]
mod tests {
	use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadBuf};

	use super::*;

	#[test]
	fn cooperative_yield_keeps_only_the_busy_direction_until_idle() {
		use buffer_lake::{Pool, SMALL};

		let pool = Pool::new(2, 1);
		let mut a = TestStream {
			input: &[1; SMALL * STEPS_PER_POLL],
			read_end: ReadEnd::Pending,
			..Default::default()
		};
		let mut b = TestStream {
			read_end: ReadEnd::Pending,
			..Default::default()
		};
		let mut relay = std::pin::pin!(copy_bidirectional_with_pool(&mut a, &mut b, Duration::ZERO, &pool));
		let mut cx = Context::from_waker(std::task::Waker::noop());
		assert!(relay.as_mut().poll(&mut cx).is_pending());
		assert_eq!(pool.idle_bytes(), SMALL);
		assert!(relay.as_mut().poll(&mut cx).is_pending());
		assert_eq!(pool.idle_bytes(), 2 * SMALL);
	}

	#[test]
	fn recycled_storage_exposes_only_the_current_filled_prefix() {
		use buffer_lake::{Pool, SMALL};

		struct Inspect {
			pending: bool,
		}
		impl AsyncRead for Inspect {
			fn poll_read(mut self: Pin<&mut Self>, _: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
				assert_eq!(buf.remaining(), SMALL);
				assert!(buf.initialized().is_empty());
				buf.initialize_unfilled_to(32).fill(1);
				if self.pending {
					self.pending = false;
					return Poll::Pending;
				}
				buf.put_slice(b"ok");
				Poll::Ready(Ok(()))
			}
		}
		let pool = Pool::new(1, 1);
		pool.direction().recycle(vec![7; SMALL]);
		let mut buf = Vec::new();
		let mut endpoints = TokioEndpoints {
			buffers: &mut pool.direction(),
			reader: &mut Inspect { pending: true },
			writer: &mut tokio::io::sink(),
			cx: &mut Context::from_waker(std::task::Waker::noop()),
		};
		assert!(endpoints.read(&mut buf, 0).is_none());
		assert!(buf.is_empty());
		endpoints.buffers.recycle(std::mem::take(&mut buf));
		for _ in 0..2 {
			assert_eq!(endpoints.read(&mut buf, 0).unwrap().unwrap(), 2);
			assert_eq!(buf, b"ok");
		}
	}

	#[tokio::test]
	async fn eof_returns_storage_before_the_reverse_read() {
		// Use one shard so both directions can reuse the same buffer.
		let pool = buffer_lake::AdaptivePool::<4, 16, 8>::new(2, 1);
		let (mut client, mut a) = tokio::io::duplex(2);
		let (mut b, mut server) = tokio::io::duplex(8);
		client.shutdown().await.unwrap();
		server.write_all(b"abcd").await.unwrap();
		server.shutdown().await.unwrap();

		let mut relay = std::pin::pin!(copy_io_with_pool(&mut a, &mut b, &pool));
		let mut cx = Context::from_waker(std::task::Waker::noop());
		assert!(relay.as_mut().poll(&mut cx).is_pending());
		// The only buffer now holds the unwritten reply suffix.
		assert_eq!(pool.idle_bytes(), 0);
		let mut reply = [0; 4];
		client.read_exact(&mut reply[..2]).await.unwrap();
		let (up, down, err) = relay.await;
		assert!(err.is_none());
		assert_eq!((up, down), (0, 4));
		client.read_exact(&mut reply[2..]).await.unwrap();
		assert_eq!(&reply, b"abcd");
		assert_eq!(pool.idle_bytes(), 4);
	}

	#[tokio::test]
	async fn idle_releases_both_buffers_but_a_short_write_keeps_its_suffix() {
		use buffer_lake::{Pool, SMALL};

		let pool = Pool::new(2, 1);
		let (mut client, mut a) = tokio::io::duplex(16);
		let (mut b, mut server) = tokio::io::duplex(2);
		let mut relay = std::pin::pin!(copy_bidirectional_with_pool(&mut a, &mut b, Duration::ZERO, &pool));
		let mut cx = Context::from_waker(std::task::Waker::noop());
		assert!(relay.as_mut().poll(&mut cx).is_pending());
		assert_eq!(pool.idle_bytes(), 2 * SMALL);

		client.write_all(b"abcd").await.unwrap();
		assert!(relay.as_mut().poll(&mut cx).is_pending());
		assert_eq!(pool.idle_bytes(), SMALL);
		let mut bytes = [0; 2];
		server.read_exact(&mut bytes).await.unwrap();
		assert_eq!(&bytes, b"ab");

		assert!(relay.as_mut().poll(&mut cx).is_pending());
		assert_eq!(pool.idle_bytes(), 2 * SMALL);
		server.read_exact(&mut bytes).await.unwrap();
		assert_eq!(&bytes, b"cd");

		server.write_all(b"ok").await.unwrap();
		client.shutdown().await.unwrap();
		server.shutdown().await.unwrap();
		let (up, down, err) = relay.await;
		assert!(err.is_none());
		assert_eq!((up, down), (4, 2));
		client.read_exact(&mut bytes).await.unwrap();
		assert_eq!(&bytes, b"ok");
		assert_eq!(pool.idle_bytes(), 2 * SMALL);
	}

	#[tokio::test]
	async fn bulk_transfer_grows_only_the_busy_direction_and_preserves_bytes() {
		use buffer_lake::{GROW_AFTER, LARGE, Pool, SMALL};

		let pool = Pool::new(2, 2);
		let payload: Vec<u8> = (0..GROW_AFTER + LARGE + 17).map(|i| (i % 251) as u8).collect();
		let (mut client, mut a) = tokio::io::duplex(payload.len());
		let (mut b, mut server) = tokio::io::duplex(payload.len());
		client.write_all(&payload).await.unwrap();
		client.shutdown().await.unwrap();
		server.shutdown().await.unwrap();
		let (up, down, err) = copy_bidirectional_with_pool(&mut a, &mut b, Duration::ZERO, &pool).await;
		assert!(err.is_none());
		assert_eq!((up, down), (payload.len(), 0));
		assert_eq!(pool.idle_bytes(), 2 * SMALL + LARGE);
		let mut received = Vec::new();
		server.read_to_end(&mut received).await.unwrap();
		assert_eq!(received, payload);
	}

	#[tokio::test]
	async fn first_write_after_an_idle_bulk_transfer_holds_only_a_small_buffer() {
		use buffer_lake::{GROW_AFTER, LARGE, Pool, SMALL};

		let pool = Pool::new(2, 2);
		let bytes = vec![7; GROW_AFTER + LARGE];
		let (mut client, mut a) = tokio::io::duplex(bytes.len());
		let (mut b, mut server) = tokio::io::duplex(bytes.len());
		let mut relay = std::pin::pin!(copy_bidirectional_with_pool(&mut a, &mut b, Duration::ZERO, &pool));
		let mut cx = Context::from_waker(std::task::Waker::noop());
		client.write_all(&bytes).await.unwrap();
		// Drain the burst across cooperative yields until the reader parks.
		for _ in 0..=GROW_AFTER / SMALL / STEPS_PER_POLL {
			assert!(relay.as_mut().poll(&mut cx).is_pending());
		}
		assert_eq!(pool.idle_bytes(), 2 * SMALL + LARGE);

		// The server's input is full. The blocked byte must leave the large
		// allocation in the pool while retaining its own small allocation.
		client.write_all(b"x").await.unwrap();
		assert!(relay.as_mut().poll(&mut cx).is_pending());
		assert_eq!(pool.idle_bytes(), SMALL + LARGE);
		let mut received = vec![0; bytes.len()];
		server.read_exact(&mut received).await.unwrap();
		assert_eq!(received, bytes);
		client.shutdown().await.unwrap();
		server.shutdown().await.unwrap();
		let (up, down, err) = relay.await;
		assert!(err.is_none());
		assert_eq!((up, down), (bytes.len() + 1, 0));
		assert_eq!(server.read_u8().await.unwrap(), b'x');
	}

	#[tokio::test]
	async fn caller_pool_controls_both_relay_directions() {
		let pool = buffer_lake::AdaptivePool::<4, 16, 8>::new(2, 2);
		let (mut client, mut a) = tokio::io::duplex(32);
		let (mut b, mut server) = tokio::io::duplex(32);
		client.write_all(b"abcdefghijk").await.unwrap();
		server.write_all(b"ok").await.unwrap();
		client.shutdown().await.unwrap();
		server.shutdown().await.unwrap();
		let (up, down, err) = copy_io_with_pool(&mut a, &mut b, &pool).await;
		assert!(err.is_none());
		assert_eq!((up, down), (11, 2));
		assert_eq!(pool.idle_bytes(), 2 * 4 + 16);
		let mut bytes = Vec::new();
		server.read_to_end(&mut bytes).await.unwrap();
		assert_eq!(bytes, b"abcdefghijk");
	}

	#[tokio::test]
	async fn relay_accepts_tcp_trait_objects() {
		let (mut client, mut a) = tokio::io::duplex(8);
		let (mut b, mut server) = tokio::io::duplex(8);
		client.write_all(b"ping").await.unwrap();
		client.shutdown().await.unwrap();
		server.shutdown().await.unwrap();
		let a: &mut dyn crate::tcp::AbstractTcpStream = &mut a;
		let (sent, received, error) = copy_io(a, &mut b).await;
		assert!(error.is_none());
		assert_eq!((sent, received), (4, 0));
		let mut buf = [0; 4];
		server.read_exact(&mut buf).await.unwrap();
		assert_eq!(&buf, b"ping");
	}

	async fn relay_with_early_reply(reverse: bool) {
		let (client, mut a) = tokio::io::duplex(64);
		let (mut b, mut target) = tokio::io::duplex(64);
		let (mut client_read, mut client_write) = tokio::io::split(client);
		let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
		let request = vec![1; buffer_lake::LARGE * 2 + 17];
		let reply = [2; 128];

		let relay = async {
			if reverse {
				copy_io(&mut b, &mut a).await
			} else {
				copy_io(&mut a, &mut b).await
			}
		};
		let upload = async {
			client_write.write_all(&request).await.unwrap();
			client_write.shutdown().await.unwrap();
		};
		let download = async {
			let mut received = [0; 128];
			client_read.read_exact(&mut received).await.unwrap();
			assert_eq!(received, reply);
			reply_tx.send(()).unwrap();
			let mut rest = Vec::new();
			client_read.read_to_end(&mut rest).await.unwrap();
			assert!(rest.is_empty());
		};
		let server = async {
			// Let the upload fill the relay's buffer and block its writer.
			tokio::time::sleep(Duration::from_millis(30)).await;
			target.write_all(&reply).await.unwrap();
			// The target deliberately reads no upload until its reply arrives.
			reply_rx.await.unwrap();
			let mut received = Vec::new();
			target.read_to_end(&mut received).await.unwrap();
			assert_eq!(received, request);
			target.shutdown().await.unwrap();
		};
		let (result, (), (), ()) = tokio::time::timeout(Duration::from_secs(2), async {
			tokio::join!(relay, upload, download, server)
		})
		.await
		.expect("backpressure must not block the reply direction");
		assert!(result.2.is_none(), "{:?}", result.2);
		assert_eq!(
			(result.0, result.1),
			if reverse {
				(reply.len(), request.len())
			} else {
				(request.len(), reply.len())
			}
		);
	}

	#[tokio::test]
	async fn upload_backpressure_does_not_block_early_reply() {
		relay_with_early_reply(false).await;
	}

	#[tokio::test]
	async fn reverse_backpressure_does_not_block_early_reply() {
		relay_with_early_reply(true).await;
	}

	#[tokio::test]
	async fn half_close_delivers_fin_and_keeps_relaying_active_reply() {
		let (mut client, mut a) = tokio::io::duplex(64);
		let (mut b, mut target) = tokio::io::duplex(64);
		let idle = Duration::from_millis(120);
		let relay = copy_bidirectional(&mut a, &mut b, idle);
		let upload = async {
			client.write_all(b"request").await.unwrap();
			client.shutdown().await.unwrap();
			let mut received = Vec::new();
			client.read_to_end(&mut received).await.unwrap();
			assert_eq!(received, b"abcd");
		};
		let server = async {
			let mut request = Vec::new();
			target.read_to_end(&mut request).await.unwrap();
			assert_eq!(request, b"request");
			// Total reply time exceeds the idle timeout; each byte resets it.
			for byte in b"abcd" {
				tokio::time::sleep(idle / 2).await;
				target.write_all(&[*byte]).await.unwrap();
			}
			target.shutdown().await.unwrap();
		};
		let (result, (), ()) = tokio::time::timeout(Duration::from_secs(2), async { tokio::join!(relay, upload, server) })
			.await
			.expect("the reply must remain active after the upload FIN");
		assert_eq!((result.0, result.1), (7, 4));
		assert!(result.2.is_none());
	}

	#[derive(Default)]
	enum ReadEnd {
		#[default]
		Eof,
		Pending,
		Error,
	}

	#[derive(Default)]
	enum WriteBehavior {
		#[default]
		Ready,
		Partial,
		FailAfter(usize),
		Pending,
		Zero,
	}

	#[derive(Default)]
	enum ShutdownBehavior {
		#[default]
		Ready,
		Pending,
		PendingThenError,
		Error,
	}

	#[derive(Default)]
	struct TestStream {
		input: &'static [u8],
		read_end: ReadEnd,
		writes: Vec<u8>,
		write_behavior: WriteBehavior,
		shutdown_behavior: ShutdownBehavior,
		shutdown_calls: usize,
		shutdown_bytes: Option<usize>,
	}

	impl AsyncRead for TestStream {
		fn poll_read(mut self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
			if !self.input.is_empty() {
				let count = self.input.len().min(buf.remaining());
				buf.put_slice(&self.input[..count]);
				self.input = &self.input[count..];
				return Poll::Ready(Ok(()));
			}
			match self.read_end {
				ReadEnd::Eof => Poll::Ready(Ok(())),
				ReadEnd::Pending => Poll::Pending,
				ReadEnd::Error => Poll::Ready(Err(io::ErrorKind::ConnectionReset.into())),
			}
		}
	}

	impl AsyncWrite for TestStream {
		fn poll_write(mut self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
			let count = match self.write_behavior {
				WriteBehavior::Ready => buf.len(),
				WriteBehavior::Partial => buf.len().min(2),
				WriteBehavior::FailAfter(limit) => {
					if self.writes.len() == limit {
						return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
					}
					buf.len().min(limit - self.writes.len())
				}
				WriteBehavior::Pending => return Poll::Pending,
				WriteBehavior::Zero => return Poll::Ready(Ok(0)),
			};
			self.writes.extend_from_slice(&buf[..count]);
			Poll::Ready(Ok(count))
		}

		fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
			Poll::Ready(Ok(()))
		}

		fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
			self.shutdown_calls += 1;
			let written = self.writes.len();
			self.shutdown_bytes.get_or_insert(written);
			match self.shutdown_behavior {
				ShutdownBehavior::Ready => Poll::Ready(Ok(())),
				ShutdownBehavior::Pending => Poll::Pending,
				ShutdownBehavior::PendingThenError if self.shutdown_calls == 1 => Poll::Pending,
				ShutdownBehavior::Error | ShutdownBehavior::PendingThenError => {
					Poll::Ready(Err(io::ErrorKind::NotConnected.into()))
				}
			}
		}
	}

	async fn reap(a: &mut TestStream, b: &mut TestStream) -> (usize, usize, Option<io::Error>) {
		tokio::time::timeout(Duration::from_secs(2), copy_bidirectional(a, b, Duration::from_millis(30)))
			.await
			.expect("the half-close idle reaper must remain responsive")
	}

	#[test]
	fn relay_yields_after_bounded_progress_and_sleeps_on_backpressure() {
		use std::{
			sync::{
				Arc,
				atomic::{AtomicUsize, Ordering},
			},
			task::{Wake, Waker},
		};

		#[derive(Default)]
		struct WakeCount(AtomicUsize);
		impl Wake for WakeCount {
			fn wake(self: Arc<Self>) {
				self.0.fetch_add(1, Ordering::Relaxed);
			}
		}

		for reverse in [false, true] {
			for (write_behavior, shutdown_behavior, wakes) in [
				// Two bytes per write, twenty writes in total.
				(WriteBehavior::Partial, ShutdownBehavior::Pending, [1, 1, 0, 0]),
				(WriteBehavior::Partial, ShutdownBehavior::PendingThenError, [1, 1, 0, 0]),
				(WriteBehavior::Pending, ShutdownBehavior::Pending, [0, 0, 0, 0]),
			] {
				let mut sender = TestStream {
					input: &[1; 40],
					..Default::default()
				};
				let mut receiver = TestStream {
					read_end: ReadEnd::Pending,
					write_behavior,
					shutdown_behavior,
					..Default::default()
				};
				let (a, b) = if reverse {
					(&mut receiver, &mut sender)
				} else {
					(&mut sender, &mut receiver)
				};
				let mut relay = std::pin::pin!(copy_io(a, b));
				let counter = Arc::new(WakeCount::default());
				let waker = Waker::from(counter.clone());
				let mut cx = Context::from_waker(&waker);
				for (poll, expected) in wakes.into_iter().enumerate() {
					assert!(relay.as_mut().poll(&mut cx).is_pending());
					assert_eq!(
						counter.0.swap(0, Ordering::Relaxed),
						expected,
						"reverse={reverse}, poll={poll}"
					);
				}
			}
		}
	}

	#[tokio::test]
	async fn half_close_reaps_pending_write_and_relays_other_direction() {
		let mut a = TestStream {
			input: b"upload",
			..Default::default()
		};
		let mut b = TestStream {
			input: b"reply",
			write_behavior: WriteBehavior::Pending,
			..Default::default()
		};
		let (forward, backward, error) = reap(&mut a, &mut b).await;
		assert_eq!((forward, backward), (0, 5));
		assert!(error.is_none());
		assert_eq!(a.writes, b"reply");
		assert!(b.writes.is_empty());
		assert_eq!(a.shutdown_calls, 1);
	}

	#[tokio::test(start_paused = true)]
	async fn progress_at_half_close_deadline_renews_before_expiry() {
		let idle = Duration::from_secs(10);
		for reverse in [false, true] {
			for reply_at_deadline in [false, true] {
				let (mut client, mut a) = tokio::io::duplex(16);
				let (mut b, mut target) = tokio::io::duplex(16);
				let (a, b) = if reverse { (&mut b, &mut a) } else { (&mut a, &mut b) };
				client.shutdown().await.unwrap();
				let mut relay = std::pin::pin!(copy_bidirectional(a, b, idle));
				let mut cx = Context::from_waker(std::task::Waker::noop());
				assert!(relay.as_mut().poll(&mut cx).is_pending());
				tokio::time::advance(idle).await;
				if reply_at_deadline {
					target.write_all(b"x").await.unwrap();
					assert!(relay.as_mut().poll(&mut cx).is_pending());
					assert!(matches!(
						std::pin::pin!(client.read_u8()).poll(&mut cx),
						Poll::Ready(Ok(b'x'))
					));
					tokio::time::advance(idle - Duration::from_millis(1)).await;
					assert!(relay.as_mut().poll(&mut cx).is_pending());
					tokio::time::advance(Duration::from_millis(1)).await;
				}
				let Poll::Ready((forward, backward, error)) = relay.as_mut().poll(&mut cx) else {
					panic!("idle relay still pending at its deadline");
				};
				let bytes = usize::from(reply_at_deadline);
				assert_eq!((forward, backward), if reverse { (bytes, 0) } else { (0, bytes) });
				assert!(error.is_none());
			}
		}
	}

	#[tokio::test]
	async fn half_close_reaps_pending_shutdown_and_relays_other_direction() {
		let mut a = TestStream::default();
		let mut b = TestStream {
			input: b"reply",
			read_end: ReadEnd::Pending,
			shutdown_behavior: ShutdownBehavior::Pending,
			..Default::default()
		};
		let (forward, backward, error) = reap(&mut a, &mut b).await;
		assert_eq!((forward, backward), (0, 5));
		assert!(error.is_none());
		assert_eq!(a.writes, b"reply");
		assert!(b.shutdown_calls > 0);
		assert_eq!(a.shutdown_calls, 0);
	}

	#[tokio::test]
	async fn both_eofs_do_not_disable_reaper_for_pending_shutdown() {
		let mut a = TestStream::default();
		let mut b = TestStream {
			shutdown_behavior: ShutdownBehavior::Pending,
			..Default::default()
		};
		let (forward, backward, error) = reap(&mut a, &mut b).await;
		assert_eq!((forward, backward), (0, 0));
		assert!(error.is_none());
		assert!(b.shutdown_calls > 0);
		assert_eq!(a.shutdown_calls, 1);
	}

	#[tokio::test]
	async fn zero_timeout_keeps_half_closed_stream_open() {
		let mut a = TestStream::default();
		let mut b = TestStream {
			input: b"reply",
			read_end: ReadEnd::Pending,
			..Default::default()
		};
		assert!(
			tokio::time::timeout(Duration::from_millis(60), copy_io(&mut a, &mut b))
				.await
				.is_err()
		);
		assert_eq!(a.writes, b"reply");
		assert_eq!(b.shutdown_calls, 1);
	}

	#[tokio::test]
	async fn idle_timeout_does_not_reap_streams_without_eof() {
		let mut a = TestStream {
			read_end: ReadEnd::Pending,
			..Default::default()
		};
		let mut b = TestStream {
			read_end: ReadEnd::Pending,
			..Default::default()
		};
		assert!(
			tokio::time::timeout(
				Duration::from_millis(60),
				copy_bidirectional(&mut a, &mut b, Duration::from_millis(10))
			)
			.await
			.is_err()
		);
		assert_eq!((a.shutdown_calls, b.shutdown_calls), (0, 0));
	}

	#[tokio::test]
	async fn partial_writes_drain_before_fin_and_count_in_both_directions() {
		let mut a = TestStream {
			input: b"upload",
			write_behavior: WriteBehavior::Partial,
			..Default::default()
		};
		let mut b = TestStream {
			input: b"reply",
			write_behavior: WriteBehavior::Partial,
			..Default::default()
		};
		let (forward, backward, error) = copy_io(&mut a, &mut b).await;
		assert_eq!((forward, backward), (6, 5));
		assert!(error.is_none());
		assert_eq!(a.writes, b"reply");
		assert_eq!(b.writes, b"upload");
		assert_eq!((a.shutdown_calls, b.shutdown_calls), (1, 1));
		assert_eq!((a.shutdown_bytes, b.shutdown_bytes), (Some(5), Some(6)));
	}

	#[tokio::test]
	async fn write_failure_preserves_successfully_written_counts() {
		let mut a = TestStream {
			input: b"upload",
			..Default::default()
		};
		let mut b = TestStream {
			input: b"reply",
			write_behavior: WriteBehavior::FailAfter(2),
			..Default::default()
		};
		let (forward, backward, error) = copy_io(&mut a, &mut b).await;
		assert_eq!((forward, backward), (2, 5));
		assert_eq!(error.unwrap().kind(), io::ErrorKind::BrokenPipe);
		assert_eq!(b.writes, b"up");
	}

	#[tokio::test]
	async fn read_failure_preserves_successfully_written_counts() {
		let mut a = TestStream {
			input: b"upload",
			read_end: ReadEnd::Error,
			..Default::default()
		};
		let mut b = TestStream::default();
		let (forward, backward, error) = copy_io(&mut a, &mut b).await;
		assert_eq!((forward, backward), (6, 0));
		assert_eq!(error.unwrap().kind(), io::ErrorKind::ConnectionReset);
		assert_eq!(b.writes, b"upload");
	}

	#[tokio::test]
	async fn zero_write_returns_write_zero() {
		let mut a = TestStream {
			input: b"upload",
			..Default::default()
		};
		let mut b = TestStream {
			write_behavior: WriteBehavior::Zero,
			..Default::default()
		};
		let (forward, backward, error) = copy_io(&mut a, &mut b).await;
		assert_eq!((forward, backward), (0, 0));
		assert_eq!(error.unwrap().kind(), io::ErrorKind::WriteZero);
	}

	#[tokio::test]
	async fn shutdown_failure_does_not_cancel_reply() {
		let mut a = TestStream::default();
		let mut b = TestStream {
			input: b"reply",
			shutdown_behavior: ShutdownBehavior::Error,
			..Default::default()
		};
		let (forward, backward, error) = copy_io(&mut a, &mut b).await;
		assert_eq!((forward, backward), (0, 5));
		assert_eq!(error.unwrap().kind(), io::ErrorKind::NotConnected);
		assert_eq!(a.writes, b"reply");
		assert_eq!((a.shutdown_calls, b.shutdown_calls), (1, 1));
	}
}
