//! An early CONNECT stream owns the original demand waiter until the supervisor
//! publishes that same connection. All I/O drives it, including server-first
//! reads.

use std::{
	future::Future,
	io,
	pin::Pin,
	sync::Arc,
	task::{Context, Poll, Wake, Waker, ready},
};

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, Join, ReadBuf, join};
use tokio_util::either::Either;
use wind_core::types::TargetAddr;
use wind_quic::quinn::{QuinnConnection, QuinnRecv, QuinnSend};

use crate::proto::{encode_connect, open_connect_stream};

pub(super) const EARLY_LIMIT: usize = 16 * 1024;
type Stream = Join<QuinnRecv, QuinnSend>;
pub type ConnectorStream<'a> = Either<Stream, EarlyTcpStream<'a>>;
type Raw = (quinn::SendStream, quinn::RecvStream);
type Confirmation<'a> = Pin<Box<dyn Future<Output = eyre::Result<Arc<QuinnConnection>>> + Send + 'a>>;

/// Poll once. A server-first protocol must get its CONNECT even when the
/// downstream has nothing to send yet. None records an observed FIN, while
/// an empty buffer leaves the first read to the relay.
pub(super) async fn read_initial<R: AsyncRead + Unpin + ?Sized>(stream: &mut R) -> io::Result<Option<BytesMut>> {
	let mut buf = BytesMut::with_capacity(EARLY_LIMIT);
	tokio::select! {
		biased;
		n = stream.read_buf(&mut buf) => Ok((n? != 0).then_some(buf)),
		_ = std::future::ready(()) => Ok(Some(BytesMut::new())),
	}
}

/// Queue the header and the ready prefix in the same Quinn write. Keep the
/// payload range separate for recovery without copying the frame a second time.
fn connect_frame(target: &TargetAddr, initial: &[u8]) -> eyre::Result<Bytes> {
	let mut scratch = [0; 2 + crate::wire::MAX_ADDRESS_LEN];
	let prefix = encode_connect(target, &mut scratch)?;
	let mut frame = BytesMut::with_capacity(prefix.len() + initial.len());
	frame.extend_from_slice(prefix);
	frame.extend_from_slice(initial);
	Ok(frame.freeze())
}

pub(super) enum Opening<'a> {
	Established(Stream),
	Pending(Pending<'a>),
}

pub(super) struct Pending<'a> {
	confirm: Confirmation<'a>,
	connection: QuinnConnection,
	target: TargetAddr,
	// None only for an explicit ZeroRttRejected on this stream.
	io: Option<Raw>,
	replay: Bytes,
}

impl<'a> Opening<'a> {
	pub(super) async fn connected(connection: &QuinnConnection, target: &TargetAddr, initial: &[u8]) -> eyre::Result<Self> {
		if initial.is_empty() {
			let (send, recv) = open_connect_stream(connection, target).await?;
			return Ok(Self::Established(join(recv, send)));
		}
		let (prefix, tail) = initial.split_at(initial.len().min(EARLY_LIMIT));
		let frame = connect_frame(target, prefix)?;
		let (mut send, recv) = connection.inner().open_bi().await?;
		send.write_chunk(frame).await?;
		send.write_all(tail).await?;
		Ok(Self::Established(join(recv.into(), send.into())))
	}

	pub(super) async fn resume(
		connection: QuinnConnection,
		target: &TargetAddr,
		mut confirm: Confirmation<'a>,
		initial: &[u8],
	) -> eyre::Result<Self> {
		let frame = connect_frame(target, initial)?;
		let replay = frame.slice(frame.len() - initial.len()..);
		let (io, confirmed) = {
			let header = async {
				let (mut send, recv) = connection.inner().open_bi().await?;
				match send.write_chunk(frame).await {
					Ok(()) => Ok(Some((send, recv))),
					Err(quinn::WriteError::ZeroRttRejected) => Ok(None),
					Err(e) => Err(eyre::Report::from(e)),
				}
			};
			tokio::pin!(header);
			// Keep the deadline and cancellation active even while waiting for
			// stream credit. Do not restart a partially written CONNECT if
			// confirmation wins.
			tokio::select! {
				biased;
				result = &mut confirm => {
					let conn = result?;
					check_connection(&connection, &conn)?;
					(header.await?, Some(conn))
				}
				result = &mut header => (result?, None),
			}
		};
		if let Some(conn) = confirmed {
			return Ok(Self::Established(finish(conn, target, io, replay).await?));
		}
		let pending = Pending {
			confirm,
			connection,
			target: target.clone(),
			io,
			replay,
		};
		if pending.io.is_none() {
			return Ok(Self::Established(pending.established().await?));
		}
		Ok(Self::Pending(pending))
	}

	pub(super) async fn established(self) -> eyre::Result<Stream> {
		match self {
			Self::Established(stream) => Ok(stream),
			Self::Pending(pending) => pending.established().await,
		}
	}

	pub(super) fn into_stream(self) -> ConnectorStream<'a> {
		match self {
			Self::Established(stream) => Either::Left(stream),
			Self::Pending(pending) => Either::Right(pending.into_stream()),
		}
	}
}

fn check_connection(pending: &QuinnConnection, conn: &QuinnConnection) -> eyre::Result<()> {
	eyre::ensure!(
		conn.inner().stable_id() == pending.inner().stable_id(),
		"resumed connection was replaced"
	);
	Ok(())
}

impl<'a> Pending<'a> {
	pub(super) fn into_stream(self) -> EarlyTcpStream<'a> {
		EarlyTcpStream {
			state: State::Early(self),
			waiters: Waiters::default(),
			shutdown: Shutdown::Open,
		}
	}

	async fn established(self) -> eyre::Result<Stream> {
		let conn = self.confirm.await?;
		check_connection(&self.connection, &conn)?;
		finish(conn, &self.target, self.io, self.replay).await
	}
}

// The handshake may have won the race for stream credit. Even a connection
// that rejected 0-RTT can carry a valid 1-RTT stream. Probe this stream once
// after authentication; awaiting stopped() would block until the stream ends.
fn accepted(io: Option<Raw>) -> Option<Stream> {
	let (send, recv) = io?;
	let status = std::pin::pin!(send.stopped()).poll(&mut Context::from_waker(Waker::noop()));
	if matches!(status, Poll::Ready(Err(quinn::StoppedError::ZeroRttRejected))) {
		None
	} else {
		Some(join(recv.into(), send.into()))
	}
}

async fn finish(conn: Arc<QuinnConnection>, target: &TargetAddr, io: Option<Raw>, replay: Bytes) -> eyre::Result<Stream> {
	if let Some(stream) = accepted(io) {
		return Ok(stream);
	}
	reopen(conn, target, replay).await
}

async fn reopen(conn: Arc<QuinnConnection>, target: &TargetAddr, replay: Bytes) -> eyre::Result<Stream> {
	let (mut send, recv) = open_connect_stream(conn.as_ref(), target).await?;
	// The enclosing future stays pinned across polls, including the write_all
	// cursor. An error here is terminal; never retry on another connection.
	send.write_all(&replay).await?;
	Ok(join(recv, send))
}

enum State<'a> {
	Early(Pending<'a>),
	Replaying(Pin<Box<dyn Future<Output = eyre::Result<Stream>> + Send>>),
	Established(Stream),
	Failed(io::ErrorKind),
}

#[derive(PartialEq)]
enum Shutdown {
	Open,
	Closing,
	Closed,
}

// Tokio split halves can be driven by different tasks. The shared future may
// remember only the last waker, so give it a snapshot containing both.
#[derive(Clone, Default)]
struct Waiters {
	read: Option<Waker>,
	write: Option<Waker>,
}

impl Waiters {
	fn register(&mut self, waker: &Waker, read: bool) -> Waker {
		let (this, other) = if read {
			(&mut self.read, &self.write)
		} else {
			(&mut self.write, &self.read)
		};
		*this = Some(waker.clone());
		if other.as_ref().is_some_and(|other| !other.will_wake(waker)) {
			Waker::from(Arc::new(self.clone()))
		} else {
			waker.clone()
		}
	}

	fn notify(&mut self) {
		for waker in [self.read.take(), self.write.take()].into_iter().flatten() {
			waker.wake();
		}
	}
}

impl Wake for Waiters {
	fn wake(self: Arc<Self>) {
		for waker in [&self.read, &self.write].into_iter().flatten() {
			waker.wake_by_ref();
		}
	}
}

pub struct EarlyTcpStream<'a> {
	state: State<'a>,
	waiters: Waiters,
	shutdown: Shutdown,
}

impl EarlyTcpStream<'_> {
	fn advance(&mut self, cx: &mut Context<'_>, read: bool) -> Poll<io::Result<Pin<&mut Stream>>> {
		loop {
			let result = match self.state {
				State::Established(ref mut stream) => return Poll::Ready(Ok(Pin::new(stream))),
				State::Failed(kind) => return Poll::Ready(Err(kind.into())),
				State::Early(ref mut pending) => {
					let waker = self.waiters.register(cx.waker(), read);
					let confirmed = ready!(pending.confirm.as_mut().poll(&mut Context::from_waker(&waker)));
					confirmed.and_then(|conn| {
						check_connection(&pending.connection, &conn)?;
						if let Some(stream) = accepted(pending.io.take()) {
							return Ok(State::Established(stream));
						}
						let target = pending.target.clone();
						let replay = std::mem::take(&mut pending.replay);
						Ok(State::Replaying(Box::pin(async move { reopen(conn, &target, replay).await })))
					})
				}
				State::Replaying(ref mut recovery) => {
					let waker = self.waiters.register(cx.waker(), read);
					ready!(recovery.as_mut().poll(&mut Context::from_waker(&waker))).map(State::Established)
				}
			};
			self.state = result.map_err(|error| self.fail(io::Error::other(error)))?;
			if matches!(self.state, State::Established(_)) {
				self.waiters.notify();
			}
		}
	}

	fn fail(&mut self, error: io::Error) -> io::Error {
		self.state = State::Failed(error.kind());
		self.waiters.notify();
		error
	}
}

impl AsyncRead for EarlyTcpStream<'_> {
	fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
		ready!(self.advance(cx, true))?.poll_read(cx, buf)
	}
}

impl AsyncWrite for EarlyTcpStream<'_> {
	fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
		if self.shutdown != Shutdown::Open {
			return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
		}
		if buf.is_empty() {
			return Poll::Ready(Ok(0));
		}
		if let Poll::Ready(result) = self.advance(cx, false) {
			return result?.poll_write(cx, buf);
		}
		let State::Early(pending) = &mut self.state else {
			return Poll::Pending;
		};
		let Some((send, _)) = &mut pending.io else {
			return Poll::Pending;
		};
		if !pending.replay.is_empty() {
			return Poll::Pending;
		}
		// Authentication can finish before the supervisor publishes the
		// connection. In that gap, let confirmation select the final stream
		// before writing.
		let authenticated = std::pin::pin!(pending.connection.inner().authenticated()).poll(cx);
		match authenticated {
			Poll::Ready(Ok(())) => return Poll::Pending,
			Poll::Ready(Err(e)) => return Poll::Ready(Err(self.fail(e.into()))),
			Poll::Pending => {}
		}
		// As in the original relay, take at most one chunk. Only bytes actually
		// accepted by Quinn belong to us. The caller still owns the suffix.
		match ready!(Pin::new(send).poll_write(cx, &buf[..buf.len().min(EARLY_LIMIT)])) {
			Ok(0) => Poll::Ready(Err(self.fail(io::ErrorKind::WriteZero.into()))),
			Ok(n) => {
				pending.replay = Bytes::copy_from_slice(&buf[..n]);
				Poll::Ready(Ok(n))
			}
			Err(quinn::WriteError::ZeroRttRejected) => {
				pending.io = None;
				// No bytes consumed. Confirmation already registered our waker.
				Poll::Pending
			}
			Err(e) => Poll::Ready(Err(self.fail(e.into()))),
		}
	}

	fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
		ready!(self.advance(cx, false))?.poll_flush(cx)
	}

	fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
		if self.shutdown == Shutdown::Closed {
			return Poll::Ready(Ok(()));
		}
		self.shutdown = Shutdown::Closing;
		let stream = ready!(self.advance(cx, false))?;
		ready!(stream.poll_shutdown(cx))?;
		self.shutdown = Shutdown::Closed;
		Poll::Ready(Ok(()))
	}
}

#[cfg(test)]
mod tests {
	use tokio::io::AsyncReadExt;

	use super::*;

	fn recovering(mut destination: tokio::io::DuplexStream) -> EarlyTcpStream<'static> {
		EarlyTcpStream {
			state: State::Replaying(Box::pin(async move {
				destination.write_all(b"prefix").await?;
				eyre::bail!("unexpected replay completion")
			})),
			waiters: Waiters::default(),
			shutdown: Shutdown::Open,
		}
	}

	#[tokio::test]
	async fn initial_read_never_waits_and_leaves_the_tail_for_relay() {
		let (mut app, local) = tokio::io::duplex(EARLY_LIMIT + 1);
		let (mut local, _) = tokio::io::split(local);
		let ready = futures_util::poll!(std::pin::pin!(read_initial(&mut local)));
		assert!(matches!(ready, Poll::Ready(Ok(Some(buf))) if buf.is_empty()));
		app.write_all(&vec![42; EARLY_LIMIT + 1]).await.unwrap();
		app.shutdown().await.unwrap();
		let prefix = read_initial(&mut local).await.unwrap().unwrap();
		assert_eq!(prefix.len(), EARLY_LIMIT);
		assert_eq!(local.read_u8().await.unwrap(), 42);
		assert!(read_initial(&mut local).await.unwrap().is_none());
	}

	#[tokio::test]
	async fn dropping_a_partial_replay_cancels_the_writer() {
		let (destination, mut peer) = tokio::io::duplex(2);
		let mut stream = recovering(destination);
		assert!(futures_util::poll!(std::pin::pin!(stream.write(b"suffix"))).is_pending());
		drop(stream);
		let mut received = Vec::new();
		peer.read_to_end(&mut received).await.unwrap();
		assert_eq!(received, b"pr");
	}

	#[tokio::test]
	async fn partial_replay_resumes_across_io_operations_and_fails_terminally() {
		let (destination, mut peer) = tokio::io::duplex(2);
		let mut stream = recovering(destination);
		assert!(futures_util::poll!(std::pin::pin!(stream.flush())).is_pending());
		let mut bytes = [0; 2];
		peer.read_exact(&mut bytes).await.unwrap();
		assert_eq!(&bytes, b"pr");
		assert!(futures_util::poll!(std::pin::pin!(stream.read_u8())).is_pending());
		peer.read_exact(&mut bytes).await.unwrap();
		assert_eq!(&bytes, b"ef");
		drop(peer);
		assert!(stream.write(b"suffix").await.is_err());
		assert!(stream.flush().await.is_err());
		assert!(stream.read_u8().await.is_err());
		assert!(stream.shutdown().await.is_err());
	}
}
