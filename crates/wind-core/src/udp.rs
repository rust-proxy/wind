use std::{
	future::ready,
	io,
	net::SocketAddr,
	sync::{Arc, LazyLock},
};

use buffer_lake::FixedPool;
use bytes::Bytes;
use futures_util::{Stream, StreamExt, stream};
use tokio::{net::UdpSocket, sync::mpsc};

use crate::{AppContext, SendFuture, types::TargetAddr};

mod sender;
pub use sender::{UdpQueueBudget, UdpSender};

const DATAGRAM_SIZE: usize = 64 * 1024;
type DatagramPool = FixedPool<DATAGRAM_SIZE>;
// At most 4 MiB of idle scratch space, shared across relay sockets.
static DATAGRAMS: LazyLock<DatagramPool> = LazyLock::new(|| DatagramPool::new(64));

/// Receive a complete UDP datagram and return only its initialized bytes.
/// No scratch buffer is held across a wait for readiness or downstream space.
pub async fn recv_datagram(socket: &UdpSocket) -> io::Result<(Bytes, SocketAddr)> {
	recv_with_pool(socket, &DATAGRAMS).await
}

async fn recv_with_pool(socket: &UdpSocket, pool: &DatagramPool) -> io::Result<(Bytes, SocketAddr)> {
	loop {
		socket.readable().await?;
		let mut buf = pool.acquire();
		let result = socket
			.try_recv_buf_from(&mut buf)
			.map(|(_, peer)| (Bytes::copy_from_slice(&buf), peer));
		pool.recycle(buf);
		match result {
			Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
			result => return result,
		}
	}
}

#[derive(Debug, Clone)]
pub struct UdpPacket {
	pub source: Option<TargetAddr>,
	pub target: TargetAddr,
	pub payload: Bytes,
}

/// A UDP association. Outbounds receive datagrams on demand and send
/// replies directly back to the inbound.
pub struct UdpStream<R = DirectReceiver, T = UdpSender> {
	pub tx: T,
	pub rx: R,
}

/// The raw channels an inbound submits to
/// [`crate::SessionDispatch::handle_udpstream`].
pub type UdpChannels = UdpStream<mpsc::Receiver<UdpPacket>, mpsc::Sender<UdpPacket>>;

impl UdpStream {
	/// Connect a caller directly to an outbound without dispatch or policy.
	pub fn new(tx: impl Into<UdpSender>, rx: mpsc::Receiver<UdpPacket>) -> Self {
		Self {
			tx: tx.into(),
			rx: DirectReceiver(Some(rx)),
		}
	}
}

/// A movable, cancellation-safe input for one outbound association.
pub trait DatagramReceiver: Send + 'static {
	/// Receive the next permitted packet. Cancelling a pending `recv` in
	/// `select!` leaves the current lookup in place for the next call.
	/// Shutdown wakes a pending read. An idle dispatched receiver releases
	/// its input on the next read, [`Self::close`] or drop.
	fn recv(&mut self) -> impl SendFuture<Option<UdpPacket>>;

	/// Discard pending packets and release the input immediately.
	fn close(&mut self);

	/// Reports cancellation even before the next read. A dispatched
	/// receiver observes end of input when it has drained the stream.
	fn is_closed(&self) -> bool;
}

/// The input of a direct [`UdpStream::new`] association.
pub struct DirectReceiver(Option<mpsc::Receiver<UdpPacket>>);

impl DatagramReceiver for DirectReceiver {
	async fn recv(&mut self) -> Option<UdpPacket> {
		let packet = self.0.as_mut()?.recv().await;
		if packet.is_none() {
			self.close();
		}
		packet
	}

	fn close(&mut self) {
		self.0 = None;
	}

	fn is_closed(&self) -> bool {
		self.0.as_ref().is_none_or(mpsc::Receiver::is_closed)
	}
}

struct Dispatched<S> {
	session: Option<(Arc<AppContext>, S)>,
}

pub(crate) fn dispatched(
	context: Arc<AppContext>,
	first: UdpPacket,
	rest: impl Stream<Item = UdpPacket> + Send + 'static,
) -> impl DatagramReceiver {
	let cancel = context.clone();
	let packets = stream::once(ready(first))
		.chain(rest)
		.take_until(async move { cancel.cancelled().await });
	// Pin the association once so a worker can take ownership even while
	// a policy lookup borrows its packet.
	Dispatched {
		session: Some((context, Box::pin(packets))),
	}
}

impl<S: Stream<Item = UdpPacket> + Send + Unpin + 'static> DatagramReceiver for Dispatched<S> {
	async fn recv(&mut self) -> Option<UdpPacket> {
		let (_, packets) = self.session.as_mut()?;
		let packet = packets.next().await;
		if packet.is_none() {
			// take_until can finish with a policy future still pending.
			self.close();
		}
		packet
	}

	fn close(&mut self) {
		self.session = None;
	}

	fn is_closed(&self) -> bool {
		self.session.as_ref().is_none_or(|(context, _)| context.is_cancelled())
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[tokio::test]
	async fn datagram_storage_is_idle_while_waiting_and_while_payload_is_live() {
		let pool = DatagramPool::new(1);
		pool.recycle(pool.acquire());
		let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
		let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
		let dest = receiver.local_addr().unwrap();
		let mut retained = Vec::new();
		// Keep the loopback send below the default macOS UDP send limit.
		let large = if cfg!(target_os = "macos") { 8192 } else { 60_000 };
		for size in [large, 1, 0] {
			let mut read = std::pin::pin!(recv_with_pool(&receiver, &pool));
			assert!(futures_util::poll!(&mut read).is_pending());
			assert_eq!(pool.idle_bytes(), DATAGRAM_SIZE);
			let data = vec![size as u8; size];
			sender.send_to(&data, dest).await.unwrap();
			let (payload, peer) = read.await.unwrap();
			assert_eq!(peer, sender.local_addr().unwrap());
			assert_eq!(pool.idle_bytes(), DATAGRAM_SIZE);
			retained.push((payload, data));
		}
		for (payload, data) in retained {
			assert_eq!(payload, data);
		}
	}

	#[tokio::test]
	async fn direct_input_drains_after_sender_drop_but_close_discards_queued_packets() {
		for close in [false, true] {
			let (input, rx) = mpsc::channel(1);
			let (tx, _replies) = mpsc::channel(1);
			let mut stream = UdpStream::new(tx, rx);
			input
				.try_send(UdpPacket {
					source: None,
					target: TargetAddr::IPv4(std::net::Ipv4Addr::LOCALHOST, 53),
					payload: "queued".into(),
				})
				.unwrap();
			assert!(!stream.rx.is_closed());
			if close {
				stream.rx.close();
				assert!(input.is_closed());
			} else {
				drop(input);
				assert!(stream.rx.is_closed());
				assert_eq!(stream.rx.recv().await.unwrap().payload, "queued");
			}
			assert!(stream.rx.is_closed());
			assert!(stream.rx.recv().await.is_none());
			stream.rx.close();
			assert!(stream.rx.recv().await.is_none());
		}
	}
}
