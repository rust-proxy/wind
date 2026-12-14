use std::{future::ready, sync::Arc};

use bytes::Bytes;
use futures_util::{
	Stream, StreamExt,
	stream::{self, BoxStream},
};
use tokio::sync::mpsc;

use crate::{AppContext, types::TargetAddr};

#[derive(Debug, Clone)]
pub struct UdpPacket {
	pub source: Option<TargetAddr>,
	pub target: TargetAddr,
	pub payload: Bytes,
}

/// A UDP association. Outbounds receive datagrams on demand and send
/// replies directly back to the inbound.
pub struct UdpStream<R = DatagramReceiver> {
	pub tx: mpsc::Sender<UdpPacket>,
	pub rx: R,
}

/// The raw channels an inbound submits to
/// [`crate::InboundCallback::handle_udpstream`].
pub type UdpChannels = UdpStream<mpsc::Receiver<UdpPacket>>;

impl UdpStream {
	/// Connect a caller directly to an outbound without dispatch or policy.
	pub fn new(tx: mpsc::Sender<UdpPacket>, rx: mpsc::Receiver<UdpPacket>) -> Self {
		Self { tx, rx: rx.into() }
	}
}

/// The outbound owns any pending datagram and its policy lookup, even if
/// it hands this receiver to a worker. Dropping the receiver releases both.
pub struct DatagramReceiver(Source);

enum Source {
	Direct(mpsc::Receiver<UdpPacket>),
	Dispatched {
		context: Arc<AppContext>,
		packets: BoxStream<'static, UdpPacket>,
	},
	Closed,
}

impl From<mpsc::Receiver<UdpPacket>> for DatagramReceiver {
	fn from(rx: mpsc::Receiver<UdpPacket>) -> Self {
		Self(Source::Direct(rx))
	}
}

impl DatagramReceiver {
	pub(crate) fn dispatched(
		context: Arc<AppContext>,
		first: UdpPacket,
		rest: impl Stream<Item = UdpPacket> + Send + 'static,
	) -> Self {
		let cancel = context.clone();
		let packets = stream::once(ready(first))
			.chain(rest)
			.take_until(async move { cancel.cancelled().await })
			.boxed();
		Self(Source::Dispatched { context, packets })
	}

	/// Receive the next permitted packet. Cancelling a pending `recv` in
	/// `select!` leaves the current lookup in place for the next call.
	/// Shutdown wakes a pending read. An idle receiver releases its input
	/// on the next read, [`Self::close`] or drop.
	pub async fn recv(&mut self) -> Option<UdpPacket> {
		let packet = match &mut self.0 {
			Source::Direct(rx) => rx.recv().await,
			Source::Dispatched { packets, .. } => packets.next().await,
			Source::Closed => return None,
		};
		if packet.is_none() {
			// take_until can finish with a policy future still pending.
			self.close();
		}
		packet
	}

	/// Discard pending packets and release the input immediately.
	pub fn close(&mut self) {
		self.0 = Source::Closed;
	}

	/// Reports cancellation even before the next read. A dispatched
	/// receiver observes end of input when it has drained the stream.
	pub fn is_closed(&self) -> bool {
		match &self.0 {
			Source::Direct(rx) => rx.is_closed(),
			Source::Dispatched { context, .. } => context.is_cancelled(),
			Source::Closed => true,
		}
	}
}
