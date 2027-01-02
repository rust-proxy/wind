//! Byte accounting for UDP queues. A packet can be cloned or moved into a
//! policy queue, so keep its permits with the payload until the final drop.

use std::sync::Arc;

use bytes::Bytes;
use tokio::sync::{
	OwnedSemaphorePermit, Semaphore,
	mpsc::{
		Sender,
		error::{SendError, TrySendError},
	},
};

use super::UdpPacket;

/// Aggregate byte limit shared by the associations on one transport.
/// Each call to [`Self::sender`] creates a separate local allowance.
#[derive(Clone)]
pub struct UdpQueueBudget {
	shared: Arc<Semaphore>,
	per_queue: usize,
}

impl UdpQueueBudget {
	/// Both limits must allow at least one maximum-size UDP packet.
	pub fn new(per_queue: usize, aggregate: usize) -> Self {
		assert!(per_queue >= u16::MAX as usize && aggregate >= per_queue);
		Self {
			shared: Arc::new(Semaphore::new(aggregate)),
			per_queue,
		}
	}

	pub fn sender(&self, tx: Sender<UdpPacket>) -> UdpSender {
		UdpSender {
			tx,
			limits: Some(Arc::new(Limits {
				local: Arc::new(Semaphore::new(self.per_queue)),
				shared: self.shared.clone(),
				max: self.per_queue,
			})),
		}
	}
}

struct Limits {
	local: Arc<Semaphore>,
	shared: Arc<Semaphore>,
	max: usize,
}

struct Charged {
	data: Bytes,
	_local: OwnedSemaphorePermit,
	_shared: OwnedSemaphorePermit,
}

impl AsRef<[u8]> for Charged {
	fn as_ref(&self) -> &[u8] {
		&self.data
	}
}

/// Packet-count bounded sender with optional per-queue and shared byte limits.
#[derive(Clone)]
pub struct UdpSender {
	tx: Sender<UdpPacket>,
	limits: Option<Arc<Limits>>,
}

impl From<Sender<UdpPacket>> for UdpSender {
	fn from(tx: Sender<UdpPacket>) -> Self {
		Self { tx, limits: None }
	}
}

impl UdpSender {
	pub fn is_closed(&self) -> bool {
		self.tx.is_closed()
	}

	pub async fn closed(&self) {
		self.tx.closed().await
	}

	/// Wait for byte credits and a channel slot. An oversized packet or
	/// closed consumer fails without leaving a reservation behind.
	pub async fn send(&self, mut packet: UdpPacket) -> Result<(), SendError<UdpPacket>> {
		let Some(limits) = &self.limits else {
			return self.tx.send(packet).await;
		};
		let len = packet.payload.len();
		if len > limits.max || len > u32::MAX as usize {
			return Err(SendError(packet));
		}
		// Avoid consuming shared bytes for a sender stalled on its local
		// packet-count limit.
		let Ok(slot) = self.tx.reserve().await else {
			return Err(SendError(packet));
		};
		let count = len as u32;
		let permits = async {
			// These semaphores are private and never closed.
			let local = limits.local.clone().acquire_many_owned(count).await.unwrap();
			let shared = limits.shared.clone().acquire_many_owned(count).await.unwrap();
			(local, shared)
		};
		let (local, shared) = tokio::select! {
			biased;
			_ = self.tx.closed() => return Err(SendError(packet)),
			permits = permits => permits,
		};
		packet.payload = Bytes::from_owner(Charged {
			data: packet.payload,
			_local: local,
			_shared: shared,
		});
		slot.send(packet);
		Ok(())
	}

	/// Treat byte exhaustion like a full packet queue. A failed attempt
	/// returns the original uncharged packet.
	pub fn try_send(&self, mut packet: UdpPacket) -> Result<(), TrySendError<UdpPacket>> {
		use TrySendError::{Closed, Full};
		let Some(limits) = &self.limits else {
			return self.tx.try_send(packet);
		};
		let slot = match self.tx.try_reserve() {
			Ok(slot) => slot,
			Err(Closed(())) => return Err(Closed(packet)),
			Err(Full(())) => return Err(Full(packet)),
		};
		let Ok(count) = u32::try_from(packet.payload.len()) else {
			return Err(Full(packet));
		};
		let Ok(local) = limits.local.clone().try_acquire_many_owned(count) else {
			return Err(Full(packet));
		};
		let Ok(shared) = limits.shared.clone().try_acquire_many_owned(count) else {
			return Err(Full(packet));
		};
		packet.payload = Bytes::from_owner(Charged {
			data: packet.payload,
			_local: local,
			_shared: shared,
		});
		slot.send(packet);
		Ok(())
	}
}

#[cfg(test)]
mod tests {
	use tokio::sync::mpsc;

	use super::*;
	use crate::types::TargetAddr;

	const LIMIT: usize = 65536;

	fn packet(bytes: usize) -> UdpPacket {
		UdpPacket {
			source: None,
			target: TargetAddr::IPv4(std::net::Ipv4Addr::LOCALHOST, 53),
			payload: vec![42; bytes].into(),
		}
	}

	#[tokio::test]
	async fn cloned_payload_keeps_local_credit_and_other_associations_can_progress() {
		let budget = UdpQueueBudget::new(LIMIT, 2 * LIMIT);
		let (a, mut rx) = mpsc::channel(4);
		let (b, mut other) = mpsc::channel(4);
		let (a, b) = (budget.sender(a), budget.sender(b));
		a.send(packet(LIMIT - 1)).await.unwrap();
		let held = rx.recv().await.unwrap().payload.slice(0..1);
		assert!(matches!(a.clone().try_send(packet(2)), Err(TrySendError::Full(_))));
		b.try_send(packet(LIMIT - 1)).unwrap();
		assert_eq!(budget.shared.available_permits(), 2);
		drop(held);
		a.try_send(packet(2)).unwrap();
		assert_eq!(rx.recv().await.unwrap().payload.as_ref(), &[42, 42]);
		drop(other.recv().await);
		assert_eq!(budget.shared.available_permits(), 2 * LIMIT);
	}

	#[tokio::test]
	async fn aggregate_pressure_releases_waiters_on_drop_and_close() {
		let budget = UdpQueueBudget::new(LIMIT, LIMIT);
		let (a, rx) = mpsc::channel(2);
		let (b, mut other) = mpsc::channel(2);
		let (a, b) = (budget.sender(a), budget.sender(b));
		a.try_send(packet(LIMIT - 1)).unwrap();
		assert!(matches!(b.try_send(packet(2)), Err(TrySendError::Full(_))));
		let mut blocked = Box::pin(b.send(packet(LIMIT - 1)));
		assert!(futures_util::poll!(&mut blocked).is_pending());
		drop(blocked);
		assert_eq!(budget.shared.available_permits(), 1);
		let mut retry = std::pin::pin!(b.send(packet(LIMIT - 1)));
		assert!(futures_util::poll!(&mut retry).is_pending());
		drop(rx);
		retry.await.unwrap();
		let mut waiting = std::pin::pin!(b.send(packet(2)));
		assert!(futures_util::poll!(&mut waiting).is_pending());
		other.close();
		assert!(waiting.await.is_err());
		drop(other);
		assert_eq!(budget.shared.available_permits(), LIMIT);
		assert!(matches!(b.try_send(packet(1)), Err(TrySendError::Closed(_))));
	}

	#[tokio::test]
	async fn full_packet_queue_does_not_consume_shared_bytes() {
		let budget = UdpQueueBudget::new(LIMIT, LIMIT);
		let (tx, rx) = mpsc::channel(1);
		let tx = budget.sender(tx);
		assert!(tx.send(packet(LIMIT + 1)).await.is_err());
		tx.try_send(packet(0)).unwrap();
		assert!(matches!(tx.try_send(packet(1)), Err(TrySendError::Full(_))));
		assert!(futures_util::poll!(Box::pin(tx.send(packet(1)))).is_pending());
		assert_eq!(budget.shared.available_permits(), LIMIT);
		drop(rx);
	}
}
