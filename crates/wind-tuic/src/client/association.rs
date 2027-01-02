//! An association owns its slot and the connection on which it must dissociate.

use std::{
	future::poll_fn,
	sync::{
		Arc,
		atomic::{AtomicU16, Ordering},
	},
	task::Poll,
	time::Duration,
};

use hashlink::LinkedHashMap;
use parking_lot::Mutex;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::{Instrument as _, info, warn};
use wind_core::{
	AppContext,
	udp::{DatagramReceiver, UdpPacket, UdpStream as LocalStream},
};
use wind_quic::QuicConnection;

use crate::{
	association_slots::{Cleanup, IdScan, insertion, poll_cleanup},
	proto::{ClientProtoExt, UdpRelayMode, UdpStream, forward_remote_packet},
};

const DISSOCIATE_TIMEOUT: Duration = Duration::from_secs(5);

type Slots<C> = LinkedHashMap<u16, Arc<UdpStream<C>>>;

/// Live UDP association IDs shared by an outbound and its reconnect supervisor.
/// Only the owning association may release a slot.
#[derive(Clone)]
pub struct UdpSessions<C: QuicConnection> {
	slots: Arc<Mutex<Slots<C>>>,
}

impl<C: QuicConnection> UdpSessions<C> {
	pub(crate) fn new() -> Self {
		Self { slots: Arc::default() }
	}

	/// Number of reserved IDs, including pending dissociations.
	pub fn entry_count(&self) -> u64 {
		self.slots.lock().len() as u64
	}

	pub fn contains_key(&self, id: &u16) -> bool {
		self.slots.lock().contains_key(id)
	}

	pub(crate) fn get(&self, id: &u16) -> Option<Arc<UdpStream<C>>> {
		self.slots.lock().get(id).cloned()
	}

	#[cfg(all(test, feature = "server"))]
	pub(crate) fn insert(&self, id: u16, stream: Arc<UdpStream<C>>) {
		self.slots.lock().insert(id, stream);
	}
}

pub(crate) struct AssociationOptions {
	pub mode: UdpRelayMode,
	pub replies: wind_core::udp::UdpQueueBudget,
	pub gc_interval: Duration,
	pub gc_lifetime: Duration,
}

struct RegisteredAssociation<C: QuicConnection> {
	id: u16,
	stream: Arc<UdpStream<C>>,
	connection: C,
	sessions: UdpSessions<C>,
}

pub(crate) async fn run<C: QuicConnection>(
	ctx: &AppContext,
	token: &CancellationToken,
	sessions: &UdpSessions<C>,
	counter: &AtomicU16,
	connection: C,
	options: AssociationOptions,
	local: LocalStream<impl DatagramReceiver>,
) -> eyre::Result<()> {
	let cancel = token.child_token();
	let _cancel_on_drop = cancel.clone().drop_guard();
	let shutdown = ctx.child_token();
	let sessions = sessions.clone();
	let first = counter.fetch_add(1, Ordering::SeqCst);
	// Registration and teardown run in the same tracked task. Dropping the
	// caller cancels the relay but cannot interrupt a slot update or cleanup.
	ctx.spawn(
		async move {
			let (tx, rx) = mpsc::channel(256);
			let register = RegisteredAssociation::register(first, sessions, connection, tx, &options, &cancel);
			let Some(association) = register.await? else { return Ok(()) };
			tokio::select! {
				_ = cancel.cancelled() => {}
				_ = shutdown.cancelled() => {}
				_ = association.connection.closed() => {}
				_ = association.relay(local, rx, options.gc_interval) => {}
			}
			association.finish(&shutdown).await;
			Ok(())
		}
		.in_current_span(),
	)
	.await?
}

impl<C: QuicConnection> RegisteredAssociation<C> {
	async fn register(
		first: u16,
		sessions: UdpSessions<C>,
		connection: C,
		tx: mpsc::Sender<UdpPacket>,
		options: &AssociationOptions,
		cancel: &CancellationToken,
	) -> eyre::Result<Option<Self>> {
		let mut ids = IdScan::new(first);
		while let Some(id) = ids.next() {
			if cancel.is_cancelled() {
				return Ok(None);
			}
			let inserted = {
				let mut slots = sessions.slots.lock();
				let stream = insertion(slots.get(&id), || {
					Arc::new(
						UdpStream::new(connection.clone(), id, options.replies.sender(tx.clone()))
							.with_relay_mode(options.mode)
							.with_gc_lifetime(options.gc_lifetime),
					)
				});
				if let Some(stream) = &stream {
					slots.insert(id, stream.clone());
				}
				stream
			};
			if let Some(stream) = inserted {
				info!(target: "tuic_out", "Creating new UDP association: {id:#06x}");
				return Ok(Some(Self {
					id,
					stream,
					connection,
					sessions,
				}));
			}
			// A long run of occupied IDs must not monopolize a worker.
			tokio::task::consume_budget().await;
		}
		eyre::bail!(
			"UDP association id exhausted ({} concurrent sessions on this outbound)",
			sessions.entry_count()
		)
	}

	async fn relay(
		&self,
		mut local: LocalStream<impl DatagramReceiver>,
		mut incoming: mpsc::Receiver<UdpPacket>,
		interval: Duration,
	) {
		let id = self.id;
		let mut gc = tokio::time::interval(interval);
		gc.tick().await;
		loop {
			tokio::select! {
				packet = incoming.recv() => {
					let Some(packet) = packet else { break };
					if let Err(error) = local.tx.send(packet).await {
						warn!(target: "tuic_out", "Failed to send UDP packet to local socket (assoc {id:#06x}): {error:?}");
						break;
					}
					info!(target: "tuic_out", "Received UDP packet forward to local (assoc {id:#06x})");
				}
				packet = local.rx.recv() => {
					let Some(packet) = packet else { break };
					if forward_remote_packet(&self.stream, packet, id).await.is_break() { break }
				}
				_ = gc.tick() => self.stream.collect_garbage().await,
			}
		}
	}

	async fn finish(self, shutdown: &CancellationToken) {
		// Keep the slot occupied until the original connection accepts the
		// notice or the timeout expires. Never hold the table lock over I/O.
		let id = self.id;
		let owner = Arc::as_ptr(&self.stream).addr();
		let mut notice = std::pin::pin!(async {
			tokio::select! {
				biased;
				result = self.connection.drop_udp(id) => {
					if let Err(error) = result {
						info!(target: "tuic_out", "Error dropping UDP association {id:#06x}: {error}");
					}
				}
				_ = shutdown.cancelled() => {}
				_ = tokio::time::sleep(DISSOCIATE_TIMEOUT) => {
					warn!(target: "tuic_out", "Timed out dropping UDP association {id:#06x}");
				}
			}
		});
		poll_fn(|cx| {
			let slot = self.sessions.slots.lock().get(&id).map(|v| Arc::as_ptr(v).addr());
			match poll_cleanup(slot, owner, || notice.as_mut().poll(cx).is_ready()) {
				Cleanup::Keep | Cleanup::Remove => Poll::Ready(()),
				Cleanup::Pending => Poll::Pending,
			}
		})
		.await;
	}
}

impl<C: QuicConnection> Drop for RegisteredAssociation<C> {
	fn drop(&mut self) {
		// Also release the slot when a tracked task is aborted. An old
		// generation must never remove a replacement with the same wire ID.
		let mut slots = self.sessions.slots.lock();
		if slots.get(&self.id).is_some_and(|current| Arc::ptr_eq(current, &self.stream)) {
			slots.remove(&self.id);
			crate::udp::shrink_sessions(&mut slots);
		}
	}
}

#[cfg(all(test, feature = "server"))]
mod tests {
	use super::*;
	use crate::server::tests::DummyConn;

	fn options() -> AssociationOptions {
		AssociationOptions {
			mode: UdpRelayMode::Native,
			replies: crate::proto::queue_budget(),
			gc_interval: Duration::from_secs(1),
			gc_lifetime: Duration::from_secs(30),
		}
	}

	#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
	async fn racing_registrations_wrap_without_replacing_a_live_slot() {
		let sessions = UdpSessions::new();
		let cancel = CancellationToken::new();
		let barrier = Arc::new(tokio::sync::Barrier::new(2));
		let register = || {
			let (sessions, cancel, barrier) = (sessions.clone(), cancel.clone(), barrier.clone());
			tokio::spawn(async move {
				let (tx, _rx) = mpsc::channel(1);
				barrier.wait().await;
				RegisteredAssociation::register(u16::MAX, sessions, DummyConn::default(), tx, &options(), &cancel)
					.await
					.unwrap()
					.unwrap()
			})
		};
		let (one, two) = tokio::try_join!(register(), register()).unwrap();
		let mut ids = [one.id, two.id];
		ids.sort();
		assert_eq!(ids, [0, u16::MAX]);
		one.finish(&cancel).await;
		assert!(Arc::ptr_eq(&sessions.get(&two.id).unwrap(), &two.stream));
		two.finish(&cancel).await;
		assert!(sessions.get(&0).is_none() && sessions.get(&u16::MAX).is_none());
	}

	#[tokio::test(start_paused = true)]
	async fn normal_exit_releases_its_id_when_dissociate_cannot_open_a_stream() {
		blocked_dissociate(false).await;
	}

	#[tokio::test(start_paused = true)]
	async fn abandoned_caller_releases_its_id_when_dissociate_cannot_open_a_stream() {
		blocked_dissociate(true).await;
	}

	async fn blocked_dissociate(abandon: bool) {
		let handle = wind_core::AppHandle::new();
		let ctx = handle.context();
		let token = ctx.child_token();
		let sessions = UdpSessions::new();
		let started = CancellationToken::new();
		let conn = DummyConn::with_blocked_uni(started.clone());
		let (replies, _read_replies) = mpsc::channel(1);
		let (requests, rx) = mpsc::channel(1);
		drop(requests); // End the relay normally, leaving only the remote notification pending.
		let counter = AtomicU16::new(8);
		let mut owner = Box::pin(run(
			&ctx,
			&token,
			&sessions,
			&counter,
			conn,
			options(),
			LocalStream::new(replies, rx),
		));
		tokio::select! {
			result = &mut owner => panic!("dissociation should be pending: {result:?}"),
			_ = started.cancelled() => {}
		}
		if abandon {
			drop(owner);
		} else {
			tokio::time::timeout(DISSOCIATE_TIMEOUT * 2, owner).await.unwrap().unwrap();
		}
		tokio::time::timeout(DISSOCIATE_TIMEOUT * 2, handle.wait()).await.unwrap();
		assert!(!sessions.contains_key(&8));
	}

	include!("association/tests.rs");
}
