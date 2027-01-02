//! One connection owns the session table and its shared idle and fragment GC.
//! Each generation owns its dispatcher and reply loop.

use std::sync::{Arc, Once};

use hashlink::{LinkedHashMap, linked_hash_map::Entry::Occupied};
use parking_lot::Mutex;
use tokio::{
	sync::{Semaphore, mpsc},
	time::Instant,
};
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};
use wind_core::{
	FlowContext, Protocol, SessionDispatch,
	rule::NetworkType,
	udp::{UdpChannels, UdpPacket, UdpQueueBudget},
};
use wind_quic::QuicConnection;

use super::{InboundCtx, UdpSettings, spawn_connection_child};
use crate::proto::UdpStream;

/// Each association owns channels, a dispatcher and a reply loop.
const MAX_UDP_SESSIONS_PER_CONN: usize = 1024;

/// Keep the combined capacity of the former reassembly and dispatch queues.
pub(super) const UDP_DISPATCH_CAPACITY: usize = 128 + 100;

pub(super) struct UdpAssociations<C: QuicConnection> {
	table: Arc<SessionTable<C>>,
	capacity: usize,
	root: CancellationToken,
	fragment_budget: Arc<Semaphore>,
	requests: UdpQueueBudget,
	replies: UdpQueueBudget,
	settings: UdpSettings,
	gc_started: Once,
}

impl<C: QuicConnection> Drop for UdpAssociations<C> {
	fn drop(&mut self) {
		// The collector has a table handle of its own.
		self.cancel();
	}
}

pub(super) struct UdpSession<C: QuicConnection> {
	pub(super) tuic_stream: Arc<UdpStream<C>>,
	pub(super) cancel: CancellationToken,
}

struct Entry<C: QuicConnection> {
	session: Arc<UdpSession<C>>,
	last_activity: Instant,
}

/// Front is the least recently active session. Updating time and ordering
/// under the same lock lets the idle sweep stop at the first live entry.
type SessionTable<C> = Mutex<LinkedHashMap<u16, Entry<C>>>;

fn touch<C: QuicConnection>(table: &SessionTable<C>, id: u16, stream: &Arc<UdpStream<C>>) {
	let mut entries = table.lock();
	if let Occupied(mut entry) = entries.entry(id)
		&& Arc::ptr_eq(&entry.get().session.tuic_stream, stream)
	{
		entry.get_mut().last_activity = Instant::now();
		entry.to_back();
	}
}

impl<C: QuicConnection> Drop for UdpSession<C> {
	fn drop(&mut self) {
		// An interrupted insert can lose its last owner before eviction.
		// Session workers retain only the stream and token.
		self.cancel.cancel();
	}
}

impl<C: QuicConnection> UdpAssociations<C> {
	pub(super) fn new(parent: &CancellationToken, settings: UdpSettings) -> Self {
		Self::with_capacity(parent, settings, MAX_UDP_SESSIONS_PER_CONN)
	}

	fn with_capacity(parent: &CancellationToken, settings: UdpSettings, capacity: usize) -> Self {
		Self {
			table: Arc::default(),
			capacity,
			root: parent.child_token(),
			fragment_budget: crate::udp::connection_budget(),
			requests: crate::proto::queue_budget(),
			replies: crate::proto::queue_budget(),
			settings,
			gc_started: Once::new(),
		}
	}

	pub(super) fn cancel(&self) {
		self.root.cancel();
	}

	pub(super) fn clear(&self) {
		let removed = std::mem::take(&mut *self.table.lock());
		for (_, entry) in removed {
			entry.session.cancel.cancel();
		}
	}

	pub(super) fn dissociate(&self, assoc_id: u16) {
		let removed = self.table.lock().remove(&assoc_id);
		if let Some(entry) = removed {
			entry.session.cancel.cancel();
		}
		info!("Dissociated UDP session {}", assoc_id);
	}

	pub(super) fn touch(&self, id: u16, session: &UdpSession<C>) {
		touch(&self.table, id, &session.tuic_stream);
	}

	pub(super) fn get_or_create(
		&self,
		ctx: &InboundCtx<C>,
		dispatcher: &impl SessionDispatch,
		assoc_id: u16,
	) -> Arc<UdpSession<C>> {
		// Publish one generation atomically. Cancellation, stats, and spawning
		// workers happen outside the lock. Early packets can queue immediately.
		let (session, outbound, replies, evicted) = {
			let mut entries = self.table.lock();
			if let Some(entry) = entries.get(&assoc_id) {
				return entry.session.clone();
			}
			let (session, outbound, replies) = self.prepare(ctx, assoc_id);
			let evicted = if entries.len() == self.capacity {
				entries.pop_front()
			} else {
				None
			};
			entries.insert(
				assoc_id,
				Entry {
					session: session.clone(),
					last_activity: Instant::now(),
				},
			);
			(session, outbound, replies, evicted)
		};
		if let Some((_, old)) = evicted {
			old.session.cancel.cancel();
		}
		self.start(ctx, dispatcher, assoc_id, &session, outbound, replies);
		self.gc_started.call_once(|| {
			spawn_connection_child(
				&ctx.tasks,
				self.root.clone(),
				sweep_sessions(self.table.clone(), self.settings),
			);
		});
		session
	}

	fn prepare(&self, ctx: &InboundCtx<C>, assoc_id: u16) -> (Arc<UdpSession<C>>, UdpChannels, mpsc::Receiver<UdpPacket>) {
		let (to_outbound_tx, to_outbound_rx) = mpsc::channel::<UdpPacket>(UDP_DISPATCH_CAPACITY);
		let (from_outbound_tx, from_outbound_rx) = mpsc::channel::<UdpPacket>(100);
		let outbound_stream = UdpChannels {
			tx: from_outbound_tx,
			rx: to_outbound_rx,
		};

		// UdpStream falls back to uni streams for peers without DATAGRAM
		// support.
		let session = Arc::new(UdpSession {
			tuic_stream: Arc::new(
				UdpStream::new(ctx.conn.clone(), assoc_id, self.requests.sender(to_outbound_tx))
					.with_gc_lifetime(self.settings.fragments.lifetime)
					.with_fragment_budget(self.fragment_budget.clone()),
			),
			cancel: self.root.child_token(),
		});
		(session, outbound_stream, from_outbound_rx)
	}

	fn start(
		&self,
		ctx: &InboundCtx<C>,
		dispatcher: &impl SessionDispatch,
		assoc_id: u16,
		session: &UdpSession<C>,
		outbound_stream: UdpChannels,
		mut from_outbound_rx: mpsc::Receiver<UdpPacket>,
	) {
		info!("Creating new UDP session for assoc_id {}", assoc_id);
		let user = ctx.user();
		if let (Some(stats), Some(user)) = (&ctx.hooks.stats, &user) {
			stats.record_request(user);
		}

		// The dispatcher stamps the first packet's real target before routing.
		let udp_ctx = FlowContext {
			target: wind_core::types::TargetAddr::IPv4(std::net::Ipv4Addr::UNSPECIFIED, 0),
			network: NetworkType::Udp,
			source: Some(ctx.conn_info.remote_addr),
			inbound_tag: ctx.inbound_tag.clone(),
			protocol: Protocol::Tuic,
			user,
			inbound_port: None,
			inbound_type: None,
		};
		let response_stream = session.tuic_stream.clone();
		let response_cancel = session.cancel.clone();
		let table = self.table.clone();
		// Flow control can stall a send as well as the channel read.
		spawn_connection_child(&ctx.tasks, response_cancel.clone(), async move {
			while let Some(packet) = from_outbound_rx.recv().await {
				// Native sends can drain the queue without yielding.
				if response_cancel.is_cancelled() {
					break;
				}
				if let Err(e) = response_stream.send_packet(packet).await {
					warn!("Failed to send UDP response (assoc {}): {}", assoc_id, e);
					break;
				}
				touch(&table, assoc_id, &response_stream);
			}
			// Closing the outbound drops its sender. Drain queued replies
			// before retiring this generation, also on a failed reply.
			retire(&table, assoc_id, &response_stream);
		});

		let cb = dispatcher.clone();
		let replies = self.replies.clone();
		let stream = session.tuic_stream.clone();
		let table = self.table.clone();
		spawn_connection_child(&ctx.tasks, session.cancel.clone(), async move {
			if let Err(e) = cb.handle_udpstream_with_budget(udp_ctx, outbound_stream, replies).await {
				error!("UDP stream handler error (assoc {}): {}", assoc_id, e);
				retire(&table, assoc_id, &stream);
			}
		});
	}
}

// Stale workers must not retire a replacement with the same wire ID.
fn retire<C: QuicConnection>(table: &SessionTable<C>, id: u16, stream: &Arc<UdpStream<C>>) {
	let removed = {
		let mut entries = table.lock();
		match entries.entry(id) {
			Occupied(entry) if Arc::ptr_eq(&entry.get().session.tuic_stream, stream) => entry.remove(),
			_ => return,
		}
	};
	removed.session.cancel.cancel();
}

async fn sweep_sessions<C: QuicConnection>(table: Arc<SessionTable<C>>, settings: UdpSettings) {
	let idle = (!settings.idle.is_zero()).then_some(settings.idle);
	let period = settings.fragments.interval;
	let mut timer = tokio::time::interval(idle.map_or(period, |d| period.min(d)));
	timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
	timer.tick().await;
	loop {
		timer.tick().await;
		let mut expired = Vec::new();
		let live = {
			let mut entries = table.lock();
			if let Some(limit) = idle {
				while entries
					.front()
					.is_some_and(|(_, entry)| entry.last_activity.elapsed() >= limit)
				{
					if let Some((_, entry)) = entries.pop_front() {
						expired.push(entry.session);
					}
				}
			}
			crate::udp::shrink_sessions(&mut entries);
			// Don't pin other sessions across asynchronous fragment collection.
			entries
				.values()
				.map(|entry| Arc::downgrade(&entry.session))
				.collect::<Vec<_>>()
		};
		for session in expired {
			session.cancel.cancel();
		}
		for weak in live {
			if let Some(session) = weak.upgrade() {
				session.tuic_stream.collect_garbage().await;
			}
			tokio::task::consume_budget().await;
		}
	}
}

#[cfg(test)]
mod tests {
	use std::time::Duration;

	use wind_core::StatsCollector;

	use super::{
		super::{FragmentGc, tests::udp_session_fixture},
		*,
	};

	// The buffer uses std::time. Zero expires groups on the first explicit
	// sweep, so only the Tokio interval needs to advance.
	const TEST_GC: FragmentGc = FragmentGc {
		interval: Duration::from_secs(10),
		lifetime: Duration::ZERO,
	};

	async fn leave_incomplete_group<C: QuicConnection>(session: &UdpSession<C>, id: u16) {
		let target = wind_core::types::TargetAddr::IPv4(std::net::Ipv4Addr::LOCALHOST, 9);
		let stream = &session.tuic_stream;
		assert!(
			stream
				.process_fragment(id, 1, 2, 0, "part".into(), None, target)
				.await
				.is_none()
		);
		assert_eq!(stream.incomplete_group_count_without_cleanup(), 1);
	}

	#[tokio::test(start_paused = true)]
	async fn idle_sweep_reclaims_only_quiet_generations() {
		let (ctx, cb) = udp_session_fixture();
		let sessions = &ctx.udp_sessions;
		let quiet = sessions.get_or_create(&ctx, &cb, 1);
		let busy = sessions.get_or_create(&ctx, &cb, 2);
		tokio::time::sleep(Duration::from_secs(40)).await;
		sessions.touch(2, &busy);
		tokio::time::sleep(Duration::from_secs(30)).await;
		assert!(quiet.cancel.is_cancelled());
		assert!(!busy.cancel.is_cancelled());
		let fresh = sessions.get_or_create(&ctx, &cb, 1);
		retire(&sessions.table, 1, &quiet.tuic_stream);
		assert!(Arc::ptr_eq(&fresh, &sessions.table.lock().get(&1).unwrap().session));
		tokio::time::sleep(Duration::from_secs(40)).await;
		assert!(busy.cancel.is_cancelled());
		assert!(!fresh.cancel.is_cancelled());
		ctx.conn_cancel.cancel();
		ctx.tasks.close();
		ctx.tasks.wait().await;
	}

	#[tokio::test(start_paused = true)]
	async fn disabled_idle_timeout_keeps_the_association_until_dissociate() {
		let (mut ctx, cb) = udp_session_fixture();
		ctx.udp_sessions.settings.idle = Duration::ZERO;
		let session = ctx.udp_sessions.get_or_create(&ctx, &cb, 1);
		tokio::time::sleep(Duration::from_secs(120)).await;
		assert!(!session.cancel.is_cancelled());
		ctx.udp_sessions.dissociate(1);
		assert!(session.cancel.is_cancelled());
	}

	#[tokio::test(start_paused = true)]
	async fn outbound_exit_releases_the_id_without_dissociate() {
		// The fixture's recording sink has no receiver, so it returns
		// immediately after the first packet.
		let (ctx, cb) = udp_session_fixture();
		let old = ctx.udp_sessions.get_or_create(&ctx, &cb, 7);
		old.tuic_stream
			.receive_packet(UdpPacket {
				source: None,
				target: wind_core::types::TargetAddr::IPv4(std::net::Ipv4Addr::LOCALHOST, 9),
				payload: "test".into(),
			})
			.await
			.unwrap();
		tokio::time::timeout(Duration::from_secs(1), old.cancel.cancelled())
			.await
			.unwrap();
		let next = ctx.udp_sessions.get_or_create(&ctx, &cb, 7);
		assert!(!Arc::ptr_eq(&next, &old));
		assert!(!next.cancel.is_cancelled());
	}

	#[tokio::test(start_paused = true)]
	async fn udp_fragment_gc_sweeps_all_live_sessions_on_one_connection_timer() {
		let (mut ctx, cb) = udp_session_fixture();
		ctx.udp_sessions.settings.fragments = TEST_GC;
		let interval = TEST_GC.interval;
		let sessions = &ctx.udp_sessions;
		let budget = sessions.fragment_budget.available_permits();
		assert!(ctx.tasks.is_empty());
		let first = sessions.get_or_create(&ctx, &cb, 1);
		tokio::time::sleep(interval / 2).await;
		let second = sessions.get_or_create(&ctx, &cb, 2);
		assert_eq!(ctx.tasks.len(), 2 * 2 + 1, "two workers per session and one shared GC");

		leave_incomplete_group(&first, 1).await;
		leave_incomplete_group(&second, 2).await;
		assert!(sessions.fragment_budget.available_permits() < budget);
		tokio::time::sleep(interval / 4).await;
		for session in [&first, &second] {
			assert_eq!(session.tuic_stream.incomplete_group_count_without_cleanup(), 1);
		}
		// Past the first tick, before a timer started by session 2 could fire.
		tokio::time::sleep(interval / 2).await;
		for session in [&first, &second] {
			assert_eq!(session.tuic_stream.incomplete_group_count_without_cleanup(), 0);
		}
		assert_eq!(sessions.fragment_budget.available_permits(), budget);

		ctx.conn_cancel.cancel();
		ctx.tasks.close();
		tokio::time::timeout(Duration::from_secs(1), ctx.tasks.wait()).await.unwrap();
	}

	#[tokio::test(start_paused = true)]
	async fn udp_fragment_gc_follows_id_reuse_and_stops_on_owner_drop() {
		let (mut ctx, cb) = udp_session_fixture();
		ctx.udp_sessions.settings.fragments = TEST_GC;
		let interval = TEST_GC.interval;
		let old = ctx.udp_sessions.get_or_create(&ctx, &cb, 7);
		leave_incomplete_group(&old, 7).await;
		tokio::time::sleep(interval / 2).await;
		ctx.udp_sessions.dissociate(7);
		let replacement = ctx.udp_sessions.get_or_create(&ctx, &cb, 7);
		leave_incomplete_group(&replacement, 7).await;
		tokio::time::sleep(interval * 3 / 4).await;
		assert_eq!(old.tuic_stream.incomplete_group_count_without_cleanup(), 1);
		assert_eq!(replacement.tuic_stream.incomplete_group_count_without_cleanup(), 0);
		drop(ctx.udp_sessions);
		ctx.tasks.close();
		tokio::time::timeout(Duration::from_secs(1), ctx.tasks.wait()).await.unwrap();
	}

	#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
	async fn concurrent_udp_session_misses_count_one_request_per_generation() {
		let (mut ctx, cb) = udp_session_fixture();
		let user = ctx.user().unwrap();
		let stats = Arc::new(StatsCollector::new());
		ctx.hooks.stats = Some(stats.clone());

		let ctx = Arc::new(ctx);
		let barrier = Arc::new(tokio::sync::Barrier::new(2));
		let create = || {
			let (ctx, cb, barrier) = (ctx.clone(), cb.clone(), barrier.clone());
			tokio::spawn(async move {
				barrier.wait().await;
				ctx.udp_sessions.get_or_create(&ctx, &cb, 7)
			})
		};
		let (first, second) = tokio::try_join!(create(), create()).unwrap();
		assert!(Arc::ptr_eq(&first, &second));
		assert_eq!(stats.snapshot_user(&user).unwrap().request_count, 1);

		ctx.udp_sessions.dissociate(7);
		let replacement = ctx.udp_sessions.get_or_create(&ctx, &cb, 7);
		assert!(!Arc::ptr_eq(&first, &replacement));
		assert!(first.cancel.is_cancelled());
		drop((first, second));
		assert!(!replacement.cancel.is_cancelled());
		assert_eq!(stats.snapshot_user(&user).unwrap().request_count, 2);
		ctx.udp_sessions.cancel();
		assert!(replacement.cancel.is_cancelled());
	}

	#[tokio::test]
	async fn eviction_cancels_only_the_removed_udp_session() {
		let (mut ctx, cb) = udp_session_fixture();
		ctx.udp_sessions = UdpAssociations::with_capacity(&ctx.conn_cancel, UdpSettings::default(), 1);
		let sessions = &ctx.udp_sessions;
		let first = sessions.get_or_create(&ctx, &cb, 1);
		let second = sessions.get_or_create(&ctx, &cb, 2);
		assert!(first.cancel.is_cancelled());
		assert!(!second.cancel.is_cancelled());
		assert_eq!(sessions.table.lock().len(), 1);
		sessions.cancel();
	}

	#[tokio::test]
	async fn capacity_uses_last_activity_and_ignores_stale_replies() {
		let (mut ctx, cb) = udp_session_fixture();
		ctx.udp_sessions = UdpAssociations::with_capacity(&ctx.conn_cancel, UdpSettings::default(), 2);
		let sessions = &ctx.udp_sessions;
		let first = sessions.get_or_create(&ctx, &cb, 1);
		let second = sessions.get_or_create(&ctx, &cb, 2);
		sessions.touch(1, &first);
		let third = sessions.get_or_create(&ctx, &cb, 3);
		assert!(second.cancel.is_cancelled());
		assert!(!first.cancel.is_cancelled());

		let replacement = sessions.get_or_create(&ctx, &cb, 2);
		assert!(first.cancel.is_cancelled());
		touch(&sessions.table, 3, &third.tuic_stream);
		// A delayed response from the old ID 2 must not promote its
		// replacement.
		touch(&sessions.table, 2, &second.tuic_stream);
		retire(&sessions.table, 2, &second.tuic_stream);
		assert!(!replacement.cancel.is_cancelled());
		let fourth = sessions.get_or_create(&ctx, &cb, 4);
		assert!(replacement.cancel.is_cancelled());
		assert!(!third.cancel.is_cancelled());
		sessions.clear();
		assert!(third.cancel.is_cancelled() && fourth.cancel.is_cancelled());
		assert!(sessions.table.lock().is_empty());
	}

	#[tokio::test(start_paused = true)]
	async fn sweep_reclaims_spare_capacity_after_dissociation() {
		let (ctx, cb) = udp_session_fixture();
		let sessions = &ctx.udp_sessions;
		assert_eq!(sessions.table.lock().capacity(), 0);
		let session = sessions.get_or_create(&ctx, &cb, 1);
		sessions.table.lock().reserve(128);
		sessions.dissociate(1);
		assert!(session.cancel.is_cancelled());
		assert!(sessions.table.lock().capacity() >= 128);
		tokio::time::sleep(sessions.settings.fragments.interval * 2).await;
		assert_eq!(sessions.table.lock().capacity(), 0);
	}

	#[tokio::test]
	async fn dropping_an_unpublished_udp_session_stops_all_its_tasks() {
		let (ctx, cb) = udp_session_fixture();
		let (session, outbound, replies) = ctx.udp_sessions.prepare(&ctx, 7);
		ctx.udp_sessions.start(&ctx, &cb, 7, &session, outbound, replies);
		let cancel = session.cancel.clone();
		assert!(!ctx.tasks.is_empty());
		drop(session);
		assert!(cancel.is_cancelled());
		ctx.tasks.close();
		tokio::time::timeout(Duration::from_secs(1), ctx.tasks.wait()).await.unwrap();
	}
}
