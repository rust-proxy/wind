//! One connection owns the cache and its shared idle and fragment GC. Each
//! cached generation owns its dispatcher and reply loop.

use std::{
	sync::{Arc, Mutex, Once},
	time::Duration,
};

use moka::{future::Cache, ops::compute::Op};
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
const MAX_UDP_SESSIONS_PER_CONN: u64 = 1024;

/// Keep the combined capacity of the former reassembly and dispatch queues.
pub(super) const UDP_DISPATCH_CAPACITY: usize = 128 + 100;

pub(super) struct UdpAssociations<C: QuicConnection> {
	cache: Cache<u16, Arc<UdpSession<C>>>,
	root: CancellationToken,
	fragment_budget: Arc<Semaphore>,
	requests: UdpQueueBudget,
	replies: UdpQueueBudget,
	settings: UdpSettings,
	gc_started: Once,
}

impl<C: QuicConnection> Drop for UdpAssociations<C> {
	fn drop(&mut self) {
		// The collector has a cache handle of its own.
		self.cancel();
	}
}

pub(super) struct UdpSession<C: QuicConnection> {
	pub(super) tuic_stream: Arc<UdpStream<C>>,
	pub(super) cancel: CancellationToken,
	last_activity: Arc<Mutex<Instant>>,
}

impl<C: QuicConnection> UdpSession<C> {
	pub(super) fn touch(&self) {
		*self.last_activity.lock().unwrap() = Instant::now();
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

	fn with_capacity(parent: &CancellationToken, settings: UdpSettings, capacity: u64) -> Self {
		Self {
			cache: Cache::builder()
				.max_capacity(capacity)
				// Dissociate and capacity eviction must wake blocked senders
				// even while they still hold a reference to this generation.
				.eviction_listener(|_, session: Arc<UdpSession<C>>, _| session.cancel.cancel())
				.build(),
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

	pub(super) async fn clear(&self) {
		self.cache.invalidate_all();
		self.cache.run_pending_tasks().await;
	}

	pub(super) async fn dissociate(&self, assoc_id: u16) {
		self.cache.invalidate(&assoc_id).await;
		info!("Dissociated UDP session {}", assoc_id);
	}

	pub(super) async fn get_or_create(
		&self,
		ctx: &InboundCtx<C>,
		dispatcher: &impl SessionDispatch,
		assoc_id: u16,
	) -> Arc<UdpSession<C>> {
		// Only the winning initializer counts and starts a new association.
		let session = self
			.cache
			.get_with_by_ref(&assoc_id, async { self.start(ctx, dispatcher, assoc_id) })
			.await;
		// Start only after publication. TCP-only connections need no timer.
		self.gc_started.call_once(|| {
			spawn_connection_child(
				&ctx.tasks,
				self.root.clone(),
				sweep_sessions(self.cache.clone(), self.settings),
			);
		});
		session
	}

	fn start(&self, ctx: &InboundCtx<C>, dispatcher: &impl SessionDispatch, assoc_id: u16) -> Arc<UdpSession<C>> {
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
		let (to_outbound_tx, to_outbound_rx) = mpsc::channel::<UdpPacket>(UDP_DISPATCH_CAPACITY);
		let (from_outbound_tx, mut from_outbound_rx) = mpsc::channel::<UdpPacket>(100);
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
			last_activity: Arc::new(Mutex::new(Instant::now())),
		});
		let response_stream = session.tuic_stream.clone();
		let response_cancel = session.cancel.clone();
		let activity = session.last_activity.clone();
		let cache = self.cache.clone();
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
				*activity.lock().unwrap() = Instant::now();
			}
			// Closing the outbound drops its sender. Drain queued replies
			// before retiring this generation, also on a failed reply.
			retire(&cache, assoc_id, &activity, None).await;
		});

		let cb = dispatcher.clone();
		let replies = self.replies.clone();
		let activity = session.last_activity.clone();
		let cache = self.cache.clone();
		spawn_connection_child(&ctx.tasks, session.cancel.clone(), async move {
			if let Err(e) = cb.handle_udpstream_with_budget(udp_ctx, outbound_stream, replies).await {
				error!("UDP stream handler error (assoc {}): {}", assoc_id, e);
				retire(&cache, assoc_id, &activity, None).await;
			}
		});
		session
	}
}

// A delayed worker or GC sweep must never evict a replacement with the
// same ID. Recheck idle time under the cache key lock before removal.
async fn retire<C: QuicConnection>(
	cache: &Cache<u16, Arc<UdpSession<C>>>,
	id: u16,
	activity: &Arc<Mutex<Instant>>,
	idle: Option<Duration>,
) {
	cache
		.entry(id)
		.and_compute_with(|current| {
			let remove = current.is_some_and(|entry| {
				Arc::ptr_eq(&entry.value().last_activity, activity)
					&& idle.is_none_or(|limit| activity.lock().unwrap().elapsed() >= limit)
			});
			std::future::ready(if remove { Op::Remove } else { Op::Nop })
		})
		.await;
}

async fn sweep_sessions<C: QuicConnection>(cache: Cache<u16, Arc<UdpSession<C>>>, settings: UdpSettings) {
	let idle = (!settings.idle.is_zero()).then_some(settings.idle);
	let period = settings.fragments.interval;
	let mut timer = tokio::time::interval(idle.map_or(period, |d| period.min(d)));
	timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
	timer.tick().await;
	loop {
		timer.tick().await;
		for (id, session) in &cache {
			if idle.is_some_and(|limit| session.last_activity.lock().unwrap().elapsed() >= limit) {
				retire(&cache, *id, &session.last_activity, idle).await;
			} else {
				session.tuic_stream.collect_garbage().await;
			}
			tokio::task::consume_budget().await;
		}
	}
}

#[cfg(test)]
mod tests {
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
		let quiet = sessions.get_or_create(&ctx, &cb, 1).await;
		let busy = sessions.get_or_create(&ctx, &cb, 2).await;
		tokio::time::sleep(Duration::from_secs(40)).await;
		busy.touch();
		tokio::time::sleep(Duration::from_secs(30)).await;
		assert!(quiet.cancel.is_cancelled());
		assert!(!busy.cancel.is_cancelled());
		let fresh = sessions.get_or_create(&ctx, &cb, 1).await;
		retire(&sessions.cache, 1, &quiet.last_activity, None).await;
		assert!(Arc::ptr_eq(&fresh, &sessions.cache.get(&1).await.unwrap()));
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
		let session = ctx.udp_sessions.get_or_create(&ctx, &cb, 1).await;
		tokio::time::sleep(Duration::from_secs(120)).await;
		assert!(!session.cancel.is_cancelled());
		ctx.udp_sessions.dissociate(1).await;
		assert!(session.cancel.is_cancelled());
	}

	#[tokio::test(start_paused = true)]
	async fn outbound_exit_releases_the_id_without_dissociate() {
		// The fixture's recording sink has no receiver, so it returns
		// immediately after the first packet.
		let (ctx, cb) = udp_session_fixture();
		let old = ctx.udp_sessions.get_or_create(&ctx, &cb, 7).await;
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
		let next = ctx.udp_sessions.get_or_create(&ctx, &cb, 7).await;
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
		let first = sessions.get_or_create(&ctx, &cb, 1).await;
		tokio::time::sleep(interval / 2).await;
		let second = sessions.get_or_create(&ctx, &cb, 2).await;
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
		let old = ctx.udp_sessions.get_or_create(&ctx, &cb, 7).await;
		leave_incomplete_group(&old, 7).await;
		tokio::time::sleep(interval / 2).await;
		ctx.udp_sessions.dissociate(7).await;
		let replacement = ctx.udp_sessions.get_or_create(&ctx, &cb, 7).await;
		leave_incomplete_group(&replacement, 7).await;
		tokio::time::sleep(interval * 3 / 4).await;
		assert_eq!(old.tuic_stream.incomplete_group_count_without_cleanup(), 1);
		assert_eq!(replacement.tuic_stream.incomplete_group_count_without_cleanup(), 0);
		drop(ctx.udp_sessions);
		ctx.tasks.close();
		tokio::time::timeout(Duration::from_secs(1), ctx.tasks.wait()).await.unwrap();
	}

	#[tokio::test]
	async fn concurrent_udp_session_misses_count_one_request_per_generation() {
		let (mut ctx, cb) = udp_session_fixture();
		let user = ctx.user().unwrap();
		let stats = Arc::new(StatsCollector::new());
		ctx.hooks.stats = Some(stats.clone());

		// Both first packets must miss before either can insert.
		let mut blocker = Box::pin(ctx.udp_sessions.cache.entry(7).or_insert_with(std::future::pending()));
		assert!(futures_util::poll!(&mut blocker).is_pending());
		let mut first = Box::pin(ctx.udp_sessions.get_or_create(&ctx, &cb, 7));
		let mut second = Box::pin(ctx.udp_sessions.get_or_create(&ctx, &cb, 7));
		assert!(futures_util::poll!(&mut first).is_pending());
		assert!(futures_util::poll!(&mut second).is_pending());
		drop(blocker);
		let (first, second) = tokio::join!(first, second);
		assert!(Arc::ptr_eq(&first, &second));
		assert_eq!(stats.snapshot_user(&user).unwrap().request_count, 1);

		ctx.udp_sessions.dissociate(7).await;
		let replacement = ctx.udp_sessions.get_or_create(&ctx, &cb, 7).await;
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
		let first = sessions.get_or_create(&ctx, &cb, 1).await;
		let second = sessions.get_or_create(&ctx, &cb, 2).await;
		sessions.cache.run_pending_tasks().await;
		// Moka may admit either entry. Keep both references live across
		// eviction.
		assert_ne!(first.cancel.is_cancelled(), second.cancel.is_cancelled());
		sessions.cancel();
	}

	#[tokio::test]
	async fn dropping_an_unpublished_udp_session_stops_all_its_tasks() {
		let (ctx, cb) = udp_session_fixture();
		let session = ctx.udp_sessions.start(&ctx, &cb, 7);
		let cancel = session.cancel.clone();
		assert!(!ctx.tasks.is_empty());
		drop(session);
		assert!(cancel.is_cancelled());
		ctx.tasks.close();
		tokio::time::timeout(Duration::from_secs(1), ctx.tasks.wait()).await.unwrap();
	}
}
