//! One connection owns the cache. Each cached generation owns its task
//! lifetime.

use std::{sync::Arc, time::Duration};

use moka::future::Cache;
use tokio::sync::{Semaphore, mpsc};
use tokio_util::sync::CancellationToken;
use tracing::{Instrument as _, error, info, warn};
use wind_core::{
	FlowContext, Protocol, SessionDispatch,
	rule::NetworkType,
	udp::{UdpChannels, UdpPacket},
};
use wind_quic::QuicConnection;

use super::{FragmentGc, InboundCtx, spawn_connection_child};
use crate::proto::UdpStream;

/// Each association owns channels, a dispatcher, a reply loop and a GC task.
const MAX_UDP_SESSIONS_PER_CONN: u64 = 1024;

/// Keep the combined capacity of the former reassembly and dispatch queues.
pub(super) const UDP_DISPATCH_CAPACITY: usize = 128 + 100;

pub(super) struct UdpAssociations<C: QuicConnection> {
	cache: Cache<u16, Arc<UdpSession<C>>>,
	root: CancellationToken,
	fragment_budget: Arc<Semaphore>,
	fragment_gc: FragmentGc,
}

pub(super) struct UdpSession<C: QuicConnection> {
	pub(super) tuic_stream: Arc<UdpStream<C>>,
	pub(super) cancel: CancellationToken,
}

impl<C: QuicConnection> Drop for UdpSession<C> {
	fn drop(&mut self) {
		// An interrupted insert can lose its last owner before eviction.
		// Tasks hold the stream and token, never this session or its cache.
		self.cancel.cancel();
	}
}

impl<C: QuicConnection> UdpAssociations<C> {
	pub(super) fn new(parent: &CancellationToken, fragment_gc: FragmentGc) -> Self {
		Self::with_capacity(parent, fragment_gc, MAX_UDP_SESSIONS_PER_CONN)
	}

	fn with_capacity(parent: &CancellationToken, fragment_gc: FragmentGc, capacity: u64) -> Self {
		Self {
			cache: Cache::builder()
				.max_capacity(capacity)
				// Dissociate and capacity eviction must wake blocked senders
				// even while they still hold a reference to this generation.
				.eviction_listener(|_, session: Arc<UdpSession<C>>, _| session.cancel.cancel())
				.build(),
			root: parent.child_token(),
			fragment_budget: crate::udp::connection_budget(),
			fragment_gc,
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
		self.cache
			.get_with_by_ref(&assoc_id, async { self.start(ctx, dispatcher, assoc_id) })
			.await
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
				UdpStream::new(ctx.conn.clone(), assoc_id, to_outbound_tx)
					.with_gc_lifetime(self.fragment_gc.lifetime)
					.with_fragment_budget(self.fragment_budget.clone()),
			),
			cancel: self.root.child_token(),
		});
		ctx.tasks.spawn(
			run_udp_fragment_gc(
				Arc::downgrade(&session.tuic_stream),
				session.cancel.clone(),
				self.fragment_gc.interval,
			)
			.in_current_span(),
		);

		let response_stream = session.tuic_stream.clone();
		// Flow control can stall a send as well as the channel read.
		spawn_connection_child(&ctx.tasks, session.cancel.clone(), async move {
			while let Some(packet) = from_outbound_rx.recv().await {
				if let Err(e) = response_stream.send_packet(packet).await {
					warn!("Failed to send UDP response (assoc {}): {}", assoc_id, e);
					break;
				}
			}
		});

		let cb = dispatcher.clone();
		spawn_connection_child(&ctx.tasks, session.cancel.clone(), async move {
			if let Err(e) = cb.handle_udpstream(udp_ctx, outbound_stream).await {
				error!("UDP stream handler error (assoc {}): {}", assoc_id, e);
			}
		});
		session
	}
}

/// Sweep incomplete groups without pinning the stream between ticks.
pub(super) async fn run_udp_fragment_gc<C: QuicConnection>(
	stream: std::sync::Weak<UdpStream<C>>,
	cancel: CancellationToken,
	interval: Duration,
) {
	let mut gc_interval = tokio::time::interval(interval);
	gc_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
	gc_interval.tick().await; // The first tick resolves immediately.
	loop {
		tokio::select! {
			biased;
			_ = cancel.cancelled() => break,
			_ = gc_interval.tick() => {
				match stream.upgrade() {
					Some(stream) => stream.collect_garbage().await,
					None => break,
				}
			},
		}
	}
}

#[cfg(test)]
mod tests {
	use wind_core::StatsCollector;

	use super::{super::tests::udp_session_fixture, *};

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
		ctx.udp_sessions = UdpAssociations::with_capacity(&ctx.conn_cancel, FragmentGc::default(), 1);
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
