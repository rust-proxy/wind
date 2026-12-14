//! Bevy-style `App` / `Plugin` builder for assembling a `wind` runtime.
//!
//! Register outbounds, a router, inbound factories, and [`hooks`](crate::hooks)
//! (auth / traffic / connection management), optionally grouped into
//! [`Plugin`]s, then [`App::run`] wires a [`Dispatcher`], spawns every inbound,
//! and drives traffic reporting and graceful shutdown.
//!
//! The `App` is generic over the concrete [`Router`] type so the router is
//! dispatched statically (no vtable). Application crates typically wrap their
//! router in an `enum` (with a hand-written `Router` impl) so a single App type
//! can switch between routing policies without boxing.
//!
//! Inbounds are supplied as factory closures so the finalized [`InboundHooks`]
//! bundle can be threaded into each one's opts at `run` time — this keeps the
//! builder decoupled from the concrete protocol crates (no circular deps).

use std::{collections::HashMap, future::Future, sync::Arc, time::Duration};

use bytesize::ByteSize;
use eyre::WrapErr;
use tokio::time::{Instant, timeout_at};
use tracing::{error, info, warn};

use crate::{
	AbstractInbound, AppContext, Dispatcher, Outbound, Router, RunningInbound,
	hooks::{
		ConnectionHooks, FanOutConnectionHooks, InboundHooks, StatsCollector, TrafficSink, TuicAuthenticator,
		UserPassAuthenticator, UserTraffic,
	},
};

type InboundFactory<R> = Box<dyn FnOnce(InboundHooks, Arc<AppContext>) -> Box<dyn AbstractInbound<R>> + Send>;

/// How long [`App::run`] waits for in-flight tasks after cancelling the context
/// token, unless overridden with [`App::set_shutdown_timeout`].
const DEFAULT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);

/// A composable unit of configuration, applied to the [`App`] via
/// [`App::add_plugin`].
///
/// The `build` method is async so plugins can perform I/O (DNS, QUIC
/// handshakes, etc.) during construction.  It is called once, immediately
/// inside [`App::add_plugin`].
pub trait Plugin<R: Router> {
	fn build(self, app: App<R>) -> impl Future<Output = eyre::Result<App<R>>> + Send;
}

/// The runtime builder. Construct with [`App::new`], register everything, then
/// [`App::run`].
pub struct App<R: Router> {
	ctx: Arc<AppContext>,
	outbounds: HashMap<String, Arc<dyn Outbound>>,
	router: Option<R>,
	sniffer: Option<Arc<crate::sniff::TlsSniffer>>,
	tuic_auth: Option<Arc<dyn TuicAuthenticator>>,
	userpass_auth: Option<Arc<dyn UserPassAuthenticator>>,
	conn_hooks: Vec<Arc<dyn ConnectionHooks>>,
	traffic_sink: Option<Arc<dyn TrafficSink>>,
	/// Externally-owned collector shared with e.g. a REST API. When set, the
	/// inbound hooks and any flush task write into this exact instance instead
	/// of a private one created inside [`App::run`].
	stats_collector: Option<Arc<StatsCollector>>,
	flush_interval: Duration,
	sample_interval: Duration,
	shutdown_timeout: Duration,
	inbounds: Vec<(Option<String>, InboundFactory<R>)>,
	running_inbounds: Vec<RunningInbound>,
}

impl<R: Router> Default for App<R> {
	fn default() -> Self {
		Self::new()
	}
}

impl<R: Router> App<R> {
	pub fn new() -> Self {
		Self {
			ctx: Arc::new(AppContext::default()),
			outbounds: HashMap::new(),
			router: None,
			sniffer: None,
			tuic_auth: None,
			userpass_auth: None,
			conn_hooks: Vec::new(),
			traffic_sink: None,
			stats_collector: None,
			flush_interval: Duration::from_secs(60),
			sample_interval: InboundHooks::default().sample_interval,
			shutdown_timeout: DEFAULT_SHUTDOWN_TIMEOUT,
			inbounds: Vec::new(),
			running_inbounds: Vec::new(),
		}
	}

	/// The shared [`AppContext`] (task tracker + cancellation token). Pass
	/// `app.context().clone()` to anything that needs to spawn or be cancelled
	/// alongside the App.
	pub fn context(&self) -> &Arc<AppContext> {
		&self.ctx
	}

	pub async fn add_plugin(self, plugin: impl Plugin<R>) -> eyre::Result<Self> {
		let ctx = self.ctx.clone();
		let timeout = self.shutdown_timeout;
		let traffic = self.traffic_sink.clone().zip(self.stats_collector.clone());
		let result = plugin.build(self).await;
		if result.is_err() {
			// A failed build consumes the App, including any early listeners.
			if let Err(err) = shutdown(&ctx, timeout, &mut [], std::future::ready(()), traffic.as_ref()).await {
				error!(%err, "shutdown after plugin failure was incomplete");
			}
		}
		result
	}

	pub fn add_outbound(mut self, name: impl Into<String>, handler: Arc<dyn Outbound>) -> Self {
		self.outbounds.insert(name.into(), handler);
		self
	}

	pub fn set_tls_sniffer(mut self, sniffer: Option<Arc<crate::sniff::TlsSniffer>>) -> Self {
		self.sniffer = sniffer;
		self
	}

	pub fn set_router(mut self, router: R) -> Self {
		self.router = Some(router);
		self
	}

	pub fn set_tuic_authenticator(mut self, auth: Arc<dyn TuicAuthenticator>) -> Self {
		self.tuic_auth = Some(auth);
		self
	}

	pub fn set_userpass_authenticator(mut self, auth: Arc<dyn UserPassAuthenticator>) -> Self {
		self.userpass_auth = Some(auth);
		self
	}

	pub fn add_connection_hooks(mut self, hooks: Arc<dyn ConnectionHooks>) -> Self {
		self.conn_hooks.push(hooks);
		self
	}

	/// Register the traffic reporting sink. Setting it enables per-user stats
	/// collection (a shared [`StatsCollector`] + the periodic flush task),
	/// unless a collector was injected via [`App::set_stats_collector`].
	pub fn set_traffic_sink(mut self, sink: Arc<dyn TrafficSink>) -> Self {
		self.traffic_sink = Some(sink);
		self
	}

	/// Share an externally-owned [`StatsCollector`] (e.g. one handed to a REST
	/// API or metrics endpoint) with the runtime. The collector injected here
	/// is used as the inbound hooks' `stats` handle and, when a sink is also
	/// registered, as the data source of the periodic flush task — so the App,
	/// the [`TrafficSink`], the inbound hooks, and any external reader all see
	/// the same counters. Without an injection, stats stay enabled iff a sink
	/// was registered (a private collector is created inside [`App::run`]).
	pub fn set_stats_collector(mut self, stats: Arc<StatsCollector>) -> Self {
		self.stats_collector = Some(stats);
		self
	}

	/// Cadence for the periodic traffic-stats flush to the sink (default 60s).
	///
	/// This does not change the frequency of per-connection sampling.
	pub fn set_flush_interval(mut self, interval: Duration) -> Self {
		self.flush_interval = interval;
		self
	}

	/// Cadence at which each inbound samples traffic into the shared
	/// [`StatsCollector`] (default 60s), independently of periodic reports.
	pub fn set_sample_interval(mut self, interval: Duration) -> Self {
		self.sample_interval = interval;
		self
	}

	/// Total time for in-flight reports, connection handlers and the final
	/// traffic flush after cancellation (default 10s).
	///
	/// Once the deadline passes, `run` returns an error. A task that ignores
	/// cancellation may still be running when the caller regains control.
	/// Tasks that finish earlier are not delayed: the deadline is an upper
	/// bound, not a fixed wait.
	pub fn set_shutdown_timeout(mut self, timeout: Duration) -> Self {
		self.shutdown_timeout = timeout;
		self
	}

	pub fn add_inbound_with<I, F>(mut self, factory: F) -> Self
	where
		I: AbstractInbound<R> + Send + Sync + 'static,
		F: FnOnce(InboundHooks, Arc<AppContext>) -> I + Send + 'static,
	{
		self.inbounds.push((
			None,
			Box::new(move |hooks, ctx| Box::new(factory(hooks, ctx)) as Box<dyn AbstractInbound<R>>),
		));
		self
	}

	/// Bind this inbound to an exact outbound, without consulting the router.
	pub fn add_inbound_with_outbound<I, F>(mut self, outbound: impl Into<String>, factory: F) -> Self
	where
		I: AbstractInbound<R>,
		F: FnOnce(InboundHooks, Arc<AppContext>) -> I + Send + 'static,
	{
		self.inbounds.push((
			Some(outbound.into()),
			Box::new(move |hooks, ctx| Box::new(factory(hooks, ctx))),
		));
		self
	}

	/// Keep an early-started transport dependency alive through application
	/// shutdown.
	pub fn own_running_inbound(mut self, inbound: RunningInbound) -> Self {
		self.running_inbounds.push(inbound);
		self
	}

	/// All listeners are required. A startup failure or unexpected exit
	/// shuts down the group and returns the offending tag and cause.
	/// On normal cancellation, a shutdown timeout or an undelivered final
	/// traffic report also returns an error.
	pub async fn run(self) -> eyre::Result<()> {
		self.run_with_ready(|| {}).await
	}

	/// Like [`Self::run`], invoking `on_ready` once all listeners have
	/// explicitly reported readiness. Legacy listeners implementing only
	/// [`AbstractInbound::listen`] run normally but suppress the notification.
	pub async fn run_with_ready(mut self, on_ready: impl FnOnce() + Send) -> eyre::Result<()> {
		let ctx = self.ctx.clone();
		let _guard = ctx.token.clone().drop_guard();
		let timeout = self.shutdown_timeout;
		let mut running = std::mem::take(&mut self.running_inbounds);
		let interval = self.flush_interval;
		let traffic = self.traffic_sink.take().map(|sink| {
			let stats = self.stats_collector.get_or_insert_with(Default::default);
			(sink, stats.clone())
		});
		// Keep the submit future owned here so cancelling serve cannot drop
		// an in-flight batch or leave a reporter running past shutdown.
		let mut periodic = std::pin::pin!(report_periodically(&ctx, traffic.as_ref(), interval));
		// A listener can cancel the token while serve is being polled, after
		// the first branch has already checked it. Never poll a completed
		// reporter twice.
		let mut periodic_done = false;
		let result = tokio::select! {
			biased;
			_ = ctx.token.cancelled() => {
				info!("shutdown signalled, stopping");
				Ok(())
			}
			_ = crate::shutdown_signal() => {
				info!("shutdown signal received, stopping");
				Ok(())
			}
			result = self.serve(&mut running, on_ready) => {
				// Cancellation may race with a listener returning on another worker.
				if ctx.token.is_cancelled() { Ok(()) } else { result }
			}
			_ = &mut periodic => {
				periodic_done = true;
				Ok(())
			}
		};

		// Keep the owners alive through the drain so listeners can finish
		// their own connection shutdown before their handles are dropped.
		let finish_periodic = async {
			if !periodic_done {
				periodic.await;
			}
		};
		let drained = shutdown(&ctx, timeout, &mut running, finish_periodic, traffic.as_ref()).await;
		if result.is_err()
			&& let Err(err) = &drained
		{
			error!(%err, "shutdown after application failure was incomplete");
		}
		result.and(drained)
	}

	async fn serve(self, running: &mut Vec<RunningInbound>, on_ready: impl FnOnce() + Send) -> eyre::Result<()> {
		let Self {
			ctx,
			outbounds,
			router,
			sniffer,
			tuic_auth,
			userpass_auth,
			conn_hooks,
			stats_collector,
			sample_interval,
			inbounds,
			..
		} = self;
		let router = router.ok_or_else(|| eyre::eyre!("App::run: no router set"))?;

		// Finalize the hooks bundle from the registered pieces.
		let connection = match conn_hooks.len() {
			0 => None,
			1 => Some(conn_hooks[0].clone()),
			_ => Some(Arc::new(FanOutConnectionHooks(conn_hooks)) as Arc<dyn ConnectionHooks>),
		};
		let hooks = InboundHooks {
			tuic_auth,
			userpass_auth,
			connection,
			stats: stats_collector,
			sample_interval,
		};

		let mut dispatcher = Dispatcher::new(router, ctx.clone()).with_tls_sniffer(sniffer);
		for (name, handler) in &outbounds {
			dispatcher.add_handler(name.clone(), handler.clone());
		}
		// Validate all explicit references before spawning any application
		// task.
		for (outbound, _) in &inbounds {
			if let Some(name) = outbound {
				dispatcher.with_outbound(name.clone())?;
			}
		}

		// Start in registration order, supervising early dependencies too.
		RunningInbound::wait_for_startup(running).await?;
		for (outbound, factory) in inbounds {
			let inbound = factory(hooks.clone(), ctx.clone());
			let dispatcher = match outbound {
				Some(name) => dispatcher.with_outbound(name)?,
				None => dispatcher.clone(),
			};
			running.push(RunningInbound::spawn(&ctx, inbound, dispatcher, None));
			RunningInbound::wait_for_startup(running).await?;
		}

		if running.iter().all(RunningInbound::is_ready) && !ctx.token.is_cancelled() {
			on_ready();
		}
		RunningInbound::wait_for_exit(running).await
	}
}

type TrafficReport = (Arc<dyn TrafficSink>, Arc<StatsCollector>);

async fn report_periodically(ctx: &AppContext, traffic: Option<&TrafficReport>, interval: Duration) {
	let Some((sink, stats)) = traffic else {
		return ctx.token.cancelled().await;
	};
	let mut tick = tokio::time::interval(interval);
	tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
	loop {
		tokio::select! {
			biased;
			_ = ctx.token.cancelled() => return,
			_ = tick.tick() => {
				flush_once(sink.as_ref(), stats).await;
			}
		}
	}
}

async fn shutdown(
	ctx: &AppContext,
	timeout: Duration,
	running: &mut [RunningInbound],
	periodic: impl Future<Output = ()>,
	traffic: Option<&TrafficReport>,
) -> eyre::Result<()> {
	// Match Tokio's handling of durations too large to add to an Instant.
	let deadline = tokio::time::sleep(timeout).deadline();
	ctx.token.cancel();
	ctx.tasks.close();
	let phase = if timeout_at(deadline, periodic).await.is_err() {
		"during periodic traffic submission"
	} else if timeout_at(deadline, ctx.tasks.wait()).await.is_err() {
		"draining connection tasks and traffic samplers"
	} else {
		if let Some((sink, stats)) = traffic {
			flush_final(sink.as_ref(), stats, deadline).await?;
		}
		return Ok(());
	};
	for listener in running {
		if timeout_at(deadline, listener.abort_and_wait()).await.is_err() {
			warn!("shutdown deadline expired before listener termination was confirmed");
		}
	}
	eyre::bail!("shutdown timed out {phase} ({} tracked tasks remaining)", ctx.tasks.len())
}

/// Attempts for the shutdown flush. The periodic flush can hand a rejected
/// batch to the next cycle; the shutdown flush has no later cycle, so it
/// retries in place instead of restoring into a collector that is about to be
/// dropped.
const FINAL_FLUSH_ATTEMPTS: u32 = 3;

/// Backoff between shutdown-flush attempts (bounded: at most
/// `FINAL_FLUSH_ATTEMPTS - 1` of these delay process exit).
const FINAL_FLUSH_RETRY_DELAY: Duration = Duration::from_millis(100);

/// What one flush pass did with the drained batch.
#[derive(Debug)]
enum FlushOutcome {
	/// Nothing was pending, so nothing was submitted.
	Idle,
	/// The sink accepted the batch.
	Delivered,
	/// The sink rejected the batch; it was restored into the collector.
	Restored(eyre::Report),
}

/// A deadline can drop `submit` before it returns a result. Until the sink
/// acknowledges the batch, the collector must be able to recover it.
struct PendingBatch<'a> {
	stats: &'a StatsCollector,
	batch: Vec<UserTraffic>,
}

impl Drop for PendingBatch<'_> {
	fn drop(&mut self) {
		if !self.batch.is_empty() {
			self.stats.restore(&self.batch);
		}
	}
}

/// Drain the collector once and submit; restore the batch if the sink fails.
///
/// A restored batch rolls into the next flush cycle, which is why the periodic
/// flush gets a single attempt per tick.
async fn flush_once(sink: &dyn TrafficSink, stats: &StatsCollector) -> FlushOutcome {
	let batch = stats.reset_all();
	if batch.is_empty() {
		return FlushOutcome::Idle;
	}

	let user_count = batch.len();
	let total_upload: u64 = batch.iter().map(|t| t.upload).sum();
	let total_download: u64 = batch.iter().map(|t| t.download).sum();
	let total_requests: u64 = batch.iter().map(|t| t.request_count).sum();

	let mut pending = PendingBatch { stats, batch };
	if let Err(e) = sink.submit(pending.batch.clone()).await {
		warn!(
			"traffic sink submit failed for {} user(s) ({}↑, {}↓, {} reqs): {e:?}",
			user_count,
			ByteSize::b(total_upload).display().si(),
			ByteSize::b(total_download).display().si(),
			total_requests
		);

		FlushOutcome::Restored(e)
	} else {
		pending.batch.clear();
		info!(
			"traffic reported: {} user(s), {}↑, {}↓, {} reqs",
			user_count,
			ByteSize::b(total_upload).display().si(),
			ByteSize::b(total_download).display().si(),
			total_requests
		);

		FlushOutcome::Delivered
	}
}

/// Retry a rejected final batch within the shared shutdown deadline.
/// A failed or interrupted submission leaves the counters in the collector.
async fn flush_final(sink: &dyn TrafficSink, stats: &StatsCollector, deadline: Instant) -> eyre::Result<()> {
	let mut attempt = 1;
	loop {
		if Instant::now() >= deadline {
			eyre::bail!("shutdown deadline reached before final traffic submission");
		}
		let outcome = timeout_at(deadline, flush_once(sink, stats))
			.await
			.wrap_err("shutdown timed out during final traffic submission")?;
		let FlushOutcome::Restored(error) = outcome else {
			return Ok(());
		};
		if attempt == FINAL_FLUSH_ATTEMPTS {
			return Err(error.wrap_err(format!("final traffic flush failed after {attempt} attempts")));
		}
		warn!(attempt, "retrying final traffic submission in {FINAL_FLUSH_RETRY_DELAY:?}");
		timeout_at(deadline, tokio::time::sleep(FINAL_FLUSH_RETRY_DELAY))
			.await
			.wrap_err("shutdown timed out waiting to retry final traffic submission")?;
		attempt += 1;
	}
}

#[cfg(test)]
mod tests {
	use std::{
		sync::{
			Arc, Mutex,
			atomic::{AtomicBool, AtomicUsize, Ordering},
		},
		time::Duration,
	};

	use async_trait::async_trait;
	use portable_atomic::AtomicU64;
	use tokio::sync::Notify;

	use super::*;
	use crate::{FlowContext, RouteAction, UserId, UserTraffic};

	/// Minimal router for unit tests — rejects everything.
	struct StubRouter;

	impl Router for StubRouter {
		async fn route(&self, _ctx: &FlowContext) -> eyre::Result<RouteAction<'_>> {
			Ok(RouteAction::Reject("unit test".into()))
		}
	}

	/// Traffic sink that rejects the next `remaining_failures` submits, then
	/// accepts and records what it received.
	struct FlakySink {
		remaining_failures: AtomicUsize,
		attempts: AtomicUsize,
		delivered_upload: AtomicU64,
	}

	impl FlakySink {
		/// A sink that rejects every submit.
		fn always_failing() -> Self {
			Self::failing(usize::MAX)
		}

		fn failing(remaining_failures: usize) -> Self {
			Self {
				remaining_failures: AtomicUsize::new(remaining_failures),
				attempts: AtomicUsize::new(0),
				delivered_upload: AtomicU64::new(0),
			}
		}

		fn attempts(&self) -> usize {
			self.attempts.load(Ordering::SeqCst)
		}

		fn delivered_upload(&self) -> u64 {
			self.delivered_upload.load(Ordering::SeqCst)
		}
	}

	#[async_trait]
	impl TrafficSink for FlakySink {
		async fn submit(&self, batch: Vec<UserTraffic>) -> eyre::Result<()> {
			self.attempts.fetch_add(1, Ordering::SeqCst);
			if self.remaining_failures.load(Ordering::SeqCst) > 0 {
				self.remaining_failures.fetch_sub(1, Ordering::SeqCst);

				return Err(eyre::eyre!("sink unavailable"));
			}

			self.delivered_upload
				.fetch_add(batch.iter().map(|t| t.upload).sum::<u64>(), Ordering::SeqCst);

			Ok(())
		}
	}

	#[derive(Default)]
	struct GatedSink {
		started: Notify,
		release: Notify,
		attempts: Mutex<Vec<(u64, u64, u64)>>,
		delivered: Mutex<Vec<(u64, u64, u64)>>,
		failures: usize,
	}

	#[async_trait]
	impl TrafficSink for GatedSink {
		async fn submit(&self, batch: Vec<UserTraffic>) -> eyre::Result<()> {
			assert_eq!(batch.len(), 1);
			let row = &batch[0];
			assert_eq!(row.user_id, UserId::from("alice"));
			let counts = (row.upload, row.download, row.request_count);
			let attempt = {
				let mut attempts = self.attempts.lock().unwrap();
				attempts.push(counts);
				attempts.len()
			};
			if attempt == 1 {
				self.started.notify_one();
				self.release.notified().await;
			}
			if attempt <= self.failures {
				eyre::bail!("sink unavailable");
			}
			self.delivered.lock().unwrap().push(counts);
			Ok(())
		}
	}

	struct SamplingInbound {
		ctx: Arc<AppContext>,
		stats: Arc<StatsCollector>,
		release: Arc<Notify>,
	}

	#[async_trait]
	impl AbstractInbound<StubRouter> for SamplingInbound {
		async fn listen(&self, _cb: &Dispatcher<StubRouter>) -> eyre::Result<()> {
			self.ctx.token.cancelled().await;
			self.release.notified().await;
			let user = UserId::from("alice");
			self.stats.record_bytes(&user, 41, 73);
			self.stats.record_request(&user);
			Ok(())
		}

		async fn listen_with_ready(&self, cb: &Dispatcher<StubRouter>, ready: crate::InboundReady) -> eyre::Result<()> {
			ready.signal();
			self.listen(cb).await
		}
	}

	#[tokio::test(start_paused = true)]
	async fn shutdown_flush_waits_for_the_last_sample() {
		for failures in [0, 1, usize::MAX] {
			let stats = Arc::new(StatsCollector::new());
			stats.record_upload(&UserId::from("alice"), 11);
			let sink = Arc::new(GatedSink {
				failures,
				..Default::default()
			});
			let release = Arc::new(Notify::new());
			let gate = release.clone();
			let app = App::new()
				.set_router(StubRouter)
				.set_stats_collector(stats.clone())
				.set_traffic_sink(sink.clone())
				.add_inbound_with(move |hooks, ctx| SamplingInbound {
					ctx,
					stats: hooks.stats.unwrap(),
					release: gate,
				});
			let ctx = app.context().clone();
			let ready = Arc::new(Notify::new());
			let signal = ready.clone();
			let run = tokio::spawn(app.run_with_ready(move || signal.notify_one()));
			ready.notified().await;
			sink.started.notified().await;
			stats.record_download(&UserId::from("alice"), 7);
			ctx.token.cancel();
			sink.release.notify_one();
			// Paused time advances only once all runnable tasks (including the
			// periodic submit) have parked. Keep the last writer behind its
			// gate.
			tokio::time::sleep(Duration::from_secs(1)).await;
			release.notify_one();
			let result = run.await.unwrap();
			if failures == usize::MAX {
				assert!(result.unwrap_err().to_string().contains("final traffic flush failed"));
			} else {
				result.unwrap();
			}
			assert!(ctx.tasks.is_empty());
			let delivered = sink.delivered.lock().unwrap();
			match failures {
				0 => assert_eq!(*delivered, [(11, 0, 0), (41, 80, 1)]),
				1 => assert_eq!(*delivered, [(52, 80, 1)]),
				_ => {
					assert!(delivered.is_empty());
					let row = stats.snapshot_user(&UserId::from("alice")).unwrap();
					assert_eq!((row.upload, row.download, row.request_count), (52, 80, 1));
					assert_eq!(sink.attempts.lock().unwrap().len(), 1 + FINAL_FLUSH_ATTEMPTS as usize);
					continue;
				}
			}
			assert!(stats.snapshot().is_empty());
			assert_eq!(sink.attempts.lock().unwrap().len(), 2);
		}
	}

	#[tokio::test(start_paused = true)]
	async fn shutdown_flush_preserves_startup_and_listener_errors() {
		struct FailingInbound(Option<tokio_util::sync::CancellationToken>);
		#[async_trait]
		impl AbstractInbound<StubRouter> for FailingInbound {
			fn tag(&self) -> &str {
				"failing"
			}

			async fn listen(&self, _: &Dispatcher<StubRouter>) -> eyre::Result<()> {
				eyre::bail!("listener error")
			}

			async fn listen_with_ready(&self, cb: &Dispatcher<StubRouter>, ready: crate::InboundReady) -> eyre::Result<()> {
				if let Some(trigger) = &self.0 {
					ready.signal();
					trigger.cancelled().await;
				}
				self.listen(cb).await
			}
		}

		for (started, failures) in [(false, 1), (true, 1), (false, usize::MAX), (true, usize::MAX)] {
			let stats = Arc::new(StatsCollector::new());
			let sink = Arc::new(FlakySink::failing(failures));
			let release = Arc::new(Notify::new());
			let gate = release.clone();
			let trigger = tokio_util::sync::CancellationToken::new();
			let fail_after_ready = started.then(|| trigger.clone());
			let app = app_with_traffic(stats.clone(), sink.clone())
				.add_inbound_with(move |hooks, ctx| SamplingInbound {
					ctx,
					stats: hooks.stats.unwrap(),
					release: gate,
				})
				.add_inbound_with(move |_, _| FailingInbound(fail_after_ready));
			let ctx = app.context().clone();
			let run = tokio::spawn(app.run_with_ready(move || {
				assert!(started);
				trigger.cancel();
			}));
			ctx.token.cancelled().await;
			release.notify_one();
			let error = run.await.unwrap().unwrap_err();
			let phase = if started { "exited unexpectedly" } else { "failed to start" };
			assert_eq!(error.to_string(), format!("inbound 'failing' {phase}"));
			assert_eq!(error.root_cause().to_string(), "listener error");
			assert!(ctx.tasks.is_empty());
			if failures == usize::MAX {
				assert_eq!(sink.attempts(), FINAL_FLUSH_ATTEMPTS as usize);
				assert_eq!(stats.snapshot_user(&UserId::from("alice")).unwrap().upload, 41);
			} else {
				assert_eq!(sink.attempts(), 2);
				assert_eq!(sink.delivered_upload(), 41);
				assert!(stats.snapshot().is_empty());
			}
		}
	}

	#[tokio::test(start_paused = true)]
	async fn plugin_rollback_flushes_after_early_writers_exit() {
		struct BrokenPlugin(Arc<StatsCollector>);
		impl Plugin<StubRouter> for BrokenPlugin {
			async fn build(self, app: App<StubRouter>) -> eyre::Result<App<StubRouter>> {
				let token = app.context().token.clone();
				app.context().tasks.spawn(async move {
					token.cancelled().await;
					self.0.record_upload(&UserId::from("alice"), 41);
				});
				eyre::bail!("build failed")
			}
		}
		let stats = Arc::new(StatsCollector::new());
		let sink = Arc::new(FlakySink::failing(0));
		let result = app_with_traffic(stats.clone(), sink.clone())
			.add_plugin(BrokenPlugin(stats))
			.await;
		assert_eq!(result.err().unwrap().to_string(), "build failed");
		assert_eq!(sink.delivered_upload(), 41);
	}

	#[tokio::test(start_paused = true)]
	async fn drain_timeout_returns_without_claiming_a_final_report() {
		let stats = Arc::new(StatsCollector::new());
		let sink = Arc::new(FlakySink::failing(0));
		let timeout = Duration::from_secs(5);
		let app = app_with_traffic(stats.clone(), sink.clone()).set_shutdown_timeout(timeout);
		let ctx = app.context().clone();
		let (release, stalled) = tokio::sync::oneshot::channel();
		let task = ctx.tasks.spawn(stalled);
		let start = Instant::now();
		let error = app
			.run_with_ready(|| {
				stats.record_upload(&UserId::from("alice"), 41);
				ctx.token.cancel();
			})
			.await
			.unwrap_err();

		assert!(error.to_string().contains("timed out draining"));
		assert!(start.elapsed().abs_diff(timeout) < Duration::from_millis(10));
		assert!(!task.is_finished());
		assert_eq!(ctx.tasks.len(), 1);
		assert_eq!(sink.attempts(), 0);
		release.send(()).unwrap();
		task.await.unwrap().unwrap();
		assert!(ctx.tasks.is_empty());
		assert_eq!(stats.snapshot_user(&UserId::from("alice")).unwrap().upload, 41);
		assert_eq!(sink.attempts(), 0);
	}

	#[tokio::test(start_paused = true)]
	async fn stuck_sampler_and_periodic_submit_share_one_deadline() {
		let stats = Arc::new(StatsCollector::new());
		let user = UserId::from("alice");
		stats.record_upload(&user, 11);
		let sink = Arc::new(GatedSink::default());
		let timeout = Duration::from_secs(5);
		let app = App::new()
			.set_router(StubRouter)
			.set_stats_collector(stats.clone())
			.set_traffic_sink(sink.clone())
			.set_flush_interval(Duration::from_secs(1))
			.set_shutdown_timeout(timeout)
			.add_inbound_with(|hooks, ctx| SamplingInbound {
				ctx,
				stats: hooks.stats.unwrap(),
				release: Arc::default(),
			});
		let ctx = app.context().clone();
		let run = tokio::spawn(app.run());
		sink.started.notified().await;
		let start = Instant::now();
		ctx.token.cancel();
		stats.record_download(&user, 7);
		tokio::time::sleep(Duration::from_secs(3)).await;
		sink.release.notify_one();
		let error = run.await.unwrap().unwrap_err();
		assert!(error.to_string().contains("timed out draining"));
		assert!(start.elapsed().abs_diff(timeout) < Duration::from_millis(10));
		assert!(ctx.tasks.is_empty());
		assert_eq!(*sink.delivered.lock().unwrap(), [(11, 0, 0)]);
		assert_eq!(stats.snapshot_user(&user).unwrap().download, 7);
	}

	#[tokio::test(start_paused = true)]
	async fn timed_out_submissions_leave_unconfirmed_counters_in_the_collector() {
		for periodic in [true, false] {
			let stats = Arc::new(StatsCollector::new());
			let sink = Arc::new(GatedSink::default());
			let user = UserId::from("alice");
			let timeout = Duration::from_secs(5);
			let app = App::new()
				.set_router(StubRouter)
				.set_stats_collector(stats.clone())
				.set_traffic_sink(sink.clone())
				.set_shutdown_timeout(timeout);
			let ctx = app.context().clone();
			stats.record_bytes(&user, 11, 7);
			if !periodic {
				ctx.token.cancel();
			}
			let start = Instant::now();
			let run = tokio::spawn(app.run());
			sink.started.notified().await;
			ctx.token.cancel();
			stats.record_bytes(&user, 41, 73);
			let error = run.await.unwrap().unwrap_err();
			let phase = if periodic { "periodic" } else { "final" };
			assert!(error.to_string().contains(&format!("during {phase} traffic submission")));
			assert!(start.elapsed().abs_diff(timeout) < Duration::from_millis(10));
			assert_eq!(*sink.attempts.lock().unwrap(), [(11, 7, 0)]);
			let row = stats.snapshot_user(&user).unwrap();
			assert_eq!((row.upload, row.download), (52, 80));
		}
	}

	#[tokio::test(start_paused = true)]
	async fn retry_backoff_cannot_extend_the_drain_deadline() {
		let stats = Arc::new(StatsCollector::new());
		let sink = Arc::new(FlakySink::always_failing());
		let gate = Arc::new(Notify::new());
		let release = gate.clone();
		let timeout = Duration::from_millis(250);
		let app = app_with_traffic(stats.clone(), sink.clone())
			.set_shutdown_timeout(timeout)
			.add_inbound_with(move |hooks, ctx| SamplingInbound {
				ctx,
				stats: hooks.stats.unwrap(),
				release,
			});
		let ctx = app.context().clone();
		let start = Instant::now();
		let run = tokio::spawn(app.run_with_ready(move || ctx.token.cancel()));
		tokio::time::sleep(Duration::from_millis(200)).await;
		gate.notify_one();
		let error = run.await.unwrap().unwrap_err();
		assert!(error.to_string().contains("waiting to retry"));
		assert!(start.elapsed().abs_diff(timeout) < Duration::from_millis(10));
		assert_eq!(sink.attempts(), 1);
		assert_eq!(stats.snapshot_user(&UserId::from("alice")).unwrap().upload, 41);
	}

	/// Hold the captured hooks until normal cancellation.
	struct CaptureInbound(tokio_util::sync::CancellationToken);

	#[async_trait]
	impl AbstractInbound<StubRouter> for CaptureInbound {
		async fn listen(&self, _cb: &Dispatcher<StubRouter>) -> eyre::Result<()> {
			self.0.cancelled().await;
			Ok(())
		}
	}

	struct ExitingInbound {
		exit: tokio_util::sync::CancellationToken,
		fail: bool,
	}

	#[async_trait]
	impl AbstractInbound<StubRouter> for ExitingInbound {
		fn tag(&self) -> &str {
			"test-listener"
		}

		async fn listen(&self, _cb: &Dispatcher<StubRouter>) -> eyre::Result<()> {
			self.exit.cancelled().await;
			if self.fail {
				eyre::bail!("accept loop failed");
			}
			Ok(())
		}

		async fn listen_with_ready(&self, cb: &Dispatcher<StubRouter>, ready: crate::InboundReady) -> eyre::Result<()> {
			ready.signal();
			self.listen(cb).await
		}
	}

	#[tokio::test]
	async fn unexpected_listener_exit_propagates_after_readiness() {
		for fail in [false, true] {
			let exit = tokio_util::sync::CancellationToken::new();
			let trigger = exit.clone();
			let app = App::new()
				.set_router(StubRouter)
				.add_inbound_with(move |_, _| ExitingInbound { exit, fail });
			let ctx = app.context().clone();
			let run = app.run_with_ready(|| trigger.cancel());
			let error = tokio::time::timeout(Duration::from_secs(2), run).await.unwrap().unwrap_err();
			assert!(
				error.to_string().contains("inbound 'test-listener' exited unexpectedly"),
				"{error:#}"
			);
			if fail {
				assert_eq!(error.root_cause().to_string(), "accept loop failed");
			}
			assert!(ctx.token.is_cancelled() && ctx.tasks.is_empty());
		}
	}

	#[tokio::test]
	async fn early_exit_interrupts_another_listener_starting() {
		struct StartingInbound {
			trigger: tokio_util::sync::CancellationToken,
			ctx: Arc<AppContext>,
		}

		#[async_trait]
		impl AbstractInbound<StubRouter> for StartingInbound {
			async fn listen(&self, _cb: &Dispatcher<StubRouter>) -> eyre::Result<()> {
				self.trigger.cancel();
				self.ctx.token.cancelled().await;
				Ok(())
			}

			async fn listen_with_ready(&self, cb: &Dispatcher<StubRouter>, _ready: crate::InboundReady) -> eyre::Result<()> {
				self.listen(cb).await
			}
		}

		let app = App::new().set_router(StubRouter);
		let ctx = app.context().clone();
		let trigger = tokio_util::sync::CancellationToken::new();
		let early = Dispatcher::new(StubRouter, ctx.child()).start_inbound(ExitingInbound {
			exit: trigger.clone(),
			fail: true,
		});
		let app = app
			.own_running_inbound(early)
			.add_inbound_with(move |_, ctx| StartingInbound { trigger, ctx });
		let run = app.run_with_ready(|| panic!("second listener was never ready"));
		let error = tokio::time::timeout(Duration::from_secs(2), run).await.unwrap().unwrap_err();
		assert!(
			error.to_string().contains("inbound 'test-listener' exited unexpectedly"),
			"{error:#}"
		);
		assert_eq!(error.root_cause().to_string(), "accept loop failed");
		assert!(ctx.token.is_cancelled() && ctx.tasks.is_empty());
	}

	#[tokio::test]
	async fn unknown_fixed_outbound_fails_before_materializing_any_inbound() {
		let materialized = Arc::new(AtomicBool::new(false));
		let observed = materialized.clone();
		let app = App::new()
			.set_router(StubRouter)
			.add_inbound_with_outbound("missing", move |_, ctx| {
				observed.store(true, Ordering::SeqCst);
				CaptureInbound(ctx.token.clone())
			});
		let error = app
			.run()
			.await
			.expect_err("an unknown fixed outbound must fail before startup");
		assert!(error.to_string().contains("unknown fixed outbound"));
		assert!(!materialized.load(Ordering::SeqCst));
	}

	/// Run an `App` in a spawned task, wait until its inbound factory ran (so
	/// the finalized hooks are captured), then cancel the context token to
	/// unwind `run`. Returns the captured hooks.
	async fn run_and_capture_hooks(app: App<StubRouter>) -> InboundHooks {
		let captured: Arc<Mutex<Option<InboundHooks>>> = Arc::new(Mutex::new(None));
		let captured_for_factory = captured.clone();
		let app = app.add_inbound_with(move |hooks, ctx| {
			*captured_for_factory.lock().unwrap() = Some(hooks);
			CaptureInbound(ctx.token.clone())
		});

		let ctx = app.context().clone();
		let run_handle = tokio::spawn(async move { app.run().await });

		// `run` materializes the inbounds synchronously; poll until the factory
		// has captured the hooks, then cancel to unwind `run`.
		let deadline = std::time::Instant::now() + Duration::from_secs(5);
		while captured.lock().unwrap().is_none() {
			assert!(std::time::Instant::now() < deadline, "inbound factory never ran");
			tokio::task::yield_now().await;
		}
		ctx.token.cancel();
		run_handle.await.expect("run task panicked").expect("run failed");

		captured.lock().unwrap().take().expect("inbound factory must have run")
	}

	#[tokio::test]
	async fn injected_stats_collector_reaches_inbound_hooks() {
		let injected = Arc::new(StatsCollector::new());
		let hooks = run_and_capture_hooks(App::new().set_router(StubRouter).set_stats_collector(injected.clone())).await;

		let stats = hooks.stats.expect("inbound hooks must carry a stats collector");
		assert!(
			Arc::ptr_eq(&injected, &stats),
			"injected collector must be the exact instance seen by the inbound hooks"
		);
	}

	#[tokio::test]
	async fn no_sink_and_no_injection_keeps_stats_disabled() {
		let hooks = run_and_capture_hooks(App::new().set_router(StubRouter)).await;

		assert!(
			hooks.stats.is_none(),
			"stats stay disabled without a sink or an injected collector"
		);
	}

	#[tokio::test]
	async fn changing_report_frequency_keeps_the_default_sample_interval() {
		let hooks = run_and_capture_hooks(App::new().set_router(StubRouter).set_flush_interval(Duration::from_secs(7))).await;
		assert_eq!(hooks.sample_interval, Duration::from_secs(60));
	}

	#[tokio::test]
	async fn sample_interval_is_independent_of_the_flush_interval() {
		let hooks = run_and_capture_hooks(
			App::new()
				.set_router(StubRouter)
				.set_sample_interval(Duration::from_secs(5))
				.set_flush_interval(Duration::from_secs(3600)),
		)
		.await;

		assert_eq!(
			hooks.sample_interval,
			Duration::from_secs(5),
			"the flush interval must not override an explicit sampler cadence"
		);
	}

	#[test]
	fn default_intervals_and_timeout() {
		let app = App::<StubRouter>::new();
		assert_eq!(app.sample_interval, Duration::from_secs(60));
		assert_eq!(app.flush_interval, Duration::from_secs(60));
		assert_eq!(app.shutdown_timeout, Duration::from_secs(10));
	}

	/// A task registered on the app's `TaskTracker` that never returns, so the
	/// final drain can only end on the shutdown deadline.
	#[tokio::test]
	async fn configured_shutdown_timeout_bounds_the_final_drain() {
		let started_task = Arc::new(AtomicBool::new(false));
		let started_task_in_factory = started_task.clone();
		let app = App::new()
			.set_router(StubRouter)
			.set_shutdown_timeout(Duration::from_millis(250))
			.add_inbound_with(move |_hooks, ctx| {
				ctx.tasks.spawn(std::future::pending::<()>());
				started_task_in_factory.store(true, Ordering::SeqCst);
				CaptureInbound(ctx.token.clone())
			});

		let ctx = app.context().clone();
		let run_handle = tokio::spawn(async move { app.run().await });
		let deadline = std::time::Instant::now() + Duration::from_secs(5);
		while !started_task.load(Ordering::SeqCst) {
			assert!(std::time::Instant::now() < deadline, "inbound factory never ran");
			tokio::task::yield_now().await;
		}

		let cancelled_at = std::time::Instant::now();
		ctx.token.cancel();
		let error = run_handle.await.expect("run task panicked").unwrap_err();
		assert!(error.to_string().contains("timed out draining"));
		let elapsed = cancelled_at.elapsed();

		assert!(
			elapsed >= Duration::from_millis(200),
			"the drain must wait for undrained tasks until the deadline, waited only {elapsed:?}"
		);
		assert!(
			elapsed < Duration::from_secs(5),
			"the configured shutdown timeout must replace the hardcoded 10 s drain, waited {elapsed:?}"
		);
	}

	#[tokio::test]
	async fn a_drained_app_does_not_wait_for_the_shutdown_timeout() {
		let started_at = std::time::Instant::now();
		run_and_capture_hooks(
			App::new()
				.set_router(StubRouter)
				.set_shutdown_timeout(Duration::from_secs(30)),
		)
		.await;

		assert!(
			started_at.elapsed() < Duration::from_secs(5),
			"the shutdown timeout is an upper bound, not a fixed wait: {:?}",
			started_at.elapsed()
		);
	}

	/// An app whose traffic is collected into `stats` and reported to `sink`,
	/// with the periodic flush pushed far out so only the shutdown flush runs.
	fn app_with_traffic(stats: Arc<StatsCollector>, sink: Arc<FlakySink>) -> App<StubRouter> {
		App::new()
			.set_router(StubRouter)
			.set_stats_collector(stats)
			.set_traffic_sink(sink)
			.set_flush_interval(Duration::from_secs(3600))
	}

	/// The periodic flush can let the next tick pick the batch up, so it stays
	/// single-attempt per tick.
	#[tokio::test]
	async fn periodic_flush_leaves_a_rejected_batch_for_the_next_cycle() {
		let sink = Arc::new(FlakySink::always_failing());
		let stats = StatsCollector::new();
		stats.record_upload(&UserId::from("alice"), 4096);

		assert!(matches!(flush_once(sink.as_ref(), &stats).await, FlushOutcome::Restored(_)));
		assert_eq!(sink.attempts(), 1, "the periodic flush must not retry in place");
		assert_eq!(
			stats
				.snapshot_user(&UserId::from("alice"))
				.expect("a rejected batch must be restored")
				.upload,
			4096,
			"a rejected batch must roll into the next cycle intact"
		);
	}

	/// The shutdown flush has no later cycle to retry a restored batch in, so
	/// it must retry in place instead of handing the batch to a dying
	/// collector.
	#[tokio::test]
	async fn final_flush_retries_a_transient_sink_failure() {
		let sink = Arc::new(FlakySink::failing(1));
		let stats = Arc::new(StatsCollector::new());
		stats.record_upload(&UserId::from("alice"), 4096);

		let _hooks = run_and_capture_hooks(app_with_traffic(stats.clone(), sink.clone())).await;

		assert_eq!(
			sink.delivered_upload(),
			4096,
			"the shutdown flush must retry a rejected batch in place: {} attempt(s)",
			sink.attempts()
		);
		assert_eq!(sink.attempts(), 2);
		assert!(
			stats.snapshot().is_empty(),
			"a delivered batch must not stay in the collector"
		);
	}

	/// When every shutdown attempt fails the batch cannot be delivered, but it
	/// must stay readable on a shared collector and must not be counted twice.
	#[tokio::test]
	async fn final_flush_restores_an_undeliverable_batch_exactly_once() {
		let sink = Arc::new(FlakySink::always_failing());
		let stats = Arc::new(StatsCollector::new());
		stats.record_upload(&UserId::from("alice"), 4096);

		let app = app_with_traffic(stats.clone(), sink.clone());
		app.context().token.cancel();
		let error = app.run().await.unwrap_err();
		assert_eq!(error.root_cause().to_string(), "sink unavailable");
		assert!(error.to_string().contains("final traffic flush failed"));

		assert_eq!(sink.attempts(), FINAL_FLUSH_ATTEMPTS as usize);
		assert_eq!(sink.delivered_upload(), 0);
		let batch = stats.snapshot();
		assert_eq!(batch.len(), 1, "the undeliverable batch must stay readable");
		assert_eq!(batch[0].upload, 4096, "retrying must not double count the restored batch");
	}
}
