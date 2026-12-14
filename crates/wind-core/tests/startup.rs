//! Startup has one deadline. Shutdown gets a fresh budget for the final drain.

use std::{convert::Infallible, future::pending, sync::Arc, time::Duration};

use async_trait::async_trait;
use portable_atomic::{AtomicU64, Ordering};
use tokio::time::{Instant, sleep};
use wind_core::{
	AbstractInbound, App, AppContext, InboundStart, Plugin, RouteDecision, RouteRequest, Router, SessionDispatch, Startup,
	StatsCollector, TrafficSink, UserId, UserTraffic,
};

type TestApp = App<Policy, Infallible>;

struct Policy;

impl Router for Policy {
	async fn route(&self, _: RouteRequest<'_>) -> eyre::Result<RouteDecision<'_>> {
		Ok(RouteDecision::reject("unused"))
	}
}

struct Stalled;

impl AbstractInbound for Stalled {
	fn tag(&self) -> &str {
		"stalled"
	}

	async fn listen<D: SessionDispatch>(&self, start: InboundStart<D>) -> eyre::Result<()> {
		pending::<()>().await;
		drop(start);
		Ok(())
	}
}

#[tokio::test(start_paused = true)]
async fn invalid_periods_fail_before_plugins_and_factories() {
	struct Unreachable;
	impl Plugin<Policy, Infallible> for Unreachable {
		async fn build(self, _: &mut Startup<Policy, Infallible>) -> eyre::Result<()> {
			panic!("plugin ran before validation")
		}
	}

	for field in ["sample_interval", "flush_interval", "startup_timeout"] {
		let app = TestApp::new()
			.set_router(Policy)
			.add_plugin(Unreachable)
			.add_inbound_with(|_, _| -> Stalled { panic!("factory ran before validation") });
		let app = match field {
			"sample_interval" => app.set_sample_interval(Duration::ZERO),
			"flush_interval" => app.set_flush_interval(Duration::ZERO),
			_ => app.set_startup_timeout(Duration::ZERO),
		};
		assert_eq!(
			app.run().await.unwrap_err().to_string(),
			format!("{field} must be greater than zero")
		);
	}
}

#[tokio::test(start_paused = true)]
async fn dynamic_period_errors_roll_back_early_dependencies() {
	struct InvalidPeriod;
	impl Plugin<Policy, Infallible> for InvalidPeriod {
		async fn build(self, app: &mut Startup<Policy, Infallible>) -> eyre::Result<()> {
			app.start_dependency(None, |_| Ok(Stalled))?;
			assert_eq!(
				app.set_flush_interval(Duration::ZERO).unwrap_err().to_string(),
				"flush_interval must be greater than zero"
			);
			app.set_sample_interval(Duration::ZERO)
		}
	}
	let app = TestApp::new().set_router(Policy).add_plugin(InvalidPeriod);
	let host = app.handle();
	assert_eq!(
		app.run().await.unwrap_err().to_string(),
		"sample_interval must be greater than zero"
	);
	assert_eq!(host.task_count(), 0);
}

#[tokio::test(start_paused = true)]
async fn stalled_dependencies_and_plugins_have_the_same_default_deadline() {
	struct Dependency(bool);
	impl Plugin<Policy, Infallible> for Dependency {
		async fn build(self, app: &mut Startup<Policy, Infallible>) -> eyre::Result<()> {
			app.start_dependency(None, |_| Ok(Stalled))?;
			if self.0 {
				pending::<()>().await;
			}
			Ok(())
		}
	}

	for building in [false, true] {
		let app = TestApp::new().set_router(Policy).add_plugin(Dependency(building));
		let host = app.handle();
		let start = Instant::now();
		let error = app.run_with_ready(|| panic!("unexpected readiness")).await.unwrap_err();
		assert!(error.to_string().contains("startup timed out"), "{error}");
		assert!(error.to_string().contains("inbound 'stalled'"), "{error}");
		assert_eq!(error.to_string().contains("Dependency"), building);
		assert!(start.elapsed().abs_diff(Duration::from_secs(30)) < Duration::from_millis(10));
		assert_eq!(host.task_count(), 0);
	}
}

struct SlowPlugin;

impl Plugin<Policy, Infallible> for SlowPlugin {
	async fn build(self, _: &mut Startup<Policy, Infallible>) -> eyre::Result<()> {
		sleep(Duration::from_secs(2)).await;
		Ok(())
	}
}

struct Sampling(Arc<AppContext>, Arc<StatsCollector>);

impl AbstractInbound for Sampling {
	async fn listen<D: SessionDispatch>(&self, start: InboundStart<D>) -> eyre::Result<()> {
		sleep(Duration::from_secs(2)).await;
		start.ready();
		self.0.cancelled().await;
		sleep(Duration::from_secs(1)).await;
		self.1.record_upload(&UserId::from("test"), 41);
		Ok(())
	}
}

#[derive(Default)]
struct Sink(AtomicU64);

#[async_trait]
impl TrafficSink for Sink {
	async fn submit(&self, batch: Vec<UserTraffic>) -> eyre::Result<()> {
		self.0.fetch_add(batch.iter().map(|t| t.upload).sum(), Ordering::Relaxed);
		Ok(())
	}
}

#[tokio::test(start_paused = true)]
async fn plugin_and_listeners_share_a_budget_and_shutdown_flushes_the_last_sample() {
	let sink = Arc::new(Sink::default());
	let app = TestApp::new()
		.set_router(Policy)
		.set_traffic_sink(sink.clone())
		.add_plugin(SlowPlugin)
		.add_inbound_with(|hooks, ctx| Sampling(ctx, hooks.stats.unwrap()))
		.add_inbound_with(|_, _| Stalled)
		.add_inbound_with(|_, _| -> Stalled { panic!("started a listener after timeout") })
		.set_startup_timeout(Duration::from_secs(5))
		.set_shutdown_timeout(Duration::from_secs(2));
	let host = app.handle();
	let start = Instant::now();
	let error = app.run_with_ready(|| panic!("unexpected readiness")).await.unwrap_err();
	assert!(error.to_string().contains("inbound 'stalled'"), "{error}");
	assert!(start.elapsed().abs_diff(Duration::from_secs(6)) < Duration::from_millis(10));
	assert_eq!(host.task_count(), 0);
	assert_eq!(sink.0.load(Ordering::Relaxed), 41);
}

#[tokio::test(start_paused = true)]
async fn host_cancellation_interrupts_startup_and_ready_apps_outlive_the_deadline() {
	for ready in [false, true] {
		let app = TestApp::new().set_router(Policy).set_startup_timeout(Duration::from_secs(3));
		let app = if ready {
			app.add_inbound_with(|_, ctx| Sampling(ctx, Arc::default()))
		} else {
			app.add_inbound_with(|_, _| Stalled)
		};
		let host = app.handle();
		let run = app.run_with_ready(|| assert!(ready));
		let cancel = async {
			sleep(Duration::from_secs(if ready { 10 } else { 1 })).await;
			assert!(!host.is_cancelled());
			host.cancel();
		};
		tokio::join!(run, cancel).0.unwrap();
		assert_eq!(host.task_count(), 0);
	}
}

#[tokio::test(start_paused = true)]
async fn one_host_future_can_stop_a_plugin_or_a_running_listener() {
	for seconds in [1, 5] {
		let sink = Arc::new(Sink::default());
		let app = TestApp::new()
			.set_router(Policy)
			.set_traffic_sink(sink.clone())
			.add_plugin(SlowPlugin)
			.add_inbound_with(|hooks, ctx| Sampling(ctx, hooks.stats.unwrap()));
		let host = app.handle();
		let start = Instant::now();
		// This future starts during plugin build. Polling it after completion
		// would panic, and restarting it after build would shift the deadline.
		let shutdown = async { sleep(Duration::from_secs(seconds)).await };
		if seconds == 1 {
			app.run_until(shutdown).await.unwrap();
			assert_eq!(sink.0.load(Ordering::Relaxed), 0);
		} else {
			let mut ready = false;
			app.run_until_with_ready(shutdown, || ready = true).await.unwrap();
			assert!(ready);
			assert_eq!(sink.0.load(Ordering::Relaxed), 41);
		}
		let elapsed = Duration::from_secs(if seconds == 1 { 1 } else { 6 });
		assert!(start.elapsed().abs_diff(elapsed) < Duration::from_millis(10));
		assert!(host.is_cancelled() && host.task_count() == 0);
	}
}

#[test]
fn embedded_app_needs_no_os_signal_driver() {
	let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
	let app = TestApp::new().set_router(Policy);
	let host = app.handle();
	runtime.block_on(app.run_with_ready(|| host.cancel())).unwrap();
}
