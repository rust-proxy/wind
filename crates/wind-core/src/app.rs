//! Bevy-style `App` / `Plugin` builder for assembling a `wind` runtime.
//!
//! Register outbounds, a router, inbound factories, and [`hooks`](crate::hooks)
//! (traffic and connection management), optionally grouped into
//! [`Plugin`]s, then [`App::run`] wires a [`Dispatcher`], spawns every inbound,
//! and drives traffic reporting and graceful shutdown.
//!
//! [`App::set_router`] captures the concrete [`Router`] for dispatch without
//! exposing its type to listeners. Wrappers forward the full
//! [`RouteRequest`](crate::RouteRequest) and [`RouteDecision`](crate::RouteDecision).
//!
//! Inbounds are supplied as factory closures so the finalized [`InboundHooks`]
//! bundle can be threaded into each one's opts at `run` time — this keeps the
//! builder decoupled from the concrete protocol crates (no circular deps).

use std::{future::Future, pin::Pin, sync::Arc, time::Duration};

use bytesize::ByteSize;
use eyre::WrapErr;
use tokio::{
	sync::mpsc,
	time::{Instant, timeout_at},
};
use tracing::{error, info, warn};

use crate::{
	AbstractInbound, AppContext, AppHandle, Dispatcher, NoopSniffer, Outbound, Router, SendFuture, TcpAdmission, TcpSniffer,
	dispatcher::OutboundRegistry,
	hooks::{ConnectionHooks, FanOutConnectionHooks, InboundHooks, StatsCollector, TrafficSink, UserTraffic},
	inbound::RunningInbound,
};

// Only startup erases the factory. It spawns a concrete listener with the
// application's dispatcher and returns its non-generic supervision handle.
type InboundFactory<D> = Box<dyn FnOnce(InboundHooks, &Arc<AppContext>, D, &TcpAdmission) -> RunningInbound + Send>;

struct PendingInbound<D> {
	fixed: Option<String>,
	spawn: InboundFactory<D>,
}

/// How long [`App::run`] waits for in-flight tasks after cancelling the context
/// token, unless overridden with [`App::set_shutdown_timeout`].
const DEFAULT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_STARTUP_TIMEOUT: Duration = Duration::from_secs(30);

/// A startup step registered with [`App::add_plugin`]. The application keeps
/// ownership of resources while this future performs asynchronous setup.
///
/// Reusable plugins that do not depend on a specific sniffer should be generic
/// over `Sn: TcpSniffer` so they compose with both [`App::new`] and
/// [`App::with_sniffer`].
pub trait Plugin<R: Router, O: Outbound, Sn: TcpSniffer = NoopSniffer>: Send + 'static {
	fn build(self, startup: &mut Startup<R, O, Sn>) -> impl SendFuture<eyre::Result<()>>;
}

type BuildFuture<'a> = Pin<Box<dyn SendFuture<eyre::Result<()>> + 'a>>;
type Configure<R, O, Sn> = Box<dyn FnOnce(&mut Startup<R, O, Sn>) -> eyre::Result<()> + Send>;

type Build<R, O, Sn> = Box<dyn for<'a> FnOnce(&'a mut Startup<R, O, Sn>) -> BuildFuture<'a> + Send>;

#[derive(Clone, Copy)]
enum Interval {
	Flush,
	Sample,
}

impl Interval {
	fn validate(self, period: Duration) -> eyre::Result<()> {
		if period.is_zero() {
			let field = match self {
				Self::Flush => "flush_interval",
				Self::Sample => "sample_interval",
			};
			eyre::bail!("{field} must be greater than zero");
		}
		Ok(())
	}
}

enum Step<R, O, Sn> {
	Configure(Configure<R, O, Sn>),
	Interval(Interval, Duration),
	Plugin { name: &'static str, build: Build<R, O, Sn> },
}

/// An ordered plan. Registration does not start listeners or poll plugins.
///
/// # Construction and sniffer type inference
///
/// - [`App::new`] fixes the sniffer type to [`NoopSniffer`] for hosts that do
///   not inspect streams.
/// - [`App::with_sniffer`] is an associated constructor that infers `Sn` from
///   the provided sniffer (unlike [`Dispatcher::with_sniffer`], which is a
///   method that transforms an existing dispatcher).
/// - [`App::default`] leaves `Sn` open for type inference when a downstream
///   [`Plugin`] fixes the sniffer type.
///
/// ```
/// # use std::{convert::Infallible, sync::Arc};
/// # use tokio::io::AsyncRead;
/// # use wind_core::{App, FlowContext, Plugin, RouteDecision, RouteRequest, Router, SniffResult, Startup, TcpSniffer};
/// struct Policy;
/// impl Router for Policy {
///     async fn route(&self, _: RouteRequest<'_>) -> eyre::Result<RouteDecision<'_>> {
///         Ok(RouteDecision::forward_default())
///     }
/// }
///
/// struct CustomSniffer;
/// impl TcpSniffer for CustomSniffer {
///     fn overrides_destination(&self) -> bool { false }
///     fn should_inspect(&self, _: &FlowContext) -> bool { false }
///     async fn inspect<R: AsyncRead + Unpin + Send + ?Sized>(&self, _: &mut R) -> SniffResult {
///         SniffResult::pass_through(Default::default(), None)
///     }
/// }
///
/// // A reusable plugin generic over any sniffer works with both App::new and App::with_sniffer.
/// struct GenericPlugin;
/// impl<Sn: TcpSniffer> Plugin<Policy, Infallible, Sn> for GenericPlugin {
///     async fn build(self, startup: &mut Startup<Policy, Infallible, Sn>) -> eyre::Result<()> {
///         startup.set_router(Policy);
///         Ok(())
///     }
/// }
///
/// // A sniffer-specific plugin fixes Sn = CustomSniffer via App::default().
/// struct SniffPlugin;
/// impl Plugin<Policy, Infallible, CustomSniffer> for SniffPlugin {
///     async fn build(self, startup: &mut Startup<Policy, Infallible, CustomSniffer>) -> eyre::Result<()> {
///         startup.set_router(Policy);
///         startup.set_sniffer(Some(Arc::new(CustomSniffer)));
///         Ok(())
///     }
/// }
///
/// let _default_app = App::new().add_plugin(GenericPlugin);
/// let _sniffed_app = App::with_sniffer(Some(Arc::new(CustomSniffer))).add_plugin(GenericPlugin);
/// let _inferred_app = App::default().add_plugin(SniffPlugin);
/// ```
pub struct App<R, O, Sn = NoopSniffer> {
	handle: AppHandle,
	_cancel: tokio_util::sync::DropGuard,
	steps: Vec<Step<R, O, Sn>>,
	startup_timeout: Duration,
	tcp_admission: TcpAdmission,
}

/// Registration state borrowed by plugins while starting the application.
/// The runtime retains the latest settings even if a plugin fails.
pub struct Startup<R, O, Sn = NoopSniffer> {
	ctx: Arc<AppContext>,
	tcp_admission: TcpAdmission,
	router: Option<Arc<R>>,
	conn_hooks: Vec<Arc<dyn ConnectionHooks>>,
	traffic_sink: Option<Arc<dyn TrafficSink>>,
	/// Externally-owned collector shared with e.g. a REST API. When set, the
	/// inbound hooks and any flush task write into this exact instance instead
	/// of a private one created inside [`App::run`].
	stats_collector: Option<Arc<StatsCollector>>,
	flush_interval: Duration,
	sample_interval: Duration,
	shutdown_timeout: Duration,
	outbounds: Arc<OutboundRegistry<O>>,
	sniffer: Option<Arc<Sn>>,
	factories: Vec<PendingInbound<Dispatcher<R, O, Sn>>>,
	early: mpsc::UnboundedSender<RunningInbound>,
}

impl<R: Router, O: Outbound, Sn: TcpSniffer> Default for App<R, O, Sn> {
	fn default() -> Self {
		let handle = AppHandle::new();
		Self {
			_cancel: handle.cancel_on_drop(),
			handle,
			steps: Vec::new(),
			startup_timeout: DEFAULT_STARTUP_TIMEOUT,
			tcp_admission: TcpAdmission::default(),
		}
	}
}

impl<R: Router, O: Outbound> App<R, O, NoopSniffer> {
	/// Create an [`App`] with the default [`NoopSniffer`].
	pub fn new() -> Self {
		Self::default()
	}

	/// Start an [`App`] configured with a concrete statically dispatched
	/// [`TcpSniffer`], inferring `Sn` from the supplied sniffer.
	pub fn with_sniffer<Sn: TcpSniffer>(sniffer: Option<Arc<Sn>>) -> App<R, O, Sn> {
		App::<R, O, Sn>::default().set_sniffer(sniffer)
	}
}

impl<R: Router, O: Outbound, Sn: TcpSniffer> App<R, O, Sn> {
	/// Hold the host control handle before moving this plan into [`Self::run`].
	pub fn handle(&self) -> AppHandle {
		self.handle.clone()
	}

	/// Register an asynchronous startup step. Its errors surface from
	/// [`Self::run`].
	pub fn add_plugin<P: Plugin<R, O, Sn>>(mut self, plugin: P) -> Self {
		self.steps.push(Step::Plugin {
			name: std::any::type_name::<P>(),
			build: Box::new(move |startup| Box::pin(plugin.build(startup))),
		});
		self
	}

	fn configure(self, configure: impl FnOnce(&mut Startup<R, O, Sn>) + Send + 'static) -> Self {
		self.try_configure(move |startup| {
			configure(startup);
			Ok(())
		})
	}

	fn try_configure(mut self, configure: impl FnOnce(&mut Startup<R, O, Sn>) -> eyre::Result<()> + Send + 'static) -> Self {
		self.steps.push(Step::Configure(Box::new(configure)));
		self
	}

	/// Register [`Startup::add_outbound`] in declaration order.
	/// Duplicate names, including those registered by plugins, fail
	/// [`Self::run`].
	pub fn add_outbound(self, name: impl Into<String>, handler: Arc<O>) -> Self {
		let name = name.into();
		self.try_configure(move |startup| startup.add_outbound(name, handler))
	}

	/// Register [`Startup::set_sniffer`] in declaration order.
	pub fn set_sniffer(self, sniffer: Option<Arc<Sn>>) -> Self {
		self.configure(move |startup| startup.set_sniffer(sniffer))
	}

	/// Register [`Startup::set_router`] in declaration order.
	pub fn set_router(self, router: R) -> Self {
		self.configure(move |startup| startup.set_router(router))
	}

	/// Register [`Startup::add_connection_hooks`] in declaration order.
	pub fn add_connection_hooks(self, hooks: Arc<dyn ConnectionHooks>) -> Self {
		self.configure(move |startup| startup.add_connection_hooks(hooks))
	}

	/// Register [`Startup::set_traffic_sink`] in declaration order.
	pub fn set_traffic_sink(self, sink: Arc<dyn TrafficSink>) -> Self {
		self.configure(move |startup| startup.set_traffic_sink(sink))
	}

	/// Register [`Startup::set_stats_collector`] in declaration order.
	pub fn set_stats_collector(self, stats: Arc<StatsCollector>) -> Self {
		self.configure(move |startup| startup.set_stats_collector(stats))
	}

	/// Set the reporting period. Zero fails validation before any plugin runs.
	pub fn set_flush_interval(mut self, interval: Duration) -> Self {
		self.steps.push(Step::Interval(Interval::Flush, interval));
		self
	}

	/// Set the sampling period. Zero fails validation before any plugin runs.
	pub fn set_sample_interval(mut self, interval: Duration) -> Self {
		self.steps.push(Step::Interval(Interval::Sample, interval));
		self
	}

	/// One nonzero budget for all plugin builds and listener readiness
	/// notifications (default 30s). Shutdown has its own independent deadline.
	pub fn set_startup_timeout(mut self, timeout: Duration) -> Self {
		self.startup_timeout = timeout;
		self
	}

	/// Set the default budget for all TCP listeners, including eager plugin
	/// dependencies. Each app starts with 4096 sessions and 512 per source.
	pub fn set_tcp_admission(mut self, admission: TcpAdmission) -> Self {
		self.tcp_admission = admission;
		self
	}

	/// Register [`Startup::set_shutdown_timeout`] in declaration order.
	pub fn set_shutdown_timeout(self, timeout: Duration) -> Self {
		self.configure(move |startup| startup.set_shutdown_timeout(timeout))
	}

	/// Register [`Startup::add_inbound_with`] in declaration order.
	pub fn add_inbound_with<I, F>(self, factory: F) -> Self
	where
		I: AbstractInbound,
		F: FnOnce(InboundHooks, Arc<AppContext>) -> I + Send + 'static,
	{
		self.configure(move |startup| startup.add_inbound_with(factory))
	}

	/// Register [`Startup::add_inbound_with_outbound`] in declaration order.
	pub fn add_inbound_with_outbound<I, F>(self, outbound: impl Into<String>, factory: F) -> Self
	where
		I: AbstractInbound,
		F: FnOnce(InboundHooks, Arc<AppContext>) -> I + Send + 'static,
	{
		let outbound = outbound.into();
		self.configure(move |startup| startup.add_inbound_with_outbound(outbound, factory))
	}

	/// Run until the host cancels the [`AppHandle`]. No OS signal handlers
	/// are installed. See [`Self::run_until`] for custom shutdown triggers.
	///
	/// All listeners are required. A startup failure or unexpected exit
	/// shuts down the group and returns the offending tag and cause.
	/// On normal cancellation, a shutdown timeout or an undelivered final
	/// traffic report also returns an error.
	pub async fn run(self) -> eyre::Result<()> {
		self.run_until(std::future::pending()).await
	}

	/// Like [`Self::run`], invoking `on_ready` once every listener has called
	/// [`InboundStart::ready`](crate::InboundStart::ready).
	pub async fn run_with_ready(self, on_ready: impl FnOnce() + Send) -> eyre::Result<()> {
		self.run_until_with_ready(std::future::pending(), on_ready).await
	}

	/// Shut down when the host future resolves or the handle is cancelled.
	/// The same future is polled throughout plugin startup and serving.
	pub async fn run_until(self, shutdown: impl SendFuture<()>) -> eyre::Result<()> {
		self.run_until_with_ready(shutdown, || {}).await
	}

	/// Like [`Self::run_until`], with a callback once all listeners are ready.
	pub async fn run_until_with_ready(
		self,
		shutdown_signal: impl SendFuture<()>,
		on_ready: impl FnOnce() + Send,
	) -> eyre::Result<()> {
		let Self {
			handle,
			_cancel,
			steps,
			startup_timeout,
			tcp_admission,
		} = self;
		eyre::ensure!(!startup_timeout.is_zero(), "startup_timeout must be greater than zero");
		// Validate even the settings declared after an eager plugin without
		// changing the order in which valid registrations take effect.
		for step in &steps {
			if let Step::Interval(kind, period) = step {
				kind.validate(*period)?;
			}
		}
		let deadline = tokio::time::sleep(startup_timeout).deadline();
		let ctx = handle.context();
		let mut signal = std::pin::pin!(shutdown_signal);
		let (tx, mut early) = mpsc::unbounded_channel();
		let mut startup = Startup::new(ctx.clone(), tx, tcp_admission);
		let mut running = Vec::new();
		let mut result = Ok(());
		for step in steps {
			let (name, build) = match step {
				// Apply synchronous registrations before the first plugin even
				// if already cancelled. They may supply the final traffic
				// report.
				Step::Configure(configure) => {
					result = configure(&mut startup);
					if result.is_err() {
						break;
					}
					continue;
				}
				Step::Interval(kind, period) => {
					match kind {
						Interval::Flush => startup.flush_interval = period,
						Interval::Sample => startup.sample_interval = period,
					}
					continue;
				}
				Step::Plugin { name, build } => (name, build),
			};

			// A plugin can start a tunnel and then block on a transport
			// handshake through it. Supervise the tunnel during that wait.
			result = {
				let mut build = std::pin::pin!(async { build(&mut startup).await });
				loop {
					tokio::select! {
						biased;
						_ = ctx.cancelled() => break Ok(()),
						_ = &mut signal => {
							handle.cancel();
							break Ok(());
						}
						Some(listener) = early.recv() => running.push(listener),
						exit = RunningInbound::wait_for_exit(&mut running) => break exit,
						result = &mut build => break result,
						_ = tokio::time::sleep_until(deadline) => {
							break Err(RunningInbound::startup_timeout(&running, Some(name)));
						}
					}
				}
			};
			if result.is_err() || ctx.is_cancelled() {
				break;
			}
		}
		// The final poll of a plugin may transfer additional listeners.
		while let Ok(listener) = early.try_recv() {
			running.push(listener);
		}
		if result.is_err() || ctx.is_cancelled() {
			let traffic = startup.traffic_sink.take().zip(startup.stats_collector.take());
			let timeout = startup.shutdown_timeout;
			// Release unstarted factories and outbounds before waiting for
			// their workers. Only active listeners need a graceful drain.
			drop(startup);
			let drained = shutdown(&handle, timeout, &mut running, std::future::ready(()), traffic.as_ref()).await;
			return finish(result, drained);
		}
		startup.run(handle, running, signal, deadline, on_ready).await
	}
}

impl<R: Router, O: Outbound, Sn: TcpSniffer> Startup<R, O, Sn> {
	fn new(ctx: Arc<AppContext>, early: mpsc::UnboundedSender<RunningInbound>, tcp_admission: TcpAdmission) -> Self {
		Self {
			ctx,
			tcp_admission,
			router: None,
			conn_hooks: Vec::new(),
			traffic_sink: None,
			stats_collector: None,
			flush_interval: Duration::from_secs(60),
			sample_interval: InboundHooks::default().sample_interval,
			shutdown_timeout: DEFAULT_SHUTDOWN_TIMEOUT,
			outbounds: Arc::default(),
			sniffer: None,
			factories: Vec::new(),
			early,
		}
	}

	/// The shared task group without the host's shutdown authority.
	pub fn context(&self) -> Arc<AppContext> {
		self.ctx.clone()
	}

	/// Register a unique name. The first outbound serves
	/// [`crate::RouteAction::Default`]. A duplicate returns an error without
	/// replacing the original handler.
	pub fn add_outbound(&mut self, name: impl Into<String>, handler: Arc<O>) -> eyre::Result<()> {
		Arc::make_mut(&mut self.outbounds).insert(name.into(), handler)
	}

	/// A previously registered outbound, for resolving plugin dependencies.
	pub fn outbound(&self, name: &str) -> Option<&Arc<O>> {
		self.outbounds.get(name)
	}

	pub fn set_sniffer(&mut self, sniffer: Option<Arc<Sn>>) {
		self.sniffer = sniffer;
	}

	/// Bind the final set of outbounds and listeners at startup, independent
	/// of the order in which plugins register them.
	pub fn set_router(&mut self, router: R) {
		self.router = Some(Arc::new(router));
	}

	pub fn add_connection_hooks(&mut self, hooks: Arc<dyn ConnectionHooks>) {
		self.conn_hooks.push(hooks);
	}

	/// Register the traffic reporting sink. Setting it enables per-user stats
	/// collection (a shared [`StatsCollector`] + the periodic flush task),
	/// unless a collector was injected via [`App::set_stats_collector`].
	pub fn set_traffic_sink(&mut self, sink: Arc<dyn TrafficSink>) {
		self.traffic_sink = Some(sink);
	}

	/// Share an externally-owned [`StatsCollector`] (e.g. one handed to a REST
	/// API or metrics endpoint) with the runtime. The collector injected here
	/// is used as the inbound hooks' `stats` handle and, when a sink is also
	/// registered, as the data source of the periodic flush task — so the App,
	/// the [`TrafficSink`], the inbound hooks, and any external reader all see
	/// the same counters. Without an injection, stats stay enabled iff a sink
	/// was registered (a private collector is created inside [`App::run`]).
	pub fn set_stats_collector(&mut self, stats: Arc<StatsCollector>) {
		self.stats_collector = Some(stats);
	}

	/// Cadence for the periodic traffic-stats flush to the sink (default 60s).
	///
	/// This does not change the frequency of per-connection sampling.
	pub fn set_flush_interval(&mut self, interval: Duration) -> eyre::Result<()> {
		Interval::Flush.validate(interval)?;
		self.flush_interval = interval;
		Ok(())
	}

	/// Cadence at which each inbound samples traffic into the shared
	/// [`StatsCollector`] (default 60s), independently of periodic reports.
	pub fn set_sample_interval(&mut self, interval: Duration) -> eyre::Result<()> {
		Interval::Sample.validate(interval)?;
		self.sample_interval = interval;
		Ok(())
	}

	/// Total time for in-flight reports, connection handlers and the final
	/// traffic flush after cancellation (default 10s).
	///
	/// Once the deadline passes, `run` returns an error. A task that ignores
	/// cancellation may still be running when the caller regains control.
	/// Tasks that finish earlier are not delayed: the deadline is an upper
	/// bound, not a fixed wait.
	pub fn set_shutdown_timeout(&mut self, timeout: Duration) {
		self.shutdown_timeout = timeout;
	}

	/// Capture protocol-specific credentials in the factory. The app supplies
	/// shared connection hooks, traffic accounting and the runtime context.
	pub fn add_inbound_with<I, F>(&mut self, factory: F)
	where
		I: AbstractInbound,
		F: FnOnce(InboundHooks, Arc<AppContext>) -> I + Send + 'static,
	{
		self.register_inbound(None, factory)
	}

	/// Bind this inbound to an exact outbound, without consulting the router.
	pub fn add_inbound_with_outbound<I, F>(&mut self, outbound: impl Into<String>, factory: F)
	where
		I: AbstractInbound,
		F: FnOnce(InboundHooks, Arc<AppContext>) -> I + Send + 'static,
	{
		self.register_inbound(Some(outbound.into()), factory)
	}

	fn register_inbound<I: AbstractInbound>(
		&mut self,
		fixed: Option<String>,
		factory: impl FnOnce(InboundHooks, Arc<AppContext>) -> I + Send + 'static,
	) {
		self.factories.push(PendingInbound {
			fixed,
			spawn: Box::new(move |hooks, ctx, dispatcher, admission| {
				let inbound = factory(hooks, ctx.clone());
				RunningInbound::spawn(ctx, inbound, dispatcher, admission, None)
			}),
		});
	}

	/// Start an eager transport dependency with the router, outbounds and
	/// sniffer registered so far. A fixed binding requires an exact match.
	/// The listener and its dispatcher share a private child scope, including
	/// any packet workers. A failed factory also cancels its scope.
	pub fn start_dependency<I: AbstractInbound>(
		&mut self,
		fixed: Option<&str>,
		factory: impl FnOnce(Arc<AppContext>) -> eyre::Result<I>,
	) -> eyre::Result<()> {
		let router = self
			.router
			.as_ref()
			.ok_or_else(|| eyre::eyre!("start_dependency: no router set"))?;
		let (scope, guard) = self.ctx.child_scope();
		let mut dispatcher =
			Dispatcher::from_registry(router.clone(), self.outbounds.clone(), self.sniffer.clone(), scope.clone());
		if let Some(name) = fixed {
			dispatcher = dispatcher.with_outbound(name)?;
		}
		let inbound = factory(scope.clone())?;
		let listener = RunningInbound::spawn(&scope, inbound, dispatcher, &self.tcp_admission, Some(guard));
		self.early
			.send(listener)
			.map_err(|_| eyre::eyre!("startup supervisor stopped"))
	}

	async fn run(
		mut self,
		handle: AppHandle,
		mut running: Vec<RunningInbound>,
		signal: impl SendFuture<()>,
		deadline: Instant,
		on_ready: impl FnOnce() + Send,
	) -> eyre::Result<()> {
		let ctx = self.ctx.clone();
		let timeout = self.shutdown_timeout;
		let interval = self.flush_interval;
		let traffic = self.traffic_sink.take().map(|sink| {
			let stats = self.stats_collector.get_or_insert_with(Default::default);
			(sink, stats.clone())
		});
		// Keep the submit future owned here so cancelling serve cannot drop
		// an in-flight batch or leave a reporter running past shutdown.
		let mut periodic = std::pin::pin!(report_periodically(&ctx, traffic.as_ref(), interval));
		// The host can cancel the token while serve is being polled, after
		// the first branch has already checked it. Never poll a completed
		// reporter twice.
		let mut periodic_done = false;
		let result = tokio::select! {
			biased;
			_ = ctx.cancelled() => {
				info!("shutdown signalled, stopping");
				Ok(())
			}
			_ = signal => {
				info!("shutdown signal received, stopping");
				Ok(())
			}
			result = self.serve(&mut running, deadline, on_ready) => {
				// Cancellation may race with a listener returning on another worker.
				if ctx.is_cancelled() { Ok(()) } else { result }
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
		let drained = shutdown(&handle, timeout, &mut running, finish_periodic, traffic.as_ref()).await;
		finish(result, drained)
	}

	async fn serve(
		self,
		running: &mut Vec<RunningInbound>,
		deadline: Instant,
		on_ready: impl FnOnce() + Send,
	) -> eyre::Result<()> {
		let Self {
			ctx,
			tcp_admission,
			router,
			conn_hooks,
			stats_collector,
			sample_interval,
			outbounds,
			sniffer,
			factories,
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
			connection,
			stats: stats_collector,
			sample_interval,
		};

		// Validate all fixed bindings before invoking any listener factory.
		// Keep the final registry alive even with only eager dependencies.
		let routed = Dispatcher::from_registry(router, outbounds, sniffer, ctx.clone());
		let mut listeners = Vec::with_capacity(factories.len());
		for PendingInbound { fixed, spawn } in factories {
			let dispatcher = match fixed {
				Some(name) => routed.with_outbound(name)?,
				None => routed.clone(),
			};
			listeners.push((dispatcher, spawn));
		}
		RunningInbound::wait_for_startup(running, deadline).await?;
		for (dispatcher, spawn) in listeners {
			running.push(spawn(hooks.clone(), &ctx, dispatcher, &tcp_admission));
			RunningInbound::wait_for_startup(running, deadline).await?;
		}

		if !ctx.is_cancelled() {
			on_ready();
		}
		RunningInbound::wait_for_exit(running).await
	}
}

fn finish(result: eyre::Result<()>, drained: eyre::Result<()>) -> eyre::Result<()> {
	if result.is_err()
		&& let Err(err) = &drained
	{
		error!(%err, "shutdown after application failure was incomplete");
	}
	result.and(drained)
}

type TrafficReport = (Arc<dyn TrafficSink>, Arc<StatsCollector>);

async fn report_periodically(ctx: &AppContext, traffic: Option<&TrafficReport>, interval: Duration) {
	let Some((sink, stats)) = traffic else {
		return ctx.cancelled().await;
	};
	let mut tick = tokio::time::interval(interval);
	tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
	loop {
		tokio::select! {
			biased;
			_ = ctx.cancelled() => return,
			_ = tick.tick() => {
				flush_once(sink.as_ref(), stats).await;
			}
		}
	}
}

async fn shutdown(
	handle: &AppHandle,
	timeout: Duration,
	running: &mut [RunningInbound],
	periodic: impl Future<Output = ()>,
	traffic: Option<&TrafficReport>,
) -> eyre::Result<()> {
	// Match Tokio's handling of durations too large to add to an Instant.
	let deadline = tokio::time::sleep(timeout).deadline();
	handle.cancel();
	for listener in &mut *running {
		listener.abort_unready();
	}
	let phase = if timeout_at(deadline, periodic).await.is_err() {
		"during periodic traffic submission"
	} else if timeout_at(deadline, handle.wait()).await.is_err() {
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
	eyre::bail!("shutdown timed out {phase} ({} tracked tasks remaining)", handle.task_count())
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
		convert::Infallible,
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
	use crate::{InboundStart, RouteDecision, RouteRequest, SessionDispatch, UserId, UserTraffic};

	type TestApp = App<StubRouter, Infallible>;

	/// Minimal router for unit tests — rejects everything.
	struct StubRouter;

	impl Router for StubRouter {
		async fn route(&self, _: RouteRequest<'_>) -> eyre::Result<RouteDecision<'_>> {
			Ok(RouteDecision::reject("unit test"))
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

	impl AbstractInbound for SamplingInbound {
		async fn listen<D: SessionDispatch>(&self, start: InboundStart<D>) -> eyre::Result<()> {
			start.ready();
			self.ctx.cancelled().await;
			self.release.notified().await;
			let user = UserId::from("alice");
			self.stats.record_bytes(&user, 41, 73);
			self.stats.record_request(&user);
			Ok(())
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
			let app = TestApp::new()
				.set_router(StubRouter)
				.set_stats_collector(stats.clone())
				.set_traffic_sink(sink.clone())
				.add_inbound_with(move |hooks, ctx| SamplingInbound {
					ctx,
					stats: hooks.stats.unwrap(),
					release: gate,
				});
			let ctx = app.handle();
			let ready = Arc::new(Notify::new());
			let signal = ready.clone();
			let run = tokio::spawn(app.run_with_ready(move || signal.notify_one()));
			ready.notified().await;
			sink.started.notified().await;
			stats.record_download(&UserId::from("alice"), 7);
			ctx.cancel();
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
			assert!(ctx.task_count() == 0);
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
		impl AbstractInbound for FailingInbound {
			fn tag(&self) -> &str {
				"failing"
			}

			async fn listen<D: SessionDispatch>(&self, start: InboundStart<D>) -> eyre::Result<()> {
				if let Some(trigger) = &self.0 {
					start.ready();
					trigger.cancelled().await;
				}
				eyre::bail!("listener error")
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
			let ctx = app.handle();
			let run = tokio::spawn(app.run_with_ready(move || {
				assert!(started);
				trigger.cancel();
			}));
			ctx.cancelled().await;
			release.notify_one();
			let error = run.await.unwrap().unwrap_err();
			let phase = if started { "exited unexpectedly" } else { "failed to start" };
			assert_eq!(error.to_string(), format!("inbound 'failing' {phase}"));
			assert_eq!(error.root_cause().to_string(), "listener error");
			assert!(ctx.task_count() == 0);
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
		struct BrokenPlugin(Arc<StatsCollector>, Option<Arc<FlakySink>>);
		impl Plugin<StubRouter, Infallible> for BrokenPlugin {
			async fn build(self, app: &mut Startup<StubRouter, Infallible>) -> eyre::Result<()> {
				if let Some(sink) = self.1 {
					app.set_traffic_sink(sink);
					app.set_stats_collector(self.0.clone());
				}
				let token = app.context().child_token();
				app.context().spawn(async move {
					token.cancelled().await;
					self.0.record_upload(&UserId::from("alice"), 41);
				});
				eyre::bail!("build failed")
			}
		}
		for inside in [false, true] {
			let stats = Arc::new(StatsCollector::new());
			let sink = Arc::new(FlakySink::failing(0));
			let app = if inside {
				TestApp::new()
			} else {
				app_with_traffic(stats.clone(), sink.clone())
			};
			let app = app.add_plugin(BrokenPlugin(stats.clone(), inside.then(|| sink.clone())));
			let result = app.run().await;
			assert_eq!(result.err().unwrap().to_string(), "build failed");
			assert_eq!(sink.delivered_upload(), 41);
			assert!(stats.snapshot().is_empty());
		}
	}

	struct PendingPlugin(Arc<Notify>);

	impl Plugin<StubRouter, Infallible> for PendingPlugin {
		async fn build(self, app: &mut Startup<StubRouter, Infallible>) -> eyre::Result<()> {
			let token = app.context().child_token();
			app.context().spawn(async move {
				self.0.notify_one();
				token.cancelled().await;
			});
			std::future::pending().await
		}
	}

	#[tokio::test(start_paused = true)]
	async fn dropping_and_cancelling_startup_stop_registered_tasks() {
		for drop_future in [true, false] {
			let started = Arc::new(Notify::new());
			let app = TestApp::new().add_plugin(PendingPlugin(started.clone()));
			let ctx = app.handle();
			assert!(ctx.task_count() == 0);
			let signal_dropped = tokio_util::sync::CancellationToken::new();
			{
				let shutdown = async {
					let _guard = signal_dropped.clone().drop_guard();
					std::future::pending().await
				};
				let mut run = std::pin::pin!(app.run_until(shutdown));
				tokio::select! {
					_ = started.notified() => {}
					_ = tokio::time::sleep(Duration::from_secs(1)) => panic!("plugin did not start"),
					result = &mut run => panic!("unexpected startup completion: {result:?}"),
				}
				if !drop_future {
					ctx.cancel();
					run.await.unwrap();
					assert!(ctx.task_count() == 0);
				}
			}
			assert!(signal_dropped.is_cancelled());
			assert!(ctx.is_cancelled());
			tokio::time::timeout(Duration::from_secs(1), ctx.wait()).await.unwrap();
		}
	}

	#[tokio::test(start_paused = true)]
	async fn cancelled_plugin_preserves_the_active_traffic_sink() {
		let stats = Arc::new(StatsCollector::new());
		stats.record_upload(&UserId::from("alice"), 41);
		let sink = Arc::new(FlakySink::failing(0));
		let later = Arc::new(FlakySink::failing(0));
		let started = Arc::new(Notify::new());
		let app = app_with_traffic(stats, sink.clone())
			.add_plugin(PendingPlugin(started.clone()))
			.set_traffic_sink(later.clone());
		let ctx = app.handle();
		let run = tokio::spawn(app.run());
		started.notified().await;
		ctx.cancel();
		run.await.unwrap().unwrap();
		assert_eq!(sink.delivered_upload(), 41);
		assert_eq!(later.attempts(), 0);
	}

	#[tokio::test(start_paused = true)]
	async fn early_failure_interrupts_a_pending_plugin() {
		struct Early;
		impl Plugin<StubRouter, Infallible> for Early {
			async fn build(self, app: &mut Startup<StubRouter, Infallible>) -> eyre::Result<()> {
				let trigger = tokio_util::sync::CancellationToken::new();
				trigger.cancel();
				app.set_router(StubRouter);
				app.start_dependency(None, |_| {
					Ok(ExitingInbound {
						exit: trigger,
						fail: true,
					})
				})?;
				std::future::pending().await
			}
		}
		let app = TestApp::new().add_plugin(Early);
		let ctx = app.handle();
		let error = tokio::time::timeout(Duration::from_secs(1), app.run())
			.await
			.unwrap()
			.unwrap_err();
		assert!(error.to_string().contains("inbound 'test-listener' exited unexpectedly"));
		assert_eq!(error.root_cause().to_string(), "accept loop failed");
		assert!(ctx.is_cancelled() && ctx.task_count() == 0);
	}

	#[tokio::test]
	async fn failed_dependency_cancels_its_scope_without_masking_the_error() {
		struct Failed;
		impl AbstractInbound for Failed {
			fn tag(&self) -> &str {
				"early"
			}

			async fn listen<D: SessionDispatch>(&self, _start: InboundStart<D>) -> eyre::Result<()> {
				eyre::bail!("synthetic bind failure")
			}
		}
		struct Early;
		impl Plugin<StubRouter, Infallible> for Early {
			async fn build(self, app: &mut Startup<StubRouter, Infallible>) -> eyre::Result<()> {
				app.start_dependency(None, |_| Ok(Failed))
			}
		}
		let app = TestApp::new().set_router(StubRouter).add_plugin(Early);
		let err = app.run().await.unwrap_err();
		assert_eq!(err.to_string(), "inbound 'early' failed to start");
		assert_eq!(err.root_cause().to_string(), "synthetic bind failure");
	}

	#[tokio::test]
	async fn failed_dependency_factory_releases_its_private_workers() {
		struct Factory;
		impl Plugin<StubRouter, Infallible> for Factory {
			async fn build(self, app: &mut Startup<StubRouter, Infallible>) -> eyre::Result<()> {
				let (done, stopped) = tokio::sync::oneshot::channel();
				let err = app
					.start_dependency(None, |scope| -> eyre::Result<CaptureInbound> {
						let child = scope.child_token();
						scope.spawn(async move {
							child.cancelled().await;
							let _ = done.send(());
						});
						eyre::bail!("invalid factory")
					})
					.unwrap_err();
				assert_eq!(err.to_string(), "invalid factory");
				tokio::time::timeout(Duration::from_secs(1), stopped).await??;
				assert!(!app.context().is_cancelled());
				Ok(())
			}
		}
		let app = TestApp::new().set_router(StubRouter).add_plugin(Factory);
		let handle = app.handle();
		app.run_with_ready(|| handle.cancel()).await.unwrap();
		assert_eq!(handle.task_count(), 0);
	}

	#[test]
	fn unstarted_apps_cancel_their_context_without_building_plugins() {
		let app = TestApp::new().add_plugin(PendingPlugin(Arc::new(Notify::new())));
		let ctx = app.handle();
		drop(app);
		assert!(ctx.is_cancelled() && ctx.task_count() == 0);
	}

	#[tokio::test(start_paused = true)]
	async fn drain_timeout_returns_without_claiming_a_final_report() {
		let stats = Arc::new(StatsCollector::new());
		let sink = Arc::new(FlakySink::failing(0));
		let timeout = Duration::from_secs(5);
		let app = app_with_traffic(stats.clone(), sink.clone()).set_shutdown_timeout(timeout);
		let ctx = app.handle();
		let (release, stalled) = tokio::sync::oneshot::channel();
		let task = ctx.context().spawn(stalled);
		let start = Instant::now();
		let error = app
			.run_with_ready(|| {
				stats.record_upload(&UserId::from("alice"), 41);
				ctx.cancel();
			})
			.await
			.unwrap_err();

		assert!(error.to_string().contains("timed out draining"));
		assert!(start.elapsed().abs_diff(timeout) < Duration::from_millis(10));
		assert!(!task.is_finished());
		assert_eq!(ctx.task_count(), 1);
		assert_eq!(sink.attempts(), 0);
		release.send(()).unwrap();
		task.await.unwrap().unwrap();
		assert!(ctx.task_count() == 0);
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
		let app = TestApp::new()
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
		let ctx = app.handle();
		let run = tokio::spawn(app.run());
		sink.started.notified().await;
		let start = Instant::now();
		ctx.cancel();
		stats.record_download(&user, 7);
		tokio::time::sleep(Duration::from_secs(3)).await;
		sink.release.notify_one();
		let error = run.await.unwrap().unwrap_err();
		assert!(error.to_string().contains("timed out draining"));
		assert!(start.elapsed().abs_diff(timeout) < Duration::from_millis(10));
		assert!(ctx.task_count() == 0);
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
			let app = TestApp::new()
				.set_router(StubRouter)
				.set_stats_collector(stats.clone())
				.set_traffic_sink(sink.clone())
				.set_shutdown_timeout(timeout);
			let ctx = app.handle();
			stats.record_bytes(&user, 11, 7);
			if !periodic {
				ctx.cancel();
			}
			let start = Instant::now();
			let run = tokio::spawn(app.run());
			sink.started.notified().await;
			ctx.cancel();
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
		let ctx = app.handle();
		let start = Instant::now();
		let run = tokio::spawn(app.run_with_ready(move || ctx.cancel()));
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

	impl AbstractInbound for CaptureInbound {
		async fn listen<D: SessionDispatch>(&self, start: InboundStart<D>) -> eyre::Result<()> {
			start.ready();
			self.0.cancelled().await;
			Ok(())
		}
	}

	struct ExitingInbound {
		exit: tokio_util::sync::CancellationToken,
		fail: bool,
	}

	impl AbstractInbound for ExitingInbound {
		fn tag(&self) -> &str {
			"test-listener"
		}

		async fn listen<D: SessionDispatch>(&self, start: InboundStart<D>) -> eyre::Result<()> {
			start.ready();
			self.exit.cancelled().await;
			if self.fail {
				eyre::bail!("accept loop failed");
			}
			Ok(())
		}
	}

	#[tokio::test]
	async fn unexpected_listener_exit_propagates_after_readiness() {
		for fail in [false, true] {
			let exit = tokio_util::sync::CancellationToken::new();
			let trigger = exit.clone();
			let app = TestApp::new()
				.set_router(StubRouter)
				.add_inbound_with(move |_, _| ExitingInbound { exit, fail });
			let ctx = app.handle();
			let run = app.run_with_ready(|| trigger.cancel());
			let error = tokio::time::timeout(Duration::from_secs(2), run).await.unwrap().unwrap_err();
			assert!(
				error.to_string().contains("inbound 'test-listener' exited unexpectedly"),
				"{error:#}"
			);
			if fail {
				assert_eq!(error.root_cause().to_string(), "accept loop failed");
			}
			assert!(ctx.is_cancelled() && ctx.task_count() == 0);
		}
	}

	#[tokio::test]
	async fn early_exit_interrupts_another_listener_starting() {
		struct StartingInbound {
			trigger: tokio_util::sync::CancellationToken,
			ctx: Arc<AppContext>,
		}

		impl AbstractInbound for StartingInbound {
			async fn listen<D: SessionDispatch>(&self, _start: InboundStart<D>) -> eyre::Result<()> {
				self.trigger.cancel();
				self.ctx.cancelled().await;
				Ok(())
			}
		}

		struct Early(tokio_util::sync::CancellationToken);
		impl Plugin<StubRouter, Infallible> for Early {
			async fn build(self, app: &mut Startup<StubRouter, Infallible>) -> eyre::Result<()> {
				app.start_dependency(None, |_| {
					Ok(ExitingInbound {
						exit: self.0,
						fail: true,
					})
				})
			}
		}
		let trigger = tokio_util::sync::CancellationToken::new();
		let app = TestApp::new()
			.set_router(StubRouter)
			.add_plugin(Early(trigger.clone()))
			.add_inbound_with(move |_, ctx| StartingInbound { trigger, ctx });
		let ctx = app.handle();
		let run = app.run_with_ready(|| panic!("second listener was never ready"));
		let error = tokio::time::timeout(Duration::from_secs(2), run).await.unwrap().unwrap_err();
		assert!(
			error.to_string().contains("inbound 'test-listener' exited unexpectedly"),
			"{error:#}"
		);
		assert_eq!(error.root_cause().to_string(), "accept loop failed");
		assert!(ctx.is_cancelled() && ctx.task_count() == 0);
	}

	#[tokio::test]
	async fn unknown_fixed_outbound_fails_before_materializing_any_inbound() {
		let materialized = Arc::new(AtomicBool::new(false));
		let observed = materialized.clone();
		let app = TestApp::new()
			.set_router(StubRouter)
			.add_inbound_with_outbound("missing", move |_, ctx| {
				observed.store(true, Ordering::SeqCst);
				CaptureInbound(ctx.child_token())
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
	async fn run_and_capture_hooks(app: TestApp) -> InboundHooks {
		let captured: Arc<Mutex<Option<InboundHooks>>> = Arc::new(Mutex::new(None));
		let captured_for_factory = captured.clone();
		let app = app.add_inbound_with(move |hooks, ctx| {
			*captured_for_factory.lock().unwrap() = Some(hooks);
			CaptureInbound(ctx.child_token())
		});

		let ctx = app.handle();
		let run_handle = tokio::spawn(async move { app.run().await });

		// `run` materializes the inbounds synchronously; poll until the factory
		// has captured the hooks, then cancel to unwind `run`.
		let deadline = std::time::Instant::now() + Duration::from_secs(5);
		while captured.lock().unwrap().is_none() {
			assert!(std::time::Instant::now() < deadline, "inbound factory never ran");
			tokio::task::yield_now().await;
		}
		ctx.cancel();
		run_handle.await.expect("run task panicked").expect("run failed");

		captured.lock().unwrap().take().expect("inbound factory must have run")
	}

	#[tokio::test]
	async fn injected_stats_collector_reaches_inbound_hooks() {
		let injected = Arc::new(StatsCollector::new());
		let hooks = run_and_capture_hooks(TestApp::new().set_router(StubRouter).set_stats_collector(injected.clone())).await;

		let stats = hooks.stats.expect("inbound hooks must carry a stats collector");
		assert!(
			Arc::ptr_eq(&injected, &stats),
			"injected collector must be the exact instance seen by the inbound hooks"
		);
	}

	#[tokio::test]
	async fn no_sink_and_no_injection_keeps_stats_disabled() {
		let hooks = run_and_capture_hooks(TestApp::new().set_router(StubRouter)).await;

		assert!(
			hooks.stats.is_none(),
			"stats stay disabled without a sink or an injected collector"
		);
	}

	#[tokio::test]
	async fn changing_report_frequency_keeps_the_default_sample_interval() {
		let hooks = run_and_capture_hooks(
			TestApp::new()
				.set_router(StubRouter)
				.set_flush_interval(Duration::from_secs(7)),
		)
		.await;
		assert_eq!(hooks.sample_interval, Duration::from_secs(60));
	}

	#[tokio::test]
	async fn sample_interval_is_independent_of_the_flush_interval() {
		let hooks = run_and_capture_hooks(
			TestApp::new()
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
		let app = Startup::<StubRouter, Infallible>::new(
			AppHandle::new().context(),
			mpsc::unbounded_channel().0,
			TcpAdmission::default(),
		);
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
		let app = TestApp::new()
			.set_router(StubRouter)
			.set_shutdown_timeout(Duration::from_millis(250))
			.add_inbound_with(move |_hooks, ctx| {
				ctx.spawn(std::future::pending::<()>());
				started_task_in_factory.store(true, Ordering::SeqCst);
				CaptureInbound(ctx.child_token())
			});

		let ctx = app.handle();
		let run_handle = tokio::spawn(async move { app.run().await });
		let deadline = std::time::Instant::now() + Duration::from_secs(5);
		while !started_task.load(Ordering::SeqCst) {
			assert!(std::time::Instant::now() < deadline, "inbound factory never ran");
			tokio::task::yield_now().await;
		}

		let cancelled_at = std::time::Instant::now();
		ctx.cancel();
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
			TestApp::new()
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
	fn app_with_traffic(stats: Arc<StatsCollector>, sink: Arc<FlakySink>) -> TestApp {
		TestApp::new()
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
		app.handle().cancel();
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
