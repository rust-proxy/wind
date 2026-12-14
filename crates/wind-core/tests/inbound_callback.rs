use std::{net::Ipv4Addr, sync::Arc, time::Duration};

use async_trait::async_trait;
use tokio::{
	io::{AsyncReadExt, AsyncWriteExt, duplex},
	sync::{Notify, mpsc},
	time::timeout,
};
use wind_core::{
	AbstractInbound, App, AppContext, ConnInfo, ConnectionHooks, ConnectionPermit, FlowContext, InboundStart, Outbound, Plugin,
	Protocol, RouteDecision, RouteRequest, RoutedFlow, Router, SessionDispatch, Startup,
	rule::NetworkType,
	tcp::AbstractTcpStream,
	types::TargetAddr,
	udp::{DatagramReceiver, UdpChannels, UdpPacket, UdpStream},
};

const PROTOCOL: Protocol = Protocol::Custom("probe-v1");

fn flow(network: NetworkType, port: u16) -> FlowContext {
	FlowContext {
		target: TargetAddr::IPv4(Ipv4Addr::LOCALHOST, port),
		network,
		source: None,
		inbound_tag: "probe".into(),
		protocol: PROTOCOL,
		user: Some("alice".into()),
		inbound_port: None,
		inbound_type: None,
	}
}

struct RequireProbe;

#[async_trait]
impl ConnectionHooks for RequireProbe {
	async fn on_connect(&self, info: &ConnInfo) -> Result<ConnectionPermit, String> {
		assert_eq!(info.protocol, PROTOCOL);
		Ok(ConnectionPermit::default())
	}
}

struct Probe {
	hooks: Arc<dyn ConnectionHooks>,
	ctx: Arc<AppContext>,
	ready: Arc<Notify>,
	done: Arc<Notify>,
}

impl AbstractInbound for Probe {
	async fn listen<D: SessionDispatch>(&self, start: InboundStart<D>) -> eyre::Result<()> {
		let dispatcher = start.ready();
		self.ready.notified().await;
		let info = ConnInfo {
			remote_addr: (Ipv4Addr::LOCALHOST, 5555).into(),
			protocol: PROTOCOL,
			conn_id: wind_core::hooks::next_conn_id(),
		};
		let _permit = self.hooks.on_connect(&info).await.unwrap();
		let tcp = dispatcher.clone();
		let (mut client, stream) = duplex(8);
		let (input, rx) = mpsc::channel(1);
		let (tx, mut replies) = mpsc::channel(1);
		let tcp_task = self
			.ctx
			.spawn(async move { tcp.handle_tcpstream(flow(NetworkType::Tcp, 80), stream).await });
		let udp_task = self.ctx.spawn(async move {
			dispatcher
				.handle_udpstream(flow(NetworkType::Udp, 0), UdpChannels { tx, rx })
				.await
		});

		client.write_all(b"tcp").await?;
		let target = TargetAddr::IPv4(Ipv4Addr::LOCALHOST, 53);
		input
			.send(UdpPacket {
				source: None,
				target: target.clone(),
				payload: "udp".into(),
			})
			.await?;
		let mut reply = [0; 3];
		client.read_exact(&mut reply).await?;
		assert_eq!(&reply, b"tcp");
		let packet = replies.recv().await.unwrap();
		assert_eq!(packet.target, target);
		assert_eq!(packet.payload, "udp");
		tcp_task.await??;
		udp_task.await??;
		self.done.notify_one();
		self.ctx.cancelled().await;
		Ok(())
	}
}

struct Idle(Arc<AppContext>);

impl AbstractInbound for Idle {
	async fn listen<D: SessionDispatch>(&self, start: InboundStart<D>) -> eyre::Result<()> {
		start.ready();
		self.0.cancelled().await;
		Ok(())
	}
}

struct Listeners(Arc<Notify>, Arc<Notify>);

impl Plugin<Policy, Echo> for Listeners {
	async fn build(self, app: &mut Startup<Policy, Echo>) -> eyre::Result<()> {
		app.add_inbound_with_outbound("echo", |_, ctx| Idle(ctx));
		app.add_inbound_with(move |hooks, ctx| Probe {
			hooks: hooks.connection.unwrap(),
			ctx,
			ready: self.0,
			done: self.1,
		});
		Ok(())
	}
}

struct Policy;

impl Router for Policy {
	async fn route(&self, request: RouteRequest<'_>) -> eyre::Result<RouteDecision<'_>> {
		let ctx = request.context();
		assert_eq!(ctx.inbound_tag.as_ref(), "probe");
		assert_eq!(ctx.protocol, PROTOCOL);
		assert!(ctx.inbound_type.is_none());
		assert_eq!(ctx.user, Some("alice".into()));
		let port = if ctx.is_tcp() { 80 } else { 53 };
		assert_eq!(ctx.target, TargetAddr::IPv4(Ipv4Addr::LOCALHOST, port));
		Ok(RouteDecision::forward("echo"))
	}
}

struct Echo;

impl Outbound for Echo {
	async fn handle_tcp<S: AbstractTcpStream + 'static>(&self, flow: RoutedFlow, mut stream: S) -> eyre::Result<()> {
		assert_eq!(flow.routing_context().protocol, PROTOCOL);
		let mut data = [0; 3];
		stream.read_exact(&mut data).await?;
		stream.write_all(&data).await?;
		Ok(())
	}

	async fn handle_udp<R: DatagramReceiver>(&self, flow: RoutedFlow, mut stream: UdpStream<R>) -> eyre::Result<()> {
		assert_eq!(flow.routing_context().protocol, PROTOCOL);
		let packet = stream.rx.recv().await.unwrap();
		assert_eq!(flow.forward_target(), &packet.target);
		stream.tx.send(packet).await?;
		Ok(())
	}
}

#[tokio::test]
async fn heterogeneous_listeners_submit_tcp_and_udp_from_cloned_dispatchers() -> eyre::Result<()> {
	let ready = Arc::new(Notify::new());
	let done = Arc::new(Notify::new());
	let app = App::new()
		.add_plugin(Listeners(ready.clone(), done.clone()))
		.add_connection_hooks(Arc::new(RequireProbe))
		.set_router(Policy)
		.add_outbound("echo", Arc::new(Echo));
	let ctx = app.handle();
	let run = app.run_with_ready(|| ready.notify_one());
	let stop = async {
		done.notified().await;
		ctx.cancel();
	};
	timeout(Duration::from_secs(3), async { tokio::join!(run, stop).0 }).await??;
	assert!(ctx.task_count() == 0);
	Ok(())
}

#[tokio::test]
async fn dropping_start_without_reporting_readiness_rolls_back_the_group() {
	struct MissingReady;

	impl AbstractInbound for MissingReady {
		fn tag(&self) -> &str {
			"missing-ready"
		}

		async fn listen<D: SessionDispatch>(&self, start: InboundStart<D>) -> eyre::Result<()> {
			drop(start);
			std::future::pending().await
		}
	}

	let app = App::<Policy, Echo>::new()
		.set_router(Policy)
		.add_inbound_with(|_, ctx| Idle(ctx))
		.add_inbound_with(|_, _| MissingReady)
		.add_inbound_with(|_, _| -> Idle { panic!("started another listener after failed startup") });
	let ctx = app.handle();
	let run = app.run_with_ready(|| panic!("a listener never reported readiness"));
	let error = timeout(Duration::from_secs(3), run).await.unwrap().unwrap_err();
	assert!(
		error.to_string().contains("inbound 'missing-ready' failed to start"),
		"{error:#}"
	);
	assert!(error.root_cause().to_string().contains("without reporting readiness"));
	assert!(ctx.is_cancelled() && ctx.task_count() == 0);
}

#[tokio::test]
async fn invalid_binding_fails_before_any_factory_runs() {
	let app = App::<Policy, Echo>::new()
		.set_router(Policy)
		.add_inbound_with(|_, _| -> Idle { panic!("factory ran before validation") })
		.add_inbound_with_outbound("missing", |_, ctx| Idle(ctx));
	let error = app.run().await.unwrap_err();
	assert!(error.to_string().contains("unknown fixed outbound 'missing'"));
}

#[tokio::test]
async fn duplicate_outbounds_fail_startup_in_registration_order() -> eyre::Result<()> {
	struct RegisterEcho;

	impl Plugin<Policy, Echo> for RegisterEcho {
		async fn build(self, startup: &mut Startup<Policy, Echo>) -> eyre::Result<()> {
			let original = startup.outbound("echo").cloned();
			let result = startup.add_outbound("echo", Arc::new(Echo));
			if let Some(original) = original {
				assert!(Arc::ptr_eq(startup.outbound("echo").unwrap(), &original));
			}
			result?;
			startup.start_dependency(Some("echo"), |scope| Ok(Idle(scope)))
		}
	}

	for app in [
		App::new()
			.add_outbound("echo", Arc::new(Echo))
			.add_outbound("echo", Arc::new(Echo)),
		App::new().add_outbound("echo", Arc::new(Echo)).add_plugin(RegisterEcho),
		App::new()
			.set_router(Policy)
			.add_plugin(RegisterEcho)
			.add_outbound("echo", Arc::new(Echo)),
	] {
		let handle = app.handle();
		let run = app.run_with_ready(|| panic!("a duplicate name must prevent readiness"));
		let error = timeout(Duration::from_secs(3), run).await?.unwrap_err();
		assert_eq!(error.to_string(), "duplicate outbound 'echo'");
		assert!(handle.is_cancelled() && handle.task_count() == 0);
	}
	Ok(())
}

#[tokio::test]
async fn early_listener_keeps_its_router_and_outbound_snapshot() -> eyre::Result<()> {
	struct Select(&'static str);

	impl Router for Select {
		async fn route(&self, _: RouteRequest<'_>) -> eyre::Result<RouteDecision<'_>> {
			Ok(RouteDecision::forward(self.0))
		}
	}

	struct Early {
		ready: Arc<Notify>,
		done: Arc<Notify>,
	}

	impl AbstractInbound for Early {
		async fn listen<D: SessionDispatch>(&self, start: InboundStart<D>) -> eyre::Result<()> {
			let dispatcher = start.ready();
			self.ready.notified().await;
			// The final router selects "other", and the final registry includes
			// "late". Seeing either after startup would change the error.
			let (stream, peer) = duplex(8);
			drop(peer);
			let error = dispatcher
				.handle_tcpstream(flow(NetworkType::Tcp, 80), stream)
				.await
				.unwrap_err();
			assert_eq!(error.to_string(), "unknown outbound 'late'");
			self.done.notify_one();
			std::future::pending().await
		}
	}

	impl Plugin<Select, Echo> for Early {
		async fn build(self, app: &mut Startup<Select, Echo>) -> eyre::Result<()> {
			app.start_dependency(None, |_| Ok(self))
		}
	}

	let ready = Arc::new(Notify::new());
	let done = Arc::new(Notify::new());
	let app = App::new()
		.set_router(Select("late"))
		.add_plugin(Early {
			ready: ready.clone(),
			done: done.clone(),
		})
		.add_outbound("late", Arc::new(Echo))
		.set_router(Select("other"));
	timeout(
		Duration::from_secs(3),
		app.run_until_with_ready(done.notified(), || ready.notify_one()),
	)
	.await?
}

#[tokio::test]
async fn early_listener_only_keeps_registered_outbounds_until_shutdown() -> eyre::Result<()> {
	let handler = Arc::new(Echo);
	let weak = Arc::downgrade(&handler);
	struct Early;
	impl Plugin<Policy, Echo> for Early {
		async fn build(self, app: &mut Startup<Policy, Echo>) -> eyre::Result<()> {
			app.start_dependency(None, |scope| Ok(Idle(scope)))
		}
	}
	let app = App::new().set_router(Policy).add_plugin(Early).add_outbound("echo", handler);
	let ctx = app.handle();
	let run = app.run_with_ready(|| {
		assert!(weak.upgrade().is_some());
		ctx.cancel();
	});
	timeout(Duration::from_secs(3), run).await??;
	assert!(weak.upgrade().is_none());
	assert!(ctx.task_count() == 0);
	Ok(())
}
