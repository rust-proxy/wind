//! Wind framework [`Plugin`] for the wind binary.
//!
//! Assembles the configured outbounds (socks / tuic / hysteria2 / naive /
//! load-balance), the default router, and SOCKS5 / tunnel inbounds into a
//! single composable [`wind_core::App`], matching how tuic-server /
//! tuic-client wire their runtimes.

use std::sync::Arc;

use eyre::WrapErr;
use tracing::info;
use wind_base::{
	load_balance::{LoadBalanceOpts, LoadBalanceOutbound, Node},
	tunnel::{TunnelTcpInbound, TunnelUdpInbound},
};
use wind_core::{
	AbstractInbound, AppContext, ConnectRequest, InboundHooks, InboundStart, Outbound, Plugin, RouteDecision, RouteRequest,
	RoutedFlow, Router, SessionDispatch, Startup,
	tcp::AbstractTcpStream,
	udp::{DatagramReceiver, UdpStream},
};
use wind_hysteria2::Hysteria2Outbound;
use wind_naive::NaiveOutbound;
use wind_sniff::TlsSniffer;
use wind_socks::{action::SocksOutbound, inbound::SocksInbound};
use wind_tuic::quinn::outbound::TuicOutbound;

use crate::conf::{
	persistent::{TunnelInboundConfig, TunnelNetwork},
	resolved::{ResolvedConfig, ResolvedInboundOpts, ResolvedOutbound},
};

/// Outbound dependencies can reorder registration. Keep the first tag
/// declared in the configuration as the CLI default.
#[derive(Clone)]
pub struct DefaultRouter {
	pub default: String,
}

impl Router for DefaultRouter {
	async fn route(&self, _: RouteRequest<'_>) -> eyre::Result<RouteDecision<'_>> {
		Ok(RouteDecision::forward(self.default.as_str()))
	}
}

/// Concrete leaf protocols supported by the CLI. Groups share these leaves
/// through the same registry as individually named outbounds.
pub enum WindOutbound {
	Socks(SocksOutbound),
	Tuic(Box<TuicOutbound>),
	Hysteria2(Hysteria2Outbound),
	Naive(NaiveOutbound),
}

impl WindOutbound {
	fn into_node(self) -> Arc<Node<Self>> {
		Arc::new(Node::Leaf(Arc::new(self)))
	}
}

impl Outbound for WindOutbound {
	async fn probe_tcp(&self, request: &ConnectRequest<'_>, response: &mut [u8]) -> Option<eyre::Result<usize>> {
		match self {
			Self::Socks(out) => out.probe_tcp(request, response).await,
			Self::Tuic(out) => out.probe_tcp(request, response).await,
			Self::Hysteria2(out) => out.probe_tcp(request, response).await,
			Self::Naive(out) => out.probe_tcp(request, response).await,
		}
	}

	async fn handle_tcp<S: AbstractTcpStream + 'static>(&self, ctx: RoutedFlow, stream: S) -> eyre::Result<()> {
		match self {
			Self::Socks(out) => out.handle_tcp(ctx, stream).await,
			Self::Tuic(out) => out.handle_tcp(ctx, stream).await,
			Self::Hysteria2(out) => out.handle_tcp(ctx, stream).await,
			Self::Naive(out) => out.handle_tcp(ctx, stream).await,
		}
	}

	async fn handle_udp<R: DatagramReceiver>(&self, ctx: RoutedFlow, stream: UdpStream<R>) -> eyre::Result<()> {
		match self {
			Self::Socks(out) => out.handle_udp(ctx, stream).await,
			Self::Tuic(out) => out.handle_udp(ctx, stream).await,
			Self::Hysteria2(out) => out.handle_udp(ctx, stream).await,
			Self::Naive(out) => out.handle_udp(ctx, stream).await,
		}
	}
}

/// Wind framework plugin that wires the configured runtime.
///
/// SOCKS outbounds and their fixed tunnels are started before eager transport
/// setup. Remaining outbounds follow [`ResolvedConfig`] dependency order, so
/// a load-balance group always finds its child proxies already registered.
pub struct WindPlugin {
	cfg: ResolvedConfig,
}

impl WindPlugin {
	pub fn new(cfg: ResolvedConfig) -> Self {
		Self { cfg }
	}
}

impl Plugin<DefaultRouter, Node<WindOutbound>, TlsSniffer> for WindPlugin {
	async fn build(self, app: &mut Startup<DefaultRouter, Node<WindOutbound>, TlsSniffer>) -> eyre::Result<()> {
		let ctx = app.context();
		app.set_sniffer(self.cfg.sniffer.clone());
		app.set_router(DefaultRouter {
			default: self.cfg.default_tag,
		});
		let (socks, other): (Vec<_>, Vec<_>) = self
			.cfg
			.outbounds
			.into_iter()
			.partition(|ob| matches!(ob, ResolvedOutbound::Socks { .. }));
		for ob in socks {
			if let ResolvedOutbound::Socks { tag, opts, udp } = ob {
				let out = SocksOutbound::new(opts).with_udp_options(udp, ctx.child_token())?;
				app.add_outbound(tag, WindOutbound::Socks(out).into_node())?;
			}
		}
		let mut inbounds = Vec::new();
		for ib in self.cfg.inbounds {
			if let ResolvedInboundOpts::Tunnel(ref tunnel) = ib.opts
				&& let Some(name) = &ib.outbound
				&& app.outbound(name).is_some()
			{
				app.start_dependency(Some(name), |scope| bind_tunnel(tunnel, scope.child_token()))?;
				continue;
			}
			inbounds.push(ib);
		}
		for ob in other {
			match ob {
				ResolvedOutbound::Socks { .. } => {
					return Err(eyre::eyre!("SOCKS outbound was not built in the transport phase"));
				}
				ResolvedOutbound::Tuic {
					tag,
					opts,
					prefer_post_quantum,
				} => {
					let out = TuicOutbound::new_with_pq(ctx.clone(), opts, prefer_post_quantum).await?;
					out.start_poll().await?;
					app.add_outbound(tag.clone(), WindOutbound::Tuic(Box::new(out)).into_node())?;
					info!(target: "wind_boot", "outbound '{tag}' [tuic]");
				}
				ResolvedOutbound::Hysteria2 { tag, opts } => {
					let out = Hysteria2Outbound::new(ctx.clone(), opts);
					app.add_outbound(tag.clone(), WindOutbound::Hysteria2(out).into_node())?;
					info!(target: "wind_boot", "outbound '{tag}' [hysteria2]");
				}
				ResolvedOutbound::Naive { tag, opts } => {
					let out = NaiveOutbound::new(opts).await?;
					app.add_outbound(tag.clone(), WindOutbound::Naive(out).into_node())?;
					info!(target: "wind_boot", "outbound '{tag}' [naive]");
				}
				ResolvedOutbound::LoadBalance { tag, opts } => {
					// Reference existence and ordering are guaranteed by
					// `ResolvedConfig`; the defensive error below is a
					// fail-safe, not a user-facing path.
					let children = opts
						.proxies
						.iter()
						.map(|t| {
							app.outbound(t).map(|node| node.as_ref().clone()).ok_or_else(|| {
								eyre::eyre!(
									"load-balance '{tag}' references proxy '{t}' that is not yet built (internal ordering \
									 error)"
								)
							})
						})
						.collect::<eyre::Result<Vec<_>>>()?;

					let lb_out = LoadBalanceOutbound::new(
						LoadBalanceOpts {
							strategy: opts.strategy,
							url: opts.url,
							interval: opts.interval,
							lazy: opts.lazy,
						},
						children,
					);
					let lb_arc = Arc::new(lb_out);
					app.add_outbound(tag.clone(), Arc::new(Node::Group(lb_arc.clone())))?;
					// The outbound itself decides whether to probe: it is a
					// no-op for `lazy` groups.
					lb_arc.start_health_check();
					info!(target: "wind_boot", "outbound '{tag}' [load-balance]");
				}
			}
		}

		// Inbounds: materialized with the finalized hooks bundle + shared ctx.
		for ib in inbounds {
			match ib.opts {
				ResolvedInboundOpts::Tunnel(tunnel) => {
					let inbound = bind_tunnel(&tunnel, ctx.child_token())?;
					let factory = move |_: InboundHooks, _: Arc<AppContext>| inbound;
					match ib.outbound {
						Some(name) => app.add_inbound_with_outbound(name, factory),
						None => app.add_inbound_with(factory),
					};
				}
				ResolvedInboundOpts::Socks(opts, mode) => {
					let factory = move |hooks: InboundHooks, ctx: Arc<AppContext>| {
						let mut opts = opts;
						opts.hooks = hooks;
						SocksInbound::new(opts, ctx.child_token()).with_mode(mode)
					};
					match ib.outbound {
						Some(name) => app.add_inbound_with_outbound(name, factory),
						None => app.add_inbound_with(factory),
					};
				}
			}
		}

		Ok(())
	}
}

// Materialize before network setup so listener ports stay reserved on success
// and are released automatically when a later construction step fails.
enum BoundTunnel {
	Tcp(TunnelTcpInbound),
	Udp(TunnelUdpInbound),
}

fn bind_tunnel(config: &TunnelInboundConfig, cancel: tokio_util::sync::CancellationToken) -> eyre::Result<BoundTunnel> {
	bind_tunnel_socket(config, cancel)
		.wrap_err_with(|| format!("inbound '{}' failed to start on {}", config.tag, config.listen_addr))
}

fn bind_tunnel_socket(
	config: &TunnelInboundConfig,
	cancel: tokio_util::sync::CancellationToken,
) -> std::io::Result<BoundTunnel> {
	Ok(match config.network {
		TunnelNetwork::Tcp => BoundTunnel::Tcp(
			TunnelTcpInbound::from_socket(
				std::net::TcpListener::bind(config.listen_addr)?,
				config.remote_addr.clone(),
				cancel,
			)?
			.with_tag(config.tag.clone()),
		),
		TunnelNetwork::Udp => BoundTunnel::Udp(
			TunnelUdpInbound::from_socket(
				std::net::UdpSocket::bind(config.listen_addr)?,
				config.remote_addr.clone(),
				config.timeout,
				cancel,
			)?
			.with_tag(config.tag.clone()),
		),
	})
}

impl AbstractInbound for BoundTunnel {
	fn tag(&self) -> &str {
		match self {
			Self::Tcp(inbound) => inbound.tag(),
			Self::Udp(inbound) => inbound.tag(),
		}
	}

	async fn listen<D: SessionDispatch>(&self, start: InboundStart<D>) -> eyre::Result<()> {
		match self {
			Self::Tcp(inbound) => inbound.listen(start).await,
			Self::Udp(inbound) => inbound.listen(start).await,
		}
	}
}

#[cfg(test)]
mod tests {
	use wind_core::{App, FlowContext, RouteAction, rule::NetworkType, types::TargetAddr};

	use super::*;

	fn local_config(inbounds: &str) -> eyre::Result<ResolvedConfig> {
		let yaml =
			format!("inbounds:\n{inbounds}\noutbounds:\n  - type: socks\n    tag: upstream\n    server_addr: 127.0.0.1:9");
		ResolvedConfig::try_from(serde_yaml::from_str::<crate::conf::persistent::PersistentConfig>(&yaml)?)
	}

	#[tokio::test]
	async fn leaf_probe_distinguishes_a_failed_dial_from_a_relay_only_protocol() -> eyre::Result<()> {
		let cfg = local_config("  - type: socks\n    tag: local\n    listen_addr: 127.0.0.1:0")?;
		let ResolvedOutbound::Socks { mut opts, .. } = cfg.outbounds.into_iter().next().unwrap() else {
			unreachable!()
		};
		let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
		opts.addr = listener.local_addr()?.to_string();
		let socks = WindOutbound::Socks(SocksOutbound::new(opts));
		let target = TargetAddr::Domain("probe.invalid".into(), 80);
		let request = ConnectRequest::new(&target);
		let mut response = [0; 8];
		let (result, closed) = tokio::time::timeout(std::time::Duration::from_secs(3), async {
			tokio::join!(socks.probe_tcp(&request, &mut response), async {
				listener.accept().await.map(drop)
			})
		})
		.await?;
		closed?;
		assert!(matches!(result, Some(Err(_))));

		let opts = wind_hysteria2::Hysteria2Options::new(target.clone(), "test".into(), None, false)?;
		let relay = WindOutbound::Hysteria2(Hysteria2Outbound::new(wind_core::AppHandle::new().context(), opts));
		assert!(relay.probe_tcp(&request, &mut response).await.is_none());
		Ok(())
	}

	#[tokio::test]
	async fn mixed_authentication_is_local_to_each_factory() -> eyre::Result<()> {
		use tokio::{
			io::{AsyncReadExt, AsyncWriteExt},
			net::TcpStream,
			sync::watch,
		};
		use wind_core::{ConnInfo, ConnectionHooks, UserId};
		use wind_socks::UserPassAuthenticator;

		struct Custom;
		#[async_trait::async_trait]
		impl UserPassAuthenticator for Custom {
			async fn authenticate(&self, name: &str, pass: &str) -> Option<UserId> {
				(name == "u" && pass == "q").then(|| UserId::from("mapped"))
			}
		}

		#[derive(Default)]
		struct Disconnects(std::sync::Mutex<Vec<Option<UserId>>>);
		#[async_trait::async_trait]
		impl ConnectionHooks for Disconnects {
			async fn on_disconnect(&self, _: &ConnInfo, user: Option<&UserId>) {
				self.0.lock().unwrap().push(user.cloned());
			}
		}

		let mut cfg = local_config(
			r#"  - type: mixed
    tag: static
    listen_addr: 127.0.0.1:0
    auth: { Password: { username: u, password: p } }
  - type: mixed
    tag: custom
    listen_addr: 127.0.0.1:0
    auth: { Password: { username: u, password: p } }
    outbound: upstream"#,
		)?;
		let mut listeners = Vec::new();
		for inbound in &mut cfg.inbounds {
			let ResolvedInboundOpts::Socks(opts, _) = &mut inbound.opts else {
				unreachable!()
			};
			let custom = inbound.tag == "custom";
			if custom {
				opts.authenticator = Some(Arc::new(Custom));
			}
			let (tx, rx) = watch::channel(None);
			opts.bound_addr = Some(tx);
			listeners.push((rx, custom));
		}
		let events = Arc::new(Disconnects::default());
		let app = App::default()
			.add_connection_hooks(events.clone())
			.add_plugin(WindPlugin::new(cfg));
		let ctx = app.handle();
		let run = tokio::spawn(app.run());
		tokio::time::timeout(std::time::Duration::from_secs(5), async {
			for (mut rx, custom) in listeners {
				let addr = rx.wait_for(Option::is_some).await?.unwrap();
				for (pass, basic) in [(b'p', "dTpw"), (b'q', "dTpx")] {
					let accepted = (pass == b'q') == custom;
					let mut socks = TcpStream::connect(addr).await?;
					socks.write_all(&[5, 2, 0, 2, 1, 1, b'u', 1, pass]).await?;
					let mut reply = [0; 4];
					socks.read_exact(&mut reply).await?;
					assert_eq!(reply, [5, 2, 1, u8::from(!accepted)]);
					// An origin-form URI fails only after authentication. No
					// upstream connection is needed.
					let mut http = TcpStream::connect(addr).await?;
					http.write_all(
						format!("GET / HTTP/1.1\r\nHost: localhost\r\nProxy-Authorization: Basic {basic}\r\n\r\n").as_bytes(),
					)
					.await?;
					let mut status = [0; 12];
					http.read_exact(&mut status).await?;
					assert_eq!(&status, if accepted { b"HTTP/1.1 400" } else { b"HTTP/1.1 407" });
				}
			}
			ctx.cancel();
			run.await?
		})
		.await??;
		let users = events.0.lock().unwrap();
		assert_eq!(users.len(), 8);
		for expected in ["u", "mapped"] {
			let expected = UserId::from(expected);
			assert_eq!(users.iter().flatten().filter(|id| **id == expected).count(), 2);
		}
		assert_eq!(users.iter().filter(|id| id.is_none()).count(), 4);
		Ok(())
	}

	#[tokio::test]
	async fn second_socks_bind_failure_rolls_back_first_listener() -> eyre::Result<()> {
		let addr = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?;
		// Only the first listener can cause this collision. The tag proves
		// it finished binding before the second listener started.
		let cfg = local_config(&format!(
			r#"  - type: socks
    tag: first
    listen_addr: {addr}
  - type: socks
    tag: second
    listen_addr: {addr}
    outbound: upstream"#
		))?;
		let app = App::default().add_plugin(WindPlugin::new(cfg));
		let ctx = app.handle();
		let run = app.run_with_ready(|| panic!("partially started app reported readiness"));
		let error = tokio::time::timeout(std::time::Duration::from_secs(2), run)
			.await?
			.unwrap_err();
		assert!(error.to_string().contains("inbound 'second' failed to start"), "{error:#}");
		assert!(error.downcast_ref::<std::io::Error>().is_some(), "{error:#}");
		assert!(ctx.is_cancelled() && ctx.task_count() == 0);
		let _released = std::net::TcpListener::bind(addr)?;
		Ok(())
	}

	#[tokio::test]
	async fn early_tunnel_is_drained_on_build_and_run_failures() -> eyre::Result<()> {
		let occupied = std::net::TcpListener::bind("127.0.0.1:0")?;
		for (kind, extra) in [("tunnel", "network: tcp\n    remote_addr: 127.0.0.1:9"), ("socks", "")] {
			let addr = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?;
			let cfg = local_config(&format!(
				r#"  - type: tunnel
    tag: early
    listen_addr: {addr}
    network: tcp
    remote_addr: 127.0.0.1:9
    outbound: upstream
  - type: {kind}
    tag: blocked
    listen_addr: {}
    {extra}"#,
				occupied.local_addr()?
			))?;
			let app = App::default();
			let ctx = app.handle();
			let run = app.add_plugin(WindPlugin::new(cfg)).run();
			let error = tokio::time::timeout(std::time::Duration::from_secs(2), run)
				.await?
				.unwrap_err();
			assert!(error.to_string().contains("inbound 'blocked' failed to start"), "{error:#}");
			assert!(error.downcast_ref::<std::io::Error>().is_some(), "{error:#}");
			assert!(ctx.is_cancelled() && ctx.task_count() == 0);
			let _released = std::net::TcpListener::bind(addr)?;
		}
		Ok(())
	}

	#[tokio::test]
	async fn eager_tunnel_and_mixed_listener_share_only_their_own_app_budget() -> eyre::Result<()> {
		use std::{io::ErrorKind, time::Duration};

		use tokio::{
			io::{AsyncReadExt, AsyncWriteExt},
			net::{TcpListener, TcpStream},
			sync::watch,
		};

		let upstream = TcpListener::bind("127.0.0.1:0").await?;
		let tunnel = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?;
		let make_app = |extra: &str| -> eyre::Result<_> {
			let mut cfg = local_config(&format!(
				"  - type: mixed\n    tag: local\n    listen_addr: 127.0.0.1:0\n{extra}"
			))?;
			let ResolvedOutbound::Socks { opts, .. } = &mut cfg.outbounds[0] else {
				unreachable!()
			};
			opts.addr = upstream.local_addr()?.to_string();
			let ResolvedInboundOpts::Socks(opts, _) = &mut cfg.inbounds[0].opts else {
				unreachable!()
			};
			let (tx, rx) = watch::channel(None);
			opts.bound_addr = Some(tx);
			let app = App::default()
				.add_plugin(WindPlugin::new(cfg))
				.set_tcp_admission(wind_core::TcpAdmission::new(1, 1));
			Ok((app, rx))
		};
		let (first, mut local) = make_app(&format!(
			r#"  - type: tunnel
    tag: transport
    listen_addr: {tunnel}
    network: tcp
    remote_addr: 127.0.0.1:9
    outbound: upstream"#
		))?;
		let (second, mut other) = make_app("")?;
		let handles = [first.handle(), second.handle()];
		let probe = async {
			let local = local.wait_for(Option::is_some).await?.unwrap();
			let other = other.wait_for(Option::is_some).await?.unwrap();
			// Hold the tunnel's single permit in a pending SOCKS handshake.
			let _client = TcpStream::connect(tunnel).await?;
			let _server = upstream.accept().await?;
			let mut blocked = TcpStream::connect(local).await?;
			match blocked.read(&mut [0]).await {
				Ok(0) => {}
				Err(e) if matches!(e.kind(), ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted) => {}
				result => panic!("mixed listener did not reject excess connection: {result:?}"),
			}
			let mut independent = TcpStream::connect(other).await?;
			independent.write_all(&[5, 1, 0]).await?;
			let mut reply = [0; 2];
			independent.read_exact(&mut reply).await?;
			assert_eq!(reply, [5, 0]);
			for handle in handles {
				handle.cancel();
			}
			Ok(())
		};
		tokio::time::timeout(Duration::from_secs(5), async {
			tokio::try_join!(first.run(), second.run(), probe)
		})
		.await??;
		Ok(())
	}

	#[tokio::test]
	async fn ready_socks_and_tunnel_release_both_ports_on_cancel() -> eyre::Result<()> {
		let first = std::net::TcpListener::bind("127.0.0.1:0")?;
		let socks = first.local_addr()?;
		let tunnel = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?;
		let cfg = local_config(&format!(
			r#"  - type: socks
    tag: local
    listen_addr: {socks}
  - type: tunnel
    tag: transport
    listen_addr: {tunnel}
    network: tcp
    remote_addr: 127.0.0.1:9
    outbound: upstream"#
		))?;
		drop(first);
		let app = App::default().add_plugin(WindPlugin::new(cfg));
		let ctx = app.handle();
		let run = app.run_with_ready(|| {
			assert!(std::net::TcpListener::bind(socks).is_err());
			assert!(std::net::TcpListener::bind(tunnel).is_err());
			ctx.cancel();
		});
		tokio::time::timeout(std::time::Duration::from_secs(2), run).await??;
		assert!(ctx.task_count() == 0);
		let _socks = std::net::TcpListener::bind(socks)?;
		let _tunnel = std::net::TcpListener::bind(tunnel)?;
		Ok(())
	}

	#[tokio::test]
	async fn fixed_socks_tunnel_runs_during_eager_setup_and_releases_on_cancel() -> eyre::Result<()> {
		use std::time::Duration;

		use tokio::{
			io::{AsyncReadExt, AsyncWriteExt},
			net::{TcpListener, UdpSocket},
		};

		let socks = TcpListener::bind("127.0.0.1:0").await?;
		let relay = UdpSocket::bind("127.0.0.1:0").await?;
		let reservation = std::net::UdpSocket::bind("127.0.0.1:0")?;
		let tunnel_addr = reservation.local_addr()?;
		let config = format!(
			r#"
inbounds:
  - type: tunnel
    tag: transport
    listen_addr: {tunnel_addr}
    remote_addr: proxy-only.invalid:443
    network: udp
    outbound: upstream
outbounds:
  - type: tuic
    tag: default
    server_addr: {tunnel_addr}
    sni: proxy-only.invalid
    uuid: 00000000-0000-0000-0000-000000000000
    password: test-only
    skip_cert_verify: true
  - type: socks
    tag: upstream
    server_addr: {}
    allow_udp: true
"#,
			socks.local_addr()?
		);
		let config = ResolvedConfig::try_from(serde_yaml::from_str::<crate::conf::persistent::PersistentConfig>(&config)?)?;
		let app = App::default();
		let ctx = app.handle();
		drop(reservation);
		{
			let build = app.add_plugin(WindPlugin::new(config)).run();
			tokio::pin!(build);
			let observe = async {
				let (mut control, _) = socks.accept().await?;
				let mut greeting = [0; 2];
				control.read_exact(&mut greeting).await?;
				assert_eq!(greeting[0], 5);
				let mut methods = vec![0; usize::from(greeting[1])];
				control.read_exact(&mut methods).await?;
				assert!(methods.contains(&0));
				control.write_all(&[5, 0]).await?;
				let mut request = [0; 10];
				control.read_exact(&mut request).await?;
				assert_eq!(&request[..4], &[5, 3, 0, 1]);
				let mut response = vec![5, 0, 0, 1, 127, 0, 0, 1];
				response.extend_from_slice(&relay.local_addr()?.port().to_be_bytes());
				control.write_all(&response).await?;
				let mut packet = [0; 65536];
				let (size, _) = relay.recv_from(&mut packet).await?;
				assert_eq!(&packet[..4], &[0, 0, 0, 3]);
				let name_len = usize::from(packet[4]);
				assert_eq!(&packet[5..5 + name_len], b"proxy-only.invalid");
				assert!(size > 7 + name_len, "expected QUIC handshake payload");
				// The TUIC supervisor has not started yet.
				assert_eq!(ctx.task_count(), 1, "only the early tunnel owns a tracked task");
				eyre::Ok(())
			};
			tokio::select! {
				result = &mut build => eyre::bail!("eager construction ended before proxy received QUIC: {:?}", result.err()),
				result = tokio::time::timeout(Duration::from_secs(5), observe) => result??,
			}
			// Dropping run during construction cancels the app and its early
			// listeners.
		}
		tokio::time::timeout(Duration::from_secs(3), async {
			while ctx.task_count() != 0 {
				tokio::task::yield_now().await;
			}
		})
		.await?;
		assert!(ctx.is_cancelled());
		let _released = std::net::UdpSocket::bind(tunnel_addr)?;
		Ok(())
	}

	#[tokio::test]
	async fn nested_default_groups_advance_only_the_selected_tcp_path() -> eyre::Result<()> {
		use tokio::{
			io::AsyncReadExt,
			net::{TcpListener, TcpStream},
			sync::oneshot,
		};

		let first = TcpListener::bind("127.0.0.1:0").await?;
		let second = TcpListener::bind("127.0.0.1:0").await?;
		let reservation = std::net::TcpListener::bind("127.0.0.1:0")?;
		let tunnel = reservation.local_addr()?;
		let yaml = format!(
			r#"
inbounds:
  - type: tunnel
    tag: local
    listen_addr: {tunnel}
    network: tcp
    remote_addr: example.invalid:443
outbounds:
  - type: load-balance
    tag: outer
    proxies: [inner, first]
    strategy: round-robin
    lazy: true
  - type: load-balance
    tag: inner
    proxies: [first, second]
    strategy: round-robin
    lazy: true
  - type: socks
    tag: first
    server_addr: {}
  - type: socks
    tag: second
    server_addr: {}
"#,
			first.local_addr()?,
			second.local_addr()?,
		);
		let cfg = ResolvedConfig::try_from(serde_yaml::from_str::<crate::conf::persistent::PersistentConfig>(&yaml)?)?;
		let app = App::default().add_plugin(WindPlugin::new(cfg));
		let handle = app.handle();
		let (ready, started) = oneshot::channel();
		let observe = async {
			started.await?;
			for upstream in [&first, &first, &second, &first] {
				let _client = TcpStream::connect(tunnel).await?;
				let (mut socks, _) = upstream.accept().await?;
				assert_eq!(socks.read_u8().await?, 5);
			}
			handle.cancel();
			eyre::Ok(())
		};
		drop(reservation);
		tokio::time::timeout(std::time::Duration::from_secs(5), async {
			tokio::try_join!(app.run_with_ready(move || ready.send(()).unwrap()), observe)
		})
		.await??;
		Ok(())
	}

	#[tokio::test]
	async fn default_router_forwards_to_configured_outbound() {
		let router = DefaultRouter {
			default: "main".to_string(),
		};
		let ctx = FlowContext {
			target: TargetAddr::Domain("example.com".into(), 443),
			network: NetworkType::Tcp,
			source: None,
			inbound_tag: "socks".into(),
			protocol: wind_core::Protocol::Socks5,
			user: None,
			inbound_port: None,
			inbound_type: None,
		};
		let action = router.route(RouteRequest::Flow(&ctx)).await.unwrap().action;
		assert!(matches!(action, RouteAction::Forward(name) if name == "main"));
	}
}
