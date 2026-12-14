//! Wind framework [`Plugin`] for the wind binary.
//!
//! Assembles the configured outbounds (socks / tuic / hysteria2 / naive /
//! load-balance), the default router, and SOCKS5 / tunnel inbounds into a
//! single composable [`App`] via [`wind_core::App`], matching how tuic-server /
//! tuic-client wire their runtimes.

use std::{collections::HashMap, sync::Arc};

use eyre::WrapErr;
use tracing::info;
use wind_base::{
	load_balance::{LoadBalanceOpts, LoadBalanceOutbound},
	tunnel::{TunnelTcpInbound, TunnelUdpInbound},
};
use wind_core::{
	AbstractInbound, App, AppContext, Dispatcher, InboundHooks, Outbound, Plugin, RouteDecision, RouteRequest, Router,
};
use wind_naive::NaiveOutbound;
use wind_socks::{action::SocksOutbound, inbound::SocksInbound};
use wind_tuic::quinn::outbound::TuicOutbound;

use crate::conf::{
	persistent::{TunnelInboundConfig, TunnelNetwork},
	resolved::{ResolvedConfig, ResolvedInboundOpts, ResolvedOutbound},
};

/// Router — always forwards to the first outbound (TODO: ACL rules).
#[derive(Clone)]
pub struct DefaultRouter {
	pub default: String,
}

impl Router for DefaultRouter {
	async fn route(&self, _: RouteRequest<'_>) -> eyre::Result<RouteDecision<'_>> {
		Ok(RouteDecision::forward(self.default.as_str()))
	}
}

/// The application-level router: a closed set of routing policies for the wind
/// binary. Dispatched statically (hand-written `match`, no vtable).
#[derive(Clone)]
pub enum WindRouter {
	Default(DefaultRouter),
}

impl Router for WindRouter {
	async fn route(&self, request: RouteRequest<'_>) -> eyre::Result<RouteDecision<'_>> {
		match self {
			Self::Default(router) => router.route(request).await,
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

impl Plugin<WindRouter> for WindPlugin {
	async fn build(self, mut app: App<WindRouter>) -> eyre::Result<App<WindRouter>> {
		let ctx = app.context().clone();
		app = app.set_tls_sniffer(self.cfg.sniffer.clone());

		let mut handlers: HashMap<String, Arc<dyn Outbound>> = HashMap::new();
		let (socks, other): (Vec<_>, Vec<_>) = self
			.cfg
			.outbounds
			.into_iter()
			.partition(|ob| matches!(ob, ResolvedOutbound::Socks { .. }));
		for ob in socks {
			if let ResolvedOutbound::Socks { tag, opts, udp } = ob {
				let out = SocksOutbound::new(opts).with_udp_options(udp, ctx.token.clone())?;
				handlers.insert(tag, Arc::new(out));
			}
		}
		let mut inbounds = Vec::new();
		for ib in self.cfg.inbounds {
			if let ResolvedInboundOpts::Tunnel(ref tunnel) = ib.opts
				&& let Some(name) = &ib.outbound
				&& let Some(outbound) = handlers.get(name)
			{
				let scope = ctx.child();
				let inbound = bind_tunnel(tunnel, scope.token.clone())?;
				let router = WindRouter::Default(DefaultRouter { default: name.clone() });
				let mut dispatcher = Dispatcher::new(router, scope).with_tls_sniffer(self.cfg.sniffer.clone());
				dispatcher.add_handler(name.clone(), outbound.clone());
				app = app.own_running_inbound(dispatcher.with_outbound(name.clone())?.start_inbound(inbound));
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
					handlers.insert(tag.clone(), Arc::new(out));
					info!(target: "wind_boot", "outbound '{tag}' [tuic]");
				}
				ResolvedOutbound::Hysteria2 { tag, opts } => {
					let out = wind_hysteria2::Hysteria2Outbound::new(ctx.clone(), opts);
					info!(target: "wind_boot", "outbound '{tag}' [hysteria2]");
					handlers.insert(tag, Arc::new(out));
				}
				ResolvedOutbound::Naive { tag, opts } => {
					let out = NaiveOutbound::new(opts).await?;
					handlers.insert(tag.clone(), Arc::new(out));
					info!(target: "wind_boot", "outbound '{tag}' [naive]");
				}
				ResolvedOutbound::LoadBalance { tag, opts } => {
					// Reference existence and ordering are guaranteed by
					// `ResolvedConfig`; the defensive error below is a
					// fail-safe, not a user-facing path.
					let children: Vec<Arc<dyn Outbound>> = opts
						.proxies
						.iter()
						.map(|t| {
							handlers.get(t).cloned().ok_or_else(|| {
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
					// The outbound itself decides whether to probe: it is a
					// no-op for `lazy` groups.
					lb_arc.start_health_check();
					handlers.insert(tag.clone(), lb_arc);
					info!(target: "wind_boot", "outbound '{tag}' [load-balance]");
				}
			}
		}

		let mut app = app.set_router(WindRouter::Default(DefaultRouter {
			default: self.cfg.default_tag,
		}));
		for (name, handler) in handlers {
			app = app.add_outbound(name, handler);
		}

		// Inbounds: materialized with the finalized hooks bundle + shared ctx.
		for ib in inbounds {
			match ib.opts {
				ResolvedInboundOpts::Tunnel(tunnel) => {
					let inbound = bind_tunnel(&tunnel, ctx.token.child_token())?;
					let factory = move |_: InboundHooks, _: Arc<AppContext>| inbound;
					app = match ib.outbound {
						Some(name) => app.add_inbound_with_outbound(name, factory),
						None => app.add_inbound_with(factory),
					};
				}
				ResolvedInboundOpts::Socks(opts, mode) => {
					let factory = move |hooks: InboundHooks, ctx: Arc<AppContext>| {
						let mut opts = opts;
						opts.hooks = hooks;
						SocksInbound::new(opts, ctx.token.child_token()).with_mode(mode)
					};
					app = match ib.outbound {
						Some(name) => app.add_inbound_with_outbound(name, factory),
						None => app.add_inbound_with(factory),
					};
				}
			}
		}

		Ok(app)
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

#[async_trait::async_trait]
impl<R: Router> AbstractInbound<R> for BoundTunnel {
	fn tag(&self) -> &str {
		match self {
			Self::Tcp(inbound) => <TunnelTcpInbound as AbstractInbound<R>>::tag(inbound),
			Self::Udp(inbound) => <TunnelUdpInbound as AbstractInbound<R>>::tag(inbound),
		}
	}

	async fn listen(&self, cb: &Dispatcher<R>) -> eyre::Result<()> {
		self.listen_with_ready(cb, Default::default()).await
	}

	async fn listen_with_ready(&self, cb: &Dispatcher<R>, ready: wind_core::InboundReady) -> eyre::Result<()> {
		match self {
			Self::Tcp(inbound) => inbound.listen_with_ready(cb, ready).await,
			Self::Udp(inbound) => inbound.listen_with_ready(cb, ready).await,
		}
	}
}

#[cfg(test)]
mod tests {
	use wind_core::{FlowContext, RouteAction, rule::NetworkType, types::TargetAddr};

	use super::*;

	fn local_config(inbounds: &str) -> eyre::Result<ResolvedConfig> {
		let yaml =
			format!("inbounds:\n{inbounds}\noutbounds:\n  - type: socks\n    tag: upstream\n    server_addr: 127.0.0.1:9");
		ResolvedConfig::try_from(serde_yaml::from_str::<crate::conf::persistent::PersistentConfig>(&yaml)?)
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
		let app = App::new()
			.add_connection_hooks(events.clone())
			.add_plugin(WindPlugin::new(cfg))
			.await?;
		let ctx = app.context().clone();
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
			ctx.token.cancel();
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
		let app = App::new().add_plugin(WindPlugin::new(cfg)).await?;
		let ctx = app.context().clone();
		let run = app.run_with_ready(|| panic!("partially started app reported readiness"));
		let error = tokio::time::timeout(std::time::Duration::from_secs(2), run)
			.await?
			.unwrap_err();
		assert!(error.to_string().contains("inbound 'second' failed to start"), "{error:#}");
		assert!(error.downcast_ref::<std::io::Error>().is_some(), "{error:#}");
		assert!(ctx.token.is_cancelled() && ctx.tasks.is_empty());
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
			let app = App::new();
			let ctx = app.context().clone();
			let run = async { app.add_plugin(WindPlugin::new(cfg)).await?.run().await };
			let error = tokio::time::timeout(std::time::Duration::from_secs(2), run)
				.await?
				.unwrap_err();
			assert!(error.to_string().contains("inbound 'blocked' failed to start"), "{error:#}");
			assert!(error.downcast_ref::<std::io::Error>().is_some(), "{error:#}");
			assert!(ctx.token.is_cancelled() && ctx.tasks.is_empty());
			let _released = std::net::TcpListener::bind(addr)?;
		}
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
		let app = App::new().add_plugin(WindPlugin::new(cfg)).await?;
		let ctx = app.context().clone();
		let run = app.run_with_ready(|| {
			assert!(std::net::TcpListener::bind(socks).is_err());
			assert!(std::net::TcpListener::bind(tunnel).is_err());
			ctx.token.cancel();
		});
		tokio::time::timeout(std::time::Duration::from_secs(2), run).await??;
		assert!(ctx.tasks.is_empty());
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
		let app = App::<WindRouter>::new();
		let ctx = app.context().clone();
		drop(reservation);
		{
			let build = app.add_plugin(WindPlugin::new(config));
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
				assert_eq!(ctx.tasks.len(), 2, "early tunnel and UDP replay must share the app tracker");
				eyre::Ok(())
			};
			tokio::select! {
				result = &mut build => eyre::bail!("eager construction ended before proxy received QUIC: {:?}", result.err()),
				result = tokio::time::timeout(Duration::from_secs(5), observe) => result??,
			}
			// Cancelling an in-progress build drops its early listener guard.
		}
		tokio::time::timeout(Duration::from_secs(3), async {
			while !ctx.tasks.is_empty() {
				tokio::task::yield_now().await;
			}
		})
		.await?;
		assert!(!ctx.token.is_cancelled());
		let _released = std::net::UdpSocket::bind(tunnel_addr)?;
		Ok(())
	}

	#[tokio::test]
	async fn wind_router_forwards_to_configured_default() {
		let router = WindRouter::Default(DefaultRouter {
			default: "main".to_string(),
		});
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
