//! Fully-resolved runtime configuration.
//!
//! [`ResolvedConfig`] is the counterpart of [`PersistentConfig`]: the
//! persistent layer only deserializes user files, while this layer completes
//! the parse/validation work that `conf::runtime` previously deferred to the
//! plugin and `main`:
//!
//! - string fields become real types (`server_addr` → [`SocketAddr`],
//!   `strategy` → [`LoadBalanceStrategy`], `quic_congestion_control` →
//!   [`QuicCongestionControl`]);
//! - outbound and inbound tags are checked for duplicates;
//! - load-balance `proxies` references are validated and the load-balance
//!   groups are topologically sorted (and cycle-checked), so a group may
//!   reference a proxy declared anywhere in the file — not only earlier;
//! - the router's `default_tag` is fixed here, not recomputed downstream.
//!
//! All errors are propagated as [`eyre::Result`] with the offending tag in
//! the message; nothing panics on user input.

use std::{
	collections::{HashMap, HashSet, VecDeque},
	net::SocketAddr,
	sync::Arc,
	time::Duration,
};

use wind_base::load_balance::LoadBalanceStrategy;
use wind_naive::NaiveOutboundOpts;
use wind_quic::{QuicCongestionControl, parse_congestion_control};
use wind_socks::{
	StaticUserPass,
	inbound::{InboundMode, SocksInboundOpt},
};
use wind_tuic::{proto::UdpRelayMode as TuicUdpRelayMode, quinn::outbound::TuicOutboundOpts};

use crate::conf::persistent::{AuthConfig, InboundConfig, OutboundConfig, PersistentConfig};

/// A fully-resolved configuration ready to be assembled by the plugin.
pub struct ResolvedConfig {
	pub sniffer: Option<Arc<wind_core::sniff::TlsSniffer>>,
	pub inbounds: Vec<ResolvedInbound>,

	/// Outbounds in dependency order: every load-balance child appears before
	/// its parent group, so the plugin can build them in a single pass.
	pub outbounds: Vec<ResolvedOutbound>,

	/// Tag of the first declared outbound; the router forwards to it by
	/// default.
	pub default_tag: String,
}

/// One inbound protocol instance, with its tag extracted for logging/routing.
pub struct ResolvedInbound {
	pub tag: String,
	pub outbound: Option<String>,
	pub opts: ResolvedInboundOpts,
}

pub enum ResolvedInboundOpts {
	Tunnel(crate::conf::persistent::TunnelInboundConfig),
	Socks(SocksInboundOpt, InboundMode),
}

/// One outbound protocol instance. The tag lives alongside the options
/// because the runtime options types (e.g. [`TuicOutboundOpts`]) do not carry
/// it themselves.
pub enum ResolvedOutbound {
	Socks {
		tag: String,
		opts: wind_socks::action::SocksOutboundOpts,
		udp: wind_socks::udp_outbound::SocksUdpOptions,
	},
	Tuic {
		tag: String,
		opts: TuicOutboundOpts,
		prefer_post_quantum: bool,
	},
	Hysteria2 {
		tag: String,
		opts: wind_hysteria2::Hysteria2Options,
	},
	Naive {
		tag: String,
		opts: NaiveOutboundOpts,
	},
	LoadBalance {
		tag: String,
		opts: ResolvedLoadBalance,
	},
}

impl ResolvedOutbound {
	fn tag(&self) -> &str {
		match self {
			ResolvedOutbound::Socks { tag, .. }
			| ResolvedOutbound::Tuic { tag, .. }
			| ResolvedOutbound::Hysteria2 { tag, .. }
			| ResolvedOutbound::Naive { tag, .. }
			| ResolvedOutbound::LoadBalance { tag, .. } => tag,
		}
	}

	fn is_load_balance(&self) -> bool {
		matches!(self, ResolvedOutbound::LoadBalance { .. })
	}

	fn proxies(&self) -> &[String] {
		match self {
			ResolvedOutbound::LoadBalance { opts, .. } => &opts.proxies,
			_ => &[],
		}
	}
}

/// Resolved load-balance group: strategy is an enum, interval a [`Duration`].
pub struct ResolvedLoadBalance {
	/// Tags of child proxies; validated to exist and to be acyclic.
	pub proxies: Vec<String>,
	pub strategy: LoadBalanceStrategy,
	pub url: String,
	pub interval: Duration,
	pub lazy: bool,
}

impl TryFrom<PersistentConfig> for ResolvedConfig {
	type Error = eyre::Error;

	fn try_from(p: PersistentConfig) -> eyre::Result<Self> {
		let inbounds = resolve_inbounds(p.inbounds)?;
		let (outbounds, default_tag) = resolve_outbounds(p.outbounds)?;
		for inbound in &inbounds {
			if let Some(name) = &inbound.outbound
				&& !outbounds.iter().any(|outbound| outbound.tag() == name)
			{
				eyre::bail!("inbound '{}' references unknown outbound '{name}'", inbound.tag);
			}
		}

		Ok(Self {
			sniffer: p.sniffer.build()?,
			inbounds,
			outbounds,
			default_tag,
		})
	}
}

fn resolve_inbounds(inbounds: Vec<InboundConfig>) -> eyre::Result<Vec<ResolvedInbound>> {
	let mut tags = HashSet::new();
	let mut resolved = Vec::with_capacity(inbounds.len());

	for ib in inbounds {
		let (s, mode) = match ib {
			InboundConfig::Socks(s) => (s, InboundMode::Socks),
			InboundConfig::Http(s) => (s, InboundMode::Http),
			InboundConfig::Mixed(s) => (s, InboundMode::Mixed),
			InboundConfig::Tunnel(t) => {
				if !tags.insert(t.tag.clone()) {
					eyre::bail!("duplicate inbound tag '{}'", t.tag);
				}
				validate_target(&t.remote_addr)?;
				if matches!(t.network, crate::conf::persistent::TunnelNetwork::Udp) && t.timeout < Duration::from_nanos(4) {
					eyre::bail!("tunnel UDP timeout must be at least 4ns");
				}
				resolved.push(ResolvedInbound {
					tag: t.tag.clone(),
					outbound: t.outbound.clone(),
					opts: ResolvedInboundOpts::Tunnel(t),
				});
				continue;
			}
		};
		if !tags.insert(s.tag.clone()) {
			return Err(eyre::eyre!("duplicate inbound tag '{}'", s.tag));
		}
		resolved.push(ResolvedInbound {
			tag: s.tag.clone(),
			outbound: s.outbound,
			opts: ResolvedInboundOpts::Socks(
				SocksInboundOpt {
					listen_addr: s.listen_addr,
					public_addr: s.public_addr,
					authenticator: match s.auth {
						AuthConfig::NoAuth => None,
						AuthConfig::Password { username, password } => Some(Arc::new(StaticUserPass::new(username, password))),
					},
					skip_auth: s.skip_auth,
					allow_udp: s.allow_udp,
					inbound_tag: Arc::from(s.tag.as_str()),
					hooks: Default::default(),
					bound_addr: None,
				},
				mode,
			),
		});
	}

	Ok(resolved)
}

fn resolve_outbounds(outbounds: Vec<OutboundConfig>) -> eyre::Result<(Vec<ResolvedOutbound>, String)> {
	let mut tag_index: HashMap<String, usize> = HashMap::new();
	let mut resolved: Vec<ResolvedOutbound> = Vec::with_capacity(outbounds.len());

	for oc in outbounds {
		let ob = resolve_outbound(oc)?;
		if tag_index.insert(ob.tag().to_owned(), resolved.len()).is_some() {
			return Err(eyre::eyre!("duplicate outbound tag '{}'", ob.tag()));
		}
		resolved.push(ob);
	}

	// One resolved outbound per declared one, so this guard is the single place
	// that rejects an empty outbound list (a router with no target). It also
	// takes the first tag, preserving the "first declared outbound" default.
	let Some(default_tag) = resolved.first().map(ResolvedOutbound::tag).map(str::to_owned) else {
		return Err(eyre::eyre!(
			"no outbounds configured; add at least one outbound so the router has a target"
		));
	};
	let ordered = order_outbounds(&resolved, &tag_index)?;

	// Move each outbound into its dependency-ordered slot.
	let mut items: Vec<Option<ResolvedOutbound>> = resolved.into_iter().map(Some).collect();
	let mut ordered_outbounds = Vec::with_capacity(items.len());
	for &i in &ordered {
		let item = items[i].take();
		let tag = item.as_ref().map(ResolvedOutbound::tag).unwrap_or("<unknown>").to_owned();
		let ob = item.ok_or_else(|| eyre::eyre!("internal error: outbound '{tag}' resolved twice"))?;
		ordered_outbounds.push(ob);
	}

	Ok((ordered_outbounds, default_tag))
}

/// Validate load-balance references and return the outbounds in topological
/// order: non-load-balance outbounds first (declaration order), then the
/// load-balance groups ordered so that every child appears before its parent.
fn order_outbounds(resolved: &[ResolvedOutbound], tag_index: &HashMap<String, usize>) -> eyre::Result<Vec<usize>> {
	let n = resolved.len();
	let is_lb: Vec<bool> = resolved.iter().map(ResolvedOutbound::is_load_balance).collect();
	let lb_indices: Vec<usize> = (0..n).filter(|&i| is_lb[i]).collect();

	// Every referenced proxy must exist.
	for &i in &lb_indices {
		for t in resolved[i].proxies() {
			if !tag_index.contains_key(t) {
				return Err(eyre::eyre!(
					"load-balance '{}' references unknown proxy '{t}'",
					resolved[i].tag()
				));
			}
		}
	}

	// Kahn's algorithm over the load-balance subgraph only: a group is
	// "ready" once every load-balance group it references has been placed.
	let lb_set: HashSet<usize> = lb_indices.iter().copied().collect();
	let mut indegree = vec![0usize; n];
	let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); n];
	for &i in &lb_indices {
		for t in resolved[i].proxies() {
			let j = tag_index[t];
			if lb_set.contains(&j) {
				indegree[i] += 1;
				dependents[j].push(i);
			}
		}
	}

	let mut queue: VecDeque<usize> = lb_indices.iter().copied().filter(|&i| indegree[i] == 0).collect();
	let mut lb_order = Vec::with_capacity(lb_indices.len());
	while let Some(i) = queue.pop_front() {
		lb_order.push(i);
		for &v in &dependents[i] {
			indegree[v] -= 1;
			if indegree[v] == 0 {
				queue.push_back(v);
			}
		}
	}

	if lb_order.len() != lb_indices.len() {
		let cyclic = lb_indices
			.iter()
			.copied()
			.find(|&i| indegree[i] > 0)
			.map(|i| resolved[i].tag().to_owned())
			.unwrap_or_else(|| "<unknown>".into());
		return Err(eyre::eyre!(
			"load-balance groups contain a dependency cycle (involving '{cyclic}'); a group cannot depend on itself, directly \
			 or indirectly"
		));
	}

	let mut order: Vec<usize> = (0..n).filter(|&i| !is_lb[i]).collect();
	order.extend(lb_order);
	Ok(order)
}

fn resolve_outbound(oc: OutboundConfig) -> eyre::Result<ResolvedOutbound> {
	match oc {
		OutboundConfig::Hysteria2(h) => {
			validate_target(&h.server_addr)?;
			let opts = wind_hysteria2::Hysteria2Options::new(h.server_addr, h.password, h.sni, h.skip_cert_verify)?
				.with_bandwidth(
					h.upload_bytes_per_second,
					h.download_bytes_per_second,
					h.disable_loss_compensation,
				);
			Ok(ResolvedOutbound::Hysteria2 { tag: h.tag, opts })
		}
		OutboundConfig::Socks(s) => {
			validate_target(&s.server_addr)?;
			let udp = wind_socks::udp_outbound::SocksUdpOptions {
				timeout: s.udp.timeout,
				buffer_size: s.udp.buffer_size,
				reconnect: s.udp.reconnect,
				initial_backoff: s.udp.initial_backoff,
				max_backoff: s.udp.max_backoff,
			};
			udp.validate()?;
			let opts = wind_socks::action::SocksOutboundOpts {
				addr: s.server_addr.to_string(),
				username: s.username,
				password: s.password,
				allow_udp: Some(s.allow_udp),
				stream_timeout: Duration::ZERO,
				tcp_keepalive: None,
			};
			// Validate credentials before any application socket is opened.
			wind_socks::action::SocksOutbound::new(opts.clone()).with_udp_options(udp.clone(), Default::default())?;
			Ok(ResolvedOutbound::Socks { tag: s.tag, opts, udp })
		}
		OutboundConfig::Tuic(t) => {
			let peer_addr = t.server_addr.parse::<SocketAddr>().map_err(|e| {
				eyre::eyre!(
					"outbound '{}' has invalid server_addr {:?}: {e} (expected \"host:port\")",
					t.tag,
					t.server_addr
				)
			})?;
			Ok(ResolvedOutbound::Tuic {
				tag: t.tag,
				prefer_post_quantum: t.prefer_post_quantum,
				opts: TuicOutboundOpts {
					peer_addr,
					peer_resolver: None,
					sni: t.sni,
					auth: (t.uuid, t.password.as_bytes().to_vec().into()),
					zero_rtt_handshake: t.zero_rtt_handshake,
					heartbeat: Duration::from_secs(t.heartbeat_secs),
					gc_interval: Duration::from_secs(t.gc_interval_secs),
					gc_lifetime: Duration::from_secs(t.gc_lifetime_secs),
					skip_cert_verify: t.skip_cert_verify,
					alpn: t.alpn,
					reconnect: Default::default(),
					// Transport/TLS tuning is opt-in; `None` keeps quinn's
					// defaults and the built-in TLS config.
					client_config: None,
					congestion_control: t.congestion_control,
					max_concurrent_bi_streams: None,
					max_concurrent_uni_streams: None,
					send_window: None,
					stream_receive_window: None,
					max_idle_time: None,
					udp_relay_mode: TuicUdpRelayMode::Native,
					socket_factory: None,
					socket_wrapper: None,
					crypto_wrapper: None,
				},
			})
		}
		OutboundConfig::Naive(n) => {
			let quic_congestion_control = n
				.quic_congestion_control
				.as_deref()
				.map(parse_congestion_control)
				.transpose()
				.map_err(|e| eyre::eyre!("outbound '{}': {e}", n.tag))?
				.unwrap_or(QuicCongestionControl::Default);
			Ok(ResolvedOutbound::Naive {
				tag: n.tag,
				opts: NaiveOutboundOpts {
					server_address: n.server_address,
					server_name: n.server_name,
					username: n.username,
					password: n.password,
					concurrency: n.concurrency,
					quic_enabled: n.quic_enabled,
					quic_congestion_control,
					trusted_root_certificates: n.trusted_root_certificates,
					ech_enabled: n.ech_enabled,
					extra_headers: n.extra_headers,
					cronet_lib_path: n.cronet_lib_path,
					host_resolver_rules: None,
				},
			})
		}
		OutboundConfig::LoadBalance(lb) => Ok(ResolvedOutbound::LoadBalance {
			tag: lb.tag,
			opts: ResolvedLoadBalance {
				proxies: lb.proxies,
				strategy: parse_strategy(&lb.strategy)?,
				url: lb.url,
				interval: Duration::from_secs(lb.interval),
				lazy: lb.lazy,
			},
		}),
	}
}

/// Parse a load-balance strategy name (case-insensitive), accepting the
/// documented names plus common aliases.
fn parse_strategy(s: &str) -> eyre::Result<LoadBalanceStrategy> {
	match s.to_ascii_lowercase().as_str() {
		"round-robin" | "round_robin" | "rr" => Ok(LoadBalanceStrategy::RoundRobin),
		"consistent-hashing" | "consistent_hashing" | "ch" => Ok(LoadBalanceStrategy::ConsistentHashing),
		"sticky-sessions" | "sticky_sessions" | "ss" => Ok(LoadBalanceStrategy::StickySessions),
		other => Err(eyre::eyre!(
			"unknown load-balance strategy '{other}'; expected one of: round-robin, consistent-hashing, sticky-sessions"
		)),
	}
}


fn validate_target(target: &wind_core::types::TargetAddr) -> eyre::Result<()> {
	use wind_core::types::TargetAddr;
	let port = match target {
		TargetAddr::Domain(host, port) => {
			if host.is_empty() || host.len() > 255 {
				eyre::bail!("target domain must contain 1 to 255 bytes");
			}
			port
		}
		TargetAddr::IPv4(_, port) | TargetAddr::IPv6(_, port) => port,
	};
	if *port == 0 {
		eyre::bail!("target port must be nonzero");
	}
	Ok(())
}

#[cfg(test)]
mod tests {
	use std::net::SocketAddr;

	use wind_base::load_balance::LoadBalanceStrategy;

	use super::*;
	use crate::conf::persistent::{LoadBalanceConfig, NaiveOutboundConfig, SocksInboundConfig, TuicOutboundConfig};

	const UUID: &str = "c1e6dbe2-f417-4890-994c-9ee15b926597";

	#[test]
	fn hysteria2_configuration_round_trip_and_validation() {
		let text = r#"
[[outbounds]]
type = "hysteria2"
tag = "hy2"
server_addr = "[::1]:443"
password = "test-only"
"#;
		let config = toml::from_str::<PersistentConfig>(text).unwrap();
		assert!(!format!("{config:?}").contains("test-only"));
		let encoded = toml::to_string(&config).unwrap();
		let config = toml::from_str::<PersistentConfig>(&encoded).unwrap();
		let OutboundConfig::Hysteria2(h) = &config.outbounds[0] else {
			panic!("wrong protocol")
		};
		assert!(!h.skip_cert_verify);
		assert!(h.sni.is_none());
		let cfg = ResolvedConfig::try_from(config).unwrap();
		assert_eq!(cfg.default_tag, "hy2");
		for input in [text.replace(":443", ":0"), text.replace("test-only", "")] {
			assert!(ResolvedConfig::try_from(toml::from_str::<PersistentConfig>(&input).unwrap()).is_err());
		}
		assert!(toml::from_str::<PersistentConfig>(&format!("{text}unknown = true")).is_err());
	}

	fn socks(tag: &str) -> InboundConfig {
		InboundConfig::Socks(SocksInboundConfig {
			outbound: None,
			tag: tag.into(),
			listen_addr: "127.0.0.1:6666".parse().unwrap(),
			public_addr: None,
			auth: AuthConfig::NoAuth,
			skip_auth: false,
			allow_udp: true,
		})
	}

	fn tuic(tag: &str) -> OutboundConfig {
		OutboundConfig::Tuic(TuicOutboundConfig {
			tag: tag.into(),
			server_addr: "127.0.0.1:9443".into(),
			sni: "localhost".into(),
			uuid: UUID.parse().unwrap(),
			password: "test_passwd".into(),
			zero_rtt_handshake: false,
			prefer_post_quantum: false,
			congestion_control: Default::default(),
			heartbeat_secs: 10,
			gc_interval_secs: 20,
			gc_lifetime_secs: 20,
			skip_cert_verify: false,
			alpn: vec!["h3".into()],
		})
	}

	fn naive(tag: &str) -> OutboundConfig {
		OutboundConfig::Naive(NaiveOutboundConfig {
			tag: tag.into(),
			server_address: "127.0.0.1:7777".into(),
			server_name: None,
			username: None,
			password: None,
			concurrency: 1,
			quic_enabled: false,
			quic_congestion_control: None,
			trusted_root_certificates: None,
			ech_enabled: false,
			extra_headers: Default::default(),
			cronet_lib_path: None,
		})
	}

	fn lb(tag: &str, proxies: &[&str], strategy: &str) -> OutboundConfig {
		OutboundConfig::LoadBalance(LoadBalanceConfig {
			tag: tag.into(),
			proxies: proxies.iter().map(|p| p.to_string()).collect(),
			url: "https://www.gstatic.com/generate_204".into(),
			interval: 300,
			lazy: false,
			strategy: strategy.into(),
		})
	}

	fn config(inbounds: Vec<InboundConfig>, outbounds: Vec<OutboundConfig>) -> PersistentConfig {
		PersistentConfig {
			sniffer: Default::default(),
			inbounds,
			outbounds,
		}
	}

	fn resolve(p: PersistentConfig) -> eyre::Result<ResolvedConfig> {
		ResolvedConfig::try_from(p)
	}

	/// `Result::expect_err` requires `Ok` to be `Debug`, which the resolved
	/// types deliberately are not (they wrap runtime options).
	fn expect_err(p: PersistentConfig, msg: &str) -> eyre::Error {
		match resolve(p) {
			Ok(_) => panic!("{msg}"),
			Err(e) => e,
		}
	}

	fn outbound_tags(spec: &ResolvedConfig) -> Vec<&str> {
		spec.outbounds.iter().map(ResolvedOutbound::tag).collect()
	}

	const CHAIN: &str = r#"
inbounds:
  - type: socks
    tag: local
    listen_addr: 127.0.0.1:0
    outbound: upstream
  - type: tunnel
    tag: transport
    listen_addr: 127.0.0.1:0
    remote_addr: relay.invalid:443
    network: udp
    outbound: upstream
outbounds:
  - type: socks
    tag: upstream
    server_addr: proxy.invalid:1080
    allow_udp: true
"#;

	#[test]
	fn chain_config_roundtrips_and_preserves_remote_domain() -> eyre::Result<()> {
		let config: PersistentConfig = serde_yaml::from_str(CHAIN)?;
		let config: PersistentConfig = toml::from_str(&toml::to_string(&config)?)?;
		let config: PersistentConfig = serde_yaml::from_str(&serde_yaml::to_string(&config)?)?;
		let resolved = resolve(config)?;
		assert_eq!(resolved.inbounds[0].outbound.as_deref(), Some("upstream"));
		let ResolvedInboundOpts::Tunnel(tunnel) = &resolved.inbounds[1].opts else {
			eyre::bail!("missing tunnel");
		};
		assert_eq!(
			tunnel.remote_addr,
			wind_core::types::TargetAddr::Domain("relay.invalid".into(), 443)
		);
		assert_eq!(tunnel.timeout, Duration::from_secs(60));
		let ResolvedOutbound::Socks { udp, .. } = &resolved.outbounds[0] else {
			eyre::bail!("missing SOCKS");
		};
		assert!(!udp.reconnect);
		assert_eq!(udp.timeout, Duration::from_secs(8));
		Ok(())
	}

	#[test]
	fn chain_config_rejects_missing_references_bad_targets_and_unknown_fields() {
		for invalid in [
			CHAIN.replace("outbound: upstream", "outbound: missing"),
			CHAIN.replace("tag: transport", "tag: local"),
			CHAIN.replace("relay.invalid:443", "relay.invalid:0"),
			CHAIN.replace("network: udp", "network: udp\n    timeout: 0s"),
			CHAIN.replace("network: udp", "network: invalid"),
			CHAIN.replace("network: udp", "netwrok: udp"),
			CHAIN.replace("allow_udp: true", "allow_udp: true\n    udp: { unknown: true }"),
		] {
			assert!(
				serde_yaml::from_str::<PersistentConfig>(&invalid)
					.map_err(eyre::Report::from)
					.and_then(resolve)
					.is_err()
			);
		}
	}

	#[test]
	fn resolves_minimal_config() {
		let spec = resolve(config(vec![socks("socks-in")], vec![tuic("tuic-out")])).expect("valid config");
		assert_eq!(spec.default_tag, "tuic-out");
		assert_eq!(spec.inbounds.len(), 1);
		assert_eq!(spec.inbounds[0].tag, "socks-in");
		let ResolvedOutbound::Tuic { tag, opts, .. } = &spec.outbounds[0] else {
			panic!("expected tuic outbound");
		};
		assert_eq!(tag, "tuic-out");
		assert_eq!(opts.peer_addr, "127.0.0.1:9443".parse::<SocketAddr>().unwrap());
		assert_eq!(opts.heartbeat, Duration::from_secs(10));
		assert_eq!(opts.auth.0.to_string(), UUID);
	}

	#[test]
	fn resolves_tuic_vivace_latency() {
		let outbound: OutboundConfig = toml::from_str(&format!(
			r#"type = "tuic"
tag = "tuic-out"
server_addr = "127.0.0.1:9443"
uuid = "{UUID}"
password = "test"
congestion_control = "vivace-latency""#
		))
		.unwrap();
		let spec = resolve(config(vec![], vec![outbound])).unwrap();
		let ResolvedOutbound::Tuic { opts, .. } = &spec.outbounds[0] else {
			panic!("expected TUIC outbound");
		};
		assert_eq!(opts.congestion_control, wind_tuic::quinn::CongestionControl::VivaceLatency);
	}

	#[test]
	fn resolves_tuic_post_quantum_preference() -> eyre::Result<()> {
		let base = toml::to_string_pretty(&PersistentConfig::default())?;
		let (before, after) = base.split_once("prefer-post-quantum = false").expect("canonical TOML key");
		for (setting, expected) in [
			("", false),
			("prefer-post-quantum = false", false),
			("prefer-post-quantum = true", true),
			("prefer_post_quantum = true", true),
		] {
			let config: PersistentConfig = toml::from_str(&format!("{before}{setting}{after}"))?;
			let yaml = serde_yaml::to_string(&config)?;
			assert!(yaml.contains(&format!("prefer-post-quantum: {expected}")));
			let resolved = resolve(serde_yaml::from_str(&yaml)?)?;
			let ResolvedOutbound::Tuic { prefer_post_quantum, .. } = &resolved.outbounds[0] else {
				eyre::bail!("expected TUIC outbound");
			};
			assert_eq!(*prefer_post_quantum, expected);
		}
		Ok(())
	}

	#[test]
	fn rejects_invalid_server_addr() {
		let mut t = match tuic("bad") {
			OutboundConfig::Tuic(t) => t,
			_ => unreachable!(),
		};
		t.server_addr = "not-an-address".into();
		let err = expect_err(config(vec![], vec![OutboundConfig::Tuic(t)]), "invalid address must fail");
		let msg = format!("{err:#}");
		assert!(msg.contains("bad"), "error should name the tag: {msg}");
		assert!(msg.contains("server_addr"), "error should mention server_addr: {msg}");
	}

	#[test]
	fn rejects_invalid_strategy() {
		let err = expect_err(
			config(vec![], vec![lb("lb", &["main"], "bogus"), tuic("main")]),
			"unknown strategy must fail",
		);
		let msg = format!("{err:#}");
		assert!(msg.contains("unknown load-balance strategy 'bogus'"), "got: {msg}");
	}

	#[test]
	fn accepts_strategy_aliases() {
		for (raw, expected) in [
			("round-robin", LoadBalanceStrategy::RoundRobin),
			("round_robin", LoadBalanceStrategy::RoundRobin),
			("RR", LoadBalanceStrategy::RoundRobin),
			("consistent-hashing", LoadBalanceStrategy::ConsistentHashing),
			("ch", LoadBalanceStrategy::ConsistentHashing),
			("sticky-sessions", LoadBalanceStrategy::StickySessions),
			("ss", LoadBalanceStrategy::StickySessions),
		] {
			let spec = resolve(config(vec![], vec![lb("lb", &["main"], raw), tuic("main")]))
				.unwrap_or_else(|e| panic!("strategy {raw:?} must resolve: {e:#}"));
			let ResolvedOutbound::LoadBalance { opts, .. } = &spec.outbounds[1] else {
				panic!("expected load-balance at index 1");
			};
			assert_eq!(opts.strategy, expected, "strategy {raw:?}");
		}
	}

	#[test]
	fn rejects_invalid_congestion_control() {
		let mut n = match naive("n") {
			OutboundConfig::Naive(n) => n,
			_ => unreachable!(),
		};
		n.quic_congestion_control = Some("bogus".into());
		let err = expect_err(config(vec![], vec![OutboundConfig::Naive(n)]), "bad cc must fail");
		let msg = format!("{err:#}");
		assert!(msg.contains("unknown quic_congestion_control"), "got: {msg}");
		assert!(msg.contains("'n'"), "error should name the tag: {msg}");
	}

	#[test]
	fn cc_none_defaults_to_default() {
		let spec = resolve(config(vec![], vec![naive("n")])).expect("valid config");
		let ResolvedOutbound::Naive { opts, .. } = &spec.outbounds[0] else {
			panic!("expected naive outbound");
		};
		assert_eq!(opts.quic_congestion_control, QuicCongestionControl::Default);
	}

	#[test]
	fn rejects_duplicate_outbound_tags() {
		let err = expect_err(config(vec![], vec![tuic("dup"), naive("dup")]), "duplicate tag must fail");
		let msg = format!("{err:#}");
		assert!(msg.contains("duplicate outbound tag 'dup'"), "got: {msg}");
	}

	#[test]
	fn rejects_duplicate_inbound_tags() {
		let err = expect_err(
			config(vec![socks("dup"), socks("dup")], vec![tuic("main")]),
			"duplicate inbound tag must fail",
		);
		let msg = format!("{err:#}");
		assert!(msg.contains("duplicate inbound tag 'dup'"), "got: {msg}");
	}

	#[test]
	fn rejects_unknown_proxy_reference() {
		let err = expect_err(
			config(vec![], vec![lb("lb", &["ghost"], "rr"), tuic("main")]),
			"unknown proxy must fail",
		);
		let msg = format!("{err:#}");
		assert!(msg.contains("unknown proxy 'ghost'"), "got: {msg}");
		assert!(msg.contains("'lb'"), "error should name the group: {msg}");
	}

	#[test]
	fn rejects_dependency_cycle() {
		let err = expect_err(
			config(vec![], vec![lb("a", &["b"], "rr"), lb("b", &["a"], "rr")]),
			"cycle must fail",
		);
		let msg = format!("{err:#}");
		assert!(msg.contains("cycle"), "got: {msg}");
	}

	#[test]
	fn rejects_self_reference() {
		let err = expect_err(config(vec![], vec![lb("a", &["a"], "rr")]), "self-reference must fail");
		let msg = format!("{err:#}");
		assert!(msg.contains("cycle"), "got: {msg}");
	}

	#[test]
	fn supports_arbitrary_declaration_order() {
		// `a` (load-balance) references `b` (load-balance) declared *after*
		// it; resolution must still order children before parents.
		let spec = resolve(config(
			vec![],
			vec![lb("a", &["b", "main"], "rr"), tuic("main"), lb("b", &["main"], "rr")],
		))
		.expect("forward references must resolve");
		assert_eq!(outbound_tags(&spec), vec!["main", "b", "a"]);
		assert_eq!(spec.default_tag, "a", "default is the first declared outbound");
	}

	#[test]
	fn rejects_empty_outbounds() {
		let err = expect_err(config(vec![], vec![]), "empty outbounds must fail");
		let msg = format!("{err:#}");
		assert!(msg.contains("no outbounds configured"), "got: {msg}");
		assert!(
			msg.contains("add at least one outbound"),
			"the error must keep its hint: {msg}"
		);
	}

	/// `resolve_outbounds` owns the empty-list rejection on its own, and its
	/// guard has to stay reachable: a list with one entry resolves normally
	/// instead of tripping it.
	#[test]
	fn the_empty_outbound_guard_rejects_only_an_empty_declaration() {
		let err = match resolve_outbounds(Vec::new()) {
			Ok(_) => panic!("an empty outbound list must be rejected"),
			Err(e) => e,
		};
		let msg = format!("{err:#}");
		assert!(msg.contains("no outbounds configured"), "got: {msg}");
		assert!(
			msg.contains("add at least one outbound"),
			"the guard must keep its hint: {msg}"
		);

		let (resolved, default_tag) = resolve_outbounds(vec![tuic("main")]).expect("one outbound must resolve");
		assert_eq!(resolved.len(), 1);
		assert_eq!(default_tag, "main", "the first declared outbound is the default");
	}

	#[test]
	fn resolves_listener_modes_from_toml() {
		for (kind, expected) in [
			("http", InboundMode::Http),
			("socks", InboundMode::Socks),
			("mixed", InboundMode::Mixed),
		] {
			let text = format!(
				r#"[[inbounds]]
type = "{kind}"
tag = "entry"
listen_addr = "127.0.0.1:1080"
"#
			);
			let parsed: PersistentConfig = toml::from_str(&text).unwrap();
			let entries = resolve_inbounds(parsed.inbounds).unwrap();
			assert!(matches!(entries[0].opts, ResolvedInboundOpts::Socks(_, mode) if mode == expected));
		}
	}

	/// Load-balance serde defaults (strategy/url/interval) survive resolution,
	/// and a group may reference a proxy declared later in the file.
	#[test]
	fn load_balance_defaults_from_yaml() {
		let yaml = r#"
inbounds:
  - type: socks
    tag: s
    listen_addr: "127.0.0.1:6666"
outbounds:
  - type: load-balance
    tag: lb
    proxies: [main]
  - type: tuic
    tag: main
    server_addr: "127.0.0.1:9443"
    uuid: "c1e6dbe2-f417-4890-994c-9ee15b926597"
    password: "p"
"#;
		let p: PersistentConfig = serde_yaml::from_str(yaml).expect("parse yaml");
		let spec = resolve(p).expect("resolve yaml-derived config");
		assert_eq!(outbound_tags(&spec), vec!["main", "lb"], "topological order");
		let ResolvedOutbound::LoadBalance { opts, .. } = &spec.outbounds[1] else {
			panic!("expected load-balance at index 1");
		};
		assert_eq!(opts.strategy, LoadBalanceStrategy::ConsistentHashing);
		assert_eq!(opts.url, "https://www.gstatic.com/generate_204");
		assert_eq!(opts.interval, Duration::from_secs(300));
		assert!(!opts.lazy);
	}
}
