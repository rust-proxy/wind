//! The [`AclEngine`] router and its [`AclEngineBuilder`], backed by the
//! [`Ruleset`](crate::Ruleset) IR.
//!
//! The builder collects Clash/Mihomo rules and real Hysteria 2 (apernet) ACL
//! rules (the latter converted via [`apernet::acl_to_rules`]), lowers them
//! through the degenerate embedding ([`Ruleset::from_rules`]), and runs the
//! order-preserving optimizer ([`compile`]). The resulting engine implements
//! [`wind_core::Router`] and routes by building a `MatchContext` and calling
//! [`Ruleset::route`] — so its decisions are identical to evaluating the rules
//! first-match-wins, with apernet-derived rules taking precedence over Clash.

use std::{
	future::Future,
	net::{IpAddr, SocketAddr},
	sync::Arc,
};

use tracing::Instrument as _;
use wind_core::{
	FlowContext, RouteAction, Router, is_private_ip,
	resolve::{Resolver, resolve_target},
	types::TargetAddr,
};
use wind_geodata::GeoData;
use wind_rule::{MatchContext, Rule, RuleType};

use crate::{
	Ruleset, compile,
	syntax::{
		apernet::{self, AclRule},
		metacubex,
	},
};

/// Loopback / private-range guards applied *before* rule evaluation.
///
/// When any guard is enabled the engine resolves the destination to an IP and
/// rejects connections to loopback / private space. The dispatcher passes the
/// checked IP to the outbound, preventing later DNS lookups or IP-family
/// preferences from selecting an unchecked address. UDP destinations are
/// checked for every packet; outbound selection still follows the first packet.
/// Building an engine with a guard enabled but no resolver is an error.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(default)]
pub struct GuardConfig {
	/// Reject destinations that resolve to the local host: `127.0.0.0/8`, `::1`
	/// and the unspecified address (`0.0.0.0`, `::`), including IPv4-mapped
	/// spellings such as `::ffff:127.0.0.1` that a dual-stack `connect` routes
	/// to loopback.
	pub drop_loopback: bool,
	/// Reject destinations that resolve to RFC1918 / link-local / ULA space.
	///
	/// Deliberately narrower than [`Self::drop_loopback`]: [`is_private_ip`]
	/// classifies private *unicast* ranges only, so loopback and unspecified
	/// destinations are not covered here. Enable both guards to keep clients
	/// away from the proxy's own local services.
	pub drop_private: bool,
}

impl GuardConfig {
	#[inline]
	fn enabled(&self) -> bool {
		self.drop_loopback || self.drop_private
	}
}

/// Whether `ip` addresses the local host itself.
///
/// `is_loopback()` alone is not enough, for the same reason [`is_private_ip`]
/// canonicalizes before classifying:
///
/// - a literal IPv6 target is handed through by `resolve_target` unchanged, so
///   an IPv4-mapped loopback destination arrives as `IpAddr::V6` — where
///   `is_loopback()` is false — even though a dual-stack `connect` to it
///   reaches `127.0.0.1`;
/// - the unspecified address (`0.0.0.0`, `::` and their mapped forms) is routed
///   to the local host by the major stacks, so connecting to it reaches a
///   service bound to loopback.
///
/// Multicast and broadcast are deliberately not covered: they are not unicast
/// destinations for the local host, and blocking them belongs in an explicit
/// `IP-CIDR,...,REJECT` rule.
#[inline]
fn is_local_destination(ip: IpAddr) -> bool {
	let ip = ip.to_canonical();
	ip.is_loopback() || ip.is_unspecified()
}

/// A protocol-agnostic ACL / routing engine backed by the [`Ruleset`] IR.
///
/// Construct one via [`AclEngine::builder`]. It implements [`Router`], so it
/// can be handed directly to [`wind_core::Dispatcher::new`] or
/// [`wind_core::App::set_router`].
pub struct AclEngine {
	/// Compiled IR. apernet-converted rules precede Clash rules in source
	/// order, so first-match-wins gives them precedence.
	// If an IP rule requires DNS, first evaluate the prefix without DNS.
	before_dns: Option<Ruleset>,
	ruleset: Ruleset,
	guards: GuardConfig,
	/// Required whenever `guards.enabled()`. Validated at build time.
	resolver: Option<Arc<dyn Resolver>>,
	/// GeoIP / GeoSite database. When present, `GEOIP` / `GEOSITE` rules match
	/// against it; when absent those rules can never match (and a warning is
	/// emitted at build time if any are present).
	geodata: Option<Arc<GeoData>>,
}

impl AclEngine {
	/// Start building an engine that falls back to `default_outbound` when no
	/// rule matches.
	pub fn builder(default_outbound: impl Into<String>) -> AclEngineBuilder {
		AclEngineBuilder {
			default_outbound: default_outbound.into(),
			apernet: Vec::new(),
			clash: Vec::new(),
			raw: Vec::new(),
			guards: GuardConfig::default(),
			resolver: None,
			geodata: None,
			hijack_seen: false,
		}
	}

	pub fn geodata(&self) -> Option<Arc<GeoData>> {
		self.geodata.clone()
	}

	async fn guarded_target(&self, ctx: &FlowContext) -> eyre::Result<(TargetAddr, Option<String>)> {
		let mut target = ctx.target.clone();
		if let TargetAddr::Domain(name, port) = &target
			&& let Ok(ip) = wind_rule::policy_domain(name).parse::<IpAddr>()
		{
			target = SocketAddr::new(ip, *port).into();
		}
		if !self.guards.enabled() {
			return Ok((target, None));
		}
		let resolver = self
			.resolver
			.as_ref()
			.expect("guards enabled without a resolver (should be rejected at build time)");
		let resolved = resolve_target(&target, resolver.as_ref()).await?;
		if self.guards.drop_loopback && is_local_destination(resolved.ip()) {
			tracing::debug!(resolved = %resolved, "dropping local-host connection");
			return Ok((resolved.into(), Some(format!("local-host address rejected: {resolved}"))));
		}
		if self.guards.drop_private && is_private_ip(&resolved.ip()) {
			tracing::debug!(resolved = %resolved, "dropping private-range connection");
			return Ok((resolved.into(), Some(format!("private address rejected: {resolved}"))));
		}
		Ok((resolved.into(), None))
	}

	async fn do_route(&self, ctx: &FlowContext, domain: Option<&str>) -> eyre::Result<(RouteAction, TargetAddr)> {
		// Reject empty labels before resolution, including malformed names
		// from a sniffer. A single terminal DNS root label is valid.
		let invalid = |name: &str| wind_rule::policy_domain(name).split('.').any(str::is_empty);
		if domain.is_some_and(invalid) || matches!(&ctx.target,TargetAddr::Domain(name,_) if invalid(name)) {
			return Ok((RouteAction::Reject("invalid domain".into()), ctx.target.clone()));
		}

		// Resolve and check once; rules still see the original domain, while
		// the outbound receives only the exact address that passed the guards.
		let (mut target, rejected) = self.guarded_target(ctx).await?;
		if let Some(reason) = rejected {
			return Ok((RouteAction::Reject(reason), target));
		}

		if let Some(prefix) = &self.before_dns {
			if let Some(action) = self.classify(prefix, ctx, domain, &target) {
				return Ok((action, target));
			}
			if matches!(target, TargetAddr::Domain(..)) {
				let resolver = self
					.resolver
					.as_deref()
					.ok_or_else(|| eyre::eyre!("destination IP rule requires a resolver"))?;
				target = resolve_target(&target, resolver).await?.into();
			}
		}
		let action = self
			.classify(&self.ruleset, ctx, domain, &target)
			.ok_or_else(|| eyre::eyre!("missing terminal ACL policy"))?;
		Ok((action, target))
	}

	fn classify(&self, rules: &Ruleset, ctx: &FlowContext, domain: Option<&str>, target: &TargetAddr) -> Option<RouteAction> {
		let mut match_ctx = MatchContext::default();
		ctx.apply_to_match_context(&mut match_ctx);
		match_ctx.domain = domain.or(match_ctx.domain);
		match_ctx.dst_ip = match target {
			TargetAddr::IPv4(ip, _) => Some(IpAddr::V4(*ip)),
			TargetAddr::IPv6(ip, _) => Some(IpAddr::V6(*ip)),
			TargetAddr::Domain(..) => None,
		};

		// Bind the geodata lookup closures to locals so their borrows of
		// `self.geodata` outlive the `MatchContext` that references them.
		// Without this wiring `GEOIP` / `GEOSITE` rules would silently never
		// match.
		let geoip_fn = self.geodata.as_ref().map(|gd| gd.geoip_lookup());
		let geosite_fn = self.geodata.as_ref().map(|gd| gd.geosite_lookup());
		match_ctx.geoip_lookup = geoip_fn.as_ref().map(|f| f as &dyn Fn(&str, std::net::IpAddr) -> bool);
		match_ctx.geosite_lookup = geosite_fn.as_ref().map(|f| f as &dyn Fn(&str, &str) -> bool);

		rules.route_optional(&match_ctx)
	}
}

impl Router for AclEngine {
	async fn route(&self, ctx: &FlowContext) -> eyre::Result<RouteAction> {
		self.route_with_target(ctx).await.map(|(action, _)| action)
	}

	fn route_with_target(&self, ctx: &FlowContext) -> impl Future<Output = eyre::Result<(RouteAction, TargetAddr)>> + Send {
		let span = tracing::debug_span!("acl_route", target = %ctx.target, proto = if ctx.is_tcp() { "tcp" } else { "udp" });
		async move { self.do_route(ctx, None).instrument(span).await }
	}

	async fn route_with_sniffed_domain(&self, ctx: &FlowContext, domain: &str) -> eyre::Result<(RouteAction, TargetAddr)> {
		self.do_route(ctx, Some(domain)).await
	}
}

/// Builder for [`AclEngine`]. See [`AclEngine::builder`].
pub struct AclEngineBuilder {
	default_outbound: String,
	apernet: Vec<Rule>,
	clash: Vec<Rule>,
	/// Pre-converted `wind_core` rules supplied directly (e.g. a host's legacy
	/// ACL already lowered to wind rules). Evaluated between apernet and clash.
	raw: Vec<Rule>,
	guards: GuardConfig,
	resolver: Option<Arc<dyn Resolver>>,
	geodata: Option<Arc<GeoData>>,
	hijack_seen: bool,
}

impl AclEngineBuilder {
	/// Add Clash / Mihomo rule lines (e.g. `DOMAIN-SUFFIX,google.com,proxy`).
	///
	/// Returns an error identifying the first invalid line.
	pub fn clash_rules<I, S>(mut self, rules: I) -> eyre::Result<Self>
	where
		I: IntoIterator<Item = S>,
		S: AsRef<str>,
	{
		self.clash.extend(metacubex::parse_lines(rules)?);
		Ok(self)
	}

	/// Add already-parsed real Hysteria 2 (apernet) ACL rules, converted to
	/// wind rules via [`apernet::acl_to_rules`]. These take precedence over
	/// Clash rules (they are placed first in source order).
	pub fn apernet_acl(mut self, acl: &[AclRule]) -> Self {
		if acl.iter().any(|r| r.hijack.is_some()) {
			self.hijack_seen = true;
		}
		self.apernet.extend(apernet::acl_to_rules(acl));
		self
	}

	/// Parse and add real Hysteria 2 (apernet) ACL rules from a multiline
	/// string (`reject(geoip:cn)` per line; `#` comments and blanks skipped).
	pub fn apernet_acl_str(self, input: &str) -> eyre::Result<Self> {
		let rules = apernet::parse_multiline(input)?;
		Ok(self.apernet_acl(&rules))
	}

	/// Add already-lowered [`wind_rule::Rule`]s directly, in the given
	/// order. Useful for hosts that convert their own config (e.g. a legacy ACL
	/// table plus explicit rules) to wind rules before handing them off. These
	/// are evaluated after apernet rules and before Clash rules.
	pub fn rules(mut self, rules: impl IntoIterator<Item = Rule>) -> Self {
		self.raw.extend(rules);
		self
	}

	/// Enable loopback / private-range guards. Requires [`Self::resolver`].
	pub fn guards(mut self, guards: GuardConfig) -> Self {
		self.guards = guards;
		self
	}

	/// Set the resolver for guards and destination IP rules. Without one, a
	/// domain that reaches a resolving IP rule fails closed. A no-resolve rule
	/// only uses an address already known at that point in rule order.
	pub fn resolver(mut self, resolver: Arc<dyn Resolver>) -> Self {
		self.resolver = Some(resolver);
		self
	}

	/// Provide the GeoIP / GeoSite database so `GEOIP` / `GEOSITE` rules can
	/// match. Without it those rules never match (and [`Self::build`] warns if
	/// any are present).
	pub fn geodata(mut self, geodata: Arc<GeoData>) -> Self {
		self.geodata = Some(geodata);
		self
	}

	/// Finalize the engine. Errors if a guard is enabled without a resolver.
	pub fn build(self) -> eyre::Result<AclEngine> {
		if self.guards.enabled() && self.resolver.is_none() {
			eyre::bail!("loopback/private guards are enabled but no resolver was provided");
		}
		if self.hijack_seen {
			tracing::warn!("apernet ACL hijack/redirect targets are parsed but not yet honored; they will be ignored");
		}
		let apernet_count = self.apernet.len();
		if apernet_count > 0 {
			tracing::info!("[acl] compiled {apernet_count} apernet ACL rule(s) to Metacubex format");
		}

		// Warn if geo rules are present but the data to evaluate them is not:
		// without a database, `GEOIP` / `GEOSITE` rules can never match and
		// their traffic silently falls through to later rules / the default
		// outbound (fail-open). ASN rules (`IP-ASN`) are never supported yet.
		if self.geodata.is_none() {
			let (geo, asn) =
				self.apernet
					.iter()
					.chain(self.raw.iter())
					.chain(self.clash.iter())
					.fold((false, false), |(geo, asn), r| {
						let (g, a) = rule_geo_kinds(r);
						(geo || g, asn || a)
					});
			if geo {
				tracing::warn!(
					"ACL contains GEOIP/GEOSITE rules but no geodata database was provided; those rules will never match. \
					 Call `AclEngineBuilder::geodata(..)`."
				);
			}
			if asn {
				tracing::warn!("ACL contains IP-ASN rules, which are not yet supported; those rules will never match");
			}
		}

		// apernet-converted rules take precedence, then directly-supplied raw
		// rules, then explicit Clash rules. The IR embedding preserves source
		// order and the optimizer preserves first-match-wins semantics.
		let mut all: Vec<Rule> = self.apernet.into_iter().chain(self.raw).chain(self.clash).collect();
		let before_dns = all.iter().position(needs_destination_ip).map(|at| {
			let mut prefix = Ruleset::from_rules(all.drain(..at).collect(), "");
			prefix.chains[prefix.entry].policy = crate::Verdict::Return;
			compile(prefix)
		});
		let ruleset = compile(Ruleset::from_rules(all, self.default_outbound));

		Ok(AclEngine {
			before_dns,
			ruleset,
			guards: self.guards,
			resolver: self.resolver,
			geodata: self.geodata,
		})
	}
}

/// Whether a rule (recursing through logical combinators) references a
/// geo-database match: `.0` for GEOIP/GEOSITE, `.1` for IP-ASN.
fn rule_geo_kinds(rule: &Rule) -> (bool, bool) {
	match &rule.rule_type {
		RuleType::GeoIp(_) | RuleType::SrcGeoIp(_) | RuleType::GeoSite(_) => (true, false),
		RuleType::IpAsn(_) | RuleType::SrcIpAsn(_) => (false, true),
		RuleType::And(rs) | RuleType::Or(rs) | RuleType::SubRule(rs, _) => rs.iter().fold((false, false), |(g, a), r| {
			let (rg, ra) = rule_geo_kinds(r);
			(g || rg, a || ra)
		}),
		RuleType::Not(r) => rule_geo_kinds(r),
		_ => (false, false),
	}
}

fn needs_destination_ip(rule: &Rule) -> bool {
	if rule.no_resolve() {
		return false;
	}
	match &rule.rule_type {
		RuleType::IpCidr(_) | RuleType::IpCidr6(_) | RuleType::IpSuffix(_) | RuleType::GeoIp(_) | RuleType::IpAsn(_) => true,
		RuleType::And(rs) | RuleType::Or(rs) | RuleType::SubRule(rs, _) => rs.iter().any(needs_destination_ip),
		RuleType::Not(r) => needs_destination_ip(r),
		_ => false,
	}
}
