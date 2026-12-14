//! The [`AclEngine`] router and its [`AclEngineBuilder`], backed by the
//! [`Ruleset`](crate::Ruleset) IR.
//!
//! The builder collects Clash/Mihomo rules and real Hysteria 2 (apernet) ACL
//! rules (the latter converted via [`apernet::acl_to_rules`]), lowers them
//! into the IR with bound geodata leaves, and runs the order-preserving
//! optimizer. Each DNS phase indexes runs of geodata and port rules and
//! compiles intervening rules separately, preserving first-match-wins order.

use std::{
	collections::HashMap,
	net::{IpAddr, SocketAddr},
	sync::Arc,
};

use tracing::Instrument as _;
use wind_core::{
	FlowContext, RouteAction, RouteDecision, RouteRequest, Router, is_private_ip,
	resolve::{Resolver, SystemResolver, resolve_target},
	types::TargetAddr,
};
use wind_geodata::{BoundRuleSet, GeoData, GeoIp, GeoSite, GeoSiteDomain};
use wind_rule::{MatchContext, Rule, RuleType};

use crate::{
	Match, Side,
	embed::try_rule_to_ir,
	syntax::{
		apernet::{self, AclRule},
		metacubex,
	},
};

mod phase;
use phase::Phase;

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

/// A protocol-agnostic ACL / routing engine backed by the [`Ruleset`](crate::Ruleset) IR.
///
/// Construct one via [`AclEngine::builder`]. It implements [`Router`], so it
/// can be handed directly to [`wind_core::Dispatcher::new`] or
/// [`wind_core::App::set_router`].
pub struct AclEngine<R = SystemResolver> {
	/// Compiled IR. apernet-converted rules precede Clash rules in source
	/// order, so first-match-wins gives them precedence.
	// If an IP rule requires DNS, first evaluate the prefix without DNS.
	before_dns: Option<Phase>,
	ruleset: Phase,
	guards: GuardConfig,
	/// Required whenever `guards.enabled()`. Validated at build time.
	resolver: Option<Arc<R>>,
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
			imports: Vec::new(),
			hijack_seen: false,
		}
	}
}

impl<R: Resolver> AclEngine<R> {
	pub fn geodata(&self) -> Option<Arc<GeoData>> {
		self.geodata.clone()
	}

	async fn guarded_target(&self, ctx: &FlowContext) -> eyre::Result<(Option<TargetAddr>, Option<String>)> {
		let target = match &ctx.target {
			TargetAddr::Domain(name, port) => wind_rule::policy_domain(name)
				.parse::<IpAddr>()
				.ok()
				.map(|ip| SocketAddr::new(ip, *port).into()),
			_ => None,
		};
		if !self.guards.enabled() {
			return Ok((target, None));
		}
		let resolver = self
			.resolver
			.as_deref()
			.expect("guards enabled without a resolver (should be rejected at build time)");
		let resolved = resolve_target(target.as_ref().unwrap_or(&ctx.target), resolver).await?;
		if self.guards.drop_loopback && is_local_destination(resolved.ip()) {
			tracing::debug!(resolved = %resolved, "dropping local-host connection");
			return Ok((
				Some(resolved.into()),
				Some(format!("local-host address rejected: {resolved}")),
			));
		}
		if self.guards.drop_private && is_private_ip(&resolved.ip()) {
			tracing::debug!(resolved = %resolved, "dropping private-range connection");
			return Ok((Some(resolved.into()), Some(format!("private address rejected: {resolved}"))));
		}
		Ok((Some(resolved.into()), None))
	}

	async fn do_route(&self, ctx: &FlowContext, domain: Option<&str>) -> eyre::Result<RouteDecision<'_>> {
		// Reject empty labels before resolution, including malformed names
		// from a sniffer. A single terminal DNS root label is valid.
		let invalid = |name: &str| wind_rule::policy_domain(name).split('.').any(str::is_empty);
		if domain.is_some_and(invalid) || matches!(&ctx.target,TargetAddr::Domain(name,_) if invalid(name)) {
			return Ok(RouteDecision::reject("invalid domain"));
		}

		// Resolve and check once; rules still see the original domain, while
		// the outbound receives only the exact address that passed the guards.
		let (mut target, rejected) = self.guarded_target(ctx).await?;
		if let Some(reason) = rejected {
			return Ok(RouteDecision {
				action: RouteAction::Reject(reason.into()),
				checked_target: target,
			});
		}

		// Keep one lazy key through both phases. Only GeoSite sees the folded
		// spelling; ordinary rules and the resolver retain the original name.
		let domain = domain
			.or(match &ctx.target {
				TargetAddr::Domain(name, _) => Some(name.as_str()),
				_ => None,
			})
			.map(GeoSiteDomain::new);
		if let Some(prefix) = &self.before_dns {
			if let Some(action) = Self::classify(prefix, ctx, domain.as_ref(), target.as_ref().unwrap_or(&ctx.target)) {
				return Ok(RouteDecision {
					action,
					checked_target: target,
				});
			}
			if target.is_none() && matches!(ctx.target, TargetAddr::Domain(..)) {
				let resolver = self
					.resolver
					.as_deref()
					.ok_or_else(|| eyre::eyre!("destination IP rule requires a resolver"))?;
				target = Some(resolve_target(&ctx.target, resolver).await?.into());
			}
		}
		let action = Self::classify(&self.ruleset, ctx, domain.as_ref(), target.as_ref().unwrap_or(&ctx.target))
			.ok_or_else(|| eyre::eyre!("missing terminal ACL policy"))?;
		Ok(RouteDecision {
			action,
			checked_target: target,
		})
	}

	fn classify<'a>(
		rules: &'a Phase,
		ctx: &FlowContext,
		domain: Option<&GeoSiteDomain<'_>>,
		target: &TargetAddr,
	) -> Option<RouteAction<'a>> {
		let mut match_ctx = MatchContext::default();
		ctx.apply_to_match_context(&mut match_ctx);
		match_ctx.domain = domain.map(GeoSiteDomain::original);
		match_ctx.dst_ip = match target {
			TargetAddr::IPv4(ip, _) => Some(IpAddr::V4(*ip)),
			TargetAddr::IPv6(ip, _) => Some(IpAddr::V6(*ip)),
			TargetAddr::Domain(..) => None,
		};

		rules.route(&match_ctx, domain)
	}
}

impl<R: Resolver> Router for AclEngine<R> {
	async fn route(&self, request: RouteRequest<'_>) -> eyre::Result<RouteDecision<'_>> {
		let ctx = request.context();
		let span = tracing::debug_span!("acl_route", target = %ctx.target, proto = if ctx.is_tcp() { "tcp" } else { "udp" });
		self.do_route(ctx, request.match_domain()).instrument(span).await
	}
}

/// Builder for [`AclEngine`]. See [`AclEngine::builder`].
pub struct AclEngineBuilder<R = SystemResolver> {
	default_outbound: String,
	apernet: Vec<Rule>,
	clash: Vec<Rule>,
	/// Pre-converted `wind_core` rules supplied directly (e.g. a host's legacy
	/// ACL already lowered to wind rules). Evaluated between apernet and clash.
	raw: Vec<Rule>,
	guards: GuardConfig,
	resolver: Option<Arc<R>>,
	geodata: Option<Arc<GeoData>>,
	imports: Vec<(String, Arc<GeoData>)>,
	hijack_seen: bool,
}

impl<R: Resolver> AclEngineBuilder<R> {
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
	pub fn resolver<T: Resolver>(self, resolver: Arc<T>) -> AclEngineBuilder<T> {
		AclEngineBuilder {
			default_outbound: self.default_outbound,
			apernet: self.apernet,
			clash: self.clash,
			raw: self.raw,
			guards: self.guards,
			resolver: Some(resolver),
			geodata: self.geodata,
			imports: self.imports,
			hijack_seen: self.hijack_seen,
		}
	}

	/// Bind GeoIP, GeoSite, ASN and named sets to a shared snapshot.
	/// Missing database selectors never match. An unknown `RULE-SET`
	/// or a corrupt referenced block fails [`Self::build`].
	pub fn geodata(mut self, geodata: Arc<GeoData>) -> Self {
		self.geodata = Some(geodata);
		self
	}

	/// Compile one import in memory. For persistent storage use
	/// GeoDataBuilder::rule_set_bytes and pass the snapshot to Self::geodata.
	pub fn rule_set_bytes(
		mut self,
		name: impl Into<String>,
		format: wind_geodata::RuleSetFormat,
		bytes: &[u8],
	) -> eyre::Result<Self> {
		let name = name.into().to_ascii_uppercase();
		let data = GeoData::builder().rule_set_bytes(&name, format, bytes).build()?;
		self.imports.push((name, Arc::new(data)));
		Ok(self)
	}

	/// Finalize the engine. Errors if a guard is enabled without a resolver.
	pub fn build(self) -> eyre::Result<AclEngine<R>> {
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

		// apernet-converted rules take precedence, then directly-supplied raw
		// rules, then explicit Clash rules. The IR embedding preserves source
		// order and the optimizer preserves first-match-wins semantics.
		let db = self.geodata.as_ref();
		let mut bindings = GeoBindings::default();
		for (name, data) in self.imports {
			if bindings.sets.contains_key(&name) || db.is_some_and(|db| db.has_rule_set(&name)) {
				eyre::bail!("duplicate RULE-SET {name:?}");
			}
			let compiled = GeoBindings::bind_set(&name, &data, db)?;
			bindings.sets.insert(name, compiled);
		}
		let mut all = Vec::new();
		let mut split = None;
		for rule in self.apernet.into_iter().chain(self.raw).chain(self.clash) {
			let resolve = split.is_none() && needs_destination_ip(&rule, db, &bindings.sets);
			let set = matches!(rule.rule_type, RuleType::RuleSet(_));
			let mut ir = try_rule_to_ir(rule, |r| bindings.lower(r, db))?;
			// A top-level mixed set is a union. Its domain half can decide
			// before DNS. Keep nested sets intact under AND/OR/NOT.
			if set
				&& let Match::Any(parts) = &ir.matches
				&& let [site @ Match::GeoSite(_), ip @ Match::GeoIp { side: Side::Dst, .. }] = parts.as_slice()
			{
				all.push(crate::IrRule {
					matches: site.clone(),
					stmts: Vec::new(),
					verdict: ir.verdict.clone(),
				});
				ir.matches = ip.clone();
			}
			if resolve {
				split = Some(all.len());
			}
			all.push(ir);
		}
		bindings.warn_missing();
		let before_dns = split.map(|at| Phase::build(all.drain(..at), None, self.geodata.as_deref()));
		let ruleset = Phase::build(all, Some(self.default_outbound), self.geodata.as_deref());

		Ok(AclEngine {
			before_dns,
			ruleset,
			guards: self.guards,
			resolver: self.resolver,
			geodata: self.geodata,
		})
	}
}

// Intern handles across both DNS phases during construction. Only the
// handles survive in the compiled rules, never the string lookup tables.
#[derive(Default)]
struct GeoBindings {
	sets: HashMap<String, (Match, bool)>,
	sites: HashMap<String, Option<Arc<GeoSite>>>,
	ips: HashMap<String, Option<Arc<GeoIp>>>,
	asns: HashMap<u32, Option<Arc<GeoIp>>>,
	missing_geo: bool,
	missing_asn: bool,
}

// Intern successes and absent tags, but never turn a failed validation
// into a non-match, even inside a negated expression.
fn intern<K: Eq + std::hash::Hash, T>(
	cache: &mut HashMap<K, Option<Arc<T>>>,
	key: K,
	bind: impl FnOnce(&K) -> Result<Option<T>, wind_geodata::GeoDataError>,
) -> eyre::Result<Option<Arc<T>>> {
	use std::collections::hash_map::Entry;
	let value = match cache.entry(key) {
		Entry::Occupied(entry) => entry.into_mut(),
		Entry::Vacant(entry) => {
			let value = bind(entry.key())?.map(Arc::new);
			entry.insert(value)
		}
	};
	Ok(value.clone())
}

impl GeoBindings {
	fn lower(&mut self, rule: Rule, db: Option<&Arc<GeoData>>) -> eyre::Result<Match> {
		Ok(match rule.rule_type {
			RuleType::GeoSite(tag) => {
				self.missing_geo |= db.is_none();
				intern(&mut self.sites, tag, |tag| db.map_or(Ok(None), |db| db.try_bind_geosite(tag)))?
					.map_or(Match::Never, Match::GeoSite)
			}
			RuleType::GeoIp(tag) => self.ip(tag, Side::Dst, db)?,
			RuleType::SrcGeoIp(tag) => self.ip(tag, Side::Src, db)?,
			RuleType::IpAsn(number) => self.asn(number, Side::Dst, db)?,
			RuleType::SrcIpAsn(number) => self.asn(number, Side::Src, db)?,
			RuleType::RuleSet(name) => self.set(name, db)?,
			// Preserve wind-rule's short-circuit order and SUB-RULE's AND
			// semantics.
			RuleType::And(children) | RuleType::SubRule(children, _) => {
				Match::All(children.into_iter().map(|r| self.lower(r, db)).collect::<eyre::Result<_>>()?)
			}
			RuleType::Or(children) => Match::Any(children.into_iter().map(|r| self.lower(r, db)).collect::<eyre::Result<_>>()?),
			RuleType::Not(child) => Match::Not(Box::new(self.lower(*child, db)?)),
			_ => Match::Predicate(Arc::new(rule)),
		})
	}

	fn ip(&mut self, tag: String, side: Side, db: Option<&Arc<GeoData>>) -> eyre::Result<Match> {
		self.missing_geo |= db.is_none();
		let bound = intern(&mut self.ips, tag, |tag| db.map_or(Ok(None), |db| db.try_bind_geoip(tag)))?;
		Ok(bound.map_or(Match::Never, |country| Match::GeoIp { side, country }))
	}

	fn asn(&mut self, number: u32, side: Side, db: Option<&Arc<GeoData>>) -> eyre::Result<Match> {
		self.missing_asn |= db.is_none();
		let bound = intern(&mut self.asns, number, |n| db.map_or(Ok(None), |db| db.try_bind_asn(*n)))?;
		Ok(bound.map_or(Match::Never, |country| Match::GeoIp { side, country }))
	}

	fn set(&mut self, name: String, db: Option<&Arc<GeoData>>) -> eyre::Result<Match> {
		use std::collections::hash_map::Entry;
		let bound = match self.sets.entry(name.to_ascii_uppercase()) {
			Entry::Occupied(entry) => entry.into_mut(),
			Entry::Vacant(entry) => {
				let db = db.ok_or_else(|| eyre::eyre!("RULE-SET {name:?} requires AclEngineBuilder::geodata"))?;
				entry.insert(Self::bind_set(&name, db, Some(db))?)
			}
		};
		Ok(bound.0.clone())
	}

	fn bind_set(name: &str, data: &Arc<GeoData>, selectors: Option<&Arc<GeoData>>) -> eyre::Result<(Match, bool)> {
		let predicate = if let Some(program) = data.try_bind_rule_program_with(name, selectors)? {
			Match::Program(Arc::new(program))
		} else {
			let set = data
				.try_bind_rule_set(name)?
				.ok_or_else(|| eyre::eyre!("unknown RULE-SET {name:?}; register it with GeoDataBuilder::rule_set"))?;
			Self::bound_set(&set)?
		};
		Ok((predicate, data.rule_set_has_ip(name)))
	}

	fn bound_set(set: &BoundRuleSet) -> eyre::Result<Match> {
		let domains = set.domains.clone().map(Match::GeoSite);
		let networks = set.networks.clone().map(|country| Match::GeoIp {
			side: Side::Dst,
			country,
		});
		Ok(match (domains, networks) {
			(Some(site), Some(ip)) => Match::Any(vec![site, ip]),
			(Some(one), None) | (None, Some(one)) => one,
			(None, None) => eyre::bail!("empty RULE-SET"),
		})
	}

	fn warn_missing(&self) {
		if self.missing_geo {
			tracing::warn!(
				"ACL contains GEOIP/GEOSITE rules but no geodata database was provided; those rules will never match. Call \
				 `AclEngineBuilder::geodata(..)`."
			);
		}
		if self.missing_asn {
			tracing::warn!("ACL contains ASN rules but no geodata database was provided; those rules will never match");
		}
	}
}

fn needs_destination_ip(rule: &Rule, db: Option<&Arc<GeoData>>, sets: &HashMap<String, (Match, bool)>) -> bool {
	if rule.no_resolve() {
		return false;
	}
	match &rule.rule_type {
		RuleType::IpCidr(_) | RuleType::IpCidr6(_) | RuleType::IpSuffix(_) | RuleType::GeoIp(_) | RuleType::IpAsn(_) => true,
		RuleType::And(rs) | RuleType::Or(rs) | RuleType::SubRule(rs, _) => rs.iter().any(|r| needs_destination_ip(r, db, sets)),
		RuleType::Not(r) => needs_destination_ip(r, db, sets),
		RuleType::RuleSet(name) => {
			sets.get(&name.to_ascii_uppercase()).is_some_and(|(_, resolve)| *resolve)
				|| db.is_some_and(|db| db.rule_set_has_ip(name))
		}
		_ => false,
	}
}
