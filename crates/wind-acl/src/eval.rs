//! Evaluation of a [`Ruleset`] against a `wind_rule::MatchContext`.
//!
//! Semantics follow <https://rust-proxy.github.io/wind/en/design/acl-ir/> §5: scan the entry chain top-to-bottom;
//! on a match run the statements then apply the verdict; `Jump` pushes a return
//! frame, `Goto` does not, and chain-exhaustion falls through to the next rule;
//! `Return` pops out of the chain it was evaluated in (so a bare `Return` in
//! the entry chain reaches the entry `policy`, and one inside a jumped-to chain
//! resumes the caller at the rule after the jump); a base chain that falls
//! through applies its `policy`.
//!
//! IP leaves compare the connection address with
//! [`wind_rule::net_contains_ip`], so an IPv4-mapped IPv6 destination
//! (`::ffff:10.0.0.1`) is judged by the IPv4 CIDR it embeds — exactly as the
//! legacy `Rule::matches` reference does for [`Match::Predicate`].

use std::{net::IpAddr, sync::Arc};

use wind_core::RouteAction;
use wind_geodata::GeoSiteDomain;
use wind_rule::{MatchContext, Rule, net_contains_ip, policy_domain};

use crate::{
	matches::{Leaf, PredicateOracle, TypedFields},
	model::{Ruleset, Side},
	routing::{self, Resolution},
};

struct LegacyPredicate<'ctx, 'data>(&'ctx MatchContext<'data>);

impl PredicateOracle for LegacyPredicate<'_, '_> {
	fn predicate(&mut self, rule: &Arc<Rule>) -> bool {
		rule.matches(self.0)
	}
}

impl Ruleset {
	/// Classify a connection using the shared, depth-limited chain interpreter.
	pub fn route(&self, ctx: &MatchContext) -> RouteAction<'_> {
		let host = ctx.domain.map(GeoSiteDomain::new);
		self.route_optional(ctx, host.as_ref())
			.unwrap_or_else(|| RouteAction::Reject("no matching rule and non-terminal policy".into()))
	}

	/// A prefix compiled with a Return policy can defer to the post-DNS rules.
	pub(crate) fn route_optional(&self, ctx: &MatchContext, host: Option<&GeoSiteDomain<'_>>) -> Option<RouteAction<'_>> {
		let domain = ctx.domain.map(policy_domain);
		let ports = (ctx.src_port, ctx.dst_port);
		let test = |leaf: Leaf<'_>| match leaf {
			Leaf::Exact(d) => domain.is_some_and(|host| host.eq_ignore_ascii_case(policy_domain(d))),
			Leaf::Suffix(s) => domain.is_some_and(|host| ascii_ci_ends_with_dot_or_eq(host, policy_domain(s))),
			Leaf::Keyword(k) => domain.is_some_and(|host| ascii_ci_contains(host, k)),
			Leaf::Ip(side, net) => side_ip(ctx, side).is_some_and(|ip| net_contains_ip(net, ip)),
			Leaf::Port(side, range) => crate::port_map::port_hit(range, routing::key(ports, side)),
			Leaf::Proto(n) => ctx.network.is_some_and(|nn| nn == n),
			Leaf::Program(program) => program.matches_with_domain(ctx, host),
			Leaf::GeoSite(site) => host.is_some_and(|host| site.contains(host)),
			Leaf::GeoIp(side, country) => side_ip(ctx, side).is_some_and(|ip| country.contains(ip)),
		};
		let typed = TypedFields {
			domain: ctx.domain.is_some(),
			src_ip: ctx.src_ip.is_some(),
			dst_ip: ctx.dst_ip.is_some(),
			src_port: ctx.src_port.is_some(),
			dst_port: ctx.dst_port.is_some(),
			test,
		};
		Some(match routing::route(self, ports, &typed, &mut LegacyPredicate(ctx)) {
			Resolution::Forward(o) => RouteAction::Forward(o.as_str().into()),
			Resolution::Reject(r) => RouteAction::Reject(r.as_str().into()),
			Resolution::Drop => RouteAction::Reject("dropped".into()),
			Resolution::InvalidMap => RouteAction::Reject("invalid verdict map reference or cycle".into()),
			Resolution::Fallthrough | Resolution::Returned => return None,
		})
	}
}

fn side_ip(ctx: &MatchContext, side: Side) -> Option<IpAddr> {
	match side {
		Side::Dst => ctx.dst_ip,
		Side::Src => ctx.src_ip,
	}
}

/// `host == suffix` OR `host` ends with `.{suffix}`, ASCII-case-insensitive.
/// Verbatim from `wind_rule`. `suffix_lc` is expected lower-cased.
fn ascii_ci_ends_with_dot_or_eq(host: &str, suffix_lc: &str) -> bool {
	let hb = host.as_bytes();
	let sb = suffix_lc.as_bytes();
	if hb.len() < sb.len() {
		return false;
	}
	if hb.len() == sb.len() {
		return hb.iter().zip(sb).all(|(a, b)| a.eq_ignore_ascii_case(b));
	}
	let dot_pos = hb.len() - sb.len() - 1;
	if hb[dot_pos] != b'.' {
		return false;
	}
	hb[dot_pos + 1..].iter().zip(sb).all(|(a, b)| a.eq_ignore_ascii_case(b))
}

/// ASCII-case-insensitive substring search. Verbatim from `wind_rule`.
/// `needle_lc` is expected lower-cased.
fn ascii_ci_contains(host: &str, needle_lc: &str) -> bool {
	let hb = host.as_bytes();
	let nb = needle_lc.as_bytes();
	if nb.is_empty() {
		return true;
	}
	if hb.len() < nb.len() {
		return false;
	}
	(0..=hb.len() - nb.len()).any(|i| hb[i..i + nb.len()].iter().zip(nb).all(|(a, b)| a.eq_ignore_ascii_case(b)))
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::{Chain, IrRule, MapField, Match, Verdict, VerdictMap};

	#[test]
	fn invalid_verdict_maps_reject_at_the_rule_or_entry_policy() {
		let map = |next| VerdictMap {
			side: Side::Dst,
			field: MapField::Port,
			entries: Vec::new(),
			default: Some(Verdict::Map(next)),
		};
		for maps in [vec![], vec![map(1), map(0)]] {
			let mut rs = Ruleset {
				entry: 0,
				maps,
				sets: Vec::new(),
				chains: vec![Chain {
					name: "entry".into(),
					rules: vec![IrRule {
						matches: Match::Always,
						stmts: Vec::new(),
						verdict: Verdict::Map(0),
					}],
					policy: Verdict::Forward("fallback".into()),
				}],
			};
			let rejects = |rs: &Ruleset| {
				matches!(rs.route(&MatchContext::default()), RouteAction::Reject(reason)
				if reason == "invalid verdict map reference or cycle")
			};
			assert!(rejects(&rs));
			rs.chains[0].rules.clear();
			rs.chains[0].policy = Verdict::Map(0);
			assert!(rejects(&rs));
		}
	}
}
