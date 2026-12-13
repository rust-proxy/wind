//! A flat engine phase contains only terminal rules. Split at indexed runs
//! before compiling the intervening rules, so no jump, map or statement can
//! cross a boundary. Public, potentially multi-chain Rulesets stay intact.

use wind_core::RouteAction;
use wind_geodata::{GeoData, GeoIpMap, GeoSiteDomain, GeoSiteMap, PortMap};
use wind_rule::MatchContext;

use crate::{IrRule, Match, Ruleset, Side, Verdict, compile};

pub(super) struct Phase {
	steps: Vec<Step>,
	fallback: Option<String>,
}

enum Step {
	Rules(Ruleset),
	Indexed(Box<IndexedRun>),
}

impl Phase {
	pub(super) fn build(rules: impl IntoIterator<Item = IrRule>, fallback: Option<String>, db: Option<&GeoData>) -> Self {
		let mut rules = rules
			.into_iter()
			// DNS splitting has already happened. Only top-level false
			// selectors can be discarded, never those nested under NOT.
			.filter(|rule| !matches!(rule.matches, Match::Never))
			.peekable();
		let mut steps = Vec::new();
		let mut pending = Vec::new();
		let flush = |steps: &mut Vec<Step>, pending: &mut Vec<IrRule>| {
			if !pending.is_empty() {
				let rules = Ruleset::from_ir(std::mem::take(pending), Verdict::Return);
				steps.push(Step::Rules(compile(rules)));
			}
		};
		while let Some(rule) = rules.next() {
			if !indexable(&rule) || !rules.peek().is_some_and(indexable) {
				pending.push(rule);
				continue;
			}
			let mut run = vec![rule];
			while let Some(next) = rules.next_if(indexable) {
				run.push(next);
			}
			// Short runs keep the cheap scalar lookup and don't duplicate
			// indexes for large, rarely queried categories.
			if run.len() < 4 {
				pending.extend(run);
				continue;
			}
			match IndexedRun::build(run, db) {
				Ok(index) => {
					flush(&mut steps, &mut pending);
					steps.push(Step::Indexed(Box::new(index)));
				}
				Err(run) => pending.extend(run),
			}
		}
		flush(&mut steps, &mut pending);
		Self { steps, fallback }
	}

	pub(super) fn route(&self, ctx: &MatchContext, domain: Option<&GeoSiteDomain<'_>>) -> Option<RouteAction<'_>> {
		for step in &self.steps {
			let result = match step {
				Step::Rules(rules) => rules.route_optional(ctx, domain),
				Step::Indexed(run) => run.route(ctx, domain),
			};
			if result.is_some() {
				return result;
			}
		}
		self.fallback.as_deref().map(|out| RouteAction::Forward(out.into()))
	}
}

fn indexable(rule: &IrRule) -> bool {
	matches!(rule.matches, Match::GeoSite(_) | Match::GeoIp { .. } | Match::Port { .. })
		&& rule.stmts.is_empty()
		&& matches!(rule.verdict, Verdict::Forward(_) | Verdict::Reject(_))
}

struct IndexedRun {
	sites: Option<GeoSiteMap>,
	src: Option<GeoIpMap>,
	dst: Option<GeoIpMap>,
	src_ports: Option<PortMap>,
	dst_ports: Option<PortMap>,
	// A Vec collected in place can retain the much larger IrRule buffer.
	verdicts: Box<[Verdict]>,
}

impl IndexedRun {
	fn build(rules: Vec<IrRule>, db: Option<&GeoData>) -> Result<Self, Vec<IrRule>> {
		let mut sites = rules
			.iter()
			.enumerate()
			.filter_map(|(i, rule)| match &rule.matches {
				Match::GeoSite(site) => Some((i, site.as_ref())),
				_ => None,
			})
			.peekable();
		// If site handles ever come from different snapshots, retain the
		// whole run in the interpreter instead of dropping its site rules.
		let sites = if sites.peek().is_some() {
			let Some(map) = GeoSiteMap::new(sites) else {
				return Err(rules);
			};
			Some(map)
		} else {
			None
		};
		let ips = |side| {
			let mut countries = rules
				.iter()
				.enumerate()
				.filter_map(|(i, rule)| match &rule.matches {
					Match::GeoIp { side: s, country } if *s == side => Some((i, country.as_ref())),
					_ => None,
				})
				.peekable();
			if countries.peek().is_none() {
				return Ok(None);
			}
			GeoIpMap::new(countries).map(Some)
		};
		let ports = |side| {
			let mut ranges = rules
				.iter()
				.enumerate()
				.filter_map(|(i, rule)| match &rule.matches {
					Match::Port { side: s, range } if *s == side => Some((i, *range.start(), *range.end())),
					_ => None,
				})
				.peekable();
			if ranges.peek().is_none() {
				return Ok(None);
			}
			PortMap::new(db, ranges).map(Some)
		};
		// Keep the original rules if either side exceeds the compact index.
		let (Ok(src), Ok(dst)) = (ips(Side::Src), ips(Side::Dst)) else {
			return Err(rules);
		};
		let (Ok(src_ports), Ok(dst_ports)) = (ports(Side::Src), ports(Side::Dst)) else {
			return Err(rules);
		};
		Ok(Self {
			src_ports,
			dst_ports,
			sites,
			src,
			dst,
			verdicts: rules.into_iter().map(|rule| rule.verdict).collect(),
		})
	}

	fn route(&self, ctx: &MatchContext, domain: Option<&GeoSiteDomain<'_>>) -> Option<RouteAction<'_>> {
		let src = self.src.as_ref().and_then(|map| map.first(ctx.src_ip?));
		let dst = self.dst.as_ref().and_then(|map| map.first(ctx.dst_ip?));
		// The one-past-end position sorts after any hit and falls through.
		let miss = self.verdicts.len();
		let sport = self.src_ports.as_ref().and_then(|map| map.first(ctx.src_port?));
		let dport = self.dst_ports.as_ref().and_then(|map| map.first(ctx.dst_port?));
		let first = src
			.unwrap_or(miss)
			.min(dst.unwrap_or(miss))
			.min(sport.unwrap_or(miss))
			.min(dport.unwrap_or(miss));
		let winner = self
			.sites
			.as_ref()
			.and_then(|map| map.first_before(domain?, first))
			.unwrap_or(first);
		match self.verdicts.get(winner)? {
			Verdict::Forward(out) => Some(RouteAction::Forward(out.as_str().into())),
			Verdict::Reject(reason) => Some(RouteAction::Reject(reason.as_str().into())),
			_ => None,
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn indexed_verdicts_do_not_retain_spare_rule_capacity() {
		let mut rules = Vec::with_capacity(128);
		rules.extend((1..=5).map(|port| IrRule {
			matches: Match::Port {
				side: Side::Dst,
				range: port..=port,
			},
			stmts: vec![],
			verdict: Verdict::Forward(format!("out-{port}")),
		}));
		let run = IndexedRun::build(rules, None).unwrap();
		let verdicts: Vec<_> = run.verdicts.into();
		assert_eq!(verdicts.len(), 5);
		assert_eq!(verdicts.capacity(), verdicts.len());
	}

	#[test]
	fn standalone_port_run_agrees_with_ordered_rules_without_geodata() {
		let port = |side, range, out: &str| IrRule {
			matches: Match::Port { side, range },
			stmts: vec![],
			verdict: Verdict::Forward(out.into()),
		};
		let rules = vec![
			port(Side::Dst, 443..=443, "https"),
			port(Side::Src, 100..=200, "source"),
			port(Side::Dst, 0..=500, "low"),
			port(Side::Src, 150..=65535, "high"),
		];
		let reference = Ruleset::from_ir(rules.clone(), Verdict::Return);
		let phase = Phase::build(rules, None, None);
		assert!(matches!(phase.steps.as_slice(), [Step::Indexed(_)]));
		for src_port in [None, Some(99), Some(150), Some(201), Some(65535)] {
			for dst_port in [None, Some(0), Some(443), Some(500), Some(501)] {
				let ctx = MatchContext {
					src_port,
					dst_port,
					..Default::default()
				};
				assert_eq!(phase.route(&ctx, None), reference.route_optional(&ctx, None));
			}
		}
	}
}
