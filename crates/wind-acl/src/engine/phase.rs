//! A flat engine phase contains only terminal rules. Split at indexed runs
//! before compiling the intervening rules, so no jump, map or statement can
//! cross a boundary. Public, potentially multi-chain Rulesets stay intact.

use wind_core::RouteAction;
use wind_geodata::{GeoIpMap, GeoSiteDomain, GeoSiteMap};
use wind_rule::{MatchContext, Rule};

use crate::{IrRule, Match, Ruleset, Side, Verdict, compile, embed::rule_to_ir};

pub(super) struct Phase {
	steps: Vec<Step>,
	fallback: Option<String>,
}

enum Step {
	Rules(Ruleset),
	Geo(Box<GeoRun>),
}

impl Phase {
	pub(super) fn build(
		rules: impl IntoIterator<Item = Rule>,
		fallback: Option<String>,
		mut lower: impl FnMut(Rule) -> Match,
	) -> Self {
		let mut rules = rules
			.into_iter()
			.map(|r| rule_to_ir(r, &mut lower))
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
			match GeoRun::build(run) {
				Ok(index) => {
					flush(&mut steps, &mut pending);
					steps.push(Step::Geo(Box::new(index)));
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
				Step::Geo(run) => run.route(ctx, domain),
			};
			if result.is_some() {
				return result;
			}
		}
		self.fallback.as_deref().map(|out| RouteAction::Forward(out.into()))
	}
}

fn indexable(rule: &IrRule) -> bool {
	matches!(rule.matches, Match::GeoSite(_) | Match::GeoIp { .. })
		&& rule.stmts.is_empty()
		&& matches!(rule.verdict, Verdict::Forward(_) | Verdict::Reject(_))
}

struct GeoRun {
	sites: Option<GeoSiteMap>,
	src: Option<GeoIpMap>,
	dst: Option<GeoIpMap>,
	verdicts: Vec<Verdict>,
}

impl GeoRun {
	fn build(rules: Vec<IrRule>) -> Result<Self, Vec<IrRule>> {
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
		// Keep the original rules if either side exceeds the compact index.
		let (Ok(src), Ok(dst)) = (ips(Side::Src), ips(Side::Dst)) else {
			return Err(rules);
		};
		Ok(Self {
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
		let ip = src.unwrap_or(miss).min(dst.unwrap_or(miss));
		let winner = self
			.sites
			.as_ref()
			.and_then(|map| map.first_before(domain?, ip))
			.unwrap_or(ip);
		match self.verdicts.get(winner)? {
			Verdict::Forward(out) => Some(RouteAction::Forward(out.as_str().into())),
			Verdict::Reject(reason) => Some(RouteAction::Reject(reason.as_str().into())),
			_ => None,
		}
	}
}
