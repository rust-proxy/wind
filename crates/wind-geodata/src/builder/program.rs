//! Compile nested rules backwards. The conditional exits are known before
//! emitting a child, including when a NOT swaps the two exits.
use std::collections::BTreeMap;

use wind_rule::{InboundType, NetworkType, Rule, RuleType};

use super::{IpRanges, RuleSet, RuleSetExpr as Expr, SiteGroups, build_indexes, checked_index};
use crate::{
	GeoDataError,
	program::{FIRST_STEP, HIT, MISS, Program, Selector, Step, Test},
};

mod ports;

type Result<T> = std::result::Result<T, GeoDataError>;

#[derive(Default)]
struct Compiler {
	steps: Vec<Step>,
	sites: SiteGroups,
	ips: BTreeMap<String, IpRanges>,
	selectors: BTreeMap<Selector, u32>,
}

// Classical rules match regexes against the original policy spelling and
// CIDRs against both the literal and canonical peer address.
enum Operand {
	Source,
	Destination,
	ClassicalSource,
	ClassicalDestination { resolve: bool },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Junction {
	All,
	Any,
}

#[derive(Clone, Copy)]
struct Exits {
	hit: u32,
	miss: u32,
}

impl Exits {
	fn continuation(&mut self, junction: Junction) -> &mut u32 {
		match junction {
			Junction::All => &mut self.hit,
			Junction::Any => &mut self.miss,
		}
	}

	fn inverted(self) -> Self {
		Self {
			hit: self.miss,
			miss: self.hit,
		}
	}
}

pub(super) fn compile(expr: Expr) -> Result<Program> {
	let mut c = Compiler::default();
	c.expr(expr, Exits { hit: HIT, miss: MISS }, false)?;
	c.index_ports()?;
	let mut selectors: Vec<_> = c.selectors.into_iter().collect();
	selectors.sort_unstable_by_key(|(_, id)| *id);
	Ok(Program {
		steps: c.steps,
		data: build_indexes(c.sites, c.ips)?,
		selectors: selectors.into_iter().map(|(s, _)| s).collect(),
	})
}

impl Compiler {
	fn emit(&mut self, test: Test, exits: Exits, resolve: bool) -> Result<u32> {
		let id = checked_index(self.steps.len() + FIRST_STEP, "rule instructions")?;
		self.steps.push(Step {
			test,
			hit: exits.hit,
			miss: exits.miss,
			resolve,
		});
		Ok(id)
	}

	fn group<T>(
		&mut self,
		children: Vec<T>,
		junction: Junction,
		mut exits: Exits,
		compile: impl Fn(&mut Self, T, Exits, bool) -> Result<u32>,
	) -> Result<u32> {
		if children.is_empty() {
			return Err(GeoDataError::Decode("empty rule group".into()));
		}
		// Only a preceding sibling in this OR can extend its successor.
		// An inherited miss exit may also be reachable from outside the group.
		for (i, child) in children.into_iter().rev().enumerate() {
			let extend_or = i != 0 && junction == Junction::Any;
			let entry = compile(self, child, exits, extend_or)?;
			*exits.continuation(junction) = entry;
		}
		Ok(*exits.continuation(junction))
	}

	fn expr(&mut self, expr: Expr, exits: Exits, extend_or: bool) -> Result<u32> {
		match expr {
			Expr::All(children) => self.group(children, Junction::All, exits, Self::expr),
			Expr::Any(children) => self.group(children, Junction::Any, exits, Self::expr),
			Expr::Not(child) => self.expr(*child, exits.inverted(), false),
			Expr::Source(set) => self.rows(set, exits, Operand::Source),
			Expr::Destination(set) => self.rows(set, exits, Operand::Destination),
			Expr::Port { source, start, end } => self.emit(Test::Port { source, start, end }, exits, false),
			Expr::Network(net) => self.emit(Test::Network { tcp: net == "tcp" }, exits, false),
			Expr::Classical(line) => self.classical(parse(&line)?, exits, true, extend_or),
		}
	}

	// Fixed-width keys keep row numbers stable through build_indexes' sorted
	// traversal. Domain and IP rows have independent numbering.
	fn rows(&mut self, mut set: RuleSet, mut exits: Exits, operand: Operand) -> Result<u32> {
		let source = matches!(operand, Operand::Source | Operand::ClassicalSource);
		let classical = matches!(operand, Operand::ClassicalSource | Operand::ClassicalDestination { .. });
		let resolve = matches!(
			operand,
			Operand::Destination | Operand::ClassicalDestination { resolve: true }
		);
		set.normalize("program")?;
		let has_domains = set.has_domains();
		if set.has_networks() {
			let row = checked_index(self.ips.len(), "program IP rows")?;
			self.ips.insert(format!("{row:08X}"), set.networks);
			exits.miss = self.emit(Test::Address { row, source, classical }, exits, resolve)?;
		}
		if has_domains {
			let row = checked_index(self.sites.len(), "program domain rows")?;
			let original = classical && !set.domains.regex.is_empty();
			self.sites
				.entry(format!("{row:08X}"))
				.or_default()
				.insert(Vec::new(), set.domains);
			return self.emit(Test::Domain { row, original }, exits, false);
		}
		Ok(exits.miss)
	}

	fn external(&mut self, selector: Selector, exits: Exits, resolve: bool) -> Result<u32> {
		let next = checked_index(self.selectors.len(), "program selectors")?;
		let id = *self.selectors.entry(selector).or_insert(next);
		self.emit(Test::External(id), exits, resolve)
	}

	fn cidr(&mut self, net: ipnet::IpNet, source: bool, resolve: bool, exits: Exits, extend_or: bool) -> Result<u32> {
		// Emission is backwards. A compatible next test has the same true
		// exit and owns the last IP row. finish_ips merges its intervals.
		if extend_or
			&& let Some(next) = self.steps.last()
			&& next.hit == exits.hit
			&& next.resolve == resolve
			&& matches!(next.test, Test::Address { source: side, classical: true, .. } if side == source)
			&& let Some(mut row) = self.ips.last_entry()
		{
			row.get_mut().add_network(net);
			return Ok(exits.miss);
		}
		let operand = if source {
			Operand::ClassicalSource
		} else {
			Operand::ClassicalDestination { resolve }
		};
		self.rows(RuleSet::new().ip_cidr(net), exits, operand)
	}

	fn classical(&mut self, rule: Rule, exits: Exits, resolve: bool, extend_or: bool) -> Result<u32> {
		use RuleType::*;
		if !rule.options.is_empty() && !(rule.options.len() == 1 && rule.no_resolve()) {
			return Err(GeoDataError::Decode("unsupported classical rule options".into()));
		}
		let resolve = resolve && !rule.no_resolve();
		let compile_child = |c: &mut Self, child, exits, extend| c.classical(child, exits, resolve, extend);
		let set = super::RuleSet::new();
		let destination = Operand::ClassicalDestination { resolve };
		let test = match rule.rule_type {
			And(children) => return self.group(children, Junction::All, exits, compile_child),
			Or(children) => return self.group(children, Junction::Any, exits, compile_child),
			Not(child) => return self.classical(*child, exits.inverted(), resolve, false),
			GeoSite(tag) => return self.external(Selector::Site(tag), exits, false),
			GeoIp(tag) => return self.external(Selector::Country(tag, false), exits, resolve),
			SrcGeoIp(tag) => return self.external(Selector::Country(tag, true), exits, false),
			IpAsn(n) => return self.external(Selector::Asn(n, false), exits, resolve),
			SrcIpAsn(n) => return self.external(Selector::Asn(n, true), exits, false),
			Domain(d) => return self.rows(set.domain(d), exits, destination),
			DomainSuffix(d) => return self.rows(set.domain_suffix(d), exits, destination),
			DomainKeyword(d) => return self.rows(set.domain_keyword(d), exits, destination),
			DomainRegex(re) => return self.rows(set.domain_regex(re.as_str()), exits, destination),
			DomainWildcard(p) => return self.rows(set.domain_regex(p.re.as_str()), exits, destination),
			IpCidr(net) | IpSuffix(net) => return self.cidr(net, false, resolve, exits, extend_or),
			IpCidr6(net) => return self.cidr(net.into(), false, resolve, exits, extend_or),
			SrcIpCidr(net) | SrcIpSuffix(net) => return self.cidr(net, true, false, exits, extend_or),
			DstPort(p) => Test::Port {
				source: false,
				start: p,
				end: p,
			},
			SrcPort(p) => Test::Port {
				source: true,
				start: p,
				end: p,
			},
			DstPortRange(start, end) => Test::Port {
				source: false,
				start,
				end,
			},
			SrcPortRange(start, end) => Test::Port {
				source: true,
				start,
				end,
			},
			Network(n) => Test::Network {
				tcp: n == NetworkType::Tcp,
			},
			InPort(port) => Test::InPort(port),
			InType(t) => Test::InType {
				socks: t != InboundType::Http,
				http: t != InboundType::Socks,
			},
			InName(name) => Test::InName(name),
			InUser(user) => Test::InUser(user),
			Dscp(value) => Test::Dscp(value),
			Match => Test::Always,
			_ => return Err(GeoDataError::Decode("unsupported classical predicate".into())),
		};
		self.emit(test, exits, false)
	}
}

fn parse(line: &str) -> Result<Rule> {
	let (body, options) = line
		.strip_suffix(",no-resolve")
		.map_or((line, ""), |body| (body, ",no-resolve"));
	let mut depth = 0i32;
	for byte in body.bytes() {
		match byte {
			b'(' => depth += 1,
			b')' => depth -= 1,
			_ => continue,
		}
		if !(0..=64).contains(&depth) {
			return Err(GeoDataError::Decode("invalid classical predicate nesting".into()));
		}
	}
	let rule = Rule::parse(&format!("{body},_{options}")).map_err(|e| GeoDataError::Decode(e.to_string()))?;
	if depth != 0 || rule.target != "_" {
		return Err(GeoDataError::Decode("invalid classical rule or embedded action".into()));
	}
	Ok(rule)
}

#[cfg(test)]
mod tests {
	use super::*;

	fn classical(lines: &[&str]) -> Program {
		compile(Expr::Any(lines.iter().map(|line| Expr::Classical((*line).into())).collect())).unwrap()
	}

	#[test]
	fn classical_cidr_runs_share_one_index_per_side_and_dns_policy() {
		let p = classical(&[
			"IP-CIDR,192.0.2.128/25,no-resolve",
			"IP-CIDR6,2001:db8::/32,no-resolve",
			"IP-CIDR,192.0.2.0/25,no-resolve",
			"IP-CIDR,192.0.2.64/26,no-resolve",
			"SRC-IP-CIDR,10.0.0.0/8",
			"SRC-IP-CIDR,172.16.0.0/12",
			"IP-CIDR,203.0.113.0/24",
			"IP-CIDR,198.51.100.0/24,no-resolve",
		]);
		assert_eq!(p.steps.len(), 4);
		assert_eq!(p.data.geoip.countries.len(), 4);
		assert_eq!(p.data.geoip.countries[3].v4_len, 1);
		assert_eq!(p.data.geoip.countries[3].v6_len, 1);
		assert_eq!(p.data.geoip.countries[2].v4_len, 2);
		assert_eq!(
			p.steps.iter().map(|s| s.resolve).collect::<Vec<_>>(),
			[false, true, false, false]
		);
	}

	#[test]
	fn nested_or_keeps_its_own_miss_exit() {
		let p = classical(&[
			"AND,((DST-PORT,443),(OR,((IP-CIDR,192.0.2.0/24),(IP-CIDR,198.51.100.0/24))))",
			"IP-CIDR,203.0.113.0/24",
		]);
		assert_eq!(p.steps.len(), 3);
		assert_eq!(p.data.geoip.countries.len(), 2);
		assert_eq!(p.data.geoip.countries[1].v4_len, 2);
		assert_eq!(p.steps[2].miss, 2);
		assert_eq!(p.steps[1].miss, 2);
	}
}
