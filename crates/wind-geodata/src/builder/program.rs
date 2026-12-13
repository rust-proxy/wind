//! Compile nested rules backwards. The conditional exits are known before
//! emitting a child, including when a NOT swaps the two exits.
use std::collections::BTreeMap;

use wind_rule::{InboundType, NetworkType, Rule, RuleType};

use super::{IpRanges, RuleSet, RuleSetExpr as Expr, SiteGroups, build_indexes, checked_index};
use crate::{
	GeoDataError,
	program::{Program, Selector, Step, Test},
};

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

#[derive(Clone, Copy)]
struct Exits {
	hit: u32,
	miss: u32,
}

impl Exits {
	fn inverted(self) -> Self {
		Self {
			hit: self.miss,
			miss: self.hit,
		}
	}
}

pub(super) fn compile(expr: Expr) -> Result<Program> {
	let mut c = Compiler::default();
	c.expr(expr, Exits { hit: 1, miss: 0 })?;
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
		let id = checked_index(self.steps.len() + 2, "rule instructions")?;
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
		all: bool,
		mut exits: Exits,
		compile: impl Fn(&mut Self, T, Exits) -> Result<u32>,
	) -> Result<u32> {
		if children.is_empty() {
			return Err(GeoDataError::Decode("empty rule group".into()));
		}
		for child in children.into_iter().rev() {
			let entry = compile(self, child, exits)?;
			if all {
				exits.hit = entry;
			} else {
				exits.miss = entry;
			}
		}
		Ok(if all { exits.hit } else { exits.miss })
	}

	fn expr(&mut self, expr: Expr, exits: Exits) -> Result<u32> {
		match expr {
			Expr::All(children) => self.group(children, true, exits, Self::expr),
			Expr::Any(children) => self.group(children, false, exits, Self::expr),
			Expr::Not(child) => self.expr(*child, exits.inverted()),
			Expr::Source(set) => self.rows(set, exits, Operand::Source),
			Expr::Destination(set) => self.rows(set, exits, Operand::Destination),
			Expr::Port { source, start, end } => self.emit(Test::Port { source, start, end }, exits, false),
			Expr::Network(net) => self.emit(Test::Network { tcp: net == "tcp" }, exits, false),
			Expr::Classical(line) => self.classical(parse(&line)?, exits, true),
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
		if set.has_networks() {
			let row = checked_index(self.ips.len(), "program IP rows")?;
			self.ips.insert(format!("{row:08X}"), std::mem::take(&mut set.networks));
			exits.miss = self.emit(Test::Address { row, source, classical }, exits, resolve)?;
		}
		if set.has_domains() {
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

	fn classical(&mut self, rule: Rule, exits: Exits, resolve: bool) -> Result<u32> {
		use RuleType::*;
		if !rule.options.is_empty() && !(rule.options.len() == 1 && rule.no_resolve()) {
			return Err(GeoDataError::Decode("unsupported classical rule options".into()));
		}
		let resolve = resolve && !rule.no_resolve();
		let all = matches!(rule.rule_type, And(_));
		let set = super::RuleSet::new();
		let destination = Operand::ClassicalDestination { resolve };
		let test = match rule.rule_type {
			And(children) | Or(children) => {
				return self.group(children, all, exits, |c, child, e| c.classical(child, e, resolve));
			}
			Not(child) => return self.classical(*child, exits.inverted(), resolve),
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
			IpCidr(net) | IpSuffix(net) => return self.rows(set.ip_cidr(net), exits, destination),
			IpCidr6(net) => return self.rows(set.ip_cidr(net.into()), exits, destination),
			SrcIpCidr(net) | SrcIpSuffix(net) => return self.rows(set.ip_cidr(net), exits, Operand::ClassicalSource),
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
