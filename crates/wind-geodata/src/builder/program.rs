//! Compile nested rules backwards. The conditional exits are known before
//! emitting a child, including when a NOT swaps the two exits.
use std::collections::BTreeMap;

use super::{IpRanges, RuleSet, SiteDomains, SiteGroups, build_indexes, checked_index, plan::Expr};
use crate::{
	GeoDataError,
	program::{AddressRow, DomainRow, FIRST_STEP, HIT, MISS, Program, SelectorId, Step, Target, Test},
	semantic::{AddressTarget, Junction, ResolvePolicy, Selector},
};

mod ports;

type Result<T> = std::result::Result<T, GeoDataError>;

#[derive(Default)]
struct Compiler {
	steps: Vec<Step>,
	sites: SiteGroups,
	ips: BTreeMap<String, IpRanges>,
	selectors: BTreeMap<Selector, SelectorId>,
}

#[derive(Clone, Copy)]
struct Exits {
	hit: Target,
	miss: Target,
}

impl Exits {
	fn continuation(&mut self, junction: Junction) -> &mut Target {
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
	c.expr(expr, Exits { hit: HIT, miss: MISS })?;
	c.index_ports()?;
	let mut selectors: Vec<_> = c.selectors.into_iter().collect();
	selectors.sort_unstable_by_key(|(_, id)| id.0);
	Ok(Program {
		steps: c.steps,
		data: build_indexes(c.sites, c.ips)?,
		selectors: selectors.into_iter().map(|(s, _)| s).collect(),
	})
}

impl Compiler {
	fn emit(&mut self, test: Test, exits: Exits) -> Result<Target> {
		let id = Target(checked_index(self.steps.len() + FIRST_STEP, "rule instructions")?);
		self.steps.push(Step {
			test,
			hit: exits.hit,
			miss: exits.miss,
		});
		Ok(id)
	}

	fn group(&mut self, children: Vec<Expr>, junction: Junction, mut exits: Exits) -> Result<Target> {
		if children.is_empty() {
			return Err(GeoDataError::Decode("empty rule group".into()));
		}
		for child in children.into_iter().rev() {
			let entry = self.expr(child, exits)?;
			*exits.continuation(junction) = entry;
		}
		Ok(*exits.continuation(junction))
	}

	fn expr(&mut self, expr: Expr, exits: Exits) -> Result<Target> {
		match expr {
			Expr::Group(junction, children) => self.group(children, junction, exits),
			Expr::Not(child) => self.expr(*child, exits.inverted()),
			Expr::Flow(test) => self.emit(Test::Flow(test), exits),
			Expr::Address(ips, target) => self.address(ips, target, exits),
			Expr::Destination(set) => self.destination(*set, exits),
			Expr::External(selector) => {
				let (selector, policy) = selector.into_binding();
				let next = SelectorId(checked_index(self.selectors.len(), "program selectors")?);
				let id = *self.selectors.entry(selector).or_insert(next);
				self.emit(Test::External { id, policy }, exits)
			}
		}
	}

	// Fixed-width keys preserve row order through build_indexes' sorted
	// traversal.
	fn domain(&mut self, domains: SiteDomains, exits: Exits) -> Result<Target> {
		let row = DomainRow(checked_index(self.sites.len(), "program domain rows")?);
		self.sites
			.entry(format!("{:08X}", row.0))
			.or_default()
			.insert(Vec::new(), domains);
		self.emit(Test::Domain(row), exits)
	}

	fn address(&mut self, ips: IpRanges, target: AddressTarget, exits: Exits) -> Result<Target> {
		let row = AddressRow(checked_index(self.ips.len(), "program IP rows")?);
		self.ips.insert(format!("{:08X}", row.0), ips);
		self.emit(Test::Address { row, target }, exits)
	}

	// Emit the IP row first so execution checks the domain row first.
	fn destination(&mut self, set: RuleSet, mut exits: Exits) -> Result<Target> {
		let (domains, networks) = set.into_parts("program")?;
		if !networks.is_empty() {
			exits.miss = self.address(networks, AddressTarget::Destination(ResolvePolicy::Allow), exits)?;
		}
		if !domains.is_empty() {
			return self.domain(domains, exits);
		}
		Ok(exits.miss)
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	fn classical(lines: &[&str]) -> Program {
		let rules = lines.iter().map(|line| Expr::classical_line(line).unwrap()).collect();
		compile(Expr::combine(rules, Junction::Any).unwrap()).unwrap()
	}

	#[test]
	fn selector_identity_ignores_dns_policy_but_preserves_endpoint() {
		let p = classical(&["GEOIP,CA", "GEOIP,CA,no-resolve", "SRC-GEOIP,CA", "GEOSITE,CA"]);
		assert_eq!(p.selectors.len(), 3);
		let uses: Vec<_> = p
			.steps
			.iter()
			.rev()
			.map(|step| {
				let Test::External { id, policy } = step.test else {
					panic!("expected selector")
				};
				(id.0, policy)
			})
			.collect();
		assert_eq!(uses[0], (uses[1].0, ResolvePolicy::Allow));
		assert!(uses[1..].iter().all(|&(_, policy)| policy == ResolvePolicy::NoResolve));
		assert_ne!(uses[1].0, uses[2].0);
		assert_ne!(uses[2].0, uses[3].0);
		assert_eq!(p.resolution(), ResolvePolicy::Allow);
		let nested = classical(&["OR,((GEOIP,CA),(IP-ASN,123)),no-resolve"]);
		assert_eq!(nested.resolution(), ResolvePolicy::NoResolve);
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
			p.steps
				.iter()
				.map(|s| matches!(
					s.test,
					Test::Address {
						target: AddressTarget::Destination(ResolvePolicy::Allow),
						..
					}
				))
				.collect::<Vec<_>>(),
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
		assert_eq!(p.steps[2].miss, Target(2));
		assert_eq!(p.steps[1].miss, Target(2));
	}
}
