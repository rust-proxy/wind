//! Lower Classical rules while the source entry is still known. DNS
//! suppression propagates through logical groups to destination leaves.
use wind_rule::{Rule, RuleType};

use super::Expr;
use crate::{
	GeoDataError,
	builder::{IpRanges, RuleSet},
	semantic::{AddressTarget, FlowTest, Junction, ResolvePolicy, Selector, Side},
};

type Result<T> = std::result::Result<T, GeoDataError>;

// Feed large flat destination lists directly into their columns. Keep
// regexes intact, including commas in quantifiers. All other entries
// go through the same typed lowering as the children of logical groups.
#[cfg(any(feature = "clash-text", feature = "clash-yaml"))]
pub(super) fn append(set: &mut RuleSet, extra: &mut Vec<Expr>, line: &str) -> Result<()> {
	use super::{domain_name, invalid};

	let (kind, value) = line.split_once(',').ok_or_else(|| invalid("expected TYPE,value"))?;
	let value = value.trim();
	if value.is_empty() {
		return Err(invalid("empty classical rule value"));
	}
	match kind.trim().to_ascii_uppercase().as_str() {
		"DOMAIN" => set.domains.exact.push(domain_name(value)?.into()),
		"DOMAIN-SUFFIX" => set.domains.suffix.push(domain_name(value)?.into()),
		"DOMAIN-KEYWORD" if !value.contains(',') => set.domains.keyword.push(value.into()),
		"DOMAIN-REGEX" => set.add_original_regex(value),
		"IP-CIDR" if !value.contains(',') => set.networks.add_classical(value.parse().map_err(invalid)?),
		"IP-CIDR6" if !value.contains(',') => set
			.networks
			.add_classical(value.parse::<ipnet::Ipv6Net>().map_err(invalid)?.into()),
		_ => extra.push(Expr::classical_line(line)?),
	}
	Ok(())
}

impl Expr {
	pub fn classical_line(line: &str) -> Result<Self> {
		Self::classical(parse(line)?, ResolvePolicy::Allow)
	}

	fn cidr(net: ipnet::IpNet, target: AddressTarget) -> Self {
		let mut networks = IpRanges::default();
		networks.add_classical(net);
		match target {
			AddressTarget::Destination(ResolvePolicy::Allow) => Self::destination(RuleSet {
				networks,
				..RuleSet::new()
			}),
			_ => Self::Address(networks, target),
		}
	}

	fn classical(rule: Rule, inherited: ResolvePolicy) -> Result<Self> {
		use RuleType::*;
		if !rule.options.is_empty() && !(rule.options.len() == 1 && rule.no_resolve()) {
			return Err(GeoDataError::Decode("unsupported classical rule options".into()));
		}
		let policy = if rule.no_resolve() {
			ResolvePolicy::NoResolve
		} else {
			inherited
		};
		let child = |rule| Self::classical(rule, policy);
		let destination = AddressTarget::Destination(policy);
		let mut set = super::RuleSet::new();
		let flow = match rule.rule_type {
			And(items) => {
				return Self::combine(items.into_iter().map(child).collect::<Result<_>>()?, Junction::All);
			}
			Or(items) => {
				return Self::combine(items.into_iter().map(child).collect::<Result<_>>()?, Junction::Any);
			}
			Not(item) => return Ok(Self::Not(Box::new(child(*item)?))),
			GeoSite(tag) => return Ok(Self::External(Selector::Site(tag))),
			GeoIp(tag) => return Ok(Self::External(Selector::Country(tag, destination))),
			SrcGeoIp(tag) => return Ok(Self::External(Selector::Country(tag, AddressTarget::Source))),
			IpAsn(n) => return Ok(Self::External(Selector::Asn(n, destination))),
			SrcIpAsn(n) => return Ok(Self::External(Selector::Asn(n, AddressTarget::Source))),
			Domain(d) => return Ok(Self::destination(set.domain(d))),
			DomainSuffix(d) => return Ok(Self::destination(set.domain_suffix(d))),
			DomainKeyword(d) => return Ok(Self::destination(set.domain_keyword(d))),
			DomainRegex(re) => {
				set.add_original_regex(re.as_str());
				return Ok(Self::destination(set));
			}
			DomainWildcard(p) => {
				set.add_original_regex(p.re.as_str());
				return Ok(Self::destination(set));
			}
			IpCidr(net) | IpSuffix(net) => return Ok(Self::cidr(net, destination)),
			IpCidr6(net) => return Ok(Self::cidr(net.into(), destination)),
			SrcIpCidr(net) | SrcIpSuffix(net) => return Ok(Self::cidr(net, AddressTarget::Source)),
			DstPort(p) => return Self::port(Side::Destination, p, p),
			SrcPort(p) => return Self::port(Side::Source, p, p),
			DstPortRange(a, b) => return Self::port(Side::Destination, a, b),
			SrcPortRange(a, b) => return Self::port(Side::Source, a, b),
			Network(n) => FlowTest::Network(n),
			InPort(port) => FlowTest::InPort(port),
			InType(t) => FlowTest::InType(t),
			InName(name) => FlowTest::InName(name),
			InUser(user) => FlowTest::InUser(user),
			Dscp(value) => FlowTest::Dscp(value),
			Match => FlowTest::Always,
			_ => return Err(GeoDataError::Decode("unsupported classical predicate".into())),
		};
		Ok(Self::Flow(flow))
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
