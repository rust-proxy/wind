//! Import adapters normalize destination unions for the v3 snapshot. Keep
//! richer predicates explicit so ACL consumers can preserve their semantics.
use super::RuleSet;
use crate::GeoDataError;

#[cfg(any(feature = "mrs", feature = "srs"))]
mod binary;
#[cfg(any(feature = "mrs", feature = "clash-yaml", feature = "clash-text"))]
mod clash;
#[cfg(any(feature = "srs", feature = "sing-box-json"))]
mod sing;

#[derive(Clone, Copy, Debug)]
pub enum ClashBehavior {
	Domain,
	IpCidr,
	Classical,
}

/// Each variant is enabled by its corresponding Cargo feature.
#[derive(Clone, Copy, Debug)]
pub enum RuleSetFormat {
	#[cfg(feature = "mrs")]
	Mrs,
	#[cfg(feature = "srs")]
	Srs,
	#[cfg(feature = "clash-yaml")]
	ClashYaml(ClashBehavior),
	#[cfg(feature = "clash-text")]
	ClashText(ClashBehavior),
	#[cfg(feature = "sing-box-json")]
	SingBoxJson,
}

impl RuleSetFormat {
	// Stable across feature combinations. Bump a decoder's key if its
	// interpretation changes without changing the snapshot layout.
	pub(super) fn id(self) -> &'static [u8] {
		match self {
			#[cfg(feature = "mrs")]
			Self::Mrs => b"mrs:1",
			#[cfg(feature = "srs")]
			Self::Srs => b"srs:1",
			#[cfg(feature = "clash-yaml")]
			Self::ClashYaml(kind) => match kind {
				ClashBehavior::Domain => b"yaml:domain:1",
				ClashBehavior::IpCidr => b"yaml:ip:1",
				ClashBehavior::Classical => b"yaml:classical:1",
			},
			#[cfg(feature = "clash-text")]
			Self::ClashText(kind) => match kind {
				ClashBehavior::Domain => b"text:domain:1",
				ClashBehavior::IpCidr => b"text:ip:1",
				ClashBehavior::Classical => b"text:classical:1",
			},
			#[cfg(feature = "sing-box-json")]
			Self::SingBoxJson => b"sing-json:1",
		}
	}

	pub fn decode(self, bytes: &[u8]) -> Result<RuleSetExpr, GeoDataError> {
		if bytes.is_empty() || bytes.len() > MAX_BYTES {
			return Err(invalid("empty or oversized rule set"));
		}
		match self {
			#[cfg(feature = "mrs")]
			Self::Mrs => binary::mrs(bytes),
			#[cfg(feature = "srs")]
			Self::Srs => sing::srs(bytes),
			#[cfg(feature = "clash-yaml")]
			Self::ClashYaml(kind) => clash::yaml(bytes, kind),
			#[cfg(feature = "clash-text")]
			Self::ClashText(kind) => clash::text(bytes, kind),
			#[cfg(feature = "sing-box-json")]
			Self::SingBoxJson => sing::json(bytes),
		}
	}
}

const MAX_BYTES: usize = 128 << 20;
fn invalid(e: impl std::fmt::Display) -> GeoDataError {
	GeoDataError::Decode(e.to_string())
}

/// Routing predicates are kept out of the destination-only GeoData API.
pub enum RuleSetExpr {
	Destination(RuleSet),
	Source(RuleSet),
	Port { source: bool, start: u16, end: u16 },
	Network(String),
	Classical(String),
	All(Vec<Self>),
	Any(Vec<Self>),
	Not(Box<Self>),
}

impl RuleSetExpr {
	pub fn into_set(self) -> Result<RuleSet, GeoDataError> {
		match self {
			Self::Destination(set) => Ok(set),
			_ => Err(invalid(
				"compound or contextual rule set requires AclEngineBuilder::rule_set_bytes",
			)),
		}
	}

	#[cfg(any(feature = "clash-text", feature = "clash-yaml", feature = "srs", feature = "sing-box-json"))]
	fn combine(mut rules: Vec<Self>, all: bool) -> Result<Self, GeoDataError> {
		if !all && rules.len() > 1 {
			// Collapse only ORs of destination matchers. Never discard
			// source, port, logical or negated predicates.
			let mut merged = RuleSet::new();
			let mut rest = Vec::new();
			for item in rules {
				match item {
					Self::Destination(mut set) => {
						merged.domains.exact.append(&mut set.domains.exact);
						merged.domains.suffix.append(&mut set.domains.suffix);
						merged.domains.keyword.append(&mut set.domains.keyword);
						merged.domains.regex.append(&mut set.domains.regex);
						merged.networks.v4.append(&mut set.networks.v4);
						merged.networks.v6.append(&mut set.networks.v6);
					}
					other => rest.push(other),
				}
			}
			if merged.has_domains() || merged.has_networks() {
				rest.push(Self::Destination(merged));
			}
			rules = rest;
		}
		match rules.len() {
			0 => Err(invalid("empty rule or rule group")),
			1 => Ok(rules.pop().unwrap()),
			_ if all => Ok(Self::All(rules)),
			_ => Ok(Self::Any(rules)),
		}
	}
}

#[cfg(any(feature = "clash-text", feature = "clash-yaml", feature = "sing-box-json"))]
fn network(set: &mut RuleSet, raw: &str) -> Result<(), GeoDataError> {
	let net = raw
		.parse::<ipnet::IpNet>()
		.or_else(|_| raw.parse::<std::net::IpAddr>().map(ipnet::IpNet::from))
		.map_err(|_| invalid(format!("invalid CIDR {raw:?}")))?;
	set.add_network(net);
	Ok(())
}

#[cfg(any(
	feature = "mrs",
	feature = "srs",
	feature = "clash-text",
	feature = "clash-yaml",
	feature = "sing-box-json"
))]
fn domain_name(raw: &str) -> Result<&str, GeoDataError> {
	let name = raw.strip_suffix('.').unwrap_or(raw);
	if name.len() > 253
		|| name.split('.').any(|s| s.is_empty() || s.len() > 63)
		|| name
			.chars()
			.any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | ',' | ':'))
	{
		return Err(invalid(format!("invalid domain {raw:?}")));
	}
	Ok(name)
}
