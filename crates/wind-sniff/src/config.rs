use std::{collections::HashMap, net::IpAddr, ops::RangeInclusive, path::PathBuf, sync::Arc, time::Duration};

use eyre::{Context, Result, bail, eyre};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use wind_geodata::GeoData;
use wind_rule::net_contains_ip;

/// Address provenance supplied by a proxy inbound. DNS mappings carry both
/// the original IP (for address filters) and the name (for domain filters).
#[derive(Clone, Copy, Debug)]
pub enum Destination<'a> {
	Ip(IpAddr),
	Domain(&'a str),
	DnsMapping { ip: IpAddr, domain: &'a str },
}

/// Policy for inspecting TLS inside proxied TCP connections.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TlsSnifferConfig {
	pub enabled: bool,
	pub ports: Ports,
	#[serde(with = "humantime_serde")]
	pub timeout: Duration,
	pub override_destination: bool,
	pub parse_pure_ip: bool,
	/// Inspect all destinations supplied as names.
	pub rewrite_domain: bool,
	pub force_dns_mapping: bool,
	/// Optional reverse mappings for inbounds that only supply an IP.
	pub dns_mapping: HashMap<IpAddr, String>,
	pub force_domain: Vec<String>,
	pub skip_domain: Vec<String>,
	/// Suppress these public names only when the outer ClientHello advertises
	/// ECH.
	pub ech_public_names: Vec<String>,
	pub skip_src_address: Vec<String>,
	pub skip_dst_address: Vec<String>,
	/// Restrict this policy to these inbound tags. Empty selects all inbounds.
	pub inbounds: Vec<String>,
	/// Local named domain or IP lists referenced with rule-set:<name>.
	pub rule_sets: HashMap<String, Vec<String>>,
	/// Wind geodata snapshot used for geosite: and geoip: selectors.
	pub geodata: Option<PathBuf>,
}

impl Default for TlsSnifferConfig {
	fn default() -> Self {
		Self {
			enabled: false,
			ports: Ports::List(vec![PortSpec::Number(443)]),
			timeout: Duration::from_millis(300),
			override_destination: false,
			parse_pure_ip: true,
			rewrite_domain: false,
			force_dns_mapping: false,
			dns_mapping: HashMap::new(),
			force_domain: vec![],
			skip_domain: vec![],
			ech_public_names: vec![],
			skip_src_address: vec![],
			skip_dst_address: vec![],
			inbounds: vec![],
			rule_sets: HashMap::new(),
			geodata: None,
		}
	}
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Ports {
	List(Vec<PortSpec>),
	Single(PortSpec),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PortSpec {
	Number(u16),
	Text(String),
}

impl Ports {
	fn ranges(&self) -> Result<Vec<RangeInclusive<u16>>> {
		let specs = match self {
			Self::List(v) => v.as_slice(),
			Self::Single(v) => std::slice::from_ref(v),
		};
		let mut ranges = Vec::new();
		for spec in specs {
			match spec {
				PortSpec::Number(n) => ranges.push(*n..=*n),
				PortSpec::Text(s) => {
					for part in s.split(',').map(str::trim) {
						if matches!(part, "*" | "all") {
							ranges.push(0..=u16::MAX);
						} else {
							let (lo, hi) = part.split_once('-').unwrap_or((part, part));
							let lo = lo.parse::<u16>().wrap_err("invalid sniffer port")?;
							let hi = hi.parse::<u16>().wrap_err("invalid sniffer port")?;
							ranges.push(lo.min(hi)..=lo.max(hi));
						}
					}
				}
			}
		}
		Ok(ranges)
	}
}

fn categories(tags: &str) -> Result<Vec<String>> {
	tags.split(',')
		.map(|tag| {
			if tag.is_empty() {
				bail!("empty sniffer geodata category");
			}
			Ok(tag.to_owned())
		})
		.collect()
}

enum DomainSelector {
	Pattern(String),
	GeoSite(Vec<String>),
}

impl DomainSelector {
	fn parse(s: &str, geo: bool) -> Result<Self> {
		if let Some(tag) = s.strip_prefix("geosite:") {
			if !geo || tag.is_empty() {
				bail!("geosite selector requires a geodata snapshot and category");
			}
			return Ok(Self::GeoSite(categories(tag)?));
		}
		let pattern = s.strip_prefix("+.").or_else(|| s.strip_prefix('.')).unwrap_or(s);
		if s != "+"
			&& pattern.split('.').any(|label| {
				label != "*"
					&& (label.is_empty() || !label.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-')))
			}) {
			bail!("invalid sniffer domain pattern");
		}
		Ok(Self::Pattern(s.to_owned()))
	}

	fn matches(&self, host: &str, geo: Option<&GeoData>) -> bool {
		match self {
			Self::GeoSite(tag) => geo.is_some_and(|db| tag.iter().any(|category| db.geosite_lookup()(category, host))),
			Self::Pattern(pattern) => {
				let mut labels = host.split('.').rev();
				for part in pattern.split('.').rev() {
					match part {
						"+" => return true,
						"" => return labels.next().is_some(),
						_ if !labels.next().is_some_and(|l| part == "*" || l.eq_ignore_ascii_case(part)) => return false,
						_ => {}
					}
				}
				labels.next().is_none()
			}
		}
	}
}

enum AddressSelector {
	Net(IpNet),
	GeoIp(Vec<String>),
}

impl AddressSelector {
	fn parse(s: &str, geo: bool) -> Result<Self> {
		if let Some(tag) = s.strip_prefix("geoip:") {
			if !geo || tag.is_empty() {
				bail!("geoip selector requires a geodata snapshot and country");
			}
			return Ok(Self::GeoIp(categories(tag)?));
		}
		let net = s
			.parse::<IpNet>()
			.or_else(|_| s.parse::<IpAddr>().map(IpNet::from))
			.wrap_err("invalid sniffer IP or CIDR")?;
		Ok(Self::Net(net))
	}

	fn matches(&self, ip: IpAddr, geo: Option<&GeoData>) -> bool {
		match self {
			Self::Net(net) => net_contains_ip(net, ip),
			Self::GeoIp(tag) => geo.is_some_and(|db| tag.iter().any(|category| db.geoip_lookup()(category, ip))),
		}
	}
}

impl TlsSnifferConfig {
	/// Compile selectors once at startup, before accepting traffic.
	pub fn build(self) -> Result<Option<Arc<TlsSniffer>>> {
		self.build_with_geodata(None)
	}

	/// Use the router's snapshot unless the policy names a different one.
	pub fn build_with_geodata(self, existing: Option<Arc<GeoData>>) -> Result<Option<Arc<TlsSniffer>>> {
		let geo = self.geodata.is_some() || existing.is_some();
		for domain in self.dns_mapping.values() {
			if rustls_pki_types::DnsName::try_from(domain.as_str()).is_err() || domain.parse::<IpAddr>().is_ok() {
				bail!("invalid domain in sniffer.dns_mapping");
			}
		}
		let domains = |v: &[String]| self.selectors(v, |s| DomainSelector::parse(s, geo));
		let addresses = |v: &[String]| self.selectors(v, |s| AddressSelector::parse(s, geo));
		let ports = self.ports.ranges().wrap_err("sniffer.ports")?;
		let force_domain = domains(&self.force_domain).wrap_err("sniffer.force_domain")?;
		let skip_domain = domains(&self.skip_domain).wrap_err("sniffer.skip_domain")?;
		let ech_public_names = domains(&self.ech_public_names).wrap_err("sniffer.ech_public_names")?;
		let skip_src = addresses(&self.skip_src_address).wrap_err("sniffer.skip_src_address")?;
		let skip_dst = addresses(&self.skip_dst_address).wrap_err("sniffer.skip_dst_address")?;
		if !self.enabled {
			return Ok(None);
		}
		let geodata = match &self.geodata {
			Some(path) => Some(Arc::new(GeoData::open(path).wrap_err("open sniffer geodata")?)),
			None => existing,
		};
		Ok(Some(Arc::new(TlsSniffer {
			ports,
			force_domain,
			skip_domain,
			ech_public_names,
			skip_src,
			skip_dst,
			geodata,
			config: self,
		})))
	}

	fn selectors<T>(&self, values: &[String], parse: impl Fn(&str) -> Result<T>) -> Result<Vec<T>> {
		let mut result = Vec::new();
		for s in values {
			if let Some(names) = s.strip_prefix("rule-set:") {
				for name in names.split(',') {
					let entries = self
						.rule_sets
						.get(name)
						.ok_or_else(|| eyre!("unknown sniffer rule set: {name}"))?;
					for entry in entries {
						result.push(parse(entry)?);
					}
				}
			} else {
				result.push(parse(s)?);
			}
		}
		Ok(result)
	}
}

pub struct TlsSniffer {
	pub(super) config: TlsSnifferConfig,
	ports: Vec<RangeInclusive<u16>>,
	force_domain: Vec<DomainSelector>,
	skip_domain: Vec<DomainSelector>,
	ech_public_names: Vec<DomainSelector>,
	skip_src: Vec<AddressSelector>,
	skip_dst: Vec<AddressSelector>,
	geodata: Option<Arc<GeoData>>,
}

impl TlsSniffer {
	pub(crate) fn timeout(&self) -> Duration {
		self.config.timeout
	}

	pub fn overrides_destination(&self) -> bool {
		self.config.override_destination
	}

	pub(crate) fn accepts(&self, hello: &super::ClientHello) -> bool {
		let matches = |m: &DomainSelector| m.matches(&hello.domain, self.geodata.as_deref());
		!(self.skip_domain.iter().any(matches) || hello.ech && self.ech_public_names.iter().any(matches))
	}

	pub fn should_inspect(&self, inbound: &str, source: Option<IpAddr>, target: Destination<'_>, port: u16) -> bool {
		let geo = self.geodata.as_deref();
		if !self.config.inbounds.is_empty() && !self.config.inbounds.iter().any(|tag| tag == inbound) {
			return false;
		}
		let target = match target {
			Destination::Ip(ip) => match self.config.dns_mapping.get(&ip) {
				Some(domain) => Destination::DnsMapping { ip, domain },
				None => target,
			},
			_ => target,
		};
		let dst_ip = match target {
			Destination::Ip(ip) | Destination::DnsMapping { ip, .. } => Some(ip),
			Destination::Domain(_) => None,
		};
		if !self.ports.iter().any(|range| range.contains(&port))
			|| source.is_some_and(|src| self.skip_src.iter().any(|m| m.matches(src, geo)))
			|| dst_ip.is_some_and(|dst| self.skip_dst.iter().any(|m| m.matches(dst, geo)))
		{
			return false;
		}
		match target {
			Destination::Ip(_) => self.config.parse_pure_ip,
			Destination::DnsMapping { .. } if self.config.force_dns_mapping => true,
			Destination::Domain(name) | Destination::DnsMapping { domain: name, .. } => {
				self.config.rewrite_domain || self.force_domain.iter().any(|m| m.matches(name, geo))
			}
		}
	}
}
