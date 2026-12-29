//! Resolve names against one immutable snapshot. Binding validates all
//! referenced blocks up front, including those used under negation.
use std::{net::IpAddr, sync::Arc};

use wind_rule::MatchContext;

use super::{GeoIp, GeoSite, GeoSiteDomain};
use crate::{BoundProgram, GeoData, GeoDataError, blocks::GroupId};

/// An executable named rule set. Only a positive destination union can
/// expose its domain and address indexes separately.
#[derive(Clone, Debug)]
pub enum BoundRuleSet {
	Domains(Arc<GeoSite>),
	Networks(Arc<GeoIp>),
	Mixed { domains: Arc<GeoSite>, networks: Arc<GeoIp> },
	Program(Arc<BoundProgram>),
}

impl BoundRuleSet {
	/// Match the flow with the supplied address, without performing DNS.
	pub fn matches(&self, ctx: &MatchContext<'_>) -> bool {
		if let Self::Program(program) = self {
			return program.matches(ctx);
		}
		self.domains()
			.zip(ctx.domain)
			.is_some_and(|(site, d)| site.contains(&GeoSiteDomain::new(d)))
			|| self.networks().zip(ctx.dst_ip).is_some_and(|(net, ip)| net.contains(ip))
	}

	/// The domain index for a positive destination union, if present.
	pub fn domains(&self) -> Option<&GeoSite> {
		match self {
			Self::Domains(site) | Self::Mixed { domains: site, .. } => Some(site),
			Self::Networks(_) | Self::Program(_) => None,
		}
	}

	/// The address index for a positive destination union, if present.
	pub fn networks(&self) -> Option<&GeoIp> {
		match self {
			Self::Networks(ip) | Self::Mixed { networks: ip, .. } => Some(ip),
			Self::Domains(_) | Self::Program(_) => None,
		}
	}

	/// Whether a destination IP test in this set allows DNS resolution.
	pub fn needs_destination_ip(&self) -> bool {
		match self {
			Self::Domains(_) => false,
			Self::Networks(_) | Self::Mixed { .. } => true,
			Self::Program(program) => program.needs_destination_ip(),
		}
	}
}

impl GeoData {
	/// A missing tag is distinct from an invalid block. Policies must
	/// propagate errors before compiling rules (especially negations).
	pub fn try_bind_geosite(self: &Arc<Self>, selector: &str) -> Result<Option<GeoSite>, GeoDataError> {
		let Some((index, block)) = self.site(selector)? else {
			return Ok(None);
		};
		let Some(groups) = block.index().groups(selector) else {
			return Ok(None);
		};
		let groups: Box<[_]> = groups.map(GroupId).collect();
		Ok((!groups.is_empty()).then(|| GeoSite {
			db: Arc::clone(self),
			index,
			block: Arc::clone(block),
			groups,
		}))
	}

	pub fn try_bind_geoip(self: &Arc<Self>, tag: &str) -> Result<Option<GeoIp>, GeoDataError> {
		Ok(self.country(tag)?.map(|selected| GeoIp::bind(self, selected)))
	}

	pub fn try_bind_asn(self: &Arc<Self>, number: u32) -> Result<Option<GeoIp>, GeoDataError> {
		Ok(self.asn(number)?.map(|selected| GeoIp::bind(self, selected)))
	}

	pub fn try_geoip_lookup(&self, country: &str, ip: IpAddr) -> Result<bool, GeoDataError> {
		Ok(self.country(country)?.is_some_and(|selection| selection.contains(ip)))
	}

	pub fn try_geosite_lookup(&self, selector: &str, domain: &str) -> Result<bool, GeoDataError> {
		Ok(self
			.site(selector)?
			.is_some_and(|(_, block)| block.contains(selector, domain)))
	}

	/// Boolean adapter. Use try_geoip_lookup to distinguish a bad block from a
	/// miss.
	pub fn geoip_lookup(&self) -> impl Fn(&str, IpAddr) -> bool + '_ {
		|country, ip| self.try_geoip_lookup(country, ip).unwrap_or(false)
	}

	/// A selector like `media@cn@ads` requires both keys on the same rule.
	/// Use try_geosite_lookup to distinguish a bad block from a miss.
	pub fn geosite_lookup(&self) -> impl Fn(&str, &str) -> bool + '_ {
		|category, domain| self.try_geosite_lookup(category, domain).unwrap_or(false)
	}

	pub fn try_asn_lookup(&self, number: u32, ip: IpAddr) -> Result<bool, GeoDataError> {
		Ok(self.asn(number)?.is_some_and(|selection| selection.contains(ip)))
	}

	pub fn asn_lookup(&self) -> impl Fn(u32, IpAddr) -> bool + '_ {
		|number, ip| self.try_asn_lookup(number, ip).unwrap_or(false)
	}

	/// Bind an indexed union or a contextual rule program. Resolve external
	/// GeoSite, GeoIP and ASN selectors against this snapshot.
	///
	/// ```
	/// use std::sync::Arc;
	///
	/// use wind_geodata::{GeoData, RuleSet};
	/// use wind_rule::MatchContext;
	///
	/// let set = RuleSet::new().domain_suffix("example.org");
	/// let db = Arc::new(GeoData::builder().rule_set("web", set).build()?);
	/// let web = db.try_bind_rule_set("web")?.unwrap();
	/// let mut flow = MatchContext::default();
	/// flow.domain = Some("api.example.org");
	/// assert!(web.matches(&flow));
	/// # Ok::<(), wind_geodata::GeoDataError>(())
	/// ```
	pub fn try_bind_rule_set(self: &Arc<Self>, name: &str) -> Result<Option<BoundRuleSet>, GeoDataError> {
		self.try_bind_rule_set_with(name, Some(self))
	}

	/// Bind an independently imported set against a shared selector database.
	/// Passing `None` rejects sets that reference an external selector.
	pub fn try_bind_rule_set_with(
		self: &Arc<Self>,
		name: &str,
		selectors: Option<&Arc<Self>>,
	) -> Result<Option<BoundRuleSet>, GeoDataError> {
		if let Some(block) = self.program(name)? {
			let program = BoundProgram::bind(name, block, selectors)?;
			return Ok(Some(BoundRuleSet::Program(Arc::new(program))));
		}
		let domains = self.set_site(name)?.map(|(index, block)| {
			Arc::new(GeoSite {
				db: Arc::clone(self),
				block: Arc::clone(block),
				index,
				groups: (0..block.index().categories.len()).map(GroupId).collect(),
			})
		});
		let networks = self.set_ip(name)?.map(|selected| Arc::new(GeoIp::bind(self, selected)));
		Ok(match (domains, networks) {
			(Some(domains), Some(networks)) => Some(BoundRuleSet::Mixed { domains, networks }),
			(Some(domains), None) => Some(BoundRuleSet::Domains(domains)),
			(None, Some(networks)) => Some(BoundRuleSet::Networks(networks)),
			(None, None) => None,
		})
	}

	/// Query a destination union. Contextual sets return
	/// [GeoDataError::FlowContextRequired]. Use [Self::try_bind_rule_set]
	/// and [BoundRuleSet::matches] with a complete flow for those sets.
	pub fn try_rule_set_lookup(&self, name: &str, domain: Option<&str>, ip: Option<IpAddr>) -> Result<bool, GeoDataError> {
		// A missing field must never turn a negated condition into a hit.
		if self.has_program(name) {
			return Err(GeoDataError::FlowContextRequired(name.into()));
		}
		let site = self.set_site(name)?;
		let net = self.set_ip(name)?;
		Ok(site.zip(domain).is_some_and(|((_, block), host)| block.contains(name, host))
			|| net.zip(ip).is_some_and(|(selection, ip)| selection.contains(ip)))
	}

	pub fn rule_set_lookup(&self) -> impl Fn(&str, Option<&str>, Option<IpAddr>) -> bool + '_ {
		|name, domain, ip| self.try_rule_set_lookup(name, domain, ip).unwrap_or(false)
	}

	/// Returns None for missing or invalid data. Policy compilers should use
	/// try_bind_geosite.
	pub fn bind_geosite(self: &Arc<Self>, selector: &str) -> Option<GeoSite> {
		self.try_bind_geosite(selector).ok().flatten()
	}

	/// Returns None for missing or invalid data. Policy compilers should use
	/// try_bind_geoip.
	pub fn bind_geoip(self: &Arc<Self>, country: &str) -> Option<GeoIp> {
		self.try_bind_geoip(country).ok().flatten()
	}
}
