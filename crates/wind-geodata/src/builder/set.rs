//! Destination batches retain the key each matcher consumes. Keep the
//! native builders, imported unions and program rows on the same model.
use ipnet::IpNet;

use super::{IpRanges, SiteDomains};
use crate::GeoDataError;

/// A named union of destination domains and networks. Domain suffixes
/// include the apex. Use separate sets and ACL logic for intersections.
#[derive(Default)]
pub struct RuleSet {
	pub(super) domains: SiteDomains,
	pub(super) networks: IpRanges,
}

impl SiteDomains {
	pub(super) fn is_empty(&self) -> bool {
		self.lists().iter().all(|items| items.is_empty())
	}

	pub(super) fn lists(&self) -> [&Vec<String>; 5] {
		[&self.exact, &self.suffix, &self.keyword, &self.regex, &self.original_regex]
	}
}

impl IpRanges {
	pub(super) fn is_empty(&self) -> bool {
		self.v4.is_empty() && self.v6.is_empty() && self.mapped.is_empty()
	}

	#[cfg(any(feature = "clash-text", feature = "clash-yaml", test))]
	// A classical IPv6 prefix also matches literal mapped addresses in
	// its intersection with ::ffff:0:0/96. Keep just their low 32 bits.
	pub(super) fn add_classical(&mut self, net: IpNet) {
		if let IpNet::V6(v6) = net {
			let (lo, hi) = crate::ranges::v6::cidr_range(v6.addr().into(), v6.prefix_len().into());
			let mapped_start = std::net::Ipv4Addr::UNSPECIFIED.to_ipv6_mapped().to_bits();
			let mapped_end = std::net::Ipv4Addr::BROADCAST.to_ipv6_mapped().to_bits();
			let start = lo.max(mapped_start);
			let end = hi.min(mapped_end);
			if start <= end {
				self.mapped.push((start as u32, end as u32));
			}
			self.v6.push((lo, hi));
		} else {
			self.add_network(net);
		}
	}

	pub(super) fn add_network(&mut self, net: IpNet) {
		match net {
			IpNet::V4(net) => self
				.v4
				.push(crate::ranges::v4::cidr_range(net.addr().into(), net.prefix_len().into())),
			IpNet::V6(net) => self
				.v6
				.push(crate::ranges::v6::cidr_range(net.addr().into(), net.prefix_len().into())),
		}
	}
}

impl RuleSet {
	pub fn new() -> Self {
		Self::default()
	}

	pub fn domain(mut self, name: impl Into<String>) -> Self {
		self.domains.exact.push(name.into());
		self
	}

	pub fn domain_suffix(mut self, name: impl Into<String>) -> Self {
		self.domains.suffix.push(name.into());
		self
	}

	pub fn domain_keyword(mut self, word: impl Into<String>) -> Self {
		self.domains.keyword.push(word.into());
		self
	}

	/// Test the ASCII-lowercased domain without its trailing root dot.
	/// Imported [Classical](super::ClashBehavior::Classical) regexes retain
	/// their original-case behavior when combined with native entries.
	pub fn domain_regex(mut self, pattern: impl Into<String>) -> Self {
		self.domains.regex.push(pattern.into());
		self
	}

	pub fn ip_cidr(mut self, net: IpNet) -> Self {
		self.networks.add_network(net);
		self
	}

	#[cfg(any(feature = "clash-text", feature = "clash-yaml", test))]
	pub(super) fn add_original_regex(&mut self, pattern: &str) {
		self.domains.original_regex.push(pattern.into());
	}

	pub fn has_networks(&self) -> bool {
		!self.networks.is_empty()
	}

	pub fn has_domains(&self) -> bool {
		!self.domains.is_empty()
	}

	pub(super) fn into_parts(mut self, name: &str) -> Result<(SiteDomains, IpRanges), GeoDataError> {
		if !self.has_domains() && !self.has_networks() {
			return Err(GeoDataError::Decode(format!("empty RULE-SET {name}")));
		}
		if self.has_domains() {
			for value in self.domains.exact.iter_mut().chain(&mut self.domains.suffix) {
				super::normalize_domain(value);
			}
			for word in &mut self.domains.keyword {
				word.make_ascii_lowercase();
			}
			if self.domains.lists().into_iter().flatten().any(|s| s.is_empty()) {
				return Err(GeoDataError::Decode(format!("empty domain matcher in RULE-SET {name}")));
			}
		}
		Ok((self.domains, self.networks))
	}
}
