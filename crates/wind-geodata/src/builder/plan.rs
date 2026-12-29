//! Source adapters produce this tree directly. Fold compatible siblings
//! before assigning jump targets so no optimization has to infer an OR
//! from the eventual control flow.
use super::{IpRanges, RuleSet};
use crate::semantic::{AddressTarget, FlowTest, Junction, Selector};

#[cfg_attr(
	not(any(feature = "clash-text", feature = "clash-yaml", test)),
	expect(dead_code, reason = "only Classical imports emit every kind of predicate")
)]
pub(super) enum Expr {
	Group(Junction, Vec<Self>),
	Not(Box<Self>),
	Destination(Box<RuleSet>),
	Address(IpRanges, AddressTarget),
	External(Selector<String, AddressTarget>),
	Flow(FlowTest),
}

impl Expr {
	pub fn destination(set: RuleSet) -> Self {
		Self::Destination(Box::new(set))
	}
}

#[cfg(any(
	feature = "clash-text",
	feature = "clash-yaml",
	feature = "srs",
	feature = "sing-box-json",
	test
))]
mod logical {
	use super::*;
	use crate::{
		GeoDataError,
		semantic::{PortRange, Side},
	};

	type Result<T> = std::result::Result<T, GeoDataError>;

	impl Expr {
		pub fn port(side: Side, start: u16, end: u16) -> Result<Self> {
			let range = PortRange::new(start, end).ok_or_else(|| GeoDataError::Decode("reversed port range".into()))?;
			Ok(Self::Flow(FlowTest::Port(side, range)))
		}

		pub fn combine(mut rules: Vec<Self>, junction: Junction) -> Result<Self> {
			if junction == Junction::Any {
				// dedup_by passes the later sibling first. Merge only neighbors
				// within this OR and never cross a source or DNS policy
				// boundary.
				rules.dedup_by(|next, prev| match (prev, next) {
					(Self::Destination(a), Self::Destination(b)) => {
						a.append(b);
						true
					}
					(Self::Address(a, left), Self::Address(b, right)) if left == right => {
						a.append(b);
						true
					}
					_ => false,
				});
			}
			match rules.len() {
				0 => Err(GeoDataError::Decode("empty rule or rule group".into())),
				1 => Ok(rules.pop().unwrap()),
				_ => Ok(Self::Group(junction, rules)),
			}
		}
	}

	impl IpRanges {
		fn append(&mut self, other: &mut Self) {
			self.v4.append(&mut other.v4);
			self.mapped.append(&mut other.mapped);
			self.v6.append(&mut other.v6);
		}
	}

	impl RuleSet {
		fn append(&mut self, other: &mut Self) {
			self.domains.exact.append(&mut other.domains.exact);
			self.domains.suffix.append(&mut other.domains.suffix);
			self.domains.keyword.append(&mut other.domains.keyword);
			self.domains.regex.append(&mut other.domains.regex);
			self.domains.original_regex.append(&mut other.domains.original_regex);
			self.networks.append(&mut other.networks);
		}
	}
}
