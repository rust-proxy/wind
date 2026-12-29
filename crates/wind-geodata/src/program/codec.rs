//! v5 instructions have fixed stride. Decode only the visited predicates.
//! Text arguments hold two byte offsets in the program's immutable pool.

use wind_rule::{InboundType, NetworkType};

use super::{AddressRow, DomainRow, Program, SelectorId, Test};
pub(super) use crate::wire::{Instruction, Operand};
use crate::{
	GeoDataError,
	semantic::{AddressTarget, FlowTest, PortRange, ResolvePolicy, Selector, Side},
	wire::{self, Pack, Text, column, invalid, section},
};

// Predicate and selector tags are separate v5 namespaces.
const DOMAIN: u8 = 0;
const ADDRESS: u8 = 1;
const PORT: u8 = 2;
const NETWORK: u8 = 3;
const EXTERNAL: u8 = 4;
const IN_PORT: u8 = 5;
const IN_TYPE: u8 = 6;
const IN_NAME: u8 = 7;
const IN_USER: u8 = 8;
const DSCP: u8 = 9;
const ALWAYS: u8 = 10;

const SITE: u8 = 0;
const COUNTRY: u8 = 1;
const ASN: u8 = 2;

impl Operand {
	fn new(tag: u8, flags: u8, a: u32, b: u32) -> Self {
		Self { tag, flags, a, b }
	}

	fn string(tag: u8, flags: u8, pool: &mut Vec<u8>, s: &str) -> Result<Self, GeoDataError> {
		let text = Text::push(pool, s)?;
		Ok(Self {
			tag,
			flags,
			a: text.start,
			b: text.end,
		})
	}

	fn text<'a>(&self, pool: &'a str) -> Result<&'a str, GeoDataError> {
		Text {
			start: self.a,
			end: self.b,
		}
		.checked(pool)
	}

	fn predicate(pool: &mut Vec<u8>, test: &Test) -> Result<Self, GeoDataError> {
		use FlowTest::*;
		Ok(match *test {
			Test::Domain(row) => Self::new(DOMAIN, 0, row.0, 0),
			Test::Address { row, target } => {
				let flags = match target {
					AddressTarget::Destination(ResolvePolicy::NoResolve) => 0,
					AddressTarget::Source => 1,
					AddressTarget::Destination(ResolvePolicy::Allow) => 2,
				};
				Self::new(ADDRESS, flags, row.0, 0)
			}
			Test::External { id, policy } => Self::new(EXTERNAL, (policy == ResolvePolicy::Allow) as u8, id.0, 0),
			Test::Flow(ref flow) => match *flow {
				Port(side, range) => {
					let (start, end) = range.bounds();
					Self::new(PORT, side_bit(side), start.into(), end.into())
				}
				Network(network) => Self::new(NETWORK, (network == NetworkType::Tcp) as u8, 0, 0),
				InPort(port) => Self::new(IN_PORT, 0, port.into(), 0),
				InType(kind) => {
					let flags = match kind {
						InboundType::Socks => 1,
						InboundType::Http => 2,
						InboundType::SocksOrHttp => 3,
					};
					Self::new(IN_TYPE, flags, 0, 0)
				}
				InName(ref name) => Self::string(IN_NAME, 0, pool, name)?,
				InUser(ref name) => Self::string(IN_USER, 0, pool, name)?,
				Dscp(dscp) => Self::new(DSCP, 0, dscp.into(), 0),
				Always => Self::new(ALWAYS, 0, 0, 0),
			},
		})
	}

	pub fn selector<'a>(&self, pool: &'a str) -> Result<Selector<&'a str>, GeoDataError> {
		Ok(match (self.tag, self.flags) {
			(SITE, 0) => Selector::Site(self.text(pool)?),
			(COUNTRY, 0..=1) => Selector::Country(self.text(pool)?, side(self.flags)),
			(ASN, 0..=1) if self.b == 0 => Selector::Asn(self.a, side(self.flags)),
			_ => return Err(invalid("invalid program selector")),
		})
	}
}

fn side_bit(side: Side) -> u8 {
	(side == Side::Source) as u8
}

fn side(flags: u8) -> Side {
	Side::from_source(flags & 1 != 0)
}

impl Operand {
	// The operand tag determines which flags are meaningful. In particular
	// a source address cannot carry a request for destination DNS.
	pub(super) fn test<'a>(&self, pool: &'a str) -> Result<Test<&'a str>, GeoDataError> {
		use FlowTest::*;
		Ok(match (self.tag, self.flags, self.a, self.b) {
			(DOMAIN, 0, row, 0) => Test::Domain(DomainRow(row)),
			(ADDRESS, flags, row, 0) => Test::Address {
				row: AddressRow(row),
				target: match flags {
					0 => AddressTarget::Destination(ResolvePolicy::NoResolve),
					1 => AddressTarget::Source,
					2 => AddressTarget::Destination(ResolvePolicy::Allow),
					_ => return Err(invalid("invalid address target")),
				},
			},
			(EXTERNAL, 0..=1, id, 0) => Test::External {
				id: SelectorId(id),
				policy: if self.flags == 0 {
					ResolvePolicy::NoResolve
				} else {
					ResolvePolicy::Allow
				},
			},
			(PORT, 0..=1, a, b) => Test::Flow(Port(
				side(self.flags),
				PortRange::new(a.try_into().map_err(invalid)?, b.try_into().map_err(invalid)?)
					.ok_or_else(|| invalid("reversed port interval"))?,
			)),
			(NETWORK, 0..=1, 0, 0) => Test::Flow(Network(if self.flags == 0 { NetworkType::Udp } else { NetworkType::Tcp })),
			(IN_PORT, 0, port, 0) => Test::Flow(InPort(port.try_into().map_err(invalid)?)),
			(IN_TYPE, 1, 0, 0) => Test::Flow(InType(InboundType::Socks)),
			(IN_TYPE, 2, 0, 0) => Test::Flow(InType(InboundType::Http)),
			(IN_TYPE, 3, 0, 0) => Test::Flow(InType(InboundType::SocksOrHttp)),
			(IN_NAME, 0, ..) => Test::Flow(InName(self.text(pool)?)),
			(IN_USER, 0, ..) => Test::Flow(InUser(self.text(pool)?)),
			(DSCP, 0, value, 0) => Test::Flow(Dscp(value.try_into().map_err(invalid)?)),
			(ALWAYS, 0, 0, 0) => Test::Flow(Always),
			_ => return Err(invalid("invalid predicate tag or operand")),
		})
	}
}

impl Program {
	pub(crate) fn encode(&self) -> Result<Vec<u8>, GeoDataError> {
		let mut pool = Vec::new();
		let mut steps = Vec::with_capacity(self.steps.len());
		for s in &self.steps {
			steps.push(
				Instruction {
					hit: s.hit.0,
					miss: s.miss.0,
					predicate: Operand::predicate(&mut pool, &s.test)?,
				}
				.pack(),
			);
		}
		let mut selectors = Vec::with_capacity(self.selectors.len());
		for s in &self.selectors {
			selectors.push(
				match s {
					Selector::Site(tag) => Operand::string(SITE, 0, &mut pool, tag)?,
					Selector::Country(tag, source) => Operand::string(COUNTRY, side_bit(*source), &mut pool, tag)?,
					Selector::Asn(id, source) => Operand::new(ASN, side_bit(*source), *id, 0),
				}
				.pack(),
			);
		}
		wire::ProgramBlock {
			steps: column(&steps)?,
			selectors: column(&selectors)?,
			pool: section(&pool)?,
			sites: section(&self.data.geosite.encode()?)?,
			ips: section(&self.data.geoip.encode()?)?,
		}
		.encode()
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn address_targets_round_trip_without_an_independent_dns_bit() {
		use AddressTarget::{Destination, Source};
		use ResolvePolicy::{Allow, NoResolve};

		for (flags, target) in [(0, Destination(NoResolve)), (1, Source), (2, Destination(Allow))] {
			let test = Test::Address {
				row: AddressRow(7),
				target,
			};
			let op = Operand::predicate(&mut Vec::new(), &test).unwrap();
			assert_eq!((op.tag, op.flags, op.a, op.b), (1, flags, 7, 0));
			assert_eq!(test.needs_ip(), target == Destination(Allow));
			assert!(matches!(op.test("").unwrap(), Test::Address { row: AddressRow(7), target: t } if t == target));
		}
	}

	#[test]
	fn rejects_undefined_flags_and_invalid_operands() {
		for (tag, flags, a, b) in [
			(6, 0, 0, 0),
			(6, 4, 0, 0),
			(0, 1, 0, 0),
			(1, 3, 0, 0),
			(4, 2, 0, 0),
			(2, 0, 11, 10),
			(2, 1, 0, 65536),
			(7, 0, 1, 2),
		] {
			assert!(Operand::new(tag, flags, a, b).test("é").is_err());
		}
	}
}
