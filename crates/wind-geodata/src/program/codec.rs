//! v5 instructions have fixed stride. Decode only the visited predicates.
//! Text arguments hold two byte offsets in the program's immutable pool.
#![cfg_attr(verus_only, verifier::allow(unknown_automatic_derive))]
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned, byteorder::little_endian::U32};

use super::{Program, Selector, Test};
use crate::{
	GeoDataError,
	wire::{self, Text, invalid, section},
};

#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
pub(super) struct Instruction {
	pub hit: U32,
	pub miss: U32,
	pub resolve: u8,
	pub predicate: Operand,
}

#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
pub(super) struct Operand {
	tag: u8,
	flags: u8,
	a: U32,
	b: U32,
}

impl Operand {
	fn new(tag: u8, flags: u8, a: u32, b: u32) -> Self {
		Self {
			tag,
			flags,
			a: a.into(),
			b: b.into(),
		}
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
		use Test::*;
		Ok(match *test {
			Domain { row, original } => Self::new(0, original as u8, row, 0),
			Address { row, source, classical } => Self::new(1, source as u8 | (classical as u8) << 1, row, 0),
			Port { source, start, end } => Self::new(2, source as u8, start.into(), end.into()),
			Network { tcp } => Self::new(3, tcp as u8, 0, 0),
			External(id) => Self::new(4, 0, id, 0),
			InPort(port) => Self::new(5, 0, port.into(), 0),
			InType { socks, http } => Self::new(6, socks as u8 | (http as u8) << 1, 0, 0),
			InName(ref name) => Self::string(7, 0, pool, name)?,
			InUser(ref name) => Self::string(8, 0, pool, name)?,
			Dscp(dscp) => Self::new(9, 0, dscp.into(), 0),
			Always => Self::new(10, 0, 0, 0),
		})
	}

	pub fn test<'a>(&self, pool: &'a str) -> Result<Test<&'a str>, GeoDataError> {
		use Test::*;
		let flag = self.flags & 1 != 0;
		Ok(match (self.tag, self.flags, self.a.get(), self.b.get()) {
			(0, 0..=1, row, 0) => Domain { row, original: flag },
			(1, 0..=3, row, 0) => Address {
				row,
				source: flag,
				classical: self.flags & 2 != 0,
			},
			(2, 0..=1, a, b) => Port {
				source: flag,
				start: a.try_into().map_err(invalid)?,
				end: b.try_into().map_err(invalid)?,
			},
			(3, 0..=1, 0, 0) => Network { tcp: flag },
			(4, 0, id, 0) => External(id),
			(5, 0, port, 0) => InPort(port.try_into().map_err(invalid)?),
			(6, 0..=3, 0, 0) => InType {
				socks: flag,
				http: self.flags & 2 != 0,
			},
			(7, 0, ..) => InName(self.text(pool)?),
			(8, 0, ..) => InUser(self.text(pool)?),
			(9, 0, value, 0) => Dscp(value.try_into().map_err(invalid)?),
			(10, 0, 0, 0) => Always,
			_ => return Err(invalid("invalid predicate tag or operand")),
		})
	}

	pub fn selector<'a>(&self, pool: &'a str) -> Result<Selector<&'a str>, GeoDataError> {
		Ok(match (self.tag, self.flags) {
			(0, 0) => Selector::Site(self.text(pool)?),
			(1, 0..=1) => Selector::Country(self.text(pool)?, self.flags != 0),
			(2, 0..=1) if self.b == 0 => Selector::Asn(self.a.get(), self.flags != 0),
			_ => return Err(invalid("invalid program selector")),
		})
	}
}

impl Program {
	pub(crate) fn encode(&self) -> Result<Vec<u8>, GeoDataError> {
		let mut pool = Vec::new();
		let mut steps = Vec::with_capacity(self.steps.len());
		for s in &self.steps {
			steps.push(Instruction {
				hit: s.hit.into(),
				miss: s.miss.into(),
				resolve: s.resolve as u8,
				predicate: Operand::predicate(&mut pool, &s.test)?,
			});
		}
		let mut selectors = Vec::with_capacity(self.selectors.len());
		for s in &self.selectors {
			selectors.push(match s {
				Selector::Site(tag) => Operand::string(0, 0, &mut pool, tag)?,
				Selector::Country(tag, source) => Operand::string(1, *source as u8, &mut pool, tag)?,
				Selector::Asn(id, source) => Operand::new(2, *source as u8, *id, 0),
			});
		}
		wire::ProgramBlock {
			steps: section(&steps)?,
			selectors: section(&selectors)?,
			pool: section(&pool)?,
			sites: section(&self.data.geosite.encode()?)?,
			ips: section(&self.data.geoip.encode()?)?,
		}
		.encode()
	}
}
