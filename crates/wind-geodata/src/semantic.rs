//! Matching semantics shared by import, compilation and execution.
//! Only the v5 codec assigns bits to these choices.

use wind_rule::{InboundType, NetworkType};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Side {
	Destination,
	Source,
}

impl Side {
	pub fn from_source(source: bool) -> Self {
		if source { Self::Source } else { Self::Destination }
	}
}

#[derive(Default)]
pub(crate) struct BySide<T> {
	destination: T,
	source: T,
}

impl<T> BySide<T> {
	pub fn get_mut(&mut self, side: Side) -> &mut T {
		match side {
			Side::Destination => &mut self.destination,
			Side::Source => &mut self.source,
		}
	}

	pub fn into_pairs(self) -> [(Side, T); 2] {
		[(Side::Destination, self.destination), (Side::Source, self.source)]
	}
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Junction {
	All,
	Any,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ResolvePolicy {
	Allow,
	NoResolve,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AddressTarget {
	Source,
	Destination(ResolvePolicy),
}

impl AddressTarget {
	pub fn side(self) -> Side {
		match self {
			Self::Source => Side::Source,
			Self::Destination(_) => Side::Destination,
		}
	}

	pub fn resolution(self) -> ResolvePolicy {
		match self {
			Self::Source => ResolvePolicy::NoResolve,
			Self::Destination(policy) => policy,
		}
	}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct PortRange {
	start: u16,
	end: u16,
}

impl PortRange {
	pub fn new(start: u16, end: u16) -> Option<Self> {
		(start <= end).then_some(Self { start, end })
	}

	pub fn bounds(self) -> (u16, u16) {
		(self.start, self.end)
	}

	pub fn contains(self, value: u16) -> bool {
		(self.start..=self.end).contains(&value)
	}
}

// These leaves have no references to a snapshot or DNS dependencies.
pub(crate) enum FlowTest<S = String> {
	Port(Side, PortRange),
	Network(NetworkType),
	InPort(u16),
	InType(InboundType),
	InName(S),
	InUser(S),
	Dscp(u8),
	Always,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Selector<S = String, T = Side> {
	Site(S),
	Country(S, T),
	Asn(u32, T),
}

// Selectors are interned by endpoint. DNS policy belongs to each use
// of the selector, so two instructions can share one binding.
impl Selector<String, AddressTarget> {
	pub fn into_binding(self) -> (Selector, ResolvePolicy) {
		match self {
			Self::Site(tag) => (Selector::Site(tag), ResolvePolicy::NoResolve),
			Self::Country(tag, target) => (Selector::Country(tag, target.side()), target.resolution()),
			Self::Asn(number, target) => (Selector::Asn(number, target.side()), target.resolution()),
		}
	}
}

impl<S> Selector<S> {
	pub fn can_resolve(&self) -> bool {
		matches!(self, Self::Country(_, Side::Destination) | Self::Asn(_, Side::Destination))
	}
}
