//! Acyclic, short-circuit decision programs. The last instruction is the
//! entry point. Every edge points to an earlier instruction or to a terminal
//! (0 = miss, 1 = hit), so evaluation needs neither recursion nor a stack.

use std::{ops::Range, sync::Arc};

use wind_rule::{InboundType, MatchContext};

use crate::{
	GeoData, GeoDataError, GeoIp, GeoSite, GeoSiteDomain,
	automata::SiteView,
	cache,
	semantic::{AddressTarget, FlowTest, ResolvePolicy, Selector, Side},
	snapshot::{GeoDataSnapshot, IpIndex, SiteIndex},
	wire,
};

mod codec;

pub(crate) struct Program {
	pub steps: Vec<Step>,
	pub data: GeoDataSnapshot,
	pub selectors: Vec<Selector>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Target(pub u32);

#[derive(Clone, Copy)]
pub(crate) struct DomainRow(pub u32);

#[derive(Clone, Copy)]
pub(crate) struct AddressRow(pub u32);

#[derive(Clone, Copy)]
pub(crate) struct SelectorId(pub u32);

pub(crate) struct Step {
	pub test: Test,
	pub hit: Target,
	pub miss: Target,
}

pub(crate) enum Test<S = String> {
	Domain(DomainRow),
	Address { row: AddressRow, target: AddressTarget },
	External { id: SelectorId, policy: ResolvePolicy },
	Flow(FlowTest<S>),
}

impl<S> Test<S> {
	fn needs_ip(&self) -> bool {
		match self {
			Self::Address { target, .. } => target.resolution() == ResolvePolicy::Allow,
			Self::External { policy, .. } => *policy == ResolvePolicy::Allow,
			Self::Flow(_) | Self::Domain(_) => false,
		}
	}
}

impl Program {
	pub fn resolution(&self) -> ResolvePolicy {
		if self.steps.iter().any(|s| s.test.needs_ip()) {
			ResolvePolicy::Allow
		} else {
			ResolvePolicy::NoResolve
		}
	}
}

struct ParsedCode<'a> {
	steps: wire::Table<'a, codec::Instruction>,
	selectors: wire::Table<'a, codec::Operand>,
	pool: &'a str,
}

// The interpreter can only be constructed after checking every edge, row
// and selector against the same immutable program block.
struct Code<'a> {
	data: ParsedCode<'a>,
	needs_ip: bool,
}

struct View<'a> {
	code: Code<'a>,
	ips: IpIndex<'a>,
	sites: SiteView<'a>,
}

self_cell::self_cell! {
	pub(crate) struct ProgramBlock {
		owner: Arc<cache::Archive>,
		#[covariant]
		dependent: View,
	}
}

impl ProgramBlock {
	pub(crate) fn load(
		owner: Arc<cache::Archive>,
		range: Range<usize>,
		cache: Option<&cache::IndexCache>,
		slot: crate::blocks::BlockId,
		resolve: bool,
	) -> Result<Self, GeoDataError> {
		Self::try_new(owner, |archive| {
			let b = wire::ProgramBlock::parse(&archive.payload()[range])?;
			let code = ParsedCode {
				steps: b.steps.rows()?,
				selectors: b.selectors.rows()?,
				pool: b.pool.text()?,
			};
			let sites = SiteIndex::parse(b.sites.data)?;
			let ips = IpIndex::parse(b.ips.data)?;
			let code = code.validate(resolve, sites.categories.len(), ips.countries.len())?;
			let sites = SiteView::load(sites, cache, slot)?;
			Ok(View { code, sites, ips })
		})
	}
}

// Only the wire representation uses numbered exits. A validated branch
// either terminates immediately or decodes an earlier instruction.
pub(crate) const MISS: Target = Target(0);
pub(crate) const HIT: Target = Target(1);
pub(crate) const FIRST_STEP: usize = 2;

enum State {
	Miss,
	Hit,
	Evaluate(codec::Instruction),
}

impl Code<'_> {
	fn target(&self, pc: u32) -> State {
		match Target(pc) {
			MISS => State::Miss,
			HIT => State::Hit,
			_ => State::Evaluate(self.data.steps.at(pc as usize - FIRST_STEP)),
		}
	}

	fn execute(&self, mut test: impl FnMut(&Test<&str>) -> bool) -> bool {
		let Some(entry) = self.data.steps.iter().next_back() else {
			return false;
		};
		let mut state = State::Evaluate(entry);
		loop {
			match state {
				State::Miss => return false,
				State::Hit => return true,
				State::Evaluate(step) => {
					// Branch directly to the selected target. Indexing the two
					// edges by the predicate result serializes loads down a
					// port tree.
					let Ok(predicate) = step.predicate.test(self.data.pool) else {
						return false;
					};
					state = if test(&predicate) {
						self.target(step.hit)
					} else {
						self.target(step.miss)
					};
				}
			}
		}
	}
}

impl<'a> ParsedCode<'a> {
	fn validate(self, resolve: bool, categories: usize, countries: usize) -> Result<Code<'a>, GeoDataError> {
		if self.steps.is_empty() {
			return Err(wire::invalid("invalid program entry or DNS boundary"));
		}
		for s in self.selectors.iter() {
			s.selector(self.pool)?;
		}
		let mut needs_ip = false;
		for (i, step) in self.steps.iter().enumerate() {
			let test = step.predicate.test(self.pool)?;
			needs_ip |= test.needs_ip();
			let valid = match test {
				Test::Domain(row) => (row.0 as usize) < categories,
				Test::Address { row, .. } => (row.0 as usize) < countries,
				Test::External { id, policy } => {
					(id.0 as usize) < self.selectors.len()
						&& (policy == ResolvePolicy::NoResolve
							|| self.selectors.at(id.0 as usize).selector(self.pool)?.can_resolve())
				}
				Test::Flow(_) => true,
			};
			if !valid || step.hit as usize >= i + FIRST_STEP || step.miss as usize >= i + FIRST_STEP {
				return Err(GeoDataError::Validate(format!("invalid program instruction {i}")));
			}
		}
		if needs_ip != resolve {
			return Err(wire::invalid("invalid program entry or DNS boundary"));
		}
		Ok(Code { data: self, needs_ip })
	}
}

// Bound selectors own snapshot handles. Keep them outside the block cache
// to avoid a cycle back to GeoData. Local rows never need a heap handle.
#[derive(Debug)]
enum Binding {
	Site(Option<GeoSite>),
	Ip(Option<GeoIp>, Side),
}

/// A validated program and its pre-bound GeoSite, GeoIP and ASN references.
pub struct BoundProgram {
	block: Arc<ProgramBlock>,
	bindings: Box<[Binding]>,
}

impl std::fmt::Debug for BoundProgram {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.debug_struct("BoundProgram")
			.field("steps", &self.block.borrow_dependent().code.data.steps.len())
			.finish_non_exhaustive()
	}
}

impl BoundProgram {
	pub(crate) fn bind(name: &str, block: &Arc<ProgramBlock>, db: Option<&Arc<GeoData>>) -> Result<Self, GeoDataError> {
		let code = &block.borrow_dependent().code;
		let selectors = code.data.selectors;
		let mut bindings = Vec::with_capacity(selectors.len());
		for selector in selectors.iter() {
			let db = db.ok_or_else(|| GeoDataError::Decode(format!("RULE-SET {name} requires a geodata database")))?;
			bindings.push(match selector.selector(code.data.pool)? {
				Selector::Site(tag) => Binding::Site(db.try_bind_geosite(tag)?),
				Selector::Country(tag, source) => Binding::Ip(db.try_bind_geoip(tag)?, source),
				Selector::Asn(number, source) => Binding::Ip(db.try_bind_asn(number)?, source),
			});
		}
		Ok(Self {
			block: Arc::clone(block),
			bindings: bindings.into_boxed_slice(),
		})
	}

	pub(crate) fn needs_destination_ip(&self) -> bool {
		self.block.borrow_dependent().code.needs_ip
	}

	/// Match a complete flow without consulting caller-provided lookups.
	pub fn matches(&self, ctx: &MatchContext<'_>) -> bool {
		let domain = ctx.domain.map(GeoSiteDomain::new);
		self.matches_with_domain(ctx, domain.as_ref())
	}

	/// Reuse the lazy key for `ctx.domain` across multiple bound ACL leaves.
	pub fn matches_with_domain(&self, ctx: &MatchContext<'_>, domain: Option<&GeoSiteDomain<'_>>) -> bool {
		let view = self.block.borrow_dependent();
		view.code.execute(|test| view.matches_test(test, &self.bindings, ctx, domain))
	}
}

impl View<'_> {
	fn matches_test(
		&self,
		test: &Test<&str>,
		bindings: &[Binding],
		ctx: &MatchContext<'_>,
		domain: Option<&GeoSiteDomain<'_>>,
	) -> bool {
		let ip = |side| match side {
			Side::Source => ctx.src_ip,
			Side::Destination => ctx.dst_ip,
		};
		match test {
			Test::Domain(row) => domain.is_some_and(|host| self.sites.group_matches(row.0 as usize, host)),
			Test::Address { row, target } => ip(target.side()).is_some_and(|addr| self.ips.contains_at(row.0 as usize, addr)),
			Test::External { id, .. } => match &bindings[id.0 as usize] {
				Binding::Site(site) => site.as_ref().zip(domain).is_some_and(|(s, d)| s.contains(d)),
				Binding::Ip(net, side) => net.as_ref().zip(ip(*side)).is_some_and(|(n, a)| n.contains(a)),
			},
			Test::Flow(test) => test.matches(ctx),
		}
	}
}

impl FlowTest<&str> {
	fn matches(&self, ctx: &MatchContext<'_>) -> bool {
		match *self {
			Self::Port(side, range) => match side {
				Side::Source => ctx.src_port,
				Side::Destination => ctx.dst_port,
			}
			.is_some_and(|p| range.contains(p)),
			Self::Network(network) => ctx.network == Some(network),
			Self::InPort(port) => ctx.inbound_port == Some(port),
			Self::InType(kind) => match ctx.inbound_type {
				Some(actual @ (InboundType::Socks | InboundType::Http)) => kind == actual || kind == InboundType::SocksOrHttp,
				Some(InboundType::SocksOrHttp) | None => false,
			},
			Self::InName(name) => ctx.inbound_name == Some(name),
			Self::InUser(user) => ctx.inbound_user == Some(user),
			Self::Dscp(value) => ctx.dscp == Some(value),
			Self::Always => true,
		}
	}
}

#[cfg(all(test, feature = "clash-text"))]
mod tests {
	use super::*;
	use crate::{ClashBehavior, RuleSetFormat};

	#[test]
	fn execution_follows_only_the_selected_edges() {
		let db = GeoData::builder()
			.rule_set_bytes(
				"web",
				RuleSetFormat::ClashText(ClashBehavior::Classical),
				b"DST-PORT,443\nNETWORK,tcp",
			)
			.build()
			.unwrap();
		let code = &db.program("web").unwrap().unwrap().borrow_dependent().code;
		for (port, tcp, result, visits) in [(true, false, true, 1), (false, true, true, 2), (false, false, false, 2)] {
			let mut count = 0;
			let hit = code.execute(|test| {
				count += 1;
				match (count, test) {
					(1, Test::Flow(FlowTest::Port(..))) => port,
					(2, Test::Flow(FlowTest::Network(_))) => tcp,
					_ => panic!("unexpected instruction"),
				}
			});
			assert_eq!((hit, count), (result, visits));
		}
	}
}
