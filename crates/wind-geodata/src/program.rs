//! Acyclic, short-circuit decision programs. The last instruction is the
//! entry point. Every edge points to an earlier instruction or to a terminal
//! (0 = miss, 1 = hit), so evaluation needs neither recursion nor a stack.

use std::{ops::Range, sync::Arc};

use wind_rule::{InboundType, MatchContext, NetworkType, policy_domain};

use crate::{
	GeoData, GeoDataError, GeoIp, GeoSite, GeoSiteDomain,
	automata::SiteView,
	cache,
	snapshot::{GeoDataSnapshot, IpIndex, SiteIndex},
	wire,
};

mod codec;

pub(crate) struct Program {
	pub steps: Vec<Step>,
	pub data: GeoDataSnapshot,
	pub selectors: Vec<Selector>,
}

pub(crate) struct Step {
	pub test: Test,
	pub hit: u32,
	pub miss: u32,
	pub resolve: bool,
}

pub(crate) enum Test<S = String> {
	Domain { row: u32, original: bool },
	Address { row: u32, source: bool, classical: bool },
	Port { source: bool, start: u16, end: u16 },
	Network { tcp: bool },
	External(u32),
	InPort(u16),
	InType { socks: bool, http: bool },
	InName(S),
	InUser(S),
	Dscp(u8),
	Always,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Selector<S = String> {
	Site(S),
	Country(S, bool),
	Asn(u32, bool),
}

impl Program {
	pub fn needs_ip(&self) -> bool {
		self.steps.iter().any(|s| s.resolve)
	}
}

struct Code<'a> {
	steps: wire::Table<'a, codec::Instruction>,
	selectors: wire::Table<'a, codec::Operand>,
	pool: &'a str,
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
		slot: usize,
		resolve: bool,
	) -> Result<Self, GeoDataError> {
		Self::try_new(owner, |archive| {
			let b = wire::ProgramBlock::parse(&archive.payload()[range])?;
			let code = Code {
				steps: b.steps.rows()?,
				selectors: b.selectors.rows()?,
				pool: b.pool.text()?,
			};
			let sites = SiteIndex::parse(b.sites.data)?;
			let ips = IpIndex::parse(b.ips.data)?;
			code.validate(resolve, sites.categories.len(), ips.countries.len())?;
			let sites = SiteView::load(sites, cache, slot)?;
			Ok(View { code, sites, ips })
		})
	}
}

// Only the wire representation uses numbered exits. A validated branch
// either terminates immediately or decodes an earlier instruction.
pub(crate) const MISS: u32 = 0;
pub(crate) const HIT: u32 = 1;
pub(crate) const FIRST_STEP: usize = 2;

enum State {
	Miss,
	Hit,
	Evaluate(codec::Instruction),
}

impl Code<'_> {
	fn target(&self, pc: u32) -> State {
		match pc {
			MISS => State::Miss,
			HIT => State::Hit,
			_ => State::Evaluate(self.steps.at(pc as usize - FIRST_STEP)),
		}
	}

	fn execute(&self, mut test: impl FnMut(&Test<&str>) -> bool) -> bool {
		let Some(entry) = self.steps.iter().next_back() else {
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
					let Ok(predicate) = step.predicate.test(self.pool) else {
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

	fn validate(&self, resolve: bool, categories: usize, countries: usize) -> Result<(), GeoDataError> {
		if self.steps.is_empty() || self.steps.iter().any(|s| s.resolve == 1) != resolve {
			return Err(wire::invalid("invalid program entry or DNS boundary"));
		}
		for s in self.selectors.iter() {
			s.selector(self.pool)?;
		}
		for (i, step) in self.steps.iter().enumerate() {
			use Test::*;
			let dns = step.resolve == 1;
			let valid = step.resolve <= 1
				&& match step.predicate.test(self.pool)? {
					Domain { row, .. } => !dns && (row as usize) < categories,
					Address { row, source, .. } => !(source && dns) && (row as usize) < countries,
					Port { start, end, .. } => !dns && start <= end,
					External(id) => {
						(id as usize) < self.selectors.len() && {
							let s = self.selectors.at(id as usize);
							!dns || matches!(
								s.selector(self.pool),
								Ok(Selector::Country(_, false) | Selector::Asn(_, false))
							)
						}
					}
					_ => !dns,
				};
			if !valid || step.hit as usize >= i + FIRST_STEP || step.miss as usize >= i + FIRST_STEP {
				return Err(GeoDataError::Validate(format!("invalid program instruction {i}")));
			}
		}
		Ok(())
	}
}

// Bound selectors own snapshot handles. Keep them outside the block cache
// to avoid a cycle back to GeoData. Local rows never need a heap handle.
#[derive(Debug)]
enum Binding {
	Site(Option<GeoSite>),
	Ip(Option<GeoIp>, bool),
}

/// A validated program and its pre-bound GeoSite, GeoIP and ASN references.
pub struct BoundProgram {
	block: Arc<ProgramBlock>,
	bindings: Box<[Binding]>,
}

impl std::fmt::Debug for BoundProgram {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.debug_struct("BoundProgram")
			.field("steps", &self.block.borrow_dependent().code.steps.len())
			.finish_non_exhaustive()
	}
}

impl GeoData {
	/// Bind a contextual RULE-SET, resolving references in this database.
	pub fn try_bind_rule_program(self: &Arc<Self>, name: &str) -> Result<Option<BoundProgram>, GeoDataError> {
		self.try_bind_rule_program_with(name, Some(self))
	}

	/// Bind an independently imported program against the ACL's shared
	/// database.
	pub fn try_bind_rule_program_with(&self, name: &str, db: Option<&Arc<Self>>) -> Result<Option<BoundProgram>, GeoDataError> {
		let Some(block) = self.program(name)? else { return Ok(None) };
		let code = &block.borrow_dependent().code;
		let selectors = code.selectors;
		let mut bindings = Vec::with_capacity(selectors.len());
		for selector in selectors.iter() {
			let db = db.ok_or_else(|| GeoDataError::Decode(format!("RULE-SET {name} requires a geodata database")))?;
			bindings.push(match selector.selector(code.pool)? {
				Selector::Site(tag) => Binding::Site(db.try_bind_geosite(tag)?),
				Selector::Country(tag, source) => Binding::Ip(db.try_bind_geoip(tag)?, source),
				Selector::Asn(number, source) => Binding::Ip(db.try_bind_asn(number)?, source),
			});
		}
		Ok(Some(BoundProgram {
			block: Arc::clone(block),
			bindings: bindings.into_boxed_slice(),
		}))
	}
}

impl BoundProgram {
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
		use Test::*;
		let ip = |source| if source { ctx.src_ip } else { ctx.dst_ip };
		match test {
			Domain { row, original } => {
				let host = if *original {
					ctx.domain.map(policy_domain)
				} else {
					domain.and_then(GeoSiteDomain::normalized)
				};
				host.is_some_and(|h| self.sites.group_matches(*row as usize, h))
			}
			Address { row, source, classical } => ip(*source).is_some_and(|addr| {
				let ips = &self.ips;
				let i = *row as usize;
				// Classical CIDRs also accept a literal mapped IPv6 prefix.
				ips.contains_at(i, addr) || (*classical && addr != addr.to_canonical() && ips.contains_literal(i, addr))
			}),
			Port { source, start, end } => {
				let in_range = |p| *start <= p && p <= *end;
				if *source {
					ctx.src_port.is_some_and(in_range)
				} else {
					ctx.dst_port.is_some_and(in_range)
				}
			}
			Network { tcp } => ctx.network == Some(if *tcp { NetworkType::Tcp } else { NetworkType::Udp }),
			External(id) => match &bindings[*id as usize] {
				Binding::Site(site) => site.as_ref().zip(domain).is_some_and(|(s, d)| s.contains(d)),
				Binding::Ip(net, source) => net.as_ref().zip(ip(*source)).is_some_and(|(n, a)| n.contains(a)),
			},
			InPort(port) => ctx.inbound_port == Some(*port),
			InType { socks, http } => match ctx.inbound_type {
				Some(InboundType::Socks) => *socks,
				Some(InboundType::Http) => *http,
				Some(InboundType::SocksOrHttp) | None => false,
			},
			InName(name) => ctx.inbound_name == Some(*name),
			InUser(user) => ctx.inbound_user == Some(*user),
			Dscp(value) => ctx.dscp == Some(*value),
			Always => true,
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
					(1, Test::Port { .. }) => port,
					(2, Test::Network { .. }) => tcp,
					_ => panic!("unexpected instruction"),
				}
			});
			assert_eq!((hit, count), (result, visits));
		}
	}
}
