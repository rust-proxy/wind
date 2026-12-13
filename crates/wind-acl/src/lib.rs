//! `wind-acl` — an nftables-shaped intermediate representation for wind ACL
//! routing.
//!
//! This crate implements the design in <https://rust-proxy.github.io/wind/en/design/acl-ir/>: a [`Ruleset`] of
//! typed [`Match`] expressions, [`NamedSet`]s, [`VerdictMap`]s, and [`Chain`]s
//! evaluated with statement-then-verdict, chain-jump semantics. It keeps the L7
//! match vocabulary (domain / process / inbound identity / …) that nftables
//! lacks by delegating those leaves to `wind_rule::Rule` via
//! [`Match::Predicate`].
//!
//! # Pipeline
//!
//! ```ignore
//! use wind_acl::{Ruleset, compile};
//! use wind_rule::Rule;
//!
//! let rules: Vec<Rule> = Rule::parse_rules(config)
//!     .into_iter()
//!     .filter_map(Result::ok)
//!     .collect();
//!
//! // 1. Degenerate embedding — byte-for-byte equivalent to the legacy engine.
//! let rs = Ruleset::from_rules(rules, "direct");
//! // 2. Order-preserving optimization — folds safe runs into sets / maps.
//! let rs = compile(rs);
//! // 3. Evaluate.
//! let action = rs.route(&ctx);
//! ```
//!
//! The degenerate embedding ([`Ruleset::from_rules`]) is normatively equivalent
//! to the first-match-wins engine, and [`compile`] preserves that equivalence
//! (see the differential tests in `tests/`).
//!
//! # Scope of this first implementation
//!
//! * [`Ruleset::from_rules`] keeps external lookups and compound rules in
//!   [`Match::Predicate`] so callers control their callbacks. [`AclEngine`]
//!   binds GeoSite, GeoIP, ASN and named rule sets to its snapshot and lowers
//!   compound rules to ordered boolean expressions. Within each DNS phase, it
//!   indexes consecutive GeoSite and GeoIP rules by original position. Keywords
//!   and regular expressions retain their ordered tests.
//! * The optimizer implements Pass 1 (contiguous typed leaves sharing a
//!   terminal verdict) and Pass 2 (port verdict maps over disjoint keys).
//!   General IP/domain verdict maps and non-adjacent hoisting (spec §7.6) are
//!   future work.

mod bucket;
mod embed;
#[cfg(not(verus_only))]
mod engine;
#[cfg(verus_only)]
mod equivalence;
#[cfg(not(verus_only))]
mod eval;
mod matches;
mod model;
mod optimize;
mod port_map;
#[cfg(verus_only)]
mod route_equivalence;
mod routing;
#[cfg(verus_only)]
mod scan_equivalence;
pub mod syntax;

#[cfg(not(verus_only))]
pub use engine::{AclEngine, AclEngineBuilder, GuardConfig};
pub use model::{
	Chain, DomainSet, DomainTest, IrRule, MapField, Match, NamedSet, Ruleset, SetData, Side, Statement, Verdict, VerdictMap,
};
pub use optimize::compile;
pub use wind_geodata::{ClashBehavior, RuleSetFormat};
