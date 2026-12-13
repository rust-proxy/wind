//! Lower imported routing predicates before planning either DNS phase.
use std::sync::Arc;

use wind_geodata::{GeoData, RuleSetExpr as Expr};
use wind_rule::{NetworkType, Rule, RuleType};

use super::{GeoBindings, needs_destination_ip};
use crate::{Match, Side};

impl GeoBindings {
	/// Return the predicate and whether it requires a destination address.
	pub(super) fn import(&mut self, expr: Expr, db: Option<&Arc<GeoData>>) -> eyre::Result<(Match, bool)> {
		let mut resolve = false;
		let source = matches!(expr, Expr::Source(_));
		let all = matches!(expr, Expr::All(_));
		let predicate = match expr {
			Expr::All(children) | Expr::Any(children) => {
				let mut matches = Vec::with_capacity(children.len());
				for child in children {
					let (item, needs_ip) = self.import(child, db)?;
					resolve |= needs_ip;
					matches.push(item);
				}
				if all { Match::All(matches) } else { Match::Any(matches) }
			}
			Expr::Not(child) => {
				let (item, needs_ip) = self.import(*child, db)?;
				resolve = needs_ip;
				Match::Not(Box::new(item))
			}
			Expr::Destination(set) | Expr::Source(set) => {
				resolve = !source && set.has_networks();
				let data = Arc::new(GeoData::builder().rule_set("import", set).build()?);
				let bound = data
					.try_bind_rule_set("import")?
					.ok_or_else(|| eyre::eyre!("missing imported set"))?;
				if source {
					Match::GeoIp {
						side: Side::Src,
						country: bound.networks.ok_or_else(|| eyre::eyre!("missing source networks"))?,
					}
				} else {
					Self::bound_set(&bound)?
				}
			}
			Expr::Port { source, start, end } => Match::Port {
				side: if source { Side::Src } else { Side::Dst },
				range: start..=end,
			},
			Expr::Network(net) => Match::Proto(match net.as_str() {
				"tcp" => NetworkType::Tcp,
				"udp" => NetworkType::Udp,
				_ => eyre::bail!("unsupported network {net:?}"),
			}),
			Expr::Classical(line) => {
				let (body, options) = line
					.strip_suffix(",no-resolve")
					.map_or((line.as_str(), ""), |body| (body, ",no-resolve"));
				let mut depth = 0i32;
				for byte in body.bytes() {
					match byte {
						b'(' => depth += 1,
						b')' => depth -= 1,
						_ => continue,
					}
					if !(0..=64).contains(&depth) {
						eyre::bail!("invalid classical predicate nesting")
					}
				}
				let rule = Rule::parse(&format!("{body},_{options}"))?;
				if depth != 0 || rule.target != "_" || !supported(&rule, db.is_some()) {
					eyre::bail!("unsupported classical predicate or missing database");
				}
				resolve = needs_destination_ip(&rule, db, &self.imports);
				self.lower(rule, db)?
			}
		};
		Ok((predicate, resolve))
	}
}

fn supported(rule: &Rule, has_db: bool) -> bool {
	if !rule.options.is_empty() && !(rule.options.len() == 1 && rule.no_resolve()) {
		return false;
	}
	match &rule.rule_type {
		RuleType::RuleSet(_)
		| RuleType::SubRule(..)
		| RuleType::ProcessName(_)
		| RuleType::ProcessNameRegex(_)
		| RuleType::ProcessPath(_)
		| RuleType::ProcessPathRegex(_)
		| RuleType::Uid(_) => false,
		RuleType::GeoIp(_) | RuleType::GeoSite(_) | RuleType::SrcGeoIp(_) | RuleType::IpAsn(_) | RuleType::SrcIpAsn(_) => {
			has_db
		}
		RuleType::And(children) | RuleType::Or(children) => {
			!children.is_empty() && children.iter().all(|child| supported(child, has_db))
		}
		RuleType::Not(child) => supported(child, has_db),
		_ => true,
	}
}
