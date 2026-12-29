//! Import adapters normalize destination unions for the snapshot. Keep
//! richer predicates explicit so ACL consumers can preserve their semantics.
use super::{RuleSet, plan::Expr};
use crate::GeoDataError;

#[cfg(any(feature = "mrs", feature = "srs"))]
mod binary;
#[cfg(any(feature = "mrs", feature = "clash-yaml", feature = "clash-text"))]
mod clash;
#[cfg(any(feature = "clash-text", feature = "clash-yaml", test))]
mod classical;
#[cfg(any(feature = "srs", feature = "sing-box-json"))]
mod sing;

#[derive(Clone, Copy, Debug)]
pub enum ClashBehavior {
	Domain,
	IpCidr,
	/// Match `DOMAIN-REGEX` against the original case after stripping one
	/// trailing root dot. CIDRs also match an IPv4-mapped IPv6 address in
	/// its literal spelling. Flat entries and logical groups use these
	/// same semantics in both text and YAML.
	Classical,
}

/// Each variant is enabled by its corresponding Cargo feature.
#[derive(Clone, Copy, Debug)]
pub enum RuleSetFormat {
	#[cfg(feature = "mrs")]
	Mrs,
	#[cfg(feature = "srs")]
	Srs,
	#[cfg(feature = "clash-yaml")]
	ClashYaml(ClashBehavior),
	#[cfg(feature = "clash-text")]
	/// Import one rule per line. With [ClashBehavior::Classical], a flat
	/// list preserves the case of domain regexes and mapped IPv6 prefixes.
	///
	/// ```
	/// use wind_geodata::{ClashBehavior, GeoData, RuleSetFormat};
	///
	/// let format = RuleSetFormat::ClashText(ClashBehavior::Classical);
	/// let rules = b"DOMAIN-REGEX,^API[.]test$\nIP-CIDR6,::ffff:192.0.2.0/120";
	/// let builder = GeoData::builder();
	/// let db = builder.rule_set_bytes("edge", format, rules).build()?;
	/// assert!(db.try_rule_set_lookup("edge", Some("API.test."), None)?);
	/// assert!(!db.try_rule_set_lookup("edge", Some("api.test"), None)?);
	/// assert!(db.try_rule_set_lookup("edge", None, Some("::ffff:192.0.2.1".parse()?))?);
	/// # Ok::<(), Box<dyn std::error::Error>>(())
	/// ```
	ClashText(ClashBehavior),
	#[cfg(feature = "sing-box-json")]
	SingBoxJson,
}

// Keep the parser and the version of its interpretation together.
// Use a new id when the same source could produce different matches.
struct Decoder {
	id: &'static [u8],
	read: fn(&[u8]) -> Result<Expr, GeoDataError>,
}

impl RuleSetFormat {
	fn decoder(self) -> Decoder {
		match self {
			#[cfg(feature = "mrs")]
			Self::Mrs => Decoder {
				id: b"mrs:1",
				read: binary::mrs,
			},
			#[cfg(feature = "srs")]
			Self::Srs => Decoder {
				id: b"srs:2",
				read: sing::srs,
			},
			#[cfg(feature = "clash-yaml")]
			Self::ClashYaml(ClashBehavior::Domain) => Decoder {
				id: b"yaml:domain:1",
				read: |bytes| clash::yaml(bytes, ClashBehavior::Domain),
			},
			#[cfg(feature = "clash-yaml")]
			Self::ClashYaml(ClashBehavior::IpCidr) => Decoder {
				id: b"yaml:ip:1",
				read: |bytes| clash::yaml(bytes, ClashBehavior::IpCidr),
			},
			#[cfg(feature = "clash-yaml")]
			Self::ClashYaml(ClashBehavior::Classical) => Decoder {
				id: b"yaml:classical:4",
				read: |bytes| clash::yaml(bytes, ClashBehavior::Classical),
			},
			#[cfg(feature = "clash-text")]
			Self::ClashText(ClashBehavior::Domain) => Decoder {
				id: b"text:domain:1",
				read: |bytes| clash::text(bytes, ClashBehavior::Domain),
			},
			#[cfg(feature = "clash-text")]
			Self::ClashText(ClashBehavior::IpCidr) => Decoder {
				id: b"text:ip:1",
				read: |bytes| clash::text(bytes, ClashBehavior::IpCidr),
			},
			#[cfg(feature = "clash-text")]
			Self::ClashText(ClashBehavior::Classical) => Decoder {
				id: b"text:classical:4",
				read: |bytes| clash::text(bytes, ClashBehavior::Classical),
			},
			#[cfg(feature = "sing-box-json")]
			Self::SingBoxJson => Decoder {
				id: b"sing-json:2",
				read: sing::json,
			},
		}
	}

	pub(super) fn id(self) -> &'static [u8] {
		self.decoder().id
	}

	/// Parse once, including nested predicates. Use [DecodedRuleSet::into_set]
	/// to extend a destination union with additional native entries.
	pub fn decode(self, bytes: &[u8]) -> Result<DecodedRuleSet, GeoDataError> {
		if bytes.is_empty() || bytes.len() > MAX_BYTES {
			return Err(invalid("empty or oversized rule set"));
		}
		(self.decoder().read)(bytes).map(DecodedRuleSet)
	}
}

const MAX_BYTES: usize = 128 << 20;
fn invalid(e: impl std::fmt::Display) -> GeoDataError {
	GeoDataError::Decode(e.to_string())
}

/// A parsed rule set. Use [super::GeoDataBuilder::rule_set_bytes] to
/// compile a file that can contain arbitrary flow predicates.
pub struct DecodedRuleSet(pub(super) Expr);

impl DecodedRuleSet {
	/// Return the positive destination union, rejecting any rule requiring
	/// a flow context or carrying its own DNS policy.
	pub fn into_set(self) -> Result<RuleSet, GeoDataError> {
		match self.0 {
			Expr::Destination(set) => Ok(*set),
			_ => Err(invalid("contextual rule set cannot be reduced to a destination union")),
		}
	}
}

#[cfg(any(feature = "clash-text", feature = "clash-yaml", feature = "sing-box-json"))]
fn network(ranges: &mut super::IpRanges, raw: &str) -> Result<(), GeoDataError> {
	let network = raw
		.parse::<ipnet::IpNet>()
		.or_else(|_| raw.parse::<std::net::IpAddr>().map(ipnet::IpNet::from))
		.map_err(|_| invalid(format!("invalid CIDR {raw:?}")))?;
	ranges.add_network(network);
	Ok(())
}

#[cfg(any(
	feature = "mrs",
	feature = "srs",
	feature = "clash-text",
	feature = "clash-yaml",
	feature = "sing-box-json"
))]
fn domain_name(raw: &str) -> Result<&str, GeoDataError> {
	let name = raw.strip_suffix('.').unwrap_or(raw);
	if name.len() > 253
		|| name.split('.').any(|s| s.is_empty() || s.len() > 63)
		|| name
			.chars()
			.any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | ',' | ':'))
	{
		return Err(invalid(format!("invalid domain {raw:?}")));
	}
	Ok(name)
}
