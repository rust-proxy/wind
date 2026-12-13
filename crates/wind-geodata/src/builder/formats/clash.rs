#[cfg(any(feature = "clash-text", feature = "clash-yaml"))]
use super::{ClashBehavior, RuleSetExpr, network};
use super::{RuleSet, domain_name, invalid};
use crate::GeoDataError;

#[cfg(feature = "clash-yaml")]
pub(super) fn yaml(bytes: &[u8], behavior: ClashBehavior) -> Result<RuleSetExpr, GeoDataError> {
	#[derive(serde::Deserialize)]
	#[serde(deny_unknown_fields)]
	struct Provider {
		#[serde(alias = "rules")]
		payload: Vec<String>,
	}
	let data: Provider = serde_yaml::from_slice(bytes).map_err(invalid)?;
	read(data.payload.iter().map(String::as_str), behavior)
}

#[cfg(feature = "clash-text")]
pub(super) fn text(bytes: &[u8], behavior: ClashBehavior) -> Result<RuleSetExpr, GeoDataError> {
	let data = std::str::from_utf8(bytes).map_err(invalid)?;
	read(data.trim_start_matches('\u{feff}').lines(), behavior)
}

#[cfg(any(feature = "clash-text", feature = "clash-yaml"))]
fn read<'a>(lines: impl Iterator<Item = &'a str>, behavior: ClashBehavior) -> Result<RuleSetExpr, GeoDataError> {
	let mut set = RuleSet::new();
	let mut extra = Vec::new();
	for (i, line) in lines.enumerate() {
		let value = line.trim();
		if value.is_empty() || value.starts_with('#') || value.starts_with("//") {
			continue;
		}
		let result = match behavior {
			ClashBehavior::Domain => domain(&mut set, value),
			ClashBehavior::IpCidr => network(&mut set, value),
			ClashBehavior::Classical => classical(&mut set, &mut extra, value),
		};
		result.map_err(|e| invalid(format!("entry {}: {e}", i + 1)))?;
	}
	if set.has_domains() || set.has_networks() {
		extra.push(RuleSetExpr::Destination(set));
	}
	RuleSetExpr::combine(extra, false)
}

#[cfg(any(feature = "clash-text", feature = "clash-yaml"))]
fn classical(set: &mut RuleSet, extra: &mut Vec<RuleSetExpr>, line: &str) -> Result<(), GeoDataError> {
	let (kind, value) = line.split_once(',').ok_or_else(|| invalid("expected TYPE,value"))?;
	let value = value.trim();
	if value.is_empty() {
		return Err(invalid("empty classical rule value"));
	}
	match kind.trim().to_ascii_uppercase().as_str() {
		"DOMAIN" => set.domains.exact.push(domain_name(value)?.into()),
		"DOMAIN-SUFFIX" => set.domains.suffix.push(domain_name(value)?.into()),
		"DOMAIN-KEYWORD" if !value.contains(',') => set.domains.keyword.push(value.into()),
		"DOMAIN-REGEX" => set.domains.regex.push(value.into()),
		"IP-CIDR" | "IP-CIDR6" if value.ends_with(",no-resolve") => extra.push(RuleSetExpr::Classical(line.into())),
		"IP-CIDR" | "IP-CIDR6" => network(set, value)?,
		"DOMAIN-WILDCARD" | "DST-PORT" | "SRC-PORT" | "NETWORK" | "SRC-IP-CIDR" | "SRC-GEOIP" | "GEOIP" | "GEOSITE"
		| "IP-ASN" | "SRC-IP-ASN" | "AND" | "OR" | "NOT" => {
			extra.push(RuleSetExpr::Classical(line.into()));
		}
		_ => return Err(invalid(format!("unsupported classical rule {kind:?}"))),
	}
	Ok(())
}

// Mihomo's '+' includes the apex, '.' excludes it and '*' consumes
// exactly one nonempty label. MRS stores '+' as two separate trie keys.
pub(super) fn domain(set: &mut RuleSet, value: &str) -> Result<(), GeoDataError> {
	let (body, apex, children) = if let Some(body) = value.strip_prefix("+.") {
		(body, true, true)
	} else if let Some(body) = value.strip_prefix('.') {
		(body, false, true)
	} else {
		(value, true, false)
	};
	let name = domain_name(body)?;
	if name.contains('+') {
		return Err(invalid("misplaced '+' wildcard"));
	}
	if !name.contains('*') && apex {
		if children {
			set.domains.suffix.push(name.into())
		} else {
			set.domains.exact.push(name.into())
		}
		return Ok(());
	}
	let mut regex = String::from(r"\A");
	if children {
		regex.push_str(if apex { r"(?:[^.]+\.)*" } else { r"(?:[^.]+\.)+" })
	}
	for (index, label) in name.split('.').enumerate() {
		if index > 0 {
			regex.push_str(r"\.");
		}
		if label == "*" {
			regex.push_str("[^.]+")
		} else if label.contains('*') {
			return Err(invalid("wildcard must occupy a full label"));
		} else {
			regex.push_str(&regex::escape(&label.to_ascii_lowercase()));
		}
	}
	regex.push_str(r"\z");
	set.domains.regex.push(regex);
	Ok(())
}
