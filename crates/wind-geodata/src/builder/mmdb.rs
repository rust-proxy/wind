//! Decode MMDB networks once, at import. Query handles use the same
//! disjoint ranges and ordered ACL indexes as GeoIP DAT.
use std::{
	collections::{BTreeMap, HashMap},
	net::IpAddr,
};

use maxminddb::{Reader, WithinOptions};
use serde::Deserialize;

use super::IpRanges;
use crate::{GeoDataError, ranges};

fn invalid(error: impl std::fmt::Display) -> GeoDataError {
	GeoDataError::Decode(format!("MMDB: {error}"))
}

#[derive(Deserialize)]
struct Country {
	country: Option<IsoCode>,
}

#[derive(Deserialize)]
struct IsoCode {
	iso_code: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum MetaCode {
	One(String),
	Many(Vec<String>),
}

#[derive(Deserialize)]
struct Asn {
	autonomous_system_number: u32,
}

impl IpRanges {
	fn insert_network(&mut self, ip: IpAddr, prefix: u8) {
		match ip {
			IpAddr::V4(v4) => self.v4.push(ranges::v4::cidr_range(v4.into(), prefix.into())),
			IpAddr::V6(v6) => self.v6.push(ranges::v6::cidr_range(v6.into(), prefix.into())),
		}
	}
}

pub(super) fn countries(bytes: &[u8], out: &mut BTreeMap<String, IpRanges>) -> Result<(), GeoDataError> {
	let reader = Reader::from_source(bytes).map_err(invalid)?;
	let kind = reader.metadata().database_type.as_str();
	let meta = matches!(kind, "sing-geoip" | "Meta-geoip0");
	if !meta && !kind.contains("Country") && !kind.contains("City") {
		return Err(invalid(format!("unsupported country database {kind:?}")));
	}
	let mut codes = HashMap::new();
	for result in reader
		.networks(WithinOptions::default().skip_empty_values())
		.map_err(invalid)?
	{
		let record = result.map_err(invalid)?;
		let network = record.network().map_err(invalid)?;
		let offset = record.offset().ok_or_else(|| invalid("missing country record"))?;
		// Thousands of networks can share a single country record.
		let tags = match codes.entry(offset) {
			std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
			std::collections::hash_map::Entry::Vacant(e) => {
				let mut tags = if meta {
					match record.decode::<MetaCode>().map_err(invalid)? {
						Some(MetaCode::One(code)) => vec![code],
						Some(MetaCode::Many(codes)) => codes,
						None => Vec::new(),
					}
				} else {
					record
						.decode::<Country>()
						.map_err(invalid)?
						.and_then(|r| r.country?.iso_code)
						.into_iter()
						.collect()
				};
				tags.retain(|tag| !tag.is_empty());
				for tag in &mut tags {
					tag.make_ascii_uppercase();
					out.entry(tag.clone()).or_default();
				}
				e.insert(tags)
			}
		};
		for tag in tags.iter() {
			out.get_mut(tag)
				.expect("tag registered on first decode")
				.insert_network(network.ip(), network.prefix());
		}
	}
	Ok(())
}

pub(super) fn asns(bytes: &[u8], out: &mut BTreeMap<u32, IpRanges>) -> Result<(), GeoDataError> {
	let reader = Reader::from_source(bytes).map_err(invalid)?;
	let kind = reader.metadata().database_type.as_str();
	if !kind.contains("ASN") {
		return Err(invalid(format!("unsupported ASN database {kind:?}")));
	}
	for result in reader
		.networks(WithinOptions::default().skip_empty_values())
		.map_err(invalid)?
	{
		let record = result.map_err(invalid)?;
		let network = record.network().map_err(invalid)?;
		let asn = record
			.decode::<Asn>()
			.map_err(invalid)?
			.ok_or_else(|| invalid("missing ASN record"))?;
		out.entry(asn.autonomous_system_number)
			.or_default()
			.insert_network(network.ip(), network.prefix());
	}
	Ok(())
}
