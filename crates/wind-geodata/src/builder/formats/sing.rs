use super::{Expr, RuleSet, domain_name, invalid};
use crate::{
	GeoDataError,
	builder::IpRanges,
	semantic::{AddressTarget, BySide, FlowTest, Junction, Side},
};
type Result<T> = std::result::Result<T, GeoDataError>;

fn version(v: u8) -> Result<()> {
	if (1..=5).contains(&v) {
		Ok(())
	} else {
		Err(invalid(format!("unsupported sing-box rule-set version {v}")))
	}
}

fn invert(expr: Expr, negate: bool) -> Expr {
	if negate { Expr::Not(Box::new(expr)) } else { expr }
}

#[derive(Default)]
struct DefaultRule {
	dst: RuleSet,
	src: IpRanges,
	network: Vec<String>,
	ports: BySide<Vec<Expr>>,
}

impl DefaultRule {
	fn suffix(&mut self, value: &str) -> Result<()> {
		if let Some(name) = value.strip_prefix('.') {
			let name = domain_name(name)?.to_ascii_lowercase();
			self.dst
				.domains
				.regex
				.push(format!(r"\A(?:[^.]+\.)+{}\z", regex::escape(&name)));
		} else {
			self.dst.domains.suffix.push(domain_name(value)?.into());
		}
		Ok(())
	}

	fn port(&mut self, side: Side, start: u16, end: u16) -> Result<()> {
		self.ports.get_mut(side).push(Expr::port(side, start, end)?);
		Ok(())
	}

	fn range(&mut self, side: Side, raw: &str) -> Result<()> {
		let (a, b) = raw.split_once(':').ok_or_else(|| invalid("expected start:end port range"))?;
		if a.is_empty() && b.is_empty() {
			return Err(invalid("empty port range"));
		}
		self.port(
			side,
			if a.is_empty() { 0 } else { a.parse().map_err(invalid)? },
			if b.is_empty() { u16::MAX } else { b.parse().map_err(invalid)? },
		)
	}

	// sing-box ORs destination domain and IP tests. Other groups are
	// conjunctive, with alternatives inside each group.
	fn finish(self) -> Result<Expr> {
		let mut groups = Vec::new();
		if self.dst.has_domains() || self.dst.has_networks() {
			groups.push(Expr::destination(self.dst))
		}
		if !self.src.is_empty() {
			groups.push(Expr::Address(self.src, AddressTarget::Source))
		}
		for (_, ports) in self.ports.into_pairs() {
			if !ports.is_empty() {
				groups.push(Expr::combine(ports, Junction::Any)?)
			}
		}
		if !self.network.is_empty() {
			let mut nets = Vec::new();
			for net in self.network {
				let network = match net.as_str() {
					"tcp" => wind_rule::NetworkType::Tcp,
					"udp" => wind_rule::NetworkType::Udp,
					_ => return Err(invalid(format!("unsupported network {net:?}"))),
				};
				nets.push(Expr::Flow(FlowTest::Network(network)));
			}
			groups.push(Expr::combine(nets, Junction::Any)?);
		}
		Expr::combine(groups, Junction::All)
	}
}

#[cfg(feature = "sing-box-json")]
pub(super) fn json(bytes: &[u8]) -> Result<Expr> {
	use serde::Deserialize;
	type Object = serde_json::Map<String, serde_json::Value>;
	#[derive(Deserialize)]
	#[serde(deny_unknown_fields)]
	struct File {
		version: u8,
		rules: Vec<Object>,
	}

	fn values<T: serde::de::DeserializeOwned>(v: serde_json::Value) -> Result<Vec<T>> {
		let items = if v.is_array() {
			serde_json::from_value(v).map_err(invalid)?
		} else {
			vec![serde_json::from_value(v).map_err(invalid)?]
		};
		if items.is_empty() {
			return Err(invalid("empty rule item list"));
		}
		Ok(items)
	}

	fn rule(mut fields: Object) -> Result<Expr> {
		let negate = fields
			.remove("invert")
			.map(serde_json::from_value)
			.transpose()
			.map_err(invalid)?
			.unwrap_or(false);
		let kind = fields.remove("type");
		let expr = match kind.as_ref().map(|v| v.as_str().unwrap_or("")) {
			Some("logical") => {
				let junction = match fields.remove("mode").as_ref().and_then(|v| v.as_str()) {
					Some("and") => Junction::All,
					Some("or") => Junction::Any,
					_ => return Err(invalid("expected logical mode and/or")),
				};
				let children: Vec<Object> =
					serde_json::from_value(fields.remove("rules").ok_or_else(|| invalid("missing logical rules"))?)
						.map_err(invalid)?;
				if !fields.is_empty() {
					return Err(invalid("unexpected logical rule fields"));
				}
				Expr::combine(children.into_iter().map(rule).collect::<Result<_>>()?, junction)?
			}
			None | Some("default") => {
				let mut r = DefaultRule::default();
				for (name, v) in fields {
					match name.as_str() {
						"domain" => {
							for s in values::<String>(v)? {
								r.dst.domains.exact.push(domain_name(&s)?.into())
							}
						}
						"domain_suffix" => {
							for s in values::<String>(v)? {
								r.suffix(&s)?
							}
						}
						"domain_keyword" => r.dst.domains.keyword = values(v)?,
						"domain_regex" => r.dst.domains.regex = values(v)?,
						"ip_cidr" | "source_ip_cidr" => {
							for s in values::<String>(v)? {
								super::network(if name == "ip_cidr" { &mut r.dst.networks } else { &mut r.src }, &s)?
							}
						}
						"network" => r.network = values(v)?,
						"port" | "source_port" => {
							for p in values::<u16>(v)? {
								r.port(Side::from_source(name == "source_port"), p, p)?
							}
						}
						"port_range" | "source_port_range" => {
							for s in values::<String>(v)? {
								r.range(Side::from_source(name == "source_port_range"), &s)?
							}
						}
						_ => return Err(invalid(format!("unsupported sing-box field {name:?}"))),
					}
				}
				r.finish()?
			}
			_ => return Err(invalid("unsupported sing-box rule type")),
		};
		Ok(invert(expr, negate))
	}

	let file: File = serde_json::from_slice(bytes).map_err(invalid)?;
	version(file.version)?;
	Expr::combine(file.rules.into_iter().map(rule).collect::<Result<_>>()?, Junction::Any)
}

#[cfg(feature = "srs")]
pub(super) fn srs(bytes: &[u8]) -> Result<Expr> {
	use flate2::{Decompress, FlushDecompress, Status};

	use super::MAX_BYTES;
	let mut header = Reader::new(bytes, Encoding::Srs);
	if header.take(3)? != b"SRS" {
		return Err(invalid("invalid SRS magic"));
	}
	version(header.byte()?)?;
	// Require the zlib end marker and checksum even when the last rule
	// happened to fit before the stream was truncated.
	let mut decoder = Decompress::new(true);
	let mut data = Vec::new();
	loop {
		let start = decoder.total_in() as usize;
		data.reserve(8192);
		let used = data.len();
		let status = decoder
			.decompress_vec(&header.remaining()[start..], &mut data, FlushDecompress::None)
			.map_err(invalid)?;
		if data.len() > MAX_BYTES {
			return Err(invalid("SRS exceeds decompression limit"));
		}
		if status == Status::StreamEnd {
			break;
		}
		if decoder.total_in() as usize == start && data.len() == used {
			return Err(invalid("truncated SRS stream"));
		}
	}
	if decoder.total_in() as usize != header.remaining().len() {
		return Err(invalid("trailing compressed SRS data"));
	}
	let mut input = Reader::new(&data, Encoding::Srs);
	let result = read_group(&mut input, Junction::Any, 0)?;
	input.finish()?;
	Ok(result)
}

#[cfg(feature = "srs")]
use super::binary::{Encoding, Reader};

#[cfg(feature = "srs")]
fn read_group(input: &mut Reader<'_>, junction: Junction, depth: usize) -> Result<Expr> {
	if depth > 64 {
		return Err(invalid("SRS rule nesting exceeds 64"));
	}
	let count = input.varint()?;
	if count == 0 || count > input.remaining().len() / 3 || count > 1_000_000 {
		return Err(invalid("invalid SRS rule count"));
	}
	let mut children = Vec::new();
	for _ in 0..count {
		let expr = match input.byte()? {
			0 => read_default(input)?,
			1 => {
				let junction = match input.byte()? {
					0 => Junction::All,
					1 => Junction::Any,
					_ => return Err(invalid("invalid SRS logical mode")),
				};
				read_group(input, junction, depth + 1)?
			}
			t => return Err(invalid(format!("unsupported SRS rule type {t}"))),
		};
		let flag = input.byte()?;
		if flag > 1 {
			return Err(invalid("invalid SRS invert flag"));
		}
		children.push(invert(expr, flag == 1));
	}
	Expr::combine(children, junction)
}

#[cfg(feature = "srs")]
fn read_default(input: &mut Reader<'_>) -> Result<Expr> {
	let mut r = DefaultRule::default();
	let mut seen = 0u32;
	loop {
		let tag = input.byte()?;
		if tag == 255 {
			break;
		}
		if tag >= 32 || seen & (1 << tag) != 0 {
			return Err(invalid(format!("invalid or duplicate SRS item {tag}")));
		}
		seen |= 1 << tag;
		match tag {
			2 => {
				let keys = input.domains()?;
				let pairs = super::binary::suffix_pairs(&keys, "\r.");
				for key in &keys {
					if let Some(body) = key.strip_prefix('\n') {
						r.dst.domains.suffix.push(domain_name(body)?.into());
					} else if let Some(body) = key.strip_prefix('\r') {
						let base = body.strip_prefix('.').ok_or_else(|| invalid("invalid SRS suffix marker"))?;
						r.suffix(if pairs.contains(base) { base } else { body })?;
					} else if !pairs.contains(key.as_str()) {
						r.dst.domains.exact.push(domain_name(key)?.into());
					}
				}
			}
			5 => input.ranges(&mut r.src)?,
			6 => input.ranges(&mut r.dst.networks)?,
			1 | 3 | 4 | 7..=10 => {
				let n = input.varint()?;
				if n == 0 || n > input.remaining().len() / 2 || n > 2_000_000 {
					return Err(invalid("invalid SRS item count"));
				}
				for _ in 0..n {
					if tag == 7 || tag == 9 {
						let port = u16::from_be_bytes(input.take(2)?.try_into().unwrap());
						r.port(Side::from_source(tag == 7), port, port)?;
						continue;
					}
					let len = input.varint()?;
					if len == 0 {
						return Err(invalid("empty SRS string"));
					}
					let s = std::str::from_utf8(input.take(len)?).map_err(invalid)?;
					match tag {
						1 => r.network.push(s.into()),
						3 => r.dst.domains.keyword.push(s.into()),
						4 => r.dst.domains.regex.push(s.into()),
						_ => r.range(Side::from_source(tag == 8), s)?,
					}
				}
			}
			_ => return Err(invalid(format!("unsupported SRS item type {tag}"))),
		}
	}
	r.finish()
}
