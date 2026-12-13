//! MRS and SRS both encode reversed domain keys as breadth-first tries.
//! Bitmap words are big endian, with bit zero at the least significant end.
use std::net::IpAddr;

use super::{MAX_BYTES, RuleSet, invalid};
use crate::GeoDataError;
type Result<T> = std::result::Result<T, GeoDataError>;

pub(super) struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
	pub fn take(&mut self, n: usize) -> Result<&'a [u8]> {
		let (value, rest) = self
			.0
			.split_at_checked(n)
			.ok_or_else(|| invalid("truncated binary rule set"))?;
		self.0 = rest;
		Ok(value)
	}

	pub fn byte(&mut self) -> Result<u8> {
		Ok(self.take(1)?[0])
	}

	pub fn count(&mut self) -> Result<usize> {
		let n = u64::from_be_bytes(self.take(8)?.try_into().unwrap());
		usize::try_from(n).map_err(invalid)
	}

	pub fn finish(self) -> Result<()> {
		if self.0.is_empty() {
			Ok(())
		} else {
			Err(invalid("trailing bytes in binary rule set"))
		}
	}

	pub fn varint(&mut self) -> Result<usize> {
		let mut n = 0u64;
		for shift in (0..64).step_by(7) {
			let b = self.byte()?;
			if shift == 63 && b > 1 {
				break;
			}
			n |= u64::from(b & 127) << shift;
			if b < 128 {
				return usize::try_from(n).map_err(invalid);
			}
		}
		Err(invalid("overflowing variable-length integer"))
	}

	fn length(&mut self, mrs: bool) -> Result<usize> {
		if mrs { self.count() } else { self.varint() }
	}

	fn words(&mut self, mrs: bool) -> Result<Bits<'a>> {
		let n = self.length(mrs)?;
		let bytes = self.take(n.checked_mul(8).ok_or_else(|| invalid("invalid bitmap length"))?)?;
		Ok(Bits(bytes))
	}

	pub fn domains(&mut self, mrs: bool) -> Result<Vec<String>> {
		if self.byte()? != u8::from(mrs) {
			return Err(invalid("unsupported domain trie version"));
		}
		let leaves = self.words(mrs)?;
		let bitmap = self.words(mrs)?;
		let n = self.length(mrs)?;
		let labels = self.take(n)?;
		if n == 0 || n > 16 * 1024 * 1024 || !bitmap.valid(2 * n + 1) || !leaves.valid(n + 1) || leaves.get(0) {
			return Err(invalid("invalid domain trie size or padding"));
		}
		// Every 0 bit produces one child, every 1 ends a sibling list.
		// Storing parent IDs avoids recursive traversal of untrusted data.
		let mut parents = Vec::with_capacity(n + 1);
		parents.push(0u32);
		let mut keys = Vec::new();
		let mut bit = 0;
		let mut expanded = 0usize;
		let mut key = Vec::new();
		for node in 0..=n {
			if node >= parents.len() {
				return Err(invalid("disconnected domain trie"));
			}
			let start = parents.len();
			while !bitmap.get(bit) {
				if parents.len() > n {
					return Err(invalid("too many trie edges"));
				}
				parents.push(node as u32);
				bit += 1;
			}
			bit += 1;
			if leaves.get(node) {
				let mut id = node;
				key.clear();
				while id > 0 {
					if key.len() >= 256 {
						return Err(invalid("domain key too long"));
					}
					key.push(labels[id - 1]);
					id = parents[id] as usize;
				}
				expanded += key.len();
				if expanded > MAX_BYTES || keys.len() >= 2_000_000 {
					return Err(invalid("domain trie expansion limit exceeded"));
				}
				// Both writers reverse Unicode scalars, not UTF-8 bytes.
				let name = if key.is_ascii() {
					String::from_utf8(key.clone()).map_err(invalid)?
				} else {
					key.reverse();
					std::str::from_utf8(&key).map_err(invalid)?.chars().rev().collect()
				};
				keys.push(name);
			} else if start == parents.len() {
				return Err(invalid("unterminated trie key"));
			}
		}
		Ok(keys)
	}

	fn address(&mut self, mrs: bool) -> Result<IpAddr> {
		let len = if mrs { 16 } else { self.varint()? };
		match len {
			4 => Ok(IpAddr::from(<[u8; 4]>::try_from(self.take(4)?).unwrap())),
			16 => {
				let addr = IpAddr::from(<[u8; 16]>::try_from(self.take(16)?).unwrap());
				Ok(if mrs { addr.to_canonical() } else { addr })
			}
			_ => Err(invalid("invalid address width")),
		}
	}

	pub fn ranges(&mut self, set: &mut RuleSet, mrs: bool) -> Result<()> {
		if self.byte()? != 1 {
			return Err(invalid("unsupported IP set version"));
		}
		let n = self.count()?;
		if n == 0 || n > self.0.len() / if mrs { 32 } else { 10 } {
			return Err(invalid("invalid IP range count"));
		}
		for _ in 0..n {
			match (self.address(mrs)?, self.address(mrs)?) {
				(IpAddr::V4(a), IpAddr::V4(b)) if a <= b => set.networks.v4.push((a.into(), b.into())),
				(IpAddr::V6(a), IpAddr::V6(b)) if a <= b => set.networks.v6.push((a.into(), b.into())),
				_ => return Err(invalid("reversed or mixed-family IP range")),
			}
		}
		Ok(())
	}
}

// MRS and legacy SRS store an inclusive suffix as two keys. Pair
// the marker with its apex before lowering subdomain-only patterns,
// otherwise a large legacy list would produce thousands of regexes.
pub(super) fn suffix_pairs<'a>(keys: &'a [String], marker: &str) -> std::collections::HashSet<&'a str> {
	let prefixed: std::collections::HashSet<_> = keys.iter().filter_map(|key| key.strip_prefix(marker)).collect();
	keys.iter().map(String::as_str).filter(|key| prefixed.contains(key)).collect()
}

struct Bits<'a>(&'a [u8]);

impl Bits<'_> {
	fn get(&self, i: usize) -> bool {
		self.0[i / 64 * 8 + 7 - i % 64 / 8] & (1 << (i % 8)) != 0
	}

	fn valid(&self, bits: usize) -> bool {
		self.0.len() == bits.div_ceil(64) * 8 && (bits..self.0.len() * 8).all(|i| !self.get(i))
	}
}

#[cfg(feature = "mrs")]
pub(super) fn mrs(bytes: &[u8]) -> Result<super::RuleSetExpr> {
	use std::io::Read;
	let mut decoder = zstd::stream::read::Decoder::with_buffer(bytes).map_err(invalid)?;
	decoder.window_log_max(27).map_err(invalid)?;
	let mut decoded = Vec::new();
	decoder
		.take(MAX_BYTES as u64 + 1)
		.read_to_end(&mut decoded)
		.map_err(invalid)?;
	if decoded.len() > MAX_BYTES {
		return Err(invalid("MRS exceeds decompression limit"));
	}
	let mut input = Reader(&decoded);
	if input.take(4)? != b"MRS\x01" {
		return Err(invalid("invalid MRS header or version"));
	}
	let behavior = input.byte()?;
	// Logical entry count precedes merging and deduplication.
	let count = input.count()?;
	if count == 0 || count > i64::MAX as usize {
		return Err(invalid("invalid MRS count"));
	}
	let extra = input.count()?;
	input.take(extra)?;
	let mut set = RuleSet::new();
	match behavior {
		0 => {
			let keys = input.domains(true)?;
			let pairs = suffix_pairs(&keys, "+.");
			for key in &keys {
				if let Some(name) = key.strip_prefix("+.") {
					if pairs.contains(name) {
						super::clash::domain(&mut set, key)?
					} else {
						super::clash::domain(&mut set, &key[1..])?
					}
				} else if !pairs.contains(key.as_str()) {
					super::clash::domain(&mut set, key)?;
				}
			}
		}
		1 => input.ranges(&mut set, true)?,
		_ => return Err(invalid("unsupported MRS behavior")),
	}
	input.finish()?;
	Ok(super::RuleSetExpr::Destination(set))
}
