//! Forward-only DFAs suffice for boolean GeoSite searches. Keep the small
//! search descriptors here and borrow transition tables from the mapping.
use std::ops::Range;

use regex_automata::{
	Input,
	dfa::{Automaton, dense},
};
use rkyv::{Archived, util::AlignedVec};

use crate::{
	GeoDataError,
	cache::{self, Archive, IndexCache},
	compile_regex,
	snapshot::ArchivedGeoSiteIndex,
};

// Almost every matcher is a DFA. Keep descriptors contiguous instead of
// boxing the common variant and allocating once per automaton.
#[allow(clippy::large_enum_variant)]
enum Matcher<'a> {
	Dfa(dense::DFA<&'a [u32]>),
	Fallback(regex::Regex),
}

struct Matchers<'a> {
	tables: Vec<Matcher<'a>>,
	// Translate category regex ranges to contiguous matcher ranges.
	offsets: Vec<usize>,
}

self_cell::self_cell! {
	struct Regexes {
		owner: Archive,
		#[covariant]
		dependent: Matchers,
	}
}

// Both a standalone category and the local domains of a rule program
// borrow a validated index and own the matching DFA tables.
pub(crate) struct SiteView<'a> {
	pub index: &'a ArchivedGeoSiteIndex,
	regexes: Option<Regexes>,
}

impl<'a> SiteView<'a> {
	pub(crate) fn load(
		index: &'a ArchivedGeoSiteIndex,
		cache: Option<&IndexCache>,
		block: usize,
	) -> Result<Self, GeoDataError> {
		let regexes = if index.regex_domains.is_empty() {
			None
		} else {
			let key = cache.map(|c| c.key(b"REGEX001", std::iter::once((0, block, 0))));
			Some(cache::index(
				key,
				|| encode(index),
				|archive| Regexes::try_new(archive, |owner| decode(owner.payload(), index)),
			)?)
		};
		Ok(Self { index, regexes })
	}

	#[inline]
	pub(crate) fn regex_matches(&self, range: Range<usize>, host: &str) -> bool {
		self.regexes
			.as_ref()
			.is_some_and(|re| re.is_match(range, host, &self.index.regex_domains))
	}
}

impl Regexes {
	#[inline]
	fn is_match(&self, range: Range<usize>, host: &str, patterns: &[Archived<String>]) -> bool {
		let m = self.borrow_dependent();
		let input = Input::new(host).earliest(true);
		m.tables[m.offsets[range.start]..m.offsets[range.end]]
			.iter()
			.any(|matcher| match matcher {
				Matcher::Dfa(dfa) => match dfa.try_search_fwd(&input) {
					Ok(hit) => hit.is_some(),
					// A quit state must never become a false negative.
					Err(_) => patterns[range.clone()]
						.iter()
						.any(|s| compile_regex(s.as_str()).is_ok_and(|re| re.is_match(host))),
				},
				Matcher::Fallback(re) => re.is_match(host),
			})
	}
}

// Bound exponential determinization. A zero-length record uses the original
// engine, including for Unicode word boundaries unsupported by dense DFAs.
const DFA_LIMIT: usize = 2 << 20;
const TOTAL_LIMIT: usize = 64 << 20;

// Split at every selector boundary, including overlapping slices.
// No combined DFA may accept a pattern from another attribute group.
fn boundaries(index: &ArchivedGeoSiteIndex) -> Vec<bool> {
	let mut cuts = vec![false; index.regex_domains.len() + 1];
	cuts[0] = true;
	cuts[index.regex_domains.len()] = true;
	for cat in index.categories.iter() {
		let start = cat.regex_start.to_native() as usize;
		cuts[start] = true;
		cuts[start + cat.regex_len.to_native() as usize] = true;
	}
	cuts
}

fn encode(index: &ArchivedGeoSiteIndex) -> Result<AlignedVec, GeoDataError> {
	let mut bytes = AlignedVec::new();
	let mut builder = dense::Builder::new();
	builder.configure(
		dense::Config::new()
			.dfa_size_limit(Some(DFA_LIMIT))
			.determinize_size_limit(Some(DFA_LIMIT)),
	);
	let mut start = 0;
	for (end, cut) in boundaries(index).into_iter().enumerate().skip(1) {
		if !cut && end - start < 16 {
			continue;
		}
		let patterns: Vec<_> = index.regex_domains[start..end].iter().map(|s| s.as_str()).collect();
		for pattern in &patterns {
			compile_regex(pattern)?;
		}
		encode_set(&builder, &patterns, &mut bytes);
		start = end;
	}
	Ok(bytes)
}

// Divide failed sets so one unsupported pattern cannot force unrelated
// expressions back onto the heap.
fn encode_set(builder: &dense::Builder, patterns: &[&str], bytes: &mut AlignedVec) {
	if bytes.len() < TOTAL_LIMIT
		&& let Ok(dfa) = builder.build_many(patterns)
	{
		let (raw, padding) = dfa.to_bytes_native_endian();
		let table = &raw[padding..];
		if table.len() <= TOTAL_LIMIT - bytes.len() && table.len().is_multiple_of(4) {
			bytes.extend_from_slice(&(table.len() as u32).to_le_bytes());
			bytes.extend_from_slice(table);
			return;
		}
	}
	if patterns.len() == 1 {
		bytes.extend_from_slice(&0u32.to_le_bytes());
	} else {
		let (a, b) = patterns.split_at(patterns.len() / 2);
		encode_set(builder, a, bytes);
		encode_set(builder, b, bytes);
	}
}

fn decode<'a>(mut bytes: &'a [u8], index: &ArchivedGeoSiteIndex) -> Result<Matchers<'a>, GeoDataError> {
	let cuts = boundaries(index);
	let patterns = &index.regex_domains;
	let mut tables = Vec::new();
	let mut offsets = vec![0; patterns.len() + 1];
	let mut i = 0;
	while i < patterns.len() {
		let (len, rest) = bytes.split_first_chunk::<4>().ok_or(GeoDataError::Truncated)?;
		let len = u32::from_le_bytes(*len) as usize;
		let (table, rest) = rest.split_at_checked(len).ok_or(GeoDataError::Truncated)?;
		bytes = rest;
		let (matcher, count) = if table.is_empty() {
			(Matcher::Fallback(compile_regex(patterns[i].as_str())?), 1)
		} else {
			let (dfa, used) = dense::DFA::from_bytes(table).map_err(|e| GeoDataError::Validate(e.to_string()))?;
			let count = dfa.pattern_len();
			if used != len || count == 0 || count > patterns.len() - i || cuts[i + 1..i + count].contains(&true) {
				return Err(GeoDataError::Validate("invalid GeoSite DFA range".into()));
			}
			(Matcher::Dfa(dfa), count)
		};
		tables.push(matcher);
		i += count;
		offsets[i] = tables.len();
	}
	if !bytes.is_empty() {
		return Err(GeoDataError::Validate("trailing GeoSite DFA bytes".into()));
	}
	tables.shrink_to_fit();
	Ok(Matchers { tables, offsets })
}
