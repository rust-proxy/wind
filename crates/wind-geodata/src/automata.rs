//! Forward-only DFAs suffice for boolean GeoSite searches. Keep the small
//! search descriptors here and borrow transition tables from the mapping.
use std::ops::Range;

use regex_automata::{
	Input,
	dfa::{Automaton, dense},
};
use vest_lib::prelude::Parser;

use crate::{
	GeoDataError,
	blocks::BlockId,
	cache::{self, Archive, IndexCache},
	compile_regex,
	snapshot::{SiteIndex, Strings},
	wire,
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

impl cache::IndexIdentity for Regexes {
	type Entry = BlockId;

	const KIND: &'static [u8; 8] = b"REGEX001";

	fn words(block: BlockId) -> [usize; 3] {
		[block.0, 0, 0]
	}
}

// Both a standalone category and the local domains of a rule program
// borrow a validated index and own the matching DFA tables.
pub(crate) struct SiteView<'a> {
	pub index: SiteIndex<'a>,
	regexes: Option<Regexes>,
}

impl<'a> SiteView<'a> {
	pub(crate) fn load(index: SiteIndex<'a>, cache: Option<&IndexCache>, block: BlockId) -> Result<Self, GeoDataError> {
		let regexes = if index.regex_domains.len() == 0 {
			None
		} else {
			let key = cache.map(|c| c.key::<Regexes>(std::iter::once(block)));
			Some(cache::index(
				key,
				|| encode(&index),
				|archive| Regexes::try_new(archive, |owner| decode(owner.payload(), &index)),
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
	fn is_match(&self, range: Range<usize>, host: &str, patterns: &Strings<'_>) -> bool {
		let m = self.borrow_dependent();
		let input = Input::new(host).earliest(true);
		m.tables[m.offsets[range.start]..m.offsets[range.end]]
			.iter()
			.any(|matcher| match matcher {
				Matcher::Dfa(dfa) => match dfa.try_search_fwd(&input) {
					Ok(hit) => hit.is_some(),
					// A quit state must never become a false negative.
					Err(_) => patterns
						.slice(range.clone())
						.iter()
						.any(|s| compile_regex(s).is_ok_and(|re| re.is_match(host))),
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
fn boundaries(index: &SiteIndex<'_>) -> Vec<bool> {
	let mut cuts = vec![false; index.regex_domains.len() + 1];
	cuts[0] = true;
	cuts[index.regex_domains.len()] = true;
	for cat in index.categories.iter() {
		let folded = cat.normalized_regexes();
		cuts[folded.start] = true;
		cuts[folded.end] = true;
		cuts[cat.original_regexes().end] = true;
	}
	cuts
}

fn encode(index: &SiteIndex<'_>) -> Result<Vec<u8>, GeoDataError> {
	let mut bytes = Vec::new();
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
		let patterns: Vec<_> = index.regex_domains.slice(start..end).iter().collect();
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
fn encode_set(builder: &dense::Builder, patterns: &[&str], bytes: &mut Vec<u8>) {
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

fn decode<'a>(mut bytes: &'a [u8], index: &SiteIndex<'_>) -> Result<Matchers<'a>, GeoDataError> {
	let cuts = boundaries(index);
	let patterns = &index.regex_domains;
	let mut tables = Vec::new();
	let mut offsets = vec![0; patterns.len() + 1];
	let mut i = 0;
	while i < patterns.len() {
		let (n, section) = wire::SectionFmt.parse(&bytes).map_err(|_| GeoDataError::Truncated)?;
		bytes = &bytes[n..];
		let table = section.data;
		let (matcher, count) = if table.is_empty() {
			(Matcher::Fallback(compile_regex(patterns.get(i))?), 1)
		} else {
			let (dfa, used) = dense::DFA::from_bytes(table).map_err(|e| GeoDataError::Validate(e.to_string()))?;
			let count = dfa.pattern_len();
			if used != table.len() || count == 0 || count > patterns.len() - i || cuts[i + 1..i + count].contains(&true) {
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
