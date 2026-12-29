//! Scalar queries over validated blocks. Selector binding lives in
//! `binding`, and priority across multiple selectors lives in `ordered`.
use std::{
	cell::{Cell, OnceCell},
	net::IpAddr,
	ops::Range,
	sync::Arc,
};

use arrayvec::ArrayString;

use crate::{
	GeoData,
	automata::SiteView,
	blocks::{BlockId, CountryRow, GroupId, SiteBlock},
	ranges,
	snapshot::*,
};

mod binding;
pub(crate) mod ordered;
mod search;
mod validate;

pub use binding::BoundRuleSet;

/// One host shared across GeoSite rules. Normalization is lazy so other
/// matchers and DNS resolution can still use the original spelling.
pub struct GeoSiteDomain<'a> {
	original: &'a str,
	state: Cell<DomainState<'a>>,
	folded: OnceCell<Folded>,
}

// Keep classification small so a borrowed host never moves the folding buffer.
#[derive(Clone, Copy)]
enum DomainState<'a> {
	Unchecked,
	Invalid,
	Borrowed(&'a str),
	Fold(&'a str),
}

// A DNS name without its final root dot fits in 253 bytes. Preserve the
// existing behavior for longer inputs accepted by the standalone matcher.
#[expect(
	clippy::large_enum_variant,
	reason = "boxing the inline buffer would allocate on every mixed-case query"
)]
enum Folded {
	Inline(ArrayString<253>),
	Long(String),
}

impl<'a> GeoSiteDomain<'a> {
	pub fn new(original: &'a str) -> Self {
		Self {
			original,
			state: Cell::new(DomainState::Unchecked),
			folded: OnceCell::new(),
		}
	}

	pub fn original(&self) -> &'a str {
		self.original
	}

	#[inline]
	pub(crate) fn normalized(&self) -> Option<&str> {
		let host = match self.state.get() {
			DomainState::Invalid => return None,
			DomainState::Borrowed(host) => return Some(host),
			DomainState::Fold(host) => host,
			DomainState::Unchecked => {
				let host = self.original.strip_suffix('.').unwrap_or(self.original);
				if host.is_empty() || host.ends_with('.') {
					self.state.set(DomainState::Invalid);
					return None;
				}
				if !has_ascii_uppercase(host) {
					self.state.set(DomainState::Borrowed(host));
					return Some(host);
				}
				self.state.set(DomainState::Fold(host));
				host
			}
		};
		Some(self.folded.get_or_init(|| Folded::new(host)).as_str())
	}
}

// Use bitwise OR within each block so the compiler can check eight bytes
// together. Only ASCII matters, even when a block splits a UTF-8 code point.
fn has_ascii_uppercase(host: &str) -> bool {
	let (blocks, tail) = host.as_bytes().as_chunks::<8>();
	blocks
		.iter()
		.any(|block| block.iter().fold(false, |found, b| found | b.is_ascii_uppercase()))
		|| tail.iter().any(u8::is_ascii_uppercase)
}

impl Folded {
	fn new(host: &str) -> Self {
		if let Ok(mut buf) = ArrayString::from(host) {
			buf.make_ascii_lowercase();
			Self::Inline(buf)
		} else {
			Self::Long(host.to_ascii_lowercase())
		}
	}

	fn as_str(&self) -> &str {
		match self {
			Self::Inline(host) => host.as_str(),
			Self::Long(host) => host,
		}
	}
}

/// A category and its attribute filters resolved against one immutable
/// snapshot.
pub struct GeoSite {
	db: Arc<GeoData>,
	block: Arc<SiteBlock>,
	index: BlockId,
	groups: Box<[GroupId]>,
}

/// A country or ASN index kept together with the snapshot that owns it.
pub struct GeoIp {
	row: CountryRow,
	block: Arc<crate::blocks::IpBlock>,
	db: Arc<GeoData>,
	index: BlockId,
}

// Compiled ACLs can print their bindings without dumping the backing database.
impl std::fmt::Debug for GeoSite {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.debug_struct("GeoSite")
			.field("index", &self.index)
			.field("groups", &self.groups)
			.finish_non_exhaustive()
	}
}

impl std::fmt::Debug for GeoIp {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.debug_struct("GeoIp")
			.field("index", &self.index)
			.field("row", &self.row)
			.finish_non_exhaustive()
	}
}

impl SiteBlock {
	pub(crate) fn contains(&self, selector: &str, domain: &str) -> bool {
		let view = self.borrow_dependent();
		view.index
			.contains_with(selector, domain, |range, host| view.regex_matches(range, host))
	}
}

impl SiteView<'_> {
	pub(crate) fn group_matches(&self, row: usize, host: &GeoSiteDomain<'_>) -> bool {
		self.index
			.group_matches(&self.index.categories.at(row), host, &|range, h| self.regex_matches(range, h))
	}

	fn pattern_matches(&self, row: usize, host: &GeoSiteDomain<'_>) -> bool {
		self.index
			.pattern_matches(&self.index.categories.at(row), host, &|range, h| self.regex_matches(range, h))
	}
}

impl GeoSite {
	pub fn contains(&self, domain: &GeoSiteDomain<'_>) -> bool {
		let view = self.block.borrow_dependent();
		self.groups.iter().any(|&i| view.group_matches(i.0, domain))
	}
}

impl GeoIp {
	fn bind(db: &Arc<GeoData>, selection: crate::blocks::IpSelection<'_>) -> Self {
		Self {
			db: Arc::clone(db),
			index: selection.index,
			block: Arc::clone(selection.block),
			row: selection.row,
		}
	}

	pub fn contains(&self, ip: IpAddr) -> bool {
		self.block.index().contains_at(self.row.0, ip)
	}
}

impl SiteIndex<'_> {
	/// For repeated queries use GeoData::geosite_lookup, which keeps the
	/// compiled expressions for the lifetime of the mapping.
	#[cfg(all(test, feature = "dat"))]
	pub fn contains(&self, category: &str, domain: &str) -> bool {
		self.contains_with(category, domain, |i, host| {
			self.regex_domains
				.slice(i)
				.iter()
				.any(|p| crate::compile_regex(p).is_ok_and(|re| re.is_match(host)))
		})
	}

	pub(crate) fn contains_with(&self, selector: &str, domain: &str, regex_match: impl Fn(Range<usize>, &str) -> bool) -> bool {
		let Some(mut groups) = self.groups(selector) else {
			return false;
		};
		let domain = GeoSiteDomain::new(domain);
		groups.any(|i| self.group_matches(&self.categories.at(i), &domain, &regex_match))
	}

	// Shared with one-off lookups so attribute filtering has a single
	// definition.
	fn groups<'a>(&'a self, selector: &'a str) -> Option<impl Iterator<Item = usize> + 'a> {
		let mut parts = selector.split('@').map(str::trim);
		let category = parts.next().filter(|key| !key.is_empty())?;
		let attrs = parts.filter(|key| !key.is_empty());
		let mut idx = binary_search_cat(self, category)?;
		// Binary search may return any group with this name.
		let name = self.name(&self.categories.at(idx));
		while idx > 0 && self.name(&self.categories.at(idx - 1)) == name {
			idx -= 1;
		}
		Some(
			(idx..self.categories.len())
				.take_while(move |&i| self.name(&self.categories.at(i)) == name)
				.filter(move |&i| {
					let c = &self.categories.at(i);
					let start = c.attr_start as usize;
					let keys = self.attributes.slice(start..start + c.attr_len as usize);
					attrs.clone().all(|key| keys.iter().any(|a| a.eq_ignore_ascii_case(key)))
				}),
		)
	}

	fn group_matches(
		&self,
		cat: &Category,
		domain: &GeoSiteDomain<'_>,
		regex_match: &impl Fn(Range<usize>, &str) -> bool,
	) -> bool {
		let literal = (cat.exact_len != 0 || cat.suffix_len != 0)
			&& domain.normalized().is_some_and(|host| {
				binary_search_str(&self.exact_domains, cat.exact_start as usize, cat.exact_len as usize, host).is_some()
					|| suffix_match(&self.suffix_domains, cat.suffix_start as usize, cat.suffix_len as usize, host)
			});
		literal || self.pattern_matches(cat, domain, regex_match)
	}

	fn pattern_matches(
		&self,
		cat: &Category,
		domain: &GeoSiteDomain<'_>,
		regex_match: &impl Fn(Range<usize>, &str) -> bool,
	) -> bool {
		let folded = (cat.keyword_len != 0 || cat.regex_len != 0)
			&& domain.normalized().is_some_and(|host| {
				keyword_match(
					&self.keyword_domains,
					cat.keyword_start as usize,
					cat.keyword_len as usize,
					host,
				) || (cat.regex_len != 0 && regex_match(cat.normalized_regexes(), host))
			});
		folded
			|| (cat.original_regex_len != 0 && regex_match(cat.original_regexes(), wind_rule::policy_domain(domain.original())))
	}
}

/// Case-insensitive binary search over the uppercase-stored category names.
fn binary_search_cat(index: &SiteIndex<'_>, name: &str) -> Option<usize> {
	search::find(0, index.categories.len(), |i| {
		cmp_tag(index.name(&index.categories.at(i)), name)
	})
}

// Snapshot tags are uppercase. Fold only the query bytes we actually compare.
pub(crate) fn cmp_tag(stored: &str, query: &str) -> std::cmp::Ordering {
	stored.bytes().cmp(query.bytes().map(|b| b.to_ascii_uppercase()))
}

fn binary_search_str(v: &Strings<'_>, start: usize, len: usize, needle: &str) -> Option<usize> {
	search::find(start, start + len, |i| v.bytes(i).cmp(needle.as_bytes()))
}

/// Matches `domain` against a v2ray "Domain" (suffix) list: the domain itself,
/// or any parent reached by stripping leading labels. `domain` must already be
/// lowercase.
fn suffix_match(v: &Strings<'_>, start: usize, len: usize, domain: &str) -> bool {
	if len == 0 {
		return false;
	}
	search::any_suffix(domain.as_bytes(), |offset| {
		binary_search_str(v, start, len, &domain[offset..]).is_some()
	})
}

/// Matches `domain` (already lowercase) against a v2ray "Plain" keyword list.
fn keyword_match(v: &Strings<'_>, start: usize, len: usize, domain: &str) -> bool {
	if len == 0 {
		return false;
	}
	let end = start + len;
	(start..end).any(|i| domain.contains(v.get(i)))
}

impl IpIndex<'_> {
	pub(crate) fn contains_at(&self, idx: usize, ip: IpAddr) -> bool {
		let c = self.countries.at(idx);
		let check_v4 = |slice: Range<usize>, addr| range_contains_v4(self.v4_ranges, slice.start, slice.len(), addr);
		match ip {
			IpAddr::V4(v4) => check_v4(c.ipv4(), v4.to_bits()),
			IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
				Some(v4) => check_v4(c.ipv4(), v4.to_bits()) || check_v4(c.mapped(), v4.to_bits()),
				None => range_contains_v6(self.v6_ranges, c.v6_start as usize, c.v6_len as usize, v6.to_bits()),
			},
		}
	}
}

/// Case-insensitive binary search over the uppercase-stored country names.
#[cfg(test)]
fn binary_search_country(index: &IpIndex<'_>, name: &str) -> Option<usize> {
	search::find(0, index.countries.len(), |i| {
		cmp_tag(index.countries.at(i).name.get(index.pool), name)
	})
}

/// Snapshot validation checked these slice bounds and the order of its decoded
/// intervals.
fn range_contains_v4(ranges: crate::wire::Table<'_, V4>, start: usize, len: usize, addr: u32) -> bool {
	ranges::v4::contains(start, start + len, addr, |i| {
		let [lo, hi] = ranges.at(i);
		(lo, hi)
	})
}

fn range_contains_v6(ranges: crate::wire::Table<'_, V6>, start: usize, len: usize, addr: u128) -> bool {
	ranges::v6::contains(start, start + len, addr, |i| {
		let [lo, hi] = ranges.at(i);
		(lo, hi)
	})
}

#[cfg(test)]
mod tests {
	use super::{validate::check_domain_order, *};

	#[test]
	fn host_normalization_is_lazy_and_reused() {
		let lower = GeoSiteDomain::new("mail.example.");
		assert!(matches!(lower.state.get(), DomainState::Unchecked));
		assert_eq!(lower.normalized(), Some("mail.example"));
		assert!(matches!(lower.state.get(), DomainState::Borrowed(_)));
		assert!(lower.folded.get().is_none());
		assert_eq!(lower.normalized().unwrap().as_ptr(), lower.original().as_ptr());
		let mixed = GeoSiteDomain::new("Mail.Example.");
		let first = mixed.normalized().unwrap();
		assert_eq!(first, "mail.example");
		assert!(matches!(mixed.state.get(), DomainState::Fold(_)));
		assert_eq!(first.as_ptr(), mixed.normalized().unwrap().as_ptr());
		assert_eq!(mixed.original(), "Mail.Example.");
		for bad in ["", ".", "mail.example.."] {
			let key = GeoSiteDomain::new(bad);
			assert!(key.normalized().is_none());
			assert!(matches!(key.state.get(), DomainState::Invalid));
			assert!(key.normalized().is_none());
			assert!(key.folded.get().is_none());
		}
	}

	#[test]
	fn uppercase_scan_matches_scalar_check_at_block_boundaries() {
		for prefix in 0..=16 {
			for marker in ["A", "Z", "@", "[", "a", "É", "中"] {
				for suffix in ["", ".example"] {
					let host = format!("{}{marker}{suffix}", "x".repeat(prefix));
					assert_eq!(
						has_ascii_uppercase(&host),
						host.bytes().any(|b| b.is_ascii_uppercase()),
						"{host}"
					);
				}
			}
		}
	}

	#[test]
	fn inline_folding_respects_byte_capacity_and_preserves_non_ascii() {
		for n in [253, 254] {
			let host = format!("É{}.", "A".repeat(n - 2));
			let key = GeoSiteDomain::new(&host);
			assert_eq!(key.normalized().unwrap(), host[..n].to_ascii_lowercase());
			assert_eq!(matches!(key.folded.get(), Some(Folded::Inline(_))), n == 253);
			assert_eq!(matches!(key.folded.get(), Some(Folded::Long(_))), n == 254);
		}
	}

	/// Serialise a name list into the archived representation the queries
	/// binary-search, so the tests exercise the archived bytes rather than the
	/// live `Vec<String>`.
	fn archived_domains(names: &[&str]) -> Vec<u8> {
		GeoSiteIndex {
			exact_domains: names.iter().map(|s| s.to_string()).collect(),
			..Default::default()
		}
		.encode()
		.unwrap()
	}

	fn domains(bytes: &[u8]) -> Strings<'_> {
		SiteIndex::parse(bytes).unwrap().exact_domains
	}

	#[rustfmt::skip]
	/* Exercise the archive adapter's exact diagnostic when the first violation follows an ordered prefix.
	 * Origin Rust: <none; new executable code>
	 */
	#[test]
	fn domain_order_reports_the_first_nonascending_pair_in_the_slice() {
		let bytes = archived_domains(&["z", "", "a", "é", "é", "b", "a", "x\ny", "a"]);
		let names = &domains(&bytes);
		for slice in [0..0, 3..4, 1..4, 8..9, 9..9] {
			assert_eq!(check_domain_order(names, slice, "domains"), Ok(()));
		}
		for (slice, expected) in [
			(1..7, r#"domains not sorted: "é" before "é""#),
			(3..7, r#"domains not sorted: "é" before "é""#),
			(4..7, r#"domains not sorted: "é" before "b""#),
			(7..9, r#"domains not sorted: "x\ny" before "a""#),
		] {
			assert_eq!(check_domain_order(names, slice, "domains"), Err(expected.to_owned()));
		}
	}

	#[test]
	fn ipv4_search_matches_scan_in_every_country_slice() {
		let max = u32::MAX;
		let intervals = [(0, 2), (3, 4), (7, 7), (max - 1, max)];
		let native: Vec<_> = intervals.iter().map(|&(start, end)| RangeV4 { start, end }).collect();
		let bytes = GeoIpIndex {
			countries: vec![],
			v4_ranges: native,
			v6_ranges: vec![],
		}
		.encode()
		.unwrap();
		let archive = IpIndex::parse(&bytes).unwrap().v4_ranges;
		for start in 0..=intervals.len() {
			for end in start..=intervals.len() {
				for ip in [0, 1, 2, 3, 4, 5, 6, 7, 8, max - 2, max - 1, max] {
					let expected = intervals[start..end].iter().any(|&(lo, hi)| lo <= ip && ip <= hi);
					assert_eq!(range_contains_v4(archive, start, end - start, ip), expected);
				}
			}
		}
	}

	/// Independent oracle for the search: a plain linear scan, not the binary
	/// search under test.
	fn linear_scan(v: &Strings<'_>, start: usize, len: usize, needle: &str) -> Option<usize> {
		(start..start + len).find(|&i| i < v.len() && v.get(i) == needle)
	}

	/// Independent oracle for suffix matching: the searched entries intersected
	/// with the candidate suffixes of `domain`.
	fn suffix_model(v: &Strings<'_>, start: usize, len: usize, domain: &str) -> bool {
		if len == 0 {
			return false;
		}
		let mut candidates = vec![domain];
		for (i, &b) in domain.as_bytes().iter().enumerate() {
			if b == b'.' {
				candidates.push(&domain[i + 1..]);
			}
		}
		(start..start + len).any(|i| candidates.contains(&v.get(i)))
	}

	#[test]
	fn binary_search_str_finds_the_needle_inside_the_slice() {
		let bytes = archived_domains(&["a.example", "b.example", "c.example"]);
		let v = &domains(&bytes);

		assert_eq!(binary_search_str(v, 0, 3, "a.example"), Some(0));
		assert_eq!(binary_search_str(v, 0, 3, "b.example"), Some(1));
		assert_eq!(binary_search_str(v, 0, 3, "c.example"), Some(2));
		assert_eq!(binary_search_str(v, 0, 3, "d.example"), None);
	}

	#[test]
	fn binary_search_str_only_searches_the_given_slice() {
		let bytes = archived_domains(&["a.example", "b.example", "c.example", "d.example"]);
		let v = &domains(&bytes);

		// A search over the middle slice sees neither of its neighbours, even
		// though both are present in the backing vector.
		assert_eq!(binary_search_str(v, 1, 2, "b.example"), Some(1));
		assert_eq!(binary_search_str(v, 1, 2, "c.example"), Some(2));
		assert_eq!(binary_search_str(v, 1, 2, "a.example"), None);
		assert_eq!(binary_search_str(v, 1, 2, "d.example"), None);
	}

	#[test]
	fn binary_search_str_matches_a_linear_scan_on_every_slice() {
		let names = ["a.example", "b.example", "c.example", "d.example", "e.example"];
		let bytes = archived_domains(&names);
		let v = &domains(&bytes);
		let mut needles: Vec<&str> = names.to_vec();
		needles.extend(["f.example", "A.example", ""]);

		// Exhaustive comparison against the linear oracle: this pins the
		// slice-bounded contract the suffix matcher now relies on directly.
		for start in 0..=names.len() {
			for len in 0..=(names.len() - start) {
				for needle in &needles {
					let expected = linear_scan(v, start, len, needle);
					assert_eq!(
						binary_search_str(v, start, len, needle),
						expected,
						"start={start} len={len} needle={needle:?}"
					);
				}
			}
		}
	}

	#[test]
	fn an_empty_or_inverted_slice_is_a_miss_instead_of_a_panic() {
		let bytes = archived_domains(&["a.example", "b.example"]);
		let v = &domains(&bytes);

		// The builder never records an empty slice, but a malformed cache can;
		// both queries must answer "no match" rather than index past the end.
		assert_eq!(binary_search_str(v, 0, 0, "a.example"), None);
		assert_eq!(binary_search_str(v, 2, 0, "b.example"), None);
		assert_eq!(binary_search_str(v, 5, 0, "a.example"), None);
		assert!(!suffix_match(v, 0, 0, "a.example"));
		assert!(!suffix_match(v, 2, 0, "b.example"));
	}


	#[test]
	fn duplicate_country_names_keep_the_existing_midpoint_selection() {
		let countries: Vec<_> = ["A", "US", "US", "US", "Z"]
			.into_iter()
			.map(|name| CountryInfo {
				name: name.into(),
				v4_start: 0,
				v4_len: 0,
				mapped_len: 0,
				v6_start: 0,
				v6_len: 0,
			})
			.collect();
		let bytes = GeoIpIndex {
			countries,
			v4_ranges: vec![],
			v6_ranges: vec![],
		}
		.encode()
		.unwrap();
		let archive = &IpIndex::parse(&bytes).unwrap();
		assert_eq!(binary_search_country(archive, "us"), Some(2));
	}

	#[test]
	fn suffix_boundaries_preserve_utf8_and_empty_labels() {
		let bytes = archived_domains(&["", ".example", "example", "例子"]);
		let v = &domains(&bytes);
		assert!(suffix_match(v, 3, 1, "前缀.例子"));
		assert!(!suffix_match(v, 3, 1, "前缀例子"));
		assert!(suffix_match(v, 1, 1, "host..example"));
		assert!(suffix_match(v, 0, 1, "host."));
		assert!(suffix_match(v, 0, 1, ""));
	}

	#[test]
	fn suffix_membership_covers_the_domain_and_its_parent_labels() {
		let bytes = archived_domains(&["com", "example.com", "other.example"]);
		let v = &domains(&bytes);

		// The full domain is a candidate, and every label boundary yields a
		// parent candidate.
		assert!(suffix_match(v, 0, 3, "example.com"));
		assert!(suffix_match(v, 0, 3, "mail.example.com"));
		assert!(suffix_match(v, 0, 3, "com"));
		assert!(suffix_match(v, 0, 3, "a.b.other.example"));
		// A parent that is not an entry on its own is still a miss.
		assert!(!suffix_match(v, 0, 3, "example.net"));
		// "ple.com" is not an entry, but stripping its first label yields the
		// stored "com" entry, so the suffix rule matches it.
		assert!(suffix_match(v, 0, 3, "ple.com"));
		// Only suffixes inside the requested slice count.
		assert!(!suffix_match(v, 1, 1, "com"));
		assert!(suffix_match(v, 1, 1, "example.com"));
		assert!(suffix_match(v, 1, 1, "mail.example.com"));
	}

	#[test]
	fn suffix_matching_agrees_with_the_candidate_suffix_model() {
		// Ascending order, as the builder writes and `validate_offsets`
		// enforces: the binary search is only meaningful on sorted slices.
		let names = ["a.example", "b.example", "c.example", "d.example"];
		let bytes = archived_domains(&names);
		let v = &domains(&bytes);
		let queries = [
			"a.example",
			"b.example",
			"mail.b.example",
			"a.b.example",
			"x.a.example",
			"example",
			"c.d.example",
			"e.example",
			"a.example.net",
			"",
		];

		for start in 0..=names.len() {
			for len in 0..=(names.len() - start) {
				for query in &queries {
					let expected = suffix_model(v, start, len, query);
					assert_eq!(
						suffix_match(v, start, len, query),
						expected,
						"start={start} len={len} query={query:?}"
					);
				}
			}
		}
	}
}
