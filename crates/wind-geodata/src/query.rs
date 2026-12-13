use std::{
	cell::{Cell, OnceCell},
	net::IpAddr,
	ops::Range,
	sync::Arc,
};

use arrayvec::ArrayString;
use rkyv::{Archived, vec::ArchivedVec};
#[cfg(verus_only)]
use vstd::prelude::*;

use crate::{GeoData, GeoDataError, automata::SiteView, blocks::SiteBlock, ranges, snapshot::*};

#[cfg(verus_only)]
mod lookup_order;
pub(crate) mod ordered;
mod search;

impl ArchivedRangeV4 {
	fn bounds(&self) -> (u32, u32) {
		(self.start.to_native(), self.end.to_native())
	}
}

impl ArchivedRangeV6 {
	fn bounds(&self) -> (u128, u128) {
		(self.start.to_native(), self.end.to_native())
	}
}

impl ArchivedGeoDataSnapshot {
	/// Verify every category/country slice `[start, start + len)` lies within
	/// its backing vector, that the name lists are sorted for the binary
	/// searches, and that each domain/range slice itself carries the order the
	/// queries rely on. rkyv's structural check does not cover these
	/// application-level invariants, so a corrupt or bit-flipped cache that
	/// still passes it could otherwise drive an out-of-bounds index panic on
	/// every query (DoS) or, for an unordered slice, silently answer with wrong
	/// match results.
	pub fn validate_offsets(&self) -> Result<(), String> {
		self.geosite.validate_offsets()?;
		self.geoip.validate_offsets()
	}
}

impl ArchivedGeoSiteIndex {
	pub(crate) fn validate_offsets(&self) -> Result<(), String> {
		let gs = self;
		let (ex, sf, kw) = (gs.exact_domains.len(), gs.suffix_domains.len(), gs.keyword_domains.len());
		let mut prev: Option<&str> = None;
		for c in gs.categories.iter() {
			let exact = check_slice(c.exact_start.to_native(), c.exact_len.to_native(), ex, "geosite exact")?;
			#[rustfmt::skip]
			/* The archive adapter supplies the string comparator and formats the exact-domain error.
			 * Origin Rust: check_ascending(&gs.exact_domains, exact, "geosite exact domains")?;
			 */
			check_domain_order(&gs.exact_domains, exact, "geosite exact domains")?;
			let suffix = check_slice(c.suffix_start.to_native(), c.suffix_len.to_native(), sf, "geosite suffix")?;
			#[rustfmt::skip]
			/* The archive adapter supplies the string comparator and formats the suffix-domain error.
			 * Origin Rust: check_ascending(&gs.suffix_domains, suffix, "geosite suffix domains")?;
			 */
			check_domain_order(&gs.suffix_domains, suffix, "geosite suffix domains")?;
			let keyword = check_slice(c.keyword_start.to_native(), c.keyword_len.to_native(), kw, "geosite keyword")?;
			#[rustfmt::skip]
			/* The archive adapter supplies the string comparator and formats the keyword-domain error.
			 * Origin Rust: check_ascending(&gs.keyword_domains, keyword, "geosite keyword domains")?;
			 */
			check_domain_order(&gs.keyword_domains, keyword, "geosite keyword domains")?;
			let regex = check_slice(
				c.regex_start.to_native(),
				c.regex_len.to_native(),
				gs.regex_domains.len(),
				"geosite regex",
			)?;
			check_domain_order(&gs.regex_domains, regex, "geosite regex domains")?;
			let name = c.name.as_str();
			if let Some(p) = prev
				&& p > name
			{
				return Err(format!("geosite categories not sorted: {p:?} before {name:?}"));
			}
			prev = Some(name);
		}

		Ok(())
	}
}

impl ArchivedGeoIpIndex {
	pub(crate) fn validate_offsets(&self) -> Result<(), String> {
		let gi = self;
		let (v4, v6) = (gi.v4_ranges.len(), gi.v6_ranges.len());
		let mut prev: Option<&str> = None;
		for c in gi.countries.iter() {
			let v4_slice = check_slice(c.v4_start.to_native(), c.v4_len.to_native(), v4, "geoip v4")?;
			ranges::v4::validate(v4_slice.start, v4_slice.end, |i| gi.v4_ranges[i].bounds())
				.map_err(|e| e.message("geoip v4"))?;
			let v6_slice = check_slice(c.v6_start.to_native(), c.v6_len.to_native(), v6, "geoip v6")?;
			ranges::v6::validate(v6_slice.start, v6_slice.end, |i| gi.v6_ranges[i].bounds())
				.map_err(|e| e.message("geoip v6"))?;
			let name = c.name.as_str();
			if let Some(p) = prev
				&& p > name
			{
				return Err(format!("geoip countries not sorted: {p:?} before {name:?}"));
			}
			prev = Some(name);
		}
		Ok(())
	}
}

/// Validate a `[start, start + len)` slice against a backing vector length and
/// return it as a `usize` range for the caller's ordering check.
fn check_slice(start: u32, len: u32, total: usize, what: &str) -> Result<Range<usize>, String> {
	search::checked_slice(start, len, total).map_err(|error| match error {
		search::SliceError::Overflow => format!("{what} slice offset overflow"),
		search::SliceError::OutOfBounds(end) => format!("{what} slice [{start}, {end}) out of bounds (backing len {total})"),
	})
}

/// Verify one category's slice of domain names is strictly ascending. The
/// builder sorts and dedups every list and the queries binary-search it, so an
/// out-of-order slice would silently miss entries instead of failing.
#[rustfmt::skip]
fn check_domain_order(v: &ArchivedVec<Archived<String>>, slice: Range<usize>, what: &str) -> Result<(), String> {
	/* vstd has no model for rkyv string access or diagnostic formatting. Supply Rust's strict comparison
	 * to the checked scan and format the same first offending pair at the archive boundary.
	 * Origin Rust:
	 * let mut prev: Option<&str> = None;
	 * for i in slice {
	 *     let cur = v[i].as_str();
	 *     if let Some(p) = prev && p >= cur {
	 *         return Err(format!("{what} not sorted: {p:?} before {cur:?}"));
	 *     }
	 *     prev = Some(cur);
	 * }
	 * Ok(())
	 */
	check_ascending(v.as_slice(), slice, |a, b| a.as_str() < b.as_str()).map_err(|i| {
		let p = v[i - 1].as_str();
		let cur = v[i].as_str();
		format!("{what} not sorted: {p:?} before {cur:?}")
	})
}

vstd::prelude::verus! {

spec fn ascending_at<T, F: Fn(&T, &T) -> bool>(names: Seq<T>, less: F, i: int) -> bool {
	call_ensures(less, (&names[i - 1], &names[i]), true)
}

spec fn comparable<T, F: Fn(&T, &T) -> bool>(less: F) -> bool {
	&&& forall|a: &T, b: &T| #[trigger] call_requires(less, (a, b))
	&&& forall|a: &T, b: &T| #[trigger] call_ensures(less, (a, b), false) ==> !call_ensures(less, (a, b), true)
}

spec fn strictly_ascending<T, F: Fn(&T, &T) -> bool>(names: Seq<T>, less: F, start: usize, end: usize) -> bool {
	forall|i: int| start < i < end ==> #[trigger] ascending_at(names, less, i)
}

/* The verified loop uses a slice and a comparator so it can check adjacent elements without rkyv specifications.
 * Origin Rust: <none; new executable code>
 */
fn check_ascending<T, F: Fn(&T, &T) -> bool>(names: &[T], slice: Range<usize>, less: F) -> (result: Result<(), usize>)
	requires
		slice.start <= slice.end <= names.len(),
		comparable::<T, F>(less),
	ensures
		result.is_ok() == strictly_ascending(names@, less, slice.start, slice.end),
		result matches Err(i) ==> {
			&&& slice.start < i < slice.end
			&&& strictly_ascending(names@, less, slice.start, i)
			&&& !ascending_at(names@, less, i as int)
		},
{
	for i in slice.start..slice.end
		invariant
			slice.start <= i <= slice.end <= names.len(),
			comparable::<T, F>(less),
			strictly_ascending(names@, less, slice.start, i),
	{
		if i > slice.start && !less(&names[i - 1], &names[i]) {
			assert(!ascending_at(names@, less, i as int));
			return Err(i);
		}
	}
	Ok(())
}

}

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
	index: usize,
	groups: Box<[usize]>,
}

/// Both sides of a named set use the same indexes as DAT selectors.
#[derive(Clone, Debug)]
pub struct BoundRuleSet {
	pub domains: Option<Arc<GeoSite>>,
	pub networks: Option<Arc<GeoIp>>,
}

impl BoundRuleSet {
	pub fn contains(&self, domain: Option<&GeoSiteDomain<'_>>, ip: Option<IpAddr>) -> bool {
		self.domains.as_ref().zip(domain).is_some_and(|(site, d)| site.contains(d))
			|| self.networks.as_ref().zip(ip).is_some_and(|(net, ip)| net.contains(ip))
	}
}

/// A country or ASN index kept together with the snapshot that owns it.
pub struct GeoIp {
	row: usize,
	block: Arc<crate::blocks::IpBlock>,
	db: Arc<GeoData>,
	index: usize,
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

impl GeoData {
	/// A missing tag is distinct from an invalid block. Policies must
	/// propagate errors before compiling rules (especially negations).
	pub fn try_bind_geosite(self: &Arc<Self>, selector: &str) -> Result<Option<GeoSite>, GeoDataError> {
		let Some((index, block)) = self.site(selector)? else {
			return Ok(None);
		};
		let Some(groups) = block.index().groups(selector) else {
			return Ok(None);
		};
		let groups: Box<[_]> = groups.collect();
		Ok((!groups.is_empty()).then(|| GeoSite {
			db: Arc::clone(self),
			index,
			block: Arc::clone(block),
			groups,
		}))
	}

	pub fn try_bind_geoip(self: &Arc<Self>, tag: &str) -> Result<Option<GeoIp>, GeoDataError> {
		Ok(self.country(tag)?.map(|selected| GeoIp::bind(self, selected)))
	}

	pub fn try_bind_asn(self: &Arc<Self>, number: u32) -> Result<Option<GeoIp>, GeoDataError> {
		Ok(self.asn(number)?.map(|selected| GeoIp::bind(self, selected)))
	}

	pub fn try_asn_lookup(&self, number: u32, ip: IpAddr) -> Result<bool, GeoDataError> {
		Ok(self.asn(number)?.is_some_and(|selection| selection.contains(ip)))
	}

	pub fn asn_lookup(&self) -> impl Fn(u32, IpAddr) -> bool + '_ {
		|number, ip| self.try_asn_lookup(number, ip).unwrap_or(false)
	}

	// The destination-only API cannot represent inversion or missing flow
	// fields. In particular, a missing port must not turn NOT(port) into a hit.
	fn require_union(&self, name: &str) -> Result<(), GeoDataError> {
		if self.program(name)?.is_some() {
			return Err(GeoDataError::Validate(format!(
				"RULE-SET {name} requires a flow context, use try_bind_rule_program"
			)));
		}
		Ok(())
	}

	pub fn try_bind_rule_set(self: &Arc<Self>, name: &str) -> Result<Option<BoundRuleSet>, GeoDataError> {
		self.require_union(name)?;
		let domains = self.set_site(name)?.map(|(index, block)| {
			Arc::new(GeoSite {
				db: Arc::clone(self),
				block: Arc::clone(block),
				index,
				groups: (0..block.index().categories.len()).collect(),
			})
		});
		let networks = self.set_ip(name)?.map(|selected| Arc::new(GeoIp::bind(self, selected)));
		Ok((domains.is_some() || networks.is_some()).then_some(BoundRuleSet { domains, networks }))
	}

	pub fn try_rule_set_lookup(&self, name: &str, domain: Option<&str>, ip: Option<IpAddr>) -> Result<bool, GeoDataError> {
		self.require_union(name)?;
		let site = self.set_site(name)?;
		let net = self.set_ip(name)?;
		Ok(site.zip(domain).is_some_and(|((_, block), host)| block.contains(name, host))
			|| net.zip(ip).is_some_and(|(selection, ip)| selection.contains(ip)))
	}

	pub fn rule_set_lookup(&self) -> impl Fn(&str, Option<&str>, Option<IpAddr>) -> bool + '_ {
		|name, domain, ip| self.try_rule_set_lookup(name, domain, ip).unwrap_or(false)
	}

	/// Returns None for missing or invalid data. Policy compilers should use
	/// try_bind_geosite.
	pub fn bind_geosite(self: &Arc<Self>, selector: &str) -> Option<GeoSite> {
		self.try_bind_geosite(selector).ok().flatten()
	}

	/// Returns None for missing or invalid data. Policy compilers should use
	/// try_bind_geoip.
	pub fn bind_geoip(self: &Arc<Self>, country: &str) -> Option<GeoIp> {
		self.try_bind_geoip(country).ok().flatten()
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
	pub(crate) fn group_matches(&self, row: usize, host: &str) -> bool {
		self.index
			.group_matches(&self.index.categories[row], host, &|range, h| self.regex_matches(range, h))
	}

	fn pattern_matches(&self, row: usize, host: &str) -> bool {
		self.index
			.pattern_matches(&self.index.categories[row], host, &|range, h| self.regex_matches(range, h))
	}
}

impl GeoSite {
	pub fn contains(&self, domain: &GeoSiteDomain<'_>) -> bool {
		let Some(host) = domain.normalized() else { return false };
		let view = self.block.borrow_dependent();
		self.groups.iter().any(|&i| view.group_matches(i, host))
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
		self.block.index().contains_at(self.row, ip)
	}
}

impl ArchivedGeoSiteIndex {
	/// For repeated queries use GeoData::geosite_lookup, which keeps the
	/// compiled expressions for the lifetime of the mapping.
	pub fn contains(&self, category: &str, domain: &str) -> bool {
		self.contains_with(category, domain, |i, host| {
			self.regex_domains[i]
				.iter()
				.any(|p| crate::compile_regex(p.as_str()).is_ok_and(|re| re.is_match(host)))
		})
	}

	pub(crate) fn contains_with(&self, selector: &str, domain: &str, regex_match: impl Fn(Range<usize>, &str) -> bool) -> bool {
		let Some(mut groups) = self.groups(selector) else {
			return false;
		};
		let domain = GeoSiteDomain::new(domain);
		let Some(host) = domain.normalized() else { return false };
		groups.any(|i| self.group_matches(&self.categories[i], host, &regex_match))
	}

	// Shared with one-off lookups so attribute filtering has a single
	// definition.
	fn groups<'a>(&'a self, selector: &'a str) -> Option<impl Iterator<Item = usize> + 'a> {
		let mut parts = selector.split('@').map(str::trim);
		let category = parts.next().filter(|key| !key.is_empty())?;
		let attrs = parts.filter(|key| !key.is_empty());
		let mut idx = binary_search_cat(&self.categories, category)?;
		// Binary search may return any group with this name.
		let name = self.categories[idx].name.as_str();
		while idx > 0 && self.categories[idx - 1].name.as_str() == name {
			idx -= 1;
		}
		Some(
			(idx..self.categories.len())
				.take_while(move |&i| self.categories[i].name.as_str() == name)
				.filter(move |&i| {
					let keys = &self.categories[i].attributes;
					attrs
						.clone()
						.all(|key| keys.iter().any(|a| a.as_str().eq_ignore_ascii_case(key)))
				}),
		)
	}

	pub(crate) fn group_matches(
		&self,
		cat: &ArchivedCategoryInfo,
		domain: &str,
		regex_match: &impl Fn(Range<usize>, &str) -> bool,
	) -> bool {
		let exact_start = cat.exact_start.to_native() as usize;
		let exact_len = cat.exact_len.to_native() as usize;
		if binary_search_str(&self.exact_domains, exact_start, exact_len, domain).is_some() {
			return true;
		}

		let suffix_start = cat.suffix_start.to_native() as usize;
		let suffix_len = cat.suffix_len.to_native() as usize;
		if suffix_match(&self.suffix_domains, suffix_start, suffix_len, domain) {
			return true;
		}

		self.pattern_matches(cat, domain, regex_match)
	}

	fn pattern_matches(
		&self,
		cat: &ArchivedCategoryInfo,
		domain: &str,
		regex_match: &impl Fn(Range<usize>, &str) -> bool,
	) -> bool {
		let keyword_start = cat.keyword_start.to_native() as usize;
		let keyword_len = cat.keyword_len.to_native() as usize;
		let start = cat.regex_start.to_native() as usize;
		let len = cat.regex_len.to_native() as usize;
		keyword_match(&self.keyword_domains, keyword_start, keyword_len, domain)
			|| (len != 0 && regex_match(start..start + len, domain))
	}
}

/// Case-insensitive binary search over the uppercase-stored category names.
fn binary_search_cat(cats: &ArchivedVec<ArchivedCategoryInfo>, name: &str) -> Option<usize> {
	search::find(0, cats.len(), |i| cmp_tag(cats[i].name.as_str(), name))
}

// Snapshot tags are uppercase. Fold only the query bytes we actually compare.
pub(crate) fn cmp_tag(stored: &str, query: &str) -> std::cmp::Ordering {
	stored.bytes().cmp(query.bytes().map(|b| b.to_ascii_uppercase()))
}

fn binary_search_str(v: &ArchivedVec<Archived<String>>, start: usize, len: usize, needle: &str) -> Option<usize> {
	search::find(start, start + len, |i| v[i].as_str().cmp(needle))
}

/// Matches `domain` against a v2ray "Domain" (suffix) list: the domain itself,
/// or any parent reached by stripping leading labels. `domain` must already be
/// lowercase.
fn suffix_match(v: &ArchivedVec<Archived<String>>, start: usize, len: usize, domain: &str) -> bool {
	if len == 0 {
		return false;
	}
	search::any_suffix(domain.as_bytes(), |offset| {
		binary_search_str(v, start, len, &domain[offset..]).is_some()
	})
}

/// Matches `domain` (already lowercase) against a v2ray "Plain" keyword list.
fn keyword_match(v: &ArchivedVec<Archived<String>>, start: usize, len: usize, domain: &str) -> bool {
	if len == 0 {
		return false;
	}
	let end = start + len;
	(start..end).any(|i| domain.contains(v[i].as_str()))
}

impl ArchivedGeoIpIndex {
	pub fn contains(&self, country: &str, ip: std::net::IpAddr) -> bool {
		let Some(idx) = binary_search_country(&self.countries, country) else {
			return false;
		};
		self.contains_at(idx, ip)
	}

	pub(crate) fn contains_at(&self, idx: usize, ip: IpAddr) -> bool {
		// Dispatch by endpoint identity so an IPv4-mapped IPv6 spelling cannot
		// bypass the IPv4 ranges used by GeoIP policy.
		self.contains_literal(idx, ip.to_canonical())
	}

	pub(crate) fn contains_literal(&self, idx: usize, ip: IpAddr) -> bool {
		let c = &self.countries[idx];
		match ip {
			std::net::IpAddr::V4(v4) => {
				let addr = u32::from(v4);
				let start = c.v4_start.to_native() as usize;
				let len = c.v4_len.to_native() as usize;
				range_contains_v4(&self.v4_ranges, start, len, addr)
			}
			std::net::IpAddr::V6(v6) => {
				let addr = u128::from(v6);
				let start = c.v6_start.to_native() as usize;
				let len = c.v6_len.to_native() as usize;
				range_contains_v6(&self.v6_ranges, start, len, addr)
			}
		}
	}
}

/// Case-insensitive binary search over the uppercase-stored country names.
fn binary_search_country(cs: &ArchivedVec<ArchivedCountryInfo>, name: &str) -> Option<usize> {
	search::find(0, cs.len(), |i| cmp_tag(cs[i].name.as_str(), name))
}

/// Snapshot validation checked these slice bounds and the order of its decoded
/// intervals.
fn range_contains_v4(ranges: &ArchivedVec<ArchivedRangeV4>, start: usize, len: usize, addr: u32) -> bool {
	ranges::v4::contains(start, start + len, addr, |i| ranges[i].bounds())
}

fn range_contains_v6(ranges: &ArchivedVec<ArchivedRangeV6>, start: usize, len: usize, addr: u128) -> bool {
	ranges::v6::contains(start, start + len, addr, |i| ranges[i].bounds())
}

#[cfg(test)]
mod tests {
	use rkyv::rancor;

	use super::*;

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
	fn archived_domains(names: &[&str]) -> rkyv::util::AlignedVec {
		let list: Vec<String> = names.iter().map(|name| (*name).to_string()).collect();
		rkyv::api::high::to_bytes::<rancor::Error>(&list).expect("serialize a Vec<String>")
	}

	fn domains(bytes: &rkyv::util::AlignedVec) -> &ArchivedVec<Archived<String>> {
		rkyv::access::<ArchivedVec<Archived<String>>, rancor::Error>(&bytes[..]).expect("access the archived list")
	}

	#[rustfmt::skip]
	/* Exercise the archive adapter's exact diagnostic when the first violation follows an ordered prefix.
	 * Origin Rust: <none; new executable code>
	 */
	#[test]
	fn domain_order_reports_the_first_nonascending_pair_in_the_slice() {
		let bytes = archived_domains(&["z", "", "a", "é", "é", "b", "a", "x\ny", "a"]);
		let names = domains(&bytes);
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

	fn slice<T>(items: &[T], start: usize, len: usize) -> impl Iterator<Item = (usize, &T)> {
		(start..start + len).filter_map(move |i| items.get(i).map(|item| (i, item)))
	}

	#[test]
	fn ipv4_search_matches_scan_in_every_country_slice() {
		let max = u32::MAX;
		let intervals = [(0, 2), (3, 4), (7, 7), (max - 1, max)];
		let native: Vec<_> = intervals.iter().map(|&(start, end)| RangeV4 { start, end }).collect();
		let bytes = rkyv::to_bytes::<rancor::Error>(&native).unwrap();
		let archive = rkyv::access::<ArchivedVec<ArchivedRangeV4>, rancor::Error>(&bytes).unwrap();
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
	fn linear_scan(v: &ArchivedVec<Archived<String>>, start: usize, len: usize, needle: &str) -> Option<usize> {
		(start..start + len).find(|&i| i < v.len() && v[i].as_str() == needle)
	}

	/// Independent oracle for suffix matching: the searched entries intersected
	/// with the candidate suffixes of `domain`.
	fn suffix_model(v: &ArchivedVec<Archived<String>>, start: usize, len: usize, domain: &str) -> bool {
		if len == 0 {
			return false;
		}
		let mut candidates = vec![domain];
		for (i, &b) in domain.as_bytes().iter().enumerate() {
			if b == b'.' {
				candidates.push(&domain[i + 1..]);
			}
		}
		slice(v, start, len).any(|(_, entry)| candidates.contains(&entry.as_str()))
	}

	#[test]
	fn binary_search_str_finds_the_needle_inside_the_slice() {
		let bytes = archived_domains(&["a.example", "b.example", "c.example"]);
		let v = domains(&bytes);

		assert_eq!(binary_search_str(v, 0, 3, "a.example"), Some(0));
		assert_eq!(binary_search_str(v, 0, 3, "b.example"), Some(1));
		assert_eq!(binary_search_str(v, 0, 3, "c.example"), Some(2));
		assert_eq!(binary_search_str(v, 0, 3, "d.example"), None);
	}

	#[test]
	fn binary_search_str_only_searches_the_given_slice() {
		let bytes = archived_domains(&["a.example", "b.example", "c.example", "d.example"]);
		let v = domains(&bytes);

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
		let v = domains(&bytes);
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
		let v = domains(&bytes);

		// The builder never records an empty slice, but a malformed cache can;
		// both queries must answer "no match" rather than index past the end.
		assert_eq!(binary_search_str(v, 0, 0, "a.example"), None);
		assert_eq!(binary_search_str(v, 2, 0, "b.example"), None);
		assert_eq!(binary_search_str(v, 5, 0, "a.example"), None);
		assert!(!suffix_match(v, 0, 0, "a.example"));
		assert!(!suffix_match(v, 2, 0, "b.example"));
	}

	#[test]
	fn snapshot_slice_checks_preserve_native_width_diagnostics() {
		assert_eq!(check_slice(3, 0, 3, "test"), Ok(3..3));
		assert_eq!(check_slice(1, 2, 3, "test"), Ok(1..3));
		assert_eq!(
			check_slice(4, 0, 3, "test").unwrap_err(),
			"test slice [4, 4) out of bounds (backing len 3)"
		);
		let end = u64::from(u32::MAX) + 1;
		if let Ok(end) = usize::try_from(end) {
			assert_eq!(check_slice(u32::MAX, 1, end, "test"), Ok(u32::MAX as usize..end));
		} else {
			assert_eq!(
				check_slice(u32::MAX, 1, usize::MAX, "test").unwrap_err(),
				"test slice offset overflow"
			);
		}
	}

	#[test]
	fn duplicate_country_names_keep_the_existing_midpoint_selection() {
		let countries: Vec<_> = ["A", "US", "US", "US", "Z"]
			.into_iter()
			.map(|name| CountryInfo {
				name: name.into(),
				v4_start: 0,
				v4_len: 0,
				v6_start: 0,
				v6_len: 0,
			})
			.collect();
		let bytes = rkyv::to_bytes::<rancor::Error>(&countries).unwrap();
		let archive = rkyv::access::<ArchivedVec<ArchivedCountryInfo>, rancor::Error>(&bytes).unwrap();
		assert_eq!(binary_search_country(archive, "us"), Some(2));
	}

	#[test]
	fn suffix_boundaries_preserve_utf8_and_empty_labels() {
		let bytes = archived_domains(&["", ".example", "example", "例子"]);
		let v = domains(&bytes);
		assert!(suffix_match(v, 3, 1, "前缀.例子"));
		assert!(!suffix_match(v, 3, 1, "前缀例子"));
		assert!(suffix_match(v, 1, 1, "host..example"));
		assert!(suffix_match(v, 0, 1, "host."));
		assert!(suffix_match(v, 0, 1, ""));
	}

	#[test]
	fn suffix_membership_covers_the_domain_and_its_parent_labels() {
		let bytes = archived_domains(&["com", "example.com", "other.example"]);
		let v = domains(&bytes);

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
		let v = domains(&bytes);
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
