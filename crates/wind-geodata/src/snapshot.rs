pub(crate) use crate::wire::{Category, Country};
use crate::{
	GeoDataError,
	wire::{self, Pack, Table, Text, column, section, size},
};

pub struct GeoDataSnapshot {
	pub geosite: GeoSiteIndex,
	pub geoip: GeoIpIndex,
}

#[derive(Default)]
pub struct GeoSiteIndex {
	/// Sorted by uppercase name. Adjacent rows with the same name partition
	/// the category by the complete set of attribute keys on each rule.
	pub categories: Vec<CategoryInfo>,
	pub exact_domains: Vec<String>,
	pub suffix_domains: Vec<String>,
	pub keyword_domains: Vec<String>,
	/// Original expressions, including case-sensitive escapes.
	pub regex_domains: Vec<String>,
}

#[derive(Default)]
pub struct CategoryInfo {
	/// Category tag, stored uppercase (matching geosite.dat convention).
	pub name: String,
	/// Sorted, distinct lowercase keys. Selectors test key presence.
	pub attributes: Vec<String>,
	pub exact_start: u32,
	pub exact_len: u32,
	pub suffix_start: u32,
	pub suffix_len: u32,
	pub keyword_start: u32,
	pub keyword_len: u32,
	pub regex_start: u32,
	pub regex_len: u32,
	/// Additional regexes immediately after the normalized ones.
	pub original_regex_len: u32,
}

pub struct GeoIpIndex {
	/// Sorted by `name` (uppercase) for binary search.
	pub countries: Vec<CountryInfo>,
	/// Each country owns two consecutive lists. The canonical and
	/// mapped-only intervals are sorted and merged independently.
	pub v4_ranges: Vec<RangeV4>,
	pub v6_ranges: Vec<RangeV6>,
}

pub struct CountryInfo {
	/// Country/category code, stored uppercase (matching geoip.dat convention).
	pub name: String,
	pub v4_start: u32,
	pub v4_len: u32,
	/// Additional ranges for mapped IPv6 input, after the IPv4 ranges.
	pub mapped_len: u32,
	pub v6_start: u32,
	pub v6_len: u32,
}

/// Inclusive `[start, end]` IPv4 range.
pub struct RangeV4 {
	pub start: u32,
	pub end: u32,
}

/// Inclusive `[start, end]` IPv6 range.
pub struct RangeV6 {
	pub start: u128,
	pub end: u128,
}

// Each list has one terminal offset, even when empty. Subranges share
// their endpoints, so the index costs four bytes per string.
#[derive(Clone, Copy)]
pub(crate) struct Strings<'a> {
	offsets: Table<'a, u32>,
	pool: &'a str,
}

impl<'a> Strings<'a> {
	fn parse(data: wire::Section<'a>, pool: &'a str) -> Result<Self, GeoDataError> {
		let offsets = data.rows::<u32>()?;
		if offsets.is_empty() || !offsets.iter().is_sorted() || offsets.iter().any(|i| !pool.is_char_boundary(i as usize)) {
			return Err(wire::invalid("invalid v5 string offsets"));
		}
		Ok(Self { offsets, pool })
	}

	pub fn len(&self) -> usize {
		self.offsets.len() - 1
	}

	pub fn slice(&self, range: std::ops::Range<usize>) -> Self {
		Self {
			offsets: self.offsets.slice(range.start..range.end + 1),
			pool: self.pool,
		}
	}

	pub fn iter(&self) -> impl Iterator<Item = &'a str> {
		(0..self.len()).map(move |i| self.get(i))
	}

	#[inline]
	fn extent(&self, i: usize) -> std::ops::Range<usize> {
		let [start, end] = self.offsets.pair(i);
		start as usize..end as usize
	}

	#[inline]
	pub fn get(&self, i: usize) -> &'a str {
		&self.pool[self.extent(i)]
	}

	// UTF-8 lexicographic order is byte order. Comparing the bytes skips
	// repeated character-boundary checks in the binary search.
	#[inline]
	pub fn bytes(&self, i: usize) -> &'a [u8] {
		&self.pool.as_bytes()[self.extent(i)]
	}

	fn encode<'s>(
		pool: &mut Vec<u8>,
		values: impl Iterator<Item = &'s String>,
	) -> Result<Vec<wire::Packed<u32>>, GeoDataError> {
		let mut offsets = Vec::with_capacity(values.size_hint().0 + 1);
		offsets.push(size(pool.len())?.pack());
		for s in values {
			pool.extend_from_slice(s.as_bytes());
			offsets.push(size(pool.len())?.pack());
		}
		Ok(offsets)
	}
}

// The fields stay readable through the validated view. Keeping the
// constructor private and omitting DerefMut prevents an unchecked table
// or a later field replacement from reaching a query.
pub(crate) struct Validated<T>(T);

impl<T> std::ops::Deref for Validated<T> {
	type Target = T;

	fn deref(&self) -> &T {
		&self.0
	}
}

pub(crate) type SiteIndex<'a> = Validated<ParsedSiteIndex<'a>>;
pub(crate) type IpIndex<'a> = Validated<ParsedIpIndex<'a>>;

pub(crate) struct ParsedSiteIndex<'a> {
	pub categories: Table<'a, Category>,
	pub attributes: Strings<'a>,
	pub exact_domains: Strings<'a>,
	pub suffix_domains: Strings<'a>,
	pub keyword_domains: Strings<'a>,
	pub regex_domains: Strings<'a>,
}

impl GeoSiteIndex {
	pub(crate) fn encode(&self) -> Result<Vec<u8>, GeoDataError> {
		let mut pool = Vec::new();
		let mut categories = Vec::with_capacity(self.categories.len());
		let mut first_attr = 0usize;
		for c in &self.categories {
			categories.push(
				Category {
					name: Text::push(&mut pool, &c.name)?,
					attr_start: size(first_attr)?,
					attr_len: size(c.attributes.len())?,
					exact_start: c.exact_start,
					exact_len: c.exact_len,
					suffix_start: c.suffix_start,
					suffix_len: c.suffix_len,
					keyword_start: c.keyword_start,
					keyword_len: c.keyword_len,
					regex_start: c.regex_start,
					regex_len: c.regex_len,
					original_regex_len: c.original_regex_len,
				}
				.pack(),
			);
			first_attr += c.attributes.len();
		}
		let attributes = Strings::encode(&mut pool, self.categories.iter().flat_map(|c| &c.attributes))?;
		let mut names = |values: &[String]| Strings::encode(&mut pool, values.iter());
		wire::SiteBlock {
			categories: column(&categories)?,
			attributes: column(&attributes)?,
			#[rustfmt::skip]
			/* The flat seven-section serializer exhausted Verus's resource limit.
			 * Group the domain sections without changing pool insertion order.
			 * Origin Rust: exact: column(&names(&self.exact_domains)?)?,
			 * suffix: column(&names(&self.suffix_domains)?)?,
			 * keywords: column(&names(&self.keyword_domains)?)?,
			 * regexes: column(&names(&self.regex_domains)?)?,
			 */
			domains: wire::DomainLists {
				exact: column(&names(&self.exact_domains)?)?,
				suffix: column(&names(&self.suffix_domains)?)?,
				keywords: column(&names(&self.keyword_domains)?)?,
				regexes: column(&names(&self.regex_domains)?)?,
			},
			pool: section(&pool)?,
		}
		.encode()
	}
}

impl<'a> SiteIndex<'a> {
	pub fn parse(bytes: &'a [u8]) -> Result<Self, GeoDataError> {
		let b = wire::SiteBlock::parse(bytes)?;
		let pool = b.pool.text()?;
		let categories = b.categories.rows::<Category>()?;
		for c in categories.iter() {
			c.name.checked(pool)?;
		}
		#[rustfmt::skip]
		/* Read the four sections from the nested Vest value, retaining the same pool.
		 * Origin Rust: let index = Self {
		 *     categories,
		 *     attributes: Strings::parse(b.attributes, pool)?,
		 *     exact_domains: Strings::parse(b.exact, pool)?,
		 *     suffix_domains: Strings::parse(b.suffix, pool)?,
		 *     keyword_domains: Strings::parse(b.keywords, pool)?,
		 *     regex_domains: Strings::parse(b.regexes, pool)?,
		 * };
		 */
		let index = ParsedSiteIndex {
			categories,
			attributes: Strings::parse(b.attributes, pool)?,
			exact_domains: Strings::parse(b.domains.exact, pool)?,
			suffix_domains: Strings::parse(b.domains.suffix, pool)?,
			keyword_domains: Strings::parse(b.domains.keywords, pool)?,
			regex_domains: Strings::parse(b.domains.regexes, pool)?,
		};
		index.validate_offsets().map_err(GeoDataError::Validate)?;
		Ok(Self(index))
	}
}

impl<'a> ParsedSiteIndex<'a> {
	pub fn name(&self, c: &Category) -> &'a str {
		c.name.get(self.attributes.pool)
	}
}

// Offsets and both lengths are checked together before a query can
// observe a row. DFA construction and queries use the same boundaries.
impl Category {
	pub fn normalized_regexes(&self) -> std::ops::Range<usize> {
		let start = self.regex_start as usize;
		start..start + self.regex_len as usize
	}

	pub fn original_regexes(&self) -> std::ops::Range<usize> {
		let start = self.normalized_regexes().end;
		start..start + self.original_regex_len as usize
	}
}

impl Country {
	pub fn ipv4(&self) -> std::ops::Range<usize> {
		let start = self.v4_start as usize;
		start..start + self.v4_len as usize
	}

	pub fn mapped(&self) -> std::ops::Range<usize> {
		let start = self.ipv4().end;
		start..start + self.mapped_len as usize
	}
}

pub(crate) type V4 = [u32; 2];
pub(crate) type V6 = [u128; 2];

pub(crate) struct ParsedIpIndex<'a> {
	pub countries: Table<'a, Country>,
	pub pool: &'a str,
	pub v4_ranges: Table<'a, V4>,
	pub v6_ranges: Table<'a, V6>,
}

impl GeoIpIndex {
	pub(crate) fn encode(&self) -> Result<Vec<u8>, GeoDataError> {
		let mut pool = Vec::new();
		let mut countries = Vec::with_capacity(self.countries.len());
		for c in &self.countries {
			countries.push(
				Country {
					name: Text::push(&mut pool, &c.name)?,
					v4_start: c.v4_start,
					v4_len: c.v4_len,
					mapped_len: c.mapped_len,
					v6_start: c.v6_start,
					v6_len: c.v6_len,
				}
				.pack(),
			);
		}
		let v4: Vec<_> = self.v4_ranges.iter().map(|r| [r.start, r.end].pack()).collect();
		let v6: Vec<_> = self.v6_ranges.iter().map(|r| [r.start, r.end].pack()).collect();
		wire::IpBlock {
			countries: column(&countries)?,
			v4: column(&v4)?,
			v6: column(&v6)?,
			pool: section(&pool)?,
		}
		.encode()
	}
}

impl<'a> IpIndex<'a> {
	pub fn parse(bytes: &'a [u8]) -> Result<Self, GeoDataError> {
		let b = wire::IpBlock::parse(bytes)?;
		let index = ParsedIpIndex {
			countries: b.countries.rows()?,
			pool: b.pool.text()?,
			v4_ranges: b.v4.rows()?,
			v6_ranges: b.v6.rows()?,
		};
		for c in index.countries.iter() {
			c.name.checked(index.pool)?;
		}
		index.validate_offsets().map_err(GeoDataError::Validate)?;
		Ok(Self(index))
	}
}
