#![cfg_attr(verus_only, verifier::allow(unknown_automatic_derive))]
use zerocopy::{
	FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned,
	byteorder::little_endian::{U32, U128},
};

use crate::{
	GeoDataError,
	wire::{self, Text, section, size},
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
}

pub struct GeoIpIndex {
	/// Sorted by `name` (uppercase) for binary search.
	pub countries: Vec<CountryInfo>,
	/// Per-country ranges, grouped contiguously, sorted by `start` within each
	/// group and merged so they are disjoint and non-overlapping.
	pub v4_ranges: Vec<RangeV4>,
	pub v6_ranges: Vec<RangeV6>,
}

pub struct CountryInfo {
	/// Country/category code, stored uppercase (matching geoip.dat convention).
	pub name: String,
	pub v4_start: u32,
	pub v4_len: u32,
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

// The public builder types above never double as on-disk records.
#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
pub(crate) struct Category {
	pub name: Text,
	pub attr_start: U32,
	pub attr_len: U32,
	pub exact_start: U32,
	pub exact_len: U32,
	pub suffix_start: U32,
	pub suffix_len: U32,
	pub keyword_start: U32,
	pub keyword_len: U32,
	pub regex_start: U32,
	pub regex_len: U32,
}

#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
pub(crate) struct Country {
	pub name: Text,
	pub v4_start: U32,
	pub v4_len: U32,
	pub v6_start: U32,
	pub v6_len: U32,
}

// Each list has one terminal offset, even when empty. Subranges share
// their endpoints, so the index costs four bytes per string.
#[derive(Clone, Copy)]
pub(crate) struct Strings<'a> {
	offsets: &'a [U32],
	pool: &'a str,
}

impl<'a> Strings<'a> {
	fn parse(data: wire::Section<'a>, pool: &'a str) -> Result<Self, GeoDataError> {
		let offsets = data.rows::<U32>()?;
		if offsets.is_empty() || !offsets.is_sorted() || offsets.iter().any(|i| !pool.is_char_boundary(i.get() as usize)) {
			return Err(wire::invalid("invalid v5 string offsets"));
		}
		Ok(Self { offsets, pool })
	}

	pub fn len(&self) -> usize {
		self.offsets.len() - 1
	}

	pub fn slice(&self, range: std::ops::Range<usize>) -> Self {
		Self {
			offsets: &self.offsets[range.start..=range.end],
			pool: self.pool,
		}
	}

	pub fn iter(&self) -> impl Iterator<Item = &'a str> {
		self.offsets
			.windows(2)
			.map(|w| &self.pool[w[0].get() as usize..w[1].get() as usize])
	}

	#[inline]
	fn extent(&self, i: usize) -> std::ops::Range<usize> {
		let pair = &self.offsets[i..=i + 1];
		pair[0].get() as usize..pair[1].get() as usize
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

	fn encode<'s>(pool: &mut Vec<u8>, values: impl Iterator<Item = &'s String>) -> Result<Vec<U32>, GeoDataError> {
		let mut offsets = Vec::with_capacity(values.size_hint().0 + 1);
		offsets.push(size(pool.len())?.into());
		for s in values {
			pool.extend_from_slice(s.as_bytes());
			offsets.push(size(pool.len())?.into());
		}
		Ok(offsets)
	}
}

pub(crate) struct SiteIndex<'a> {
	pub categories: &'a [Category],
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
			categories.push(Category {
				name: Text::push(&mut pool, &c.name)?,
				attr_start: size(first_attr)?.into(),
				attr_len: size(c.attributes.len())?.into(),
				exact_start: c.exact_start.into(),
				exact_len: c.exact_len.into(),
				suffix_start: c.suffix_start.into(),
				suffix_len: c.suffix_len.into(),
				keyword_start: c.keyword_start.into(),
				keyword_len: c.keyword_len.into(),
				regex_start: c.regex_start.into(),
				regex_len: c.regex_len.into(),
			});
			first_attr += c.attributes.len();
		}
		let attributes = Strings::encode(&mut pool, self.categories.iter().flat_map(|c| &c.attributes))?;
		let mut names = |values: &[String]| Strings::encode(&mut pool, values.iter());
		wire::SiteBlock {
			categories: section(&categories)?,
			attributes: section(&attributes)?,
			exact: section(&names(&self.exact_domains)?)?,
			suffix: section(&names(&self.suffix_domains)?)?,
			keywords: section(&names(&self.keyword_domains)?)?,
			regexes: section(&names(&self.regex_domains)?)?,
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
		for c in categories {
			c.name.checked(pool)?;
		}
		let index = Self {
			categories,
			attributes: Strings::parse(b.attributes, pool)?,
			exact_domains: Strings::parse(b.exact, pool)?,
			suffix_domains: Strings::parse(b.suffix, pool)?,
			keyword_domains: Strings::parse(b.keywords, pool)?,
			regex_domains: Strings::parse(b.regexes, pool)?,
		};
		index.validate_offsets().map_err(GeoDataError::Validate)?;
		Ok(index)
	}

	pub fn name(&self, c: &Category) -> &'a str {
		c.name.get(self.attributes.pool)
	}
}

pub(crate) type V4 = [U32; 2];
pub(crate) type V6 = [U128; 2];

pub(crate) struct IpIndex<'a> {
	pub countries: &'a [Country],
	pub pool: &'a str,
	pub v4_ranges: &'a [V4],
	pub v6_ranges: &'a [V6],
}

impl GeoIpIndex {
	pub(crate) fn encode(&self) -> Result<Vec<u8>, GeoDataError> {
		let mut pool = Vec::new();
		let mut countries = Vec::with_capacity(self.countries.len());
		for c in &self.countries {
			countries.push(Country {
				name: Text::push(&mut pool, &c.name)?,
				v4_start: c.v4_start.into(),
				v4_len: c.v4_len.into(),
				v6_start: c.v6_start.into(),
				v6_len: c.v6_len.into(),
			});
		}
		let v4: Vec<V4> = self.v4_ranges.iter().map(|r| [r.start.into(), r.end.into()]).collect();
		let v6: Vec<V6> = self.v6_ranges.iter().map(|r| [r.start.into(), r.end.into()]).collect();
		wire::IpBlock {
			countries: section(&countries)?,
			v4: section(&v4)?,
			v6: section(&v6)?,
			pool: section(&pool)?,
		}
		.encode()
	}
}

impl<'a> IpIndex<'a> {
	pub fn parse(bytes: &'a [u8]) -> Result<Self, GeoDataError> {
		let b = wire::IpBlock::parse(bytes)?;
		let index = Self {
			countries: b.countries.rows()?,
			pool: b.pool.text()?,
			v4_ranges: b.v4.rows()?,
			v6_ranges: b.v6.rows()?,
		};
		for c in index.countries {
			c.name.checked(index.pool)?;
		}
		index.validate_offsets().map_err(GeoDataError::Validate)?;
		Ok(index)
	}
}
