//! Vest owns all section boundaries. Fixed-width rows inside sections are
//! padding-free, alignment-one records, so even an odd offset is valid.
#![cfg_attr(verus_only, verifier::allow(unknown_automatic_derive))]
use vest_lib::prelude::{Parser, Prepare, SerializerExt};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned, byteorder::little_endian::U32};

use crate::GeoDataError;

include!(concat!(env!("OUT_DIR"), "/snapshot.rs"));
pub(crate) use generated::*;

pub(crate) fn invalid(reason: impl ToString) -> GeoDataError {
	GeoDataError::Validate(reason.to_string())
}

macro_rules! codec {
	($($block:ident => $fmt:ident),+ $(,)?) => {$(
		impl<'a> $block<'a> {
			pub fn parse(bytes: &'a [u8]) -> Result<Self, GeoDataError> {
				let (used, block) = $fmt.parse(&bytes).map_err(|_| invalid(concat!("invalid ", stringify!($block))))?;
				if used != bytes.len() {
					return Err(invalid(concat!("trailing bytes in ", stringify!($block))));
				}
				Ok(block)
			}

			pub fn encode(&self) -> Result<Vec<u8>, GeoDataError> {
				let n = $fmt.prepare(self).map_err(|_| GeoDataError::Serialize(stringify!($block).into()))?;
				let mut bytes = vec![0; n];
				$fmt.serialize(self, &mut bytes);
				Ok(bytes)
			}
		}
	)+};
}
codec! {
	Directory => DirectoryFmt,
	SiteBlock => SiteBlockFmt,
	IpBlock => IpBlockFmt,
	ProgramBlock => ProgramBlockFmt,
	SiteMap => SiteMapFmt,
	Spans => SpansFmt,
	IpMap => IpMapFmt,
}

pub fn size(n: usize) -> Result<u32, GeoDataError> {
	n.try_into()
		.map_err(|_| GeoDataError::IndexOverflow("v5 section exceeds u32".into()))
}

pub fn section<T: IntoBytes + Immutable>(rows: &[T]) -> Result<Section<'_>, GeoDataError> {
	let data = rows.as_bytes();
	Ok(Section {
		size: size(data.len())?,
		data,
	})
}

impl<'a> Section<'a> {
	pub fn rows<T: FromBytes + KnownLayout + Immutable + Unaligned>(&self) -> Result<&'a [T], GeoDataError> {
		<[T]>::ref_from_bytes(self.data).map_err(|_| invalid("partial v5 table row"))
	}

	pub fn text(&self) -> Result<&'a str, GeoDataError> {
		std::str::from_utf8(self.data).map_err(invalid)
	}
}

// Byte offsets are relative to a single block's UTF-8 pool.
#[derive(Clone, Copy, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
pub struct Text {
	pub start: U32,
	pub end: U32,
}

impl Text {
	pub fn push(pool: &mut Vec<u8>, s: &str) -> Result<Self, GeoDataError> {
		let start = size(pool.len())?;
		pool.extend_from_slice(s.as_bytes());
		Ok(Self {
			start: start.into(),
			end: size(pool.len())?.into(),
		})
	}

	pub fn checked<'a>(&self, pool: &'a str) -> Result<&'a str, GeoDataError> {
		pool.get(self.range()).ok_or_else(|| invalid("invalid string extent"))
	}

	#[inline]
	fn range(&self) -> std::ops::Range<usize> {
		self.start.get() as usize..self.end.get() as usize
	}

	// Callers validate all extents against this same immutable pool before
	// binding.
	#[inline]
	pub fn get<'a>(&self, pool: &'a str) -> &'a str {
		&pool[self.range()]
	}
}
