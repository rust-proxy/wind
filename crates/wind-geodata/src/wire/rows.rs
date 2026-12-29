//! Borrow fixed-width chunks of a Vest section. Only a requested row is
//! decoded. Even the checksum of a directory entry borrows the original bytes.
use std::{cmp::Ordering, ops::Range};

use vest_lib::{
	combinators::uints::exec::{u16_from_le_bytes, u32_from_le_bytes, u64_from_le_bytes},
	prelude::{SerializerExt, U16Le, U32Le, U64Le},
};

use super::{
	Category, CategoryFmt, Country, CountryFmt, DirectoryRow, DirectoryRowFmt, Instruction, InstructionFmt, Operand,
	OperandFmt, Section, Wide, WideFmt, WidePair, WidePairFmt, WordPair, WordPairFmt, invalid, read,
};
use crate::GeoDataError;

pub(crate) trait Fixed: Copy {
	type Value<'a>;
	type Bytes: AsRef<[u8]> + Copy + 'static;
	fn split(data: &[u8]) -> Result<&[Self::Bytes], GeoDataError>;
	fn read(bytes: &Self::Bytes) -> Self::Value<'_>;
}

pub(crate) type Packed<T> = <T as Pack>::Bytes;

pub(crate) trait Pack {
	type Bytes: AsRef<[u8]>;
	fn pack(self) -> Self::Bytes;
}

// Only unconditional, fixed-size Vest formats belong here. After split()
// every possible bit pattern is a valid input, including an all-ones row.
#[rustfmt::skip]
macro_rules! fixed {
	($ty:ident, $fmt:ident, $decode:ident) => {
		fixed!($ty, $ty, $fmt, $ty, |b: &[u8; width!($ty)]| $decode(*b), $ty);
	};
	($ty:ty, $name:ident, $fmt:ident, $wire:ty) => {
		fixed!($ty, $name, $fmt, $wire, read::$name, $ty);
	};
	($ty:ty, $name:ident, $fmt:ident, $wire:ty, $read:expr, $value:ty) => {
		impl Fixed for $ty {
			type Bytes = [u8; width!($name)];
			type Value<'a> = $value;

			fn split(data: &[u8]) -> Result<&[Self::Bytes], GeoDataError> {
				/* Use the schema stride for the borrowed view and the serializer.
				 * Origin Rust: let (rows, tail) = data.as_chunks::<$n>();
				 */
				let (rows, tail) = data.as_chunks::<{ width!($name) }>();
				if !tail.is_empty() {
					return Err(invalid("partial v5 table row"));
				}
				Ok(rows)
			}

			#[inline]
			fn read<'a>(bytes: &'a Self::Bytes) -> Self::Value<'a> {
				<$value>::from(($read)(bytes))
			}
		}
		impl<'a> Pack for $value {
			type Bytes = [u8; width!($name)];

			#[inline]
			fn pack(self) -> Self::Bytes {
				/* Allocate exactly the same row width as split().
				 * Origin Rust: let mut bytes = [0; $n];
				 */
				let mut bytes = [0; width!($name)];
				$fmt.serialize(&<$wire>::from(self), &mut bytes);
				bytes
			}
		}
	};
}

fixed!(
	DirectoryRowFmt,
	directory_row,
	DirectoryRowFmt,
	DirectoryRow<'a>,
	read::directory_row,
	DirectoryRow<'a>
);
fixed!(Category, category, CategoryFmt, Category);
fixed!(Country, country, CountryFmt, Country);
fixed!(Operand, operand, OperandFmt, Operand);
fixed!(Instruction, instruction, InstructionFmt, Instruction);
fixed!(u16, U16Le, u16_from_le_bytes);
fixed!(u32, U32Le, u32_from_le_bytes);
fixed!(u64, U64Le, u64_from_le_bytes);
fixed!(u128, wide, WideFmt, Wide);
fixed!([u32; 2], word_pair, WordPairFmt, WordPair);
fixed!([u128; 2], wide_pair, WidePairFmt, WidePair);

impl From<u128> for Wide {
	fn from(value: u128) -> Self {
		Self {
			low: value as u64,
			high: (value >> 64) as u64,
		}
	}
}

impl From<Wide> for u128 {
	#[inline]
	fn from(value: Wide) -> Self {
		(value.high as u128) << 64 | value.low as u128
	}
}

impl From<[u32; 2]> for WordPair {
	fn from([first, second]: [u32; 2]) -> Self {
		Self { first, second }
	}
}

impl From<WordPair> for [u32; 2] {
	#[inline]
	fn from(pair: WordPair) -> Self {
		[pair.first, pair.second]
	}
}

impl From<[u128; 2]> for WidePair {
	fn from([first, second]: [u128; 2]) -> Self {
		Self {
			first: first.into(),
			second: second.into(),
		}
	}
}

impl From<WidePair> for [u128; 2] {
	#[inline]
	fn from(pair: WidePair) -> Self {
		[pair.first.into(), pair.second.into()]
	}
}

#[derive(Clone, Copy)]
pub(crate) struct Table<'a, T: Fixed>(&'a [T::Bytes]);

impl<'a> Section<'a> {
	pub(crate) fn rows<T: Fixed>(&self) -> Result<Table<'a, T>, GeoDataError> {
		T::split(self.data).map(Table)
	}
}

impl<'a, T: Fixed> Table<'a, T> {
	pub fn len(self) -> usize {
		self.0.len()
	}

	pub fn is_empty(self) -> bool {
		self.0.is_empty()
	}

	#[inline]
	pub fn at(self, i: usize) -> T::Value<'a> {
		T::read(&self.0[i])
	}

	#[inline]
	pub fn slice(self, range: Range<usize>) -> Self {
		Self(&self.0[range])
	}

	pub fn iter(self) -> impl ExactSizeIterator<Item = T::Value<'a>> + DoubleEndedIterator {
		self.0.iter().map(T::read)
	}

	#[inline]
	pub fn binary_search_by(self, mut cmp: impl FnMut(T::Value<'_>) -> Ordering) -> Result<usize, usize> {
		self.0.binary_search_by(|bytes| cmp(T::read(bytes)))
	}

	#[inline]
	pub fn partition_point(self, mut test: impl FnMut(T::Value<'_>) -> bool) -> usize {
		self.0.partition_point(|bytes| test(T::read(bytes)))
	}

	#[cfg(test)]
	pub fn first_bytes(self) -> &'a [u8] {
		self.0[0].as_ref()
	}
}

impl Table<'_, u32> {
	#[inline]
	pub fn pair(self, i: usize) -> [u32; 2] {
		let pair = &self.0[i..=i + 1];
		[u32::read(&pair[0]), u32::read(&pair[1])]
	}
}

#[cfg(test)]
mod tests {
	use vest_lib::prelude::Parser;

	use super::*;

	#[test]
	fn fixed_rows_match_vest_on_unaligned_input() {
		macro_rules! check {
			($ty:ty, $fmt:ident) => {{
				let size = size_of::<<$ty as Fixed>::Bytes>();
				let mut input = vec![0; size + 1];
				assert!(<$ty>::split(&input[2..]).is_err());
				for seed in [0u8, 1, 13, 127, 255] {
					for (i, b) in input.iter_mut().enumerate() {
						*b = match seed {
							0 | 255 => seed,
							_ => seed.wrapping_mul(i as u8),
						};
					}
					let bytes = &input[1..];
					let rows = <$ty>::split(bytes).unwrap();
					let (used, value) = $fmt.parse(&bytes).unwrap();
					assert_eq!(used, size);
					let row = <$ty>::read(&rows[0]);
					let expected: <$ty as Fixed>::Value<'_> = value.into();
					assert_eq!(row, expected);
					assert_eq!(row.pack().as_slice(), bytes);
				}
			}};
		}
		check!(DirectoryRowFmt, DirectoryRowFmt);
		check!(Category, CategoryFmt);
		check!(Country, CountryFmt);
		check!(Operand, OperandFmt);
		check!(Instruction, InstructionFmt);
		check!(u16, U16Le);
		check!(u32, U32Le);
		check!(u64, U64Le);
		check!(u128, WideFmt);
		check!([u32; 2], WordPairFmt);
		check!([u128; 2], WidePairFmt);
	}
}
