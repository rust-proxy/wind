//! Vest's integer primitives on complete rows. Verus checks each projection
//! against the generated parser, including the exact number of bytes consumed.
use vest_lib::combinators::uints::exec::{u32_from_le_bytes, u64_from_le_bytes};
#[cfg(verus_only)]
use vest_lib::{combinators::bytes::spec::lemma_array_from_seq_roundtrip, prelude::*};

use super::{Category, Country, DirectoryRow, Instruction, Operand, Text, Wide, WidePair, WordPair};
#[cfg(verus_only)]
use super::{
	CategoryFmt, CategorySpec, CountryFmt, CountrySpec, DirectoryRowFmt, DirectoryRowSpec, InstructionFmt, InstructionSpec,
	OperandFmt, OperandSpec, TextFmt, TextSpec, WideFmt, WidePairFmt, WidePairSpec, WideSpec, WordPairFmt, WordPairSpec,
};

#[inline]
#[cfg_attr(verus_only, verus_spec(v =>
	requires width!(u32) <= b.len(),
	ensures U32Le.spec_parse(b@) == Some((width!(u32) as int, v)),
))]
fn word(b: &[u8]) -> u32 {
	let bytes = [b[0], b[1], b[2], b[3]];
	#[cfg(verus_only)]
	proof! {
		lemma_array_from_seq_roundtrip(bytes);
		assert(bytes@ == b@[..width!(u32)]);
	}
	u32_from_le_bytes(bytes)
}

#[inline]
#[cfg_attr(verus_only, verus_spec(v =>
	requires width!(u64) <= b.len(),
	ensures U64Le.spec_parse(b@) == Some((width!(u64) as int, v)),
))]
fn double(b: &[u8]) -> u64 {
	let bytes = [b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]];
	#[cfg(verus_only)]
	proof! {
		lemma_array_from_seq_roundtrip(bytes);
		assert(bytes@ == b@[..width!(u64)]);
	}
	u64_from_le_bytes(bytes)
}

#[inline]
#[cfg_attr(verus_only, verus_spec(v =>
	requires b.len() >= width!(u8),
	ensures U8.spec_parse(b@) == Some((width!(u8) as int, v)),
))]
fn byte(b: &[u8]) -> u8 {
	b[0]
}

#[rustfmt::skip]
#[inline]
#[cfg_attr(verus_only, verus_spec(v =>
	requires b.len() >= N,
	ensures v@ == b@[..N],
))]
fn digest<const N: usize>(b: &[u8]) -> &[u8] {
	/* The field length comes from the Vest array declaration.
	 * Origin Rust: &b[..32]
	 */
	&b[..N]
}

macro_rules! field {
	(u8, $b:ident) => {
		byte($b)
	};
	(u32, $b:ident) => {
		word($b)
	};
	(u64, $b:ident) => {
		double($b)
	};
	([u8; $n:literal], $b:ident) => {
		digest::<$n>($b)
	};
	($nested:ident, $b:ident) => {
		$nested($b)
	};
}

// Follow the same sequence of suffixes as Vest's Pair combinator. A complete
// row has no fallible fields, so the optimizer can elide unused loads.
macro_rules! reader {
	($name:ident ($ty:ident $(<$lt:lifetime>)?, $fmt:ident, $spec:ident) {
		$($field:ident: $kind:tt),+ $(,)?
	}) => {
		#[inline]
		#[cfg_attr(verus_only, verus_spec(v =>
			requires b.len() >= width!($name),
			ensures $fmt.spec_parse(b@) == Some((width!($name) as int, v.deep_view())),
		))]
		pub(super) fn $name(b: &[u8]) -> $ty $(<$lt>)? {
			#[cfg(verus_only)]
			proof! {
				reveal(<$fmt as SpecParser>::spec_parse);
				reveal(<$ty as DeepView>::deep_view);
				reveal($spec::from_structural);
				assert(width!($name) == $fmt::static_byte_len());
			}
			let rest = b;
			$(
				/* Derive both the projection and the advance from the same Vest field.
				 * Origin Rust: let $field = $read(rest);
				 * let rest = &rest[$width..];
				 */
				let $field = field!($kind, rest);
				let rest = &rest[width!($kind)..];
			)+
			let _ = rest;
			$ty { $($field),+ }
		}
	};
}

layout!(word_pair, reader(WordPair, WordPairFmt, WordPairSpec));
layout!(wide, reader(Wide, WideFmt, WideSpec));
layout!(wide_pair, reader(WidePair, WidePairFmt, WidePairSpec));
layout!(text, reader(Text, TextFmt, TextSpec));
layout!(directory_row, reader(DirectoryRow<'_>, DirectoryRowFmt, DirectoryRowSpec));
layout!(category, reader(Category, CategoryFmt, CategorySpec));
layout!(country, reader(Country, CountryFmt, CountrySpec));
layout!(operand, reader(Operand, OperandFmt, OperandSpec));
layout!(instruction, reader(Instruction, InstructionFmt, InstructionSpec));
