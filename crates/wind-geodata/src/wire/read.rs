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
	requires 4 <= b.len(),
	ensures U32Le.spec_parse(b@) == Some((4int, v)),
))]
fn word(b: &[u8]) -> u32 {
	let bytes = [b[0], b[1], b[2], b[3]];
	#[cfg(verus_only)]
	proof! {
		lemma_array_from_seq_roundtrip(bytes);
		assert(bytes@ == b@[..4]);
	}
	u32_from_le_bytes(bytes)
}

#[inline]
#[cfg_attr(verus_only, verus_spec(v =>
	requires 8 <= b.len(),
	ensures U64Le.spec_parse(b@) == Some((8int, v)),
))]
fn double(b: &[u8]) -> u64 {
	let bytes = [b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]];
	#[cfg(verus_only)]
	proof! {
		lemma_array_from_seq_roundtrip(bytes);
		assert(bytes@ == b@[..8]);
	}
	u64_from_le_bytes(bytes)
}

#[inline]
#[cfg_attr(verus_only, verus_spec(v =>
	requires b.len() >= 1,
	ensures U8.spec_parse(b@) == Some((1int, v)),
))]
fn byte(b: &[u8]) -> u8 {
	b[0]
}

#[inline]
#[cfg_attr(verus_only, verus_spec(v =>
	requires b.len() >= 32,
	ensures v@ == b@[..32],
))]
fn digest(b: &[u8]) -> &[u8] {
	&b[..32]
}

// Follow the same sequence of suffixes as Vest's Pair combinator. A complete
// row has no fallible fields, so the optimizer can elide unused loads.
macro_rules! reader {
	($name:ident: $ty:ident $(<$lt:lifetime>)?, $fmt:ident, $spec:ident, $n:literal, {
		$($field:ident: $read:ident($width:literal)),+ $(,)?
	}) => {
		#[inline]
		#[cfg_attr(verus_only, verus_spec(v =>
			requires b.len() >= $n,
			ensures $fmt.spec_parse(b@) == Some(($n as int, v.deep_view())),
		))]
		pub(super) fn $name(b: &[u8]) -> $ty $(<$lt>)? {
			#[cfg(verus_only)]
			proof! {
				reveal(<$fmt as SpecParser>::spec_parse);
				reveal(<$ty as DeepView>::deep_view);
				reveal($spec::from_structural);
			}
			let rest = b;
			$(
				let $field = $read(rest);
				let rest = &rest[$width..];
			)+
			let _ = rest;
			$ty { $($field),+ }
		}
	};
}

reader!(pair: WordPair, WordPairFmt, WordPairSpec, 8, {
	first: word(4), second: word(4),
});
reader!(wide: Wide, WideFmt, WideSpec, 16, {
	low: double(8), high: double(8),
});
reader!(wide_pair: WidePair, WidePairFmt, WidePairSpec, 32, {
	first: wide(16), second: wide(16),
});
reader!(text: Text, TextFmt, TextSpec, 8, {
	start: word(4), end: word(4),
});
reader!(entry: DirectoryRow<'_>, DirectoryRowFmt, DirectoryRowSpec, 57, {
	kind: byte(1), name: text(8), offset: double(8), length: double(8), checksum: digest(32),
});
reader!(category: Category, CategoryFmt, CategorySpec, 48, {
	name: text(8),
	attr_start: word(4), attr_len: word(4),
	exact_start: word(4), exact_len: word(4),
	suffix_start: word(4), suffix_len: word(4),
	keyword_start: word(4), keyword_len: word(4),
	regex_start: word(4), regex_len: word(4),
});
reader!(country: Country, CountryFmt, CountrySpec, 24, {
	name: text(8), v4_start: word(4), v4_len: word(4), v6_start: word(4), v6_len: word(4),
});
reader!(operand: Operand, OperandFmt, OperandSpec, 10, {
	tag: byte(1), flags: byte(1), a: word(4), b: word(4),
});
reader!(instruction: Instruction, InstructionFmt, InstructionSpec, 19, {
	hit: word(4), miss: word(4), resolve: byte(1), predicate: operand(10),
});
