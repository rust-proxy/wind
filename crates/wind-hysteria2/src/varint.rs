//! Decode an RFC 9000 integer prefix, including non-minimal encodings.

use vest_lib::prelude::Parser;
#[cfg(verus_only)]
use vest_lib::prelude::*;

use crate::generated::{VarintPrefixFmt, VarintTail};

#[cfg(verus_only)]
verus! {
pub open spec fn encoded_width(first: u8) -> int {
	if first < 64 { 1 } else if first < 128 { 2 } else if first < 192 { 4 } else { 8 }
}

pub open spec fn prefix(bytes: Seq<u8>, n: int) -> int
	decreases n,
{
	if n <= 1 { bytes[0] as int % 64 } else { prefix(bytes, n - 1) * 256 + bytes[n - 1] as int }
}

spec fn limit(n: int) -> int
	decreases n,
{
	if n <= 1 { 64 } else { limit(n - 1) * 256 }
}
}

#[cfg_attr(verus_only, verus_spec(result => ensures result == encoded_width(first),))]
pub fn width(first: u8) -> usize {
	match first / 64 {
		0 => 1,
		1 => 2,
		2 => 4,
		_ => 8,
	}
}

#[cfg_attr(verus_only, verus_spec(result =>
	ensures
		result.is_some() == (input.len() > 0 && input.len() >= encoded_width(input[0])),
		match result {
			Some((n, value)) => n == encoded_width(input[0]) && value == prefix(input@, n as int) && value < 0x4000_0000_0000_0000int,
			None => true,
		},
))]
pub fn decode(input: &[u8]) -> Option<(usize, u64)> {
	#[cfg(verus_only)]
	proof! { crate::generated::varint_layout(input@); }
	let (n, raw) = VarintPrefixFmt.parse(&input).ok()?;
	#[cfg(verus_only)]
	proof! {
		reveal(<crate::generated::VarintPrefix as DeepView>::deep_view);
		reveal(<VarintTail as DeepView>::deep_view);
	}
	let suffix = match raw.suffix {
		VarintTail::Variant1(s) | VarintTail::Variant2(s) | VarintTail::Variant3(s) | VarintTail::Default(s) => s,
	};
	let mut value = (raw.first % 64) as u64;
	let mut i = 1;
	#[cfg_attr(verus_only, verus_spec(
		invariant
			1 <= i <= n <= 8,
			n == encoded_width(input[0]),
			n <= input.len(),
			suffix@ == input@.subrange(1, n as int),
			value == prefix(input@, i as int),
			value < limit(i as int),
		decreases n - i,
	))]
	while i < n {
		#[cfg(verus_only)]
		proof! {
			reveal_with_fuel(limit, 8);
			assert(i == 1 || i == 2 || i == 3 || i == 4 || i == 5 || i == 6 || i == 7);
			assert(limit(i as int) <= 0x0040_0000_0000_0000int);
		}
		value = value * 256 + suffix[i - 1] as u64;
		i += 1;
	}
	#[cfg(verus_only)]
	proof! {
		reveal_with_fuel(limit, 8);
		assert(n == 1 || n == 2 || n == 4 || n == 8);
		assert(limit(n as int) <= 0x4000_0000_0000_0000int);
	}
	Some((n, value))
}
