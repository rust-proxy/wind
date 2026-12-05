// The generated format parameters are visible in this module.
verus! {
pub(crate) proof fn varint_layout(bytes: Seq<u8>)
	ensures match VarintPrefixFmt.spec_parse(bytes) {
		Some((n, p)) => {
			let suffix = match p.suffix {
				VarintTailSpec::Variant1(s) | VarintTailSpec::Variant2(s)
				| VarintTailSpec::Variant3(s) | VarintTailSpec::Default(s) => s,
			};
			&&& n <= bytes.len()
			&&& n == crate::varint::encoded_width(bytes[0])
			&&& p.first == bytes[0]
			&&& suffix == bytes.subrange(1, n)
		},
		None => bytes.len() == 0 || bytes.len() < crate::varint::encoded_width(bytes[0]),
	},
{
	reveal(<VarintPrefixFmt as SpecParser>::spec_parse);
	reveal(<VarintTailFmt as SpecParser>::spec_parse);
	reveal(VarintPrefixSpec::from_structural);
	reveal(VarintTailSpec::from_structural);
	if bytes.len() > 0 {
		let n = crate::varint::encoded_width(bytes[0]);
		if bytes.len() >= n {
			assert(bytes[1..].take(n - 1) =~= bytes.subrange(1, n));
		}
	}
}
}
