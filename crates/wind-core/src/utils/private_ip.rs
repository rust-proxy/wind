use vstd::prelude::*;

verus! {

pub(super) open spec fn private_v4(addr: u32) -> bool {
	||| 0x0a00_0000 <= addr <= 0x0aff_ffff
	||| 0xac10_0000 <= addr <= 0xac1f_ffff
	||| 0xc0a8_0000 <= addr <= 0xc0a8_ffff
	||| 0xa9fe_0000 <= addr <= 0xa9fe_ffff
	||| 0x6440_0000 <= addr <= 0x647f_ffff
}

#[inline]
pub(super) fn v4(addr: u32) -> (private: bool)
	ensures private == private_v4(addr),
{
	let prefix = addr >> 16;
	assert((addr >> 16) == addr / 0x1_0000u32) by(bit_vector);
	matches!(prefix, 0x0a00..=0x0aff | 0xac10..=0xac1f | 0xc0a8 | 0xa9fe | 0x6440..=0x647f)
}

pub(super) open spec fn private_v6(addr: u128) -> bool {
	||| 0xfc00_0000_0000_0000_0000_0000_0000_0000 <= addr <= 0xfdff_ffff_ffff_ffff_ffff_ffff_ffff_ffff
	||| 0xfe80_0000_0000_0000_0000_0000_0000_0000 <= addr <= 0xfebf_ffff_ffff_ffff_ffff_ffff_ffff_ffff
	||| 0xffff_0000_0000 <= addr <= 0xffff_ffff_ffff && private_v4((addr - 0xffff_0000_0000) as u32)
}

#[inline]
pub(super) fn v6(addr: u128) -> (private: bool)
	ensures private == private_v6(addr),
{
	assert((addr >> 32 == 0xffff) == (0xffff_0000_0000u128 <= addr <= 0xffff_ffff_ffffu128)) by(bit_vector);
	if addr >> 32 == 0xffff {
		return v4((addr - 0xffff_0000_0000) as u32);
	}
	let prefix = addr >> 112;
	assert((addr >> 112) == addr / 0x1_0000_0000_0000_0000_0000_0000_0000u128) by(bit_vector);
	matches!(prefix, 0xfc00..=0xfdff | 0xfe80..=0xfebf)
}

} // verus!
