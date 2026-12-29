//! Use the Vest declarations as a lookup table of field tokens. Variable
//! sections stay opaque. Only unconditional fields can be used by width!
//! and the specialized readers. Unsupported layouts fail at compile time.
//!
//! For example, `layout!(category, reader(...))` expands to
//! `reader! { category (...) { <fields from snapshot.vest> } }`.
//! The same lookup drives `width!(category)`, including nested records.
#[cfg(verus_only)]
use vest_lib::prelude::*;

#[cfg(verus_only)]
use super::{RecordHeaderFmt, SnapshotHeaderFmt, SnapshotPrefixFmt};

macro_rules! schema {
	(! LITTLE_ENDIAN $($name:ident = $fields:tt)*) => {
		macro_rules! layout {
			$(($name, $callback:ident $args:tt) => { $callback! { $name $args $fields } };)*
		}
	};
}

include!(concat!(env!("OUT_DIR"), "/layout.rs"));

macro_rules! record_width {
	($name:ident () { $($field:ident: $kind:tt),+ $(,)? }) => {
		(0usize $(+ width!($kind))+)
	};
}

macro_rules! width {
	(u8) => {
		1usize
	};
	(u16) => {
		2usize
	};
	(u32) => {
		4usize
	};
	(u64) => {
		8usize
	};
	([u8; $n:literal]) => {
		$n
	};
	($name:ident) => {
		layout!($name, record_width())
	};
}

// A checksummed header ends in a byte array named digest. Reject changes
// to that convention instead of silently signing the wrong prefix.
macro_rules! digest_offset {
	($name:ident () { digest: [u8; $n:literal] $(,)? }) => { 0usize };
	($name:ident () { $field:ident: $kind:tt, $($rest:tt)* }) => {
		(width!($kind) + digest_offset!($name () { $($rest)* }))
	};
	($name:ident () { $($rest:tt)* }) => {
		compile_error!(concat!("snapshot.vest: ", stringify!($name), " must end with a fixed byte array named digest"))
	};
}

// Header lengths are needed before any bytes can be parsed. Check the Rust
// constants against Vest's generated, proof-only StaticByteLen instances.
#[cfg_attr(verus_only, verus_verify)]
pub(crate) const PREFIX_LEN: usize = width!(snapshot_prefix);
#[cfg_attr(verus_only, verus_verify)]
pub(crate) const HEADER_LEN: usize = width!(snapshot_header);
#[cfg_attr(verus_only, verus_verify)]
pub(crate) const RECORD_LEN: usize = width!(record_header);

pub(crate) const HEADER_DIGEST_OFFSET: usize = layout!(snapshot_header, digest_offset());
pub(crate) const RECORD_DIGEST_OFFSET: usize = layout!(record_header, digest_offset());

#[cfg(verus_only)]
verus! {
	proof fn lemma_integer_widths()
		ensures
			width!(u8) == U8::static_byte_len(),
			width!(u16) == U16Le::static_byte_len(),
			width!(u32) == U32Le::static_byte_len(),
			width!(u64) == U64Le::static_byte_len(),
	{}

	proof fn lemma_header_widths()
		ensures
			PREFIX_LEN == SnapshotPrefixFmt::static_byte_len(),
			HEADER_LEN == SnapshotHeaderFmt::static_byte_len(),
			RECORD_LEN == RecordHeaderFmt::static_byte_len(),
	{}
}

#[cfg(test)]
mod tests {
	use vest_lib::prelude::Parser;

	use super::*;
	use crate::wire::{RecordHeaderFmt, SnapshotHeaderFmt, SnapshotPrefixFmt};

	#[test]
	#[rustfmt::skip]
	/* Check all fixed header spans against Vest, including where each
	 * borrowed digest begins and ends in an input with trailing bytes.
	 * Origin Rust: <none; new executable code>
	 */
	fn header_layout_matches_vest() {
		let input = vec![0; HEADER_LEN.max(RECORD_LEN) + 1];
		let bytes = input.as_slice();
		assert_eq!(SnapshotPrefixFmt.parse(&bytes).unwrap().0, PREFIX_LEN);
		let (used, header) = SnapshotHeaderFmt.parse(&bytes).unwrap();
		assert_eq!(used, HEADER_LEN);
		assert_eq!(header.digest.as_ptr_range(), bytes[HEADER_DIGEST_OFFSET..used].as_ptr_range());
		let (used, record) = RecordHeaderFmt.parse(&bytes).unwrap();
		assert_eq!(used, RECORD_LEN);
		assert_eq!(record.digest.as_ptr_range(), bytes[RECORD_DIGEST_OFFSET..used].as_ptr_range());
	}
}
