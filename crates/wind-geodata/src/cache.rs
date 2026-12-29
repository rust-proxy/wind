//! v5 starts with a checksummed directory and independent data blocks, followed
//! by append-only index records. All payloads start at 16-byte boundaries.
use std::{
	fs::File,
	io::{ErrorKind, Write},
	ops::Range,
	path::{Path, PathBuf},
	sync::{
		Arc,
		atomic::{AtomicUsize, Ordering},
	},
};

use memmap2::{Mmap, MmapMut};
use sha2::{Digest, Sha256};
use vest_lib::prelude::{Parser, SerializerExt};

use crate::{
	GeoData, GeoDataError,
	wire::{self, HEADER_DIGEST_OFFSET, HEADER_LEN, PREFIX_LEN},
};

mod index;
pub(crate) use index::{IndexCache, IndexIdentity, Verified, acl_index, index};

const MAGIC: [u8; 8] = *b"WINDGEO\0";
const VERSION: u32 = 5;
// Identify the SHA-256 layout before loading any lazy blocks. Earlier
// development builds of v5 used a different marker and row widths.
const CHECKSUM_MARKER: &[u8; 4] = b"S256";

pub(super) type Fingerprint = [u8; 32];
const _: () = assert!(HEADER_LEN - HEADER_DIGEST_OFFSET == size_of::<Fingerprint>());

fn checksum(prefix: &[u8], payload: &[u8]) -> Fingerprint {
	Sha256::new().chain_update(prefix).chain_update(payload).finalize().into()
}

pub(super) fn frame(source: &Fingerprint, directory: &[u8], body: &[u8]) -> Vec<u8> {
	let mut bytes = [0; HEADER_LEN];
	wire::SnapshotHeaderFmt.serialize(
		&wire::SnapshotHeader {
			prefix: wire::SnapshotPrefix {
				magic: &MAGIC,
				version: VERSION,
				marker: CHECKSUM_MARKER,
			},
			source,
			directory_len: directory.len() as u64,
			body_len: body.len() as u64,
			#[rustfmt::skip]
			/* Match the placeholder to the SHA-256 output type.
			 * Origin Rust: digest: &[0; 32],
			 */
			digest: &Fingerprint::default(),
		},
		&mut bytes,
	);
	#[rustfmt::skip]
	/* Sign the fields preceding the digest in snapshot_header.
	 * Origin Rust: let digest = checksum(&bytes[..64], directory);
	 * bytes[64..].copy_from_slice(&digest);
	 */
	let digest = checksum(&bytes[..HEADER_DIGEST_OFFSET], directory);
	bytes[HEADER_DIGEST_OFFSET..].copy_from_slice(&digest);
	let start = (HEADER_LEN + directory.len()).next_multiple_of(16);
	let mut file = Vec::with_capacity(start + body.len());
	file.extend_from_slice(&bytes);
	file.extend_from_slice(directory);
	file.resize(start, 0);
	file.extend_from_slice(body);
	file
}

// Older versions can have shorter headers. Decode the common prefix
// before reporting a truncated v5 file so callers get rebuild guidance.
fn header(bytes: &[u8]) -> Result<wire::SnapshotHeader<'_>, GeoDataError> {
	let (_, prefix) = wire::SnapshotPrefixFmt.parse(&bytes).map_err(|_| GeoDataError::Truncated)?;
	if prefix.magic != MAGIC {
		return Err(GeoDataError::BadMagic);
	}
	if prefix.version != VERSION {
		return Err(GeoDataError::UnsupportedVersion(prefix.version));
	}
	if prefix.marker != CHECKSUM_MARKER {
		return Err(GeoDataError::Validate(
			"unrecognized cache layout, rebuild the cache from the original sources".into(),
		));
	}
	let (_, header) = wire::SnapshotHeaderFmt.parse(&bytes).map_err(|_| GeoDataError::Truncated)?;
	Ok(header)
}

pub(super) fn snapshot_len(bytes: &[u8]) -> Result<usize, GeoDataError> {
	Ok(bounds(&header(bytes)?, bytes.len())?.1)
}

fn bounds(header: &wire::SnapshotHeader<'_>, file_len: usize) -> Result<(Range<usize>, usize), GeoDataError> {
	let len = header.directory_len;
	let end = usize::try_from(len)
		.ok()
		.and_then(|n| HEADER_LEN.checked_add(n))
		.ok_or(GeoDataError::Truncated)?;
	let range = HEADER_LEN..end;
	let body_len = header.body_len;
	let body_end = usize::try_from(body_len)
		.ok()
		.and_then(|len| end.checked_next_multiple_of(16)?.checked_add(len))
		.filter(|&n| n <= file_len)
		.ok_or(GeoDataError::Truncated)?;
	Ok((range, body_end))
}

pub(super) fn directory_range(bytes: &[u8], expected: Option<&Fingerprint>) -> Result<(Range<usize>, usize), GeoDataError> {
	let header = header(bytes)?;
	let (range, body_end) = bounds(&header, bytes.len())?;
	if expected.is_some_and(|source| header.source != source) {
		return Err(GeoDataError::Validate("cache inputs changed".into()));
	}
	#[rustfmt::skip]
	/* Verify the same schema-defined prefix as frame().
	 * Origin Rust: if header.digest != checksum(&bytes[..64], &bytes[range.clone()]) {
	 */
	let digest = checksum(&bytes[..HEADER_DIGEST_OFFSET], &bytes[range.clone()]);
	if header.digest != digest {
		return Err(GeoDataError::Validate("header or directory checksum mismatch".into()));
	}
	Ok((range, body_end))
}

pub(super) enum Archive {
	Mapped { map: Arc<Mmap>, range: Range<usize> },
	Memory(Vec<u8>),
}

fn map_file(file: &File) -> Result<Arc<Mmap>, GeoDataError> {
	if file.metadata()?.len() < PREFIX_LEN as u64 {
		return Err(GeoDataError::Truncated);
	}
	// SAFETY: publication replaces the file by rename. Appends never
	// change or truncate any byte in an existing mapping.
	Ok(Arc::new(unsafe { Mmap::map(file)? }))
}

impl Archive {
	pub(super) fn open(path: &Path, expected: Option<&Fingerprint>) -> Result<GeoData, GeoDataError> {
		let file = File::options()
			.read(true)
			.write(true)
			.open(path)
			.or_else(|_| File::open(path))?;
		let map = map_file(&file)?;
		let (blocks, start) = crate::blocks::Blocks::open(
			Self::Mapped {
				map: map.clone(),
				range: 0..map.len(),
			},
			expected,
		)?;
		let indexes = IndexCache::new(start, file, map);
		Ok(GeoData {
			blocks,
			indexes: Some(indexes),
			tables: Default::default(),
		})
	}

	pub(super) fn payload(&self) -> &[u8] {
		match self {
			Self::Mapped { map, range } => &map[range.clone()],
			Self::Memory(bytes) => bytes.as_slice(),
		}
	}

	// Read-only files and full caches still use read-only
	// mapped tables without writing to a second path.
	fn anonymous(bytes: Vec<u8>) -> Self {
		if let Ok(mut map) = MmapMut::map_anon(bytes.len()) {
			map.copy_from_slice(&bytes);
			if let Ok(map) = map.make_read_only() {
				return Self::Mapped {
					map: Arc::new(map),
					range: 0..bytes.len(),
				};
			}
		}
		Self::Memory(bytes)
	}
}

static TEMP_SEQ: AtomicUsize = AtomicUsize::new(0);

pub(super) fn temp_cache_path(cache_path: &Path) -> PathBuf {
	let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
	let mut tmp_name = cache_path.file_name().unwrap_or_default().to_os_string();
	tmp_name.push(format!(".tmp.{}.{}", std::process::id(), seq));
	cache_path.with_file_name(tmp_name)
}

pub(super) fn publish(path: &Path, source: &Fingerprint, payload: Vec<u8>) -> Result<GeoData, GeoDataError> {
	stage(path, |mut file, tmp| {
		file.write_all(&payload)?;
		drop(file);
		drop(payload);
		// Check framing before atomically publishing the new directory.
		Archive::open(tmp, Some(source))
	})
}

fn stage<T>(path: &Path, write: impl FnOnce(File, &Path) -> Result<T, GeoDataError>) -> Result<T, GeoDataError> {
	// Stage beside the target so rename stays on the same filesystem. Never
	// truncate a previous builder's temporary file, even after PID reuse.
	let (tmp, file) = loop {
		let tmp = temp_cache_path(path);
		match File::create_new(&tmp) {
			Ok(file) => break (tmp, file),
			Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
			Err(e) => return Err(e.into()),
		}
	};
	let result = write(file, &tmp).and_then(|mapped| {
		std::fs::rename(&tmp, path)?;
		Ok(mapped)
	});
	if result.is_err() {
		let _ = std::fs::remove_file(&tmp);
	}
	result
}
