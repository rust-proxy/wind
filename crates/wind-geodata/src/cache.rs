//! v5 starts with a checksummed directory and independent data blocks, followed
//! by append-only index records. All payloads start at 16-byte boundaries.
use std::{
	collections::HashMap,
	fs::File,
	io::{ErrorKind, Seek, SeekFrom, Write},
	ops::Range,
	path::{Path, PathBuf},
	sync::{
		Arc, Mutex,
		atomic::{AtomicUsize, Ordering},
	},
};

use memmap2::{Mmap, MmapMut, MmapOptions};
use sha2::{Digest, Sha256};
use vest_lib::prelude::{Parser, SerializerExt};

use crate::{
	GeoData, GeoDataError,
	wire::{self, HEADER_DIGEST_OFFSET, HEADER_LEN, PREFIX_LEN, RECORD_DIGEST_OFFSET, RECORD_LEN},
};

const MAGIC: [u8; 8] = *b"WINDGEO\0";
const VERSION: u32 = 5;
const CHECKSUM_MARKER: &[u8; 4] = b"SHA2";

pub(super) type Fingerprint = [u8; 32];
const _: () = assert!(HEADER_LEN - HEADER_DIGEST_OFFSET == size_of::<Fingerprint>());
const _: () = assert!(RECORD_LEN - RECORD_DIGEST_OFFSET == size_of::<Fingerprint>());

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
		return Err(GeoDataError::Validate("invalid cache checksum marker".into()));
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
		let indexes = IndexCache {
			start,
			file: Mutex::new(file),
			initial: map,
		};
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

// A record contains magic, byte length, selector key, SHA-256 and data.
// Repeat part of the digest after the data so an interrupted append
// cannot swallow a later record when skipping an unrelated key.
// Bump the magic for changes to an index layout or matcher semantics.
const INDEX_MAGIC: [u8; 8] = *b"WINDIDX2";
// The append log extends the directory without rewriting mapped pages.
// The trailer repeats the first bytes of the record digest.
const TRAILER_LEN: usize = 16;
// Bound growth across policy reloads. A full rebuild resets this budget.
const INDEX_LIMIT: usize = 128 << 20;

pub(super) struct IndexCache {
	start: usize,
	file: Mutex<File>,
	initial: Arc<Mmap>,
}

impl IndexCache {
	// The directory digest and fixed-width (block, priority, group) triples
	// include attribute selection without storing ACL text or target names.
	pub fn key(&self, kind: &'static [u8; 8], rules: impl Iterator<Item = (usize, usize, usize)>) -> IndexKey<'_> {
		#[rustfmt::skip]
		/* The index key includes the complete snapshot digest.
		 * Origin Rust: .chain_update(&self.initial[64..HEADER_LEN]);
		 */
		let mut hash = Sha256::new()
			.chain_update(INDEX_MAGIC)
			.chain_update([usize::BITS as u8, cfg!(target_endian = "little") as u8])
			.chain_update(kind.as_slice())
			.chain_update(&self.initial[HEADER_DIGEST_OFFSET..HEADER_LEN]);
		for (rank, block, group) in rules {
			hash.update(block.to_le_bytes());
			hash.update(rank.to_le_bytes());
			hash.update(group.to_le_bytes());
		}
		IndexKey {
			source: self,
			kind,
			digest: hash.finalize().into(),
		}
	}
}

#[derive(Clone, Copy)]
pub(super) struct IndexKey<'a> {
	source: &'a IndexCache,
	kind: &'static [u8; 8],
	digest: Fingerprint,
}

impl IndexCache {
	fn find<T>(&self, key: &IndexKey<'_>, validate: &impl Fn(Archive) -> Result<T, GeoDataError>) -> Option<T> {
		if let Some(hit) = Self::scan(&self.initial, 0, self.start, key, validate) {
			return Some(hit);
		}
		let file = self.file.lock().unwrap_or_else(|e| e.into_inner());
		self.additions(&file, key, validate)
	}

	// Only map new records on a miss. Rebinding a policy on the same
	// GeoData handle should not require rebuilding its indexes.
	fn additions<T>(
		&self,
		file: &File,
		key: &IndexKey<'_>,
		validate: &impl Fn(Archive) -> Result<T, GeoDataError>,
	) -> Option<T> {
		// The initial view may have ended halfway through another writer's
		// append. Include that record's header when refreshing the tail.
		let offset = self.start as u64;
		let len = file.metadata().ok()?.len();
		if len <= self.initial.len() as u64 || len <= offset {
			return None;
		}
		// SAFETY: the new extent is also append-only.
		let tail = unsafe { MmapOptions::new().offset(offset).map(file) }.ok()?;
		Self::scan(&Arc::new(tail), self.start, 0, key, validate)
	}

	fn scan<T>(
		map: &Arc<Mmap>,
		base: usize,
		mut pos: usize,
		key: &IndexKey<'_>,
		validate: &impl Fn(Archive) -> Result<T, GeoDataError>,
	) -> Option<T> {
		while let Some(header) = map.get(pos..)?.first_chunk::<RECORD_LEN>() {
			let start = pos + RECORD_LEN;
			let (_, record) = wire::RecordHeaderFmt.parse(&header.as_slice()).ok()?;
			let len = record.length;
			// A torn or damaged frame cannot hide later aligned records.
			pos += 16;
			if record.magic != INDEX_MAGIC
				|| record.offset != (base + start) as u64
				|| len > INDEX_LIMIT as u64
				|| len as usize > map.len() - start
			{
				continue;
			}
			let end = start + len as usize;
			if map.get(end..).and_then(|s| s.get(..TRAILER_LEN)) != Some(&record.digest[..TRAILER_LEN]) {
				continue;
			}
			if record.key != key.digest || record.kind != key.kind {
				pos = (end + TRAILER_LEN).next_multiple_of(16);
				continue;
			}
			#[rustfmt::skip]
			/* Use record_header's own digest boundary when checking the log.
			 * Origin Rust: if record.digest == checksum(&header[..64], &map[start..end])
			 */
			let digest = checksum(&header[..RECORD_DIGEST_OFFSET], &map[start..end]);
			if record.digest == digest
				&& let Ok(hit) = validate(Archive::Mapped {
					map: map.clone(),
					range: start..end,
				}) {
				return Some(hit);
			}
		}
		None
	}

	fn append<T>(
		&self,
		key: &IndexKey<'_>,
		bytes: &[u8],
		validate: &impl Fn(Archive) -> Result<T, GeoDataError>,
	) -> Result<T, GeoDataError> {
		// Lock the original handle, never reopen the path. A stale policy
		// cannot append to a replacement snapshot. Serialize both threads
		// sharing the same handle and independent writers.
		let mut file = self.file.lock().unwrap_or_else(|e| e.into_inner());
		file.lock()?;
		let result = (|| {
			let end = usize::try_from(file.seek(SeekFrom::End(0))?).map_err(|_| GeoDataError::Truncated)?;
			if let Some(hit) = self.additions(&file, key, validate) {
				return Ok(hit);
			}
			let pos = end.next_multiple_of(16);
			if pos < self.start || pos - self.start + RECORD_LEN + TRAILER_LEN + bytes.len() > INDEX_LIMIT {
				return Err(GeoDataError::IndexOverflow("index cache full".into()));
			}
			let mut header = [0; RECORD_LEN];
			wire::RecordHeaderFmt.serialize(
				&wire::RecordHeader {
					magic: &INDEX_MAGIC,
					length: bytes.len() as u64,
					key: &key.digest,
					offset: (pos + RECORD_LEN) as u64,
					kind: key.kind,
					#[rustfmt::skip]
					/* Match the placeholder to the SHA-256 output type.
					 * Origin Rust: digest: &[0; 32],
					 */
					digest: &Fingerprint::default(),
				},
				&mut header,
			);
			#[rustfmt::skip]
			/* Use the same record_header boundary as scan().
			 * Origin Rust: let digest = checksum(&header[..64], bytes);
			 * header[64..].copy_from_slice(&digest);
			 */
			let digest = checksum(&header[..RECORD_DIGEST_OFFSET], bytes);
			header[RECORD_DIGEST_OFFSET..].copy_from_slice(&digest);
			file.write_all(&[0; 16][..pos - end])?;
			file.write_all(&header)?;
			file.write_all(bytes)?;
			file.write_all(&digest[..TRAILER_LEN])?;
			// SAFETY: map exactly the newly committed bytes. Never map a
			// second copy of the entire snapshot for each new policy.
			let map = unsafe {
				MmapOptions::new()
					.offset(pos as u64)
					.len(RECORD_LEN + bytes.len() + TRAILER_LEN)
					.map(&*file)?
			};
			Self::scan(&Arc::new(map), pos, 0, key, validate)
				.ok_or_else(|| GeoDataError::Validate("invalid appended index".into()))
		})();
		file.unlock()?;
		result
	}
}

pub(super) fn index<T>(
	key: Option<IndexKey<'_>>,
	build: impl FnOnce() -> Result<Vec<u8>, GeoDataError>,
	validate: impl Fn(Archive) -> Result<T, GeoDataError>,
) -> Result<T, GeoDataError> {
	let Some(key) = key else {
		return validate(Archive::Memory(build()?));
	};
	match file_index(key, build, validate)? {
		FileIndex::Persisted(table) | FileIndex::Transient(table) => Ok(table),
	}
}

// Only retain file-backed indexes for the lifetime of the database.
// Anonymous fallback mappings must be released with the last policy.
enum FileIndex<T> {
	Persisted(T),
	Transient(T),
}

fn file_index<T>(
	key: IndexKey<'_>,
	build: impl FnOnce() -> Result<Vec<u8>, GeoDataError>,
	validate: impl Fn(Archive) -> Result<T, GeoDataError>,
) -> Result<FileIndex<T>, GeoDataError> {
	if let Some(hit) = key.source.find(&key, &validate) {
		return Ok(FileIndex::Persisted(hit));
	}
	let bytes = build()?;
	if let Ok(hit) = key.source.append(&key, &bytes, &validate) {
		return Ok(FileIndex::Persisted(hit));
	}
	validate(Archive::anonymous(bytes)).map(FileIndex::Transient)
}

pub(super) type Verified<T> = Mutex<HashMap<Fingerprint, Arc<T>>>;

// Reuse immutable ACL tables after their checksum, Vest sections and
// rule references have all been checked. Queries hold the Arc directly.
pub(super) fn acl_index<T>(
	cache: Option<(IndexKey<'_>, &Verified<T>)>,
	build: impl FnOnce() -> Result<Vec<u8>, GeoDataError>,
	validate: impl Fn(Archive) -> Result<T, GeoDataError>,
) -> Result<Arc<T>, GeoDataError> {
	let Some((key, tables)) = cache else {
		return index(None, build, validate).map(Arc::new);
	};
	let mut verified = tables.lock().unwrap_or_else(|e| e.into_inner());
	if let Some(table) = verified.get(&key.digest) {
		return Ok(Arc::clone(table));
	}
	match file_index(key, build, validate)? {
		FileIndex::Persisted(table) => {
			let table = Arc::new(table);
			verified.insert(key.digest, Arc::clone(&table));
			Ok(table)
		}
		FileIndex::Transient(table) => Ok(Arc::new(table)),
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn invalid_derived_archive_is_rebuilt_and_verified_once() {
		let path = tempfile::NamedTempFile::new().unwrap().into_temp_path();
		let db = GeoData::builder().build_and_open(&path).unwrap();
		let cache = db.indexes.as_ref().unwrap();
		let key = cache.key(b"ACLSITE2", std::iter::empty());
		// Publish a structurally invalid record with a valid checksum.
		cache.append(&key, &[0xff; 4], &Ok).unwrap();
		let valid = || {
			wire::Spans {
				starts: wire::section(&[1u8, 2])?,
				ranks: wire::section(&[0u8; 4])?,
			}
			.encode()
		};
		let check = |archive: Archive| {
			wire::Spans::parse(archive.payload())?;
			Ok(archive)
		};
		let tables = Verified::default();
		let first = acl_index(Some((key, &tables)), valid, check).unwrap();
		let same = acl_index::<Archive>(
			Some((key, &tables)),
			|| panic!("rebuilt validated record"),
			|_| panic!("revalidated record"),
		)
		.unwrap();
		assert!(Arc::ptr_eq(&first, &same));
		let db = GeoData::open(&path).unwrap();
		let key = db.indexes.as_ref().unwrap().key(b"ACLSITE2", std::iter::empty());
		let reopened = acl_index(Some((key, &Verified::default())), || panic!("missed repaired block"), check).unwrap();
		assert_eq!(first.payload(), reopened.payload());
	}

	#[test]
	fn read_only_handle_uses_a_mapping_without_appending() {
		let path = tempfile::NamedTempFile::new().unwrap().into_temp_path();
		drop(GeoData::builder().build_and_open(&path).unwrap());
		let file = File::open(&path).unwrap();
		let initial = map_file(&file).unwrap();
		let len = initial.len();
		let cache = IndexCache {
			start: len.next_multiple_of(16),
			file: Mutex::new(file),
			initial,
		};
		let key = cache.key(b"testdata", std::iter::empty());
		let mut payload = Vec::new();
		payload.extend_from_slice(b"test");
		let tables = Verified::default();
		let table = acl_index(Some((key, &tables)), || Ok(payload), Ok).unwrap();
		assert!(matches!(&*table, Archive::Mapped { .. }));
		assert_eq!(table.payload(), b"test");
		let weak = Arc::downgrade(&table);
		drop(table);
		assert!(weak.upgrade().is_none(), "anonymous table outlived its policy");
		assert_eq!(std::fs::metadata(&path).unwrap().len(), len as u64);
	}
}
