//! v4 starts with a checksummed directory and independent data blocks, followed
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
use rkyv::util::AlignedVec;
use sha2::{Digest, Sha256};

use crate::{GeoData, GeoDataError};

const MAGIC: [u8; 8] = *b"WINDGEO\0";
const VERSION: u32 = 4;
const PREFIX_LEN: usize = 16;
const SOURCE_END: usize = PREFIX_LEN + 32;
const HEADER_LEN: usize = 96;
const CHECKSUM_MARKER: &[u8; 4] = b"SHA2";

pub(super) type Fingerprint = [u8; 32];

fn checksum(prefix: &[u8], payload: &[u8]) -> Fingerprint {
	Sha256::new().chain_update(prefix).chain_update(payload).finalize().into()
}

pub(super) fn frame(source: &Fingerprint, directory: &[u8], body: &[u8]) -> AlignedVec {
	let mut bytes = [0; HEADER_LEN];
	bytes[..8].copy_from_slice(&MAGIC);
	bytes[8..12].copy_from_slice(&VERSION.to_le_bytes());
	bytes[12..16].copy_from_slice(CHECKSUM_MARKER);
	bytes[PREFIX_LEN..SOURCE_END].copy_from_slice(source);
	bytes[48..56].copy_from_slice(&(directory.len() as u64).to_le_bytes());
	bytes[56..64].copy_from_slice(&(body.len() as u64).to_le_bytes());
	let digest = checksum(&bytes[..64], directory);
	bytes[64..].copy_from_slice(&digest);
	let start = (HEADER_LEN + directory.len()).next_multiple_of(16);
	let mut file = AlignedVec::with_capacity(start + body.len());
	file.extend_from_slice(&bytes);
	file.extend_from_slice(directory);
	file.resize(start, 0);
	file.extend_from_slice(body);
	file
}

// Bounds only. All readers still validate the header and the directory
// checksum before accessing the archived directory.
pub(super) fn bounds(bytes: &[u8]) -> Result<(Range<usize>, usize), GeoDataError> {
	let prefix = bytes.first_chunk::<PREFIX_LEN>().ok_or(GeoDataError::Truncated)?;
	if prefix[..8] != MAGIC {
		return Err(GeoDataError::BadMagic);
	}
	let version = u32::from_le_bytes(prefix[8..12].try_into().unwrap());
	if version != VERSION {
		return Err(GeoDataError::UnsupportedVersion(version));
	}
	if &prefix[12..16] != CHECKSUM_MARKER {
		return Err(GeoDataError::Validate("invalid cache checksum marker".into()));
	}
	let header = bytes.first_chunk::<HEADER_LEN>().ok_or(GeoDataError::Truncated)?;
	let len = u64::from_le_bytes(header[48..56].try_into().unwrap());
	let end = usize::try_from(len)
		.ok()
		.and_then(|n| HEADER_LEN.checked_add(n))
		.ok_or(GeoDataError::Truncated)?;
	let range = HEADER_LEN..end;
	let body_len = u64::from_le_bytes(header[56..64].try_into().unwrap());
	let body_end = usize::try_from(body_len)
		.ok()
		.and_then(|len| end.checked_next_multiple_of(16)?.checked_add(len))
		.filter(|&n| n <= bytes.len())
		.ok_or(GeoDataError::Truncated)?;
	Ok((range, body_end))
}

pub(super) fn directory_range(bytes: &[u8], expected: Option<&Fingerprint>) -> Result<(Range<usize>, usize), GeoDataError> {
	let (range, body_end) = bounds(bytes)?;
	let header = &bytes[..HEADER_LEN];
	if expected.is_some_and(|source| bytes[PREFIX_LEN..SOURCE_END] != *source) {
		return Err(GeoDataError::Validate("cache inputs changed".into()));
	}
	if header[64..] != checksum(&header[..64], &bytes[range.clone()]) {
		return Err(GeoDataError::Validate("header or directory checksum mismatch".into()));
	}
	Ok((range, body_end))
}

pub(super) enum Archive {
	Mapped { map: Arc<Mmap>, range: Range<usize> },
	Memory(AlignedVec),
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
	fn anonymous(bytes: AlignedVec) -> Self {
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

pub(super) fn publish(path: &Path, source: &Fingerprint, payload: AlignedVec) -> Result<GeoData, GeoDataError> {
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
const INDEX_MAGIC: [u8; 8] = *b"WINDIDX1";
// The append log extends the directory without rewriting mapped pages.
// Magic, length, key, absolute data offset, kind, then SHA-256.
const RECORD_LEN: usize = 96;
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
		let mut hash = Sha256::new()
			.chain_update(INDEX_MAGIC)
			.chain_update([usize::BITS as u8, cfg!(target_endian = "little") as u8])
			.chain_update(kind.as_slice())
			.chain_update(&self.initial[64..HEADER_LEN]);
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
			let len = u64::from_le_bytes(header[8..16].try_into().unwrap());
			// A torn or damaged frame cannot hide later aligned records.
			pos += 16;
			if header[..8] != INDEX_MAGIC
				|| header[48..56] != ((base + start) as u64).to_le_bytes()
				|| len > INDEX_LIMIT as u64
				|| len as usize > map.len() - start
			{
				continue;
			}
			let end = start + len as usize;
			if map.get(end..).and_then(|s| s.get(..TRAILER_LEN)) != Some(&header[64..64 + TRAILER_LEN]) {
				continue;
			}
			if header[16..48] != key.digest || header[56..64] != key.kind.as_slice()[..] {
				pos = (end + TRAILER_LEN).next_multiple_of(16);
				continue;
			}
			if header[64..] == checksum(&header[..64], &map[start..end])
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
			header[..8].copy_from_slice(&INDEX_MAGIC);
			header[8..16].copy_from_slice(&(bytes.len() as u64).to_le_bytes());
			header[16..48].copy_from_slice(&key.digest);
			header[48..56].copy_from_slice(&((pos + RECORD_LEN) as u64).to_le_bytes());
			header[56..64].copy_from_slice(key.kind.as_slice());
			let digest = checksum(&header[..64], bytes);
			header[64..].copy_from_slice(&digest);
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
	build: impl FnOnce() -> Result<AlignedVec, GeoDataError>,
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
	build: impl FnOnce() -> Result<AlignedVec, GeoDataError>,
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

// Reuse immutable ACL tables after their checksum, rkyv layout and
// rule references have all been checked. Queries hold the Arc directly.
pub(super) fn acl_index<T>(
	cache: Option<(IndexKey<'_>, &Verified<T>)>,
	build: impl FnOnce() -> Result<AlignedVec, GeoDataError>,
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
		let key = cache.key(b"ACLSITE1", std::iter::empty());
		// Publish a structurally invalid rkyv record with a valid checksum.
		cache.append(&key, &[0xff; 4], &Ok).unwrap();
		let valid =
			|| rkyv::to_bytes::<rkyv::rancor::Error>(&vec![1u32, 2]).map_err(|e| GeoDataError::Serialize(e.to_string()));
		let check = |archive: Archive| {
			rkyv::access::<rkyv::Archived<Vec<u32>>, rkyv::rancor::Error>(archive.payload())
				.map_err(|e| GeoDataError::Validate(e.to_string()))?;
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
		let key = db.indexes.as_ref().unwrap().key(b"ACLSITE1", std::iter::empty());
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
		let mut payload = AlignedVec::new();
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
