//! Derived tables share an append log but use independent in-memory slots.
//! A full log or read-only snapshot falls back to a policy-owned mapping.

use std::{
	collections::HashMap,
	fs::File,
	io::{Seek, SeekFrom, Write},
	sync::{Arc, Mutex},
};

use memmap2::{Mmap, MmapOptions};
use sha2::{Digest, Sha256};
use vest_lib::prelude::{Parser, SerializerExt};

use super::{Archive, Fingerprint, checksum};
use crate::{
	GeoDataError,
	wire::{self, HEADER_DIGEST_OFFSET, HEADER_LEN, RECORD_DIGEST_OFFSET, RECORD_LEN},
};

const _: () = assert!(RECORD_LEN - RECORD_DIGEST_OFFSET == size_of::<Fingerprint>());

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

pub(crate) struct IndexCache {
	start: usize,
	file: Mutex<File>,
	initial: Arc<Mmap>,
}

// The table type fixes both the cache namespace and the meaning of each
// word used to identify an input row.
pub(crate) trait IndexIdentity {
	const KIND: &'static [u8; 8];
	type Entry;
	fn words(entry: Self::Entry) -> [usize; 3];
}

impl IndexCache {
	pub(super) fn new(start: usize, file: File, initial: Arc<Mmap>) -> Self {
		Self {
			start,
			file: Mutex::new(file),
			initial,
		}
	}

	// The directory digest and fixed-width (block, priority, group) triples
	// include attribute selection without storing ACL text or target names.
	pub fn key<I: IndexIdentity>(&self, rules: impl Iterator<Item = I::Entry>) -> IndexKey<'_> {
		let kind = I::KIND;
		#[rustfmt::skip]
		/* The index key includes the complete snapshot digest.
		 * Origin Rust: .chain_update(&self.initial[64..HEADER_LEN]);
		 */
		let mut hash = Sha256::new()
			.chain_update(INDEX_MAGIC)
			.chain_update([usize::BITS as u8, cfg!(target_endian = "little") as u8])
			.chain_update(kind.as_slice())
			.chain_update(&self.initial[HEADER_DIGEST_OFFSET..HEADER_LEN]);
		for rule in rules {
			for word in I::words(rule) {
				hash.update(word.to_le_bytes());
			}
		}
		IndexKey {
			source: self,
			kind,
			digest: hash.finalize().into(),
		}
	}
}

#[derive(Clone, Copy)]
pub(crate) struct IndexKey<'a> {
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

pub(crate) fn index<T>(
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

type Slot<T> = Arc<Mutex<Option<Arc<T>>>>;

pub(crate) struct Verified<T> {
	entries: Mutex<HashMap<Fingerprint, Slot<T>>>,
}

impl<T> Default for Verified<T> {
	fn default() -> Self {
		Self {
			entries: Mutex::default(),
		}
	}
}

impl<T> Verified<T> {
	fn slot(&self, digest: Fingerprint) -> Slot<T> {
		let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
		Arc::clone(entries.entry(digest).or_default())
	}

	fn discard(&self, digest: Fingerprint, slot: &Slot<T>) {
		let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
		// A waiter on an old transient slot must not evict a replacement.
		if entries.get(&digest).is_some_and(|s| Arc::ptr_eq(s, slot)) {
			entries.remove(&digest);
		}
	}
}

// Reuse immutable ACL tables after their checksum, Vest sections and
// rule references have all been checked. Queries hold the Arc directly.
pub(crate) fn acl_index<T>(
	cache: Option<(IndexKey<'_>, &Verified<T>)>,
	build: impl FnOnce() -> Result<Vec<u8>, GeoDataError>,
	validate: impl Fn(Archive) -> Result<T, GeoDataError>,
) -> Result<Arc<T>, GeoDataError> {
	let Some((key, tables)) = cache else {
		return index(None, build, validate).map(Arc::new);
	};
	// Serialize validation for a single digest. Different policies can
	// build their tables concurrently without locking the entire registry.
	let slot = tables.slot(key.digest);
	let mut verified = slot.lock().unwrap_or_else(|e| e.into_inner());
	if let Some(table) = verified.as_ref() {
		return Ok(Arc::clone(table));
	}
	match file_index(key, build, validate) {
		Ok(FileIndex::Persisted(table)) => {
			let table = Arc::new(table);
			*verified = Some(Arc::clone(&table));
			Ok(table)
		}
		Ok(FileIndex::Transient(table)) => {
			tables.discard(key.digest, &slot);
			Ok(Arc::new(table))
		}
		Err(error) => {
			tables.discard(key.digest, &slot);
			Err(error)
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::{GeoData, cache::map_file};

	struct Fixture;

	impl IndexIdentity for Fixture {
		type Entry = [usize; 3];

		const KIND: &'static [u8; 8] = b"testdata";

		fn words(entry: Self::Entry) -> [usize; 3] {
			entry
		}
	}

	#[test]
	fn invalid_derived_archive_is_rebuilt_and_verified_once() {
		let path = tempfile::NamedTempFile::new().unwrap().into_temp_path();
		let db = GeoData::builder().build_and_open(&path).unwrap();
		let cache = db.indexes.as_ref().unwrap();
		let key = cache.key::<Fixture>(std::iter::empty());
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
		let key = db.indexes.as_ref().unwrap().key::<Fixture>(std::iter::empty());
		let reopened = acl_index(Some((key, &Verified::default())), || panic!("missed repaired block"), check).unwrap();
		assert_eq!(first.payload(), reopened.payload());
	}

	#[test]
	fn concurrent_bindings_share_one_validated_table() {
		use std::sync::{
			Barrier,
			atomic::{AtomicUsize, Ordering},
		};

		let path = tempfile::NamedTempFile::new().unwrap().into_temp_path();
		let db = GeoData::builder().build_and_open(&path).unwrap();
		let key = db.indexes.as_ref().unwrap().key::<Fixture>(std::iter::empty());
		let tables = Verified::default();
		let start = Barrier::new(4);
		let builds = AtomicUsize::new(0);
		let bind = || {
			start.wait();
			acl_index(
				Some((key, &tables)),
				|| {
					builds.fetch_add(1, Ordering::Relaxed);
					Ok(vec![42])
				},
				Ok,
			)
			.unwrap()
		};
		std::thread::scope(|scope| {
			let workers = [(); 4].map(|_| scope.spawn(bind));
			let results = workers.map(|worker| worker.join().unwrap());
			assert!(results.iter().all(|table| Arc::ptr_eq(&results[0], table)));
		});
		assert_eq!(builds.into_inner(), 1);
	}

	#[test]
	fn index_builders_lock_only_their_own_slot_and_release_failures() {
		let path = tempfile::NamedTempFile::new().unwrap().into_temp_path();
		let db = GeoData::builder().build_and_open(&path).unwrap();
		let cache = db.indexes.as_ref().unwrap();
		let key = cache.key::<Fixture>(std::iter::once([1, 2, 3]));
		let tables = Verified::default();
		let result = acl_index(
			Some((key, &tables)),
			|| {
				let entries = tables.entries.try_lock().expect("registry locked during build");
				assert!(entries[&key.digest].try_lock().is_err());
				Err(GeoDataError::Truncated)
			},
			Ok,
		);
		assert!(matches!(result, Err(GeoDataError::Truncated)));
		assert!(tables.entries.lock().unwrap().is_empty());
		let table = acl_index(Some((key, &tables)), || Ok(vec![42]), Ok).unwrap();
		assert_eq!(table.payload(), &[42]);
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
		let key = cache.key::<Fixture>(std::iter::empty());
		let mut payload = Vec::new();
		payload.extend_from_slice(b"test");
		let tables = Verified::default();
		let table = acl_index(Some((key, &tables)), || Ok(payload), Ok).unwrap();
		assert!(matches!(&*table, Archive::Mapped { .. }));
		assert_eq!(table.payload(), b"test");
		let weak = Arc::downgrade(&table);
		drop(table);
		assert!(weak.upgrade().is_none(), "anonymous table outlived its policy");
		assert!(tables.entries.lock().unwrap().is_empty());
		assert_eq!(std::fs::metadata(&path).unwrap().len(), len as u64);
	}
}
