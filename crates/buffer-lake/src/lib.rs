//! Bounded scratch storage for stream relays. Each direction starts small and
//! grows independently. The pool limits idle storage only. A miss allocates
//! immediately so a blocked writer cannot starve another direction.
#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicUsize, Ordering};

use crossbeam_queue::ArrayQueue;

/// Initial buffer length in bytes.
pub const SMALL: usize = 16 * 1024;
/// Buffer length for bulk transfers in bytes.
pub const LARGE: usize = 64 * 1024;
/// Bytes written in one uninterrupted burst before switching sizes.
pub const GROW_AFTER: usize = 512 * 1024;

/// A bounded pool of empty vectors with exactly `SIZE` bytes of spare capacity.
/// Only queue metadata is allocated up front. The size must be positive and
/// fit in a single allocation.
///
/// ```
/// use buffer_lake::FixedPool;
/// let pool = FixedPool::<4096>::new(128);
/// let mut buf = pool.acquire();
/// buf.extend_from_slice(b"hello");
/// pool.recycle(buf);
/// assert_eq!(pool.idle_bytes(), 4096);
/// ```
pub struct FixedPool<const SIZE: usize> {
	idle: ArrayQueue<Vec<u8>>,
}

impl<const SIZE: usize> FixedPool<SIZE> {
	/// Retain up to `limit` idle allocations.
	///
	/// # Panics
	/// Panics if the queue capacity is zero or exceeds the supported limit.
	pub fn new(limit: usize) -> Self {
		const { assert!(SIZE > 0 && SIZE <= isize::MAX as usize) };
		Self {
			idle: ArrayQueue::new(limit),
		}
	}

	/// Get empty storage without waiting for a previous borrower.
	pub fn acquire(&self) -> Vec<u8> {
		self.idle.pop().unwrap_or_else(|| Vec::with_capacity(SIZE))
	}

	/// Reset the logical length without physically erasing memory. Drop
	/// allocations that grew beyond this class or exceed the idle limit.
	pub fn recycle(&self, mut buffer: Vec<u8>) {
		if buffer.capacity() == SIZE {
			buffer.clear();
			let _ = self.idle.push(buffer);
		}
	}

	/// Approximate bytes retained, excluding queue metadata.
	pub fn idle_bytes(&self) -> usize {
		self.idle.len() * SIZE
	}
}

struct Shard<const INITIAL: usize, const BULK: usize> {
	small: FixedPool<INITIAL>,
	large: FixedPool<BULK>,
}

/// Wind's 16 KiB and 64 KiB relay pool.
pub type Pool = AdaptivePool<SMALL, LARGE>;

/// Two size classes with independent idle limits. A direction grows from
/// `INITIAL` to `BULK` bytes after `THRESHOLD` bytes in the current burst.
/// The round-robin counter is only touched when creating a direction.
///
/// ```
/// use buffer_lake::AdaptivePool;
/// let pool = AdaptivePool::<4096, 32768, 131072>::new(256, 32);
/// let mut direction = pool.direction();
/// let mut buf = Vec::new();
/// direction.prepare_spare(&mut buf, 0);
/// assert_eq!(buf.capacity(), 4096);
/// direction.prepare_spare(&mut buf, 131072);
/// assert_eq!(buf.capacity(), 32768);
/// direction.recycle(buf);
/// ```
pub struct AdaptivePool<const INITIAL: usize, const BULK: usize, const THRESHOLD: usize = GROW_AFTER> {
	shards: Box<[Shard<INITIAL, BULK>]>,
	next: AtomicUsize,
}

impl Default for Pool {
	/// Retain at most 32 MiB per size class, allocated on demand.
	fn default() -> Self {
		Self::new(2048, 512)
	}
}

impl<const INITIAL: usize, const BULK: usize, const THRESHOLD: usize> AdaptivePool<INITIAL, BULK, THRESHOLD> {
	/// Set the total idle buffer count for each class across all shards.
	///
	/// # Panics
	/// Panics if either limit is zero or exceeds the queue's supported
	/// capacity.
	pub fn new(small_limit: usize, large_limit: usize) -> Self {
		const { assert!(INITIAL < BULK && THRESHOLD > 0) };
		let count = 16.min(small_limit).min(large_limit);
		assert!(count > 0, "buffer limits must be positive");
		let shards = (0..count)
			.map(|i| {
				let capacity = |limit: usize| limit / count + usize::from(i < limit % count);
				Shard {
					small: FixedPool::new(capacity(small_limit)),
					large: FixedPool::new(capacity(large_limit)),
				}
			})
			.collect();
		Self {
			shards,
			next: AtomicUsize::new(0),
		}
	}

	/// Start a fresh direction without allocating a buffer.
	pub fn direction(&self) -> Direction<'_, INITIAL, BULK, THRESHOLD> {
		let index = self.next.fetch_add(1, Ordering::Relaxed) % self.shards.len();
		Direction {
			shard: &self.shards[index],
			burst_start: 0,
		}
	}

	/// Approximate bytes in idle buffers, excluding queue metadata.
	pub fn idle_bytes(&self) -> usize {
		self.shards.iter().map(|s| s.small.idle_bytes() + s.large.idle_bytes()).sum()
	}
}

/// Keep the same vector throughout a burst and pass the cumulative wrapping
/// write count. After recycling, start the next burst with an empty Vec
/// with zero capacity.
pub struct Direction<'a, const INITIAL: usize = SMALL, const BULK: usize = LARGE, const THRESHOLD: usize = GROW_AFTER> {
	shard: &'a Shard<INITIAL, BULK>,
	burst_start: usize,
}

impl<const INITIAL: usize, const BULK: usize, const THRESHOLD: usize> Direction<'_, INITIAL, BULK, THRESHOLD> {
	/// Prepare an initialized slice for callers that need one. Reuse the
	/// visible contents within a burst and zero newly exposed bytes.
	pub fn prepare(&mut self, buffer: &mut Vec<u8>, written: usize) {
		self.ensure_capacity(buffer, written);
		buffer.resize(buffer.capacity(), 0);
	}

	/// Prepare empty storage for a read into spare capacity. Only the bytes
	/// initialized by the reader should become visible in the vector.
	pub fn prepare_spare(&mut self, buffer: &mut Vec<u8>, written: usize) {
		self.ensure_capacity(buffer, written);
		buffer.clear();
	}

	fn ensure_capacity(&mut self, buffer: &mut Vec<u8>, written: usize) {
		// Only returning the allocation ends a burst. A cooperative yield
		// keeps the allocation, even if the write counter wraps.
		if buffer.capacity() == BULK {
			return;
		}
		if buffer.capacity() == 0 {
			self.burst_start = written;
		}
		let large = written.wrapping_sub(self.burst_start) >= THRESHOLD;
		let size = if large { BULK } else { INITIAL };
		if buffer.capacity() != size {
			self.recycle(std::mem::take(buffer));
			*buffer = if large {
				self.shard.large.acquire()
			} else {
				self.shard.small.acquire()
			};
		}
	}

	/// Return drained storage to the matching class on this direction's shard.
	pub fn recycle(&self, buffer: Vec<u8>) {
		if buffer.capacity() == INITIAL {
			self.shard.small.recycle(buffer);
		} else if buffer.capacity() == BULK {
			self.shard.large.recycle(buffer);
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn fixed_pool_accepts_only_its_capacity_and_reuses_empty_storage() {
		let pool = FixedPool::<1500>::new(1);
		let mut buf = pool.acquire();
		assert_eq!(buf.capacity(), 1500);
		buf.extend_from_slice(b"previous stream");
		let address = buf.as_ptr();
		pool.recycle(Vec::with_capacity(2048));
		assert_eq!(pool.idle_bytes(), 0);
		pool.recycle(buf);
		pool.recycle(Vec::with_capacity(1500));
		assert_eq!(pool.idle_bytes(), 1500);
		let reused = pool.acquire();
		assert_eq!(reused.as_ptr(), address);
		assert!(reused.is_empty());
		assert_eq!(pool.idle_bytes(), 0);
	}

	#[test]
	fn custom_classes_share_neither_storage_nor_growth_state() {
		let pool = AdaptivePool::<1024, 8192, 4096>::new(1, 1);
		let (mut tx, mut rx) = (pool.direction(), pool.direction());
		let mut buf = Vec::new();
		tx.prepare_spare(&mut buf, 0);
		let small = buf.as_ptr();
		buf.extend_from_slice(b"sent");
		tx.prepare_spare(&mut buf, 4095);
		assert!(buf.is_empty());
		assert_eq!(buf.as_ptr(), small);
		tx.prepare_spare(&mut buf, 4096);
		assert_eq!(buf.capacity(), 8192);
		tx.recycle(std::mem::take(&mut buf));
		assert_eq!(pool.idle_bytes(), 1024 + 8192);
		rx.prepare_spare(&mut buf, 0);
		assert_eq!(buf.as_ptr(), small);
		assert_eq!(pool.idle_bytes(), 8192);
	}

	#[test]
	fn growth_is_independent_and_restarts_after_recycling() {
		let pool = Pool::new(1, 1);
		let (mut tx, mut rx) = (pool.direction(), pool.direction());
		let mut buf = Vec::new();
		tx.prepare(&mut buf, 0);
		let address = buf.as_ptr();
		tx.prepare(&mut buf, GROW_AFTER - 1);
		assert_eq!(buf.as_ptr(), address);
		assert_eq!(buf.len(), SMALL);
		tx.prepare(&mut buf, GROW_AFTER);
		assert_eq!(buf.len(), LARGE);
		assert_eq!(pool.idle_bytes(), SMALL);
		let mut reverse = Vec::new();
		rx.prepare(&mut reverse, 0);
		assert_eq!(reverse.len(), SMALL);
		assert_eq!(reverse.as_ptr(), address);

		tx.recycle(std::mem::take(&mut buf));
		tx.prepare(&mut buf, GROW_AFTER);
		assert_eq!(buf.len(), SMALL);
		tx.prepare(&mut buf, 2 * GROW_AFTER - 1);
		assert_eq!(buf.len(), SMALL);
		tx.prepare(&mut buf, 2 * GROW_AFTER);
		assert_eq!(buf.len(), LARGE);
	}

	#[test]
	fn a_burst_can_grow_across_counter_wrap_and_stay_large() {
		let pool = AdaptivePool::<8, 32, 16>::new(1, 1);
		let mut dir = pool.direction();
		let mut buf = Vec::new();
		dir.prepare_spare(&mut buf, usize::MAX - 7);
		dir.prepare_spare(&mut buf, 7);
		assert_eq!(buf.capacity(), 8);
		dir.prepare_spare(&mut buf, 8);
		assert_eq!(buf.capacity(), 32);
		dir.prepare_spare(&mut buf, usize::MAX - 7);
		assert_eq!(buf.capacity(), 32);
	}

	#[test]
	fn recycled_data_is_cleared_and_oversized_capacity_is_rejected() {
		let pool = Pool::new(1, 1);
		let mut dir = pool.direction();
		let mut oversized = vec![1; LARGE + 1];
		oversized.truncate(SMALL);
		dir.recycle(oversized);
		assert_eq!(pool.idle_bytes(), 0);
		let dirty = vec![7; SMALL];
		let address = dirty.as_ptr();
		dir.recycle(dirty);
		let mut buf = Vec::new();
		dir.prepare(&mut buf, 0);
		assert_eq!(buf.as_ptr(), address);
		assert!(buf.iter().all(|&byte| byte == 0));
	}

	#[test]
	fn limits_are_global_even_when_unevenly_sharded() {
		let pool = Pool::new(17, 19);
		assert_eq!(pool.idle_bytes(), 0);
		for _ in 0..16 {
			let dir = pool.direction();
			for _ in 0..3 {
				dir.recycle(vec![0; SMALL]);
				dir.recycle(vec![0; LARGE]);
			}
		}
		assert_eq!(pool.idle_bytes(), 17 * SMALL + 19 * LARGE);
	}
}
