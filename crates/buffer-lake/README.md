# buffer-lake

Reuse byte buffers across Rust streams. Choose a fixed size for predictable
messages or let each direction of a relay grow during sustained transfers.
An empty pool allocates immediately, so a slow writer cannot prevent another
stream from getting a buffer.

```toml
[dependencies]
buffer-lake = "0.6.3"
```

## Fixed-size buffers

This pool retains up to 128 idle buffers of 4 KiB each. It allocates the
buffers on demand. If a vector grows beyond the configured capacity, the
pool discards it on return.

```rust
use buffer_lake::FixedPool;

let pool = FixedPool::<4096>::new(128);
let mut buf = pool.acquire();
buf.extend_from_slice(b"hello");
assert_eq!(buf.as_slice(), b"hello");
pool.recycle(buf);

let reused = pool.acquire();
assert!(reused.is_empty());
assert_eq!(reused.capacity(), 4096);
pool.recycle(reused);
```

## Adaptive stream buffers

Share a pool across streams and create one direction for each reader.
Pass the cumulative number of bytes successfully written in that direction.
Keep the vector until the writer has accepted every byte, including across
partial writes and scheduler yields.

```rust
use buffer_lake::{GROW_AFTER, LARGE, Pool, SMALL};

let pool = Pool::default();
let mut upload = pool.direction();
let mut buf = Vec::new();
let mut written = 0usize;

upload.prepare_spare(&mut buf, written);
assert_eq!(buf.capacity(), SMALL);

// Simulate a continuous transfer that reaches the growth threshold.
written = written.wrapping_add(GROW_AFTER);
upload.prepare_spare(&mut buf, written);
assert_eq!(buf.capacity(), LARGE);

// The writer has drained the buffer and the reader is waiting for input.
upload.recycle(std::mem::take(&mut buf));
upload.prepare_spare(&mut buf, written);
assert_eq!(buf.capacity(), SMALL);
upload.recycle(buf);
```

Use `prepare_spare` for readers that append to an empty vector. Use `prepare`
for readers that need an initialized slice, and forward only the bytes the
reader reports. Recycling resets the length without securely erasing memory.

| Default setting | Value |
| --- | ---: |
| Starting capacity | 16 KiB |
| Capacity after 512 KiB written in one burst | 64 KiB |
| Idle buffers per size | 2,048 small and 512 large |
| Maximum idle buffer storage | 64 MiB |

For custom sizes, `AdaptivePool::<4096, 32768, 131072>::new(256, 32)`
starts at 4 KiB and grows to 32 KiB after 128 KiB of writes. The two
arguments limit the number of idle buffers in each size class across all
shards. `idle_bytes()` estimates retained buffer capacity. Active buffers
and queue metadata are outside these limits.

## License

MPL-2.0
