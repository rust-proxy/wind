# Wind

[![CodSpeed](https://img.shields.io/endpoint?url=https://codspeed.io/badge.json)](https://app.codspeed.io/rust-proxy/wind?utm_source=badge)

The [runtime state machine index](STATE-MACHINES.md) lists the transitions each component owns and links to its implementation.

## TUIC wire format

The [Vest schema](crates/wind-tuic/src/wire/tuic.vest) defines the header, five command bodies, four address
forms and length-delimited UDP payload. Cargo generates the codecs during the build. The Rust stream
adapter reads just the address bytes so that TCP data following a Connect request stays on the stream.
The same Verus run checks the codec contracts, native datagram fragment planning, fragment reassembly, and group eviction.
An empty UDP payload uses one datagram if its addressed header fits. A nonempty payload needs room for data
in the first fragment and can span at most 255 datagrams.
For one live reassembly group, receiving every fragment of the same plan in any order recovers its original
payload and destination, including when continuation fragments or duplicates arrive before fragment zero.

## Formal verification

The GeoIP snapshot builder verifies that merging IPv4 or IPv6 ranges preserves membership and yields sorted,
disjoint closed intervals with adjacent ranges coalesced. For each validated country slice, binary
search agrees with scanning its decoded closed intervals. The archive supplies the slice bounds and native-endian endpoints.
For ACL port verdict maps, the production fold and lookup preserve the matched verdict and fall through on a miss.
For same-verdict ACL runs, folding typed domain, IP and port leaves into named sets preserves their disjunction.
The scalar and set evaluators use the same leaf predicates. Opaque predicates retain their short-circuit order.
For rulesets with a valid entry, valid set references and finite map lookups, the verified compiler and interpreter
preserve the routing decision, including the outbound or rejection reason, and the final state of legacy predicate
callbacks. The proof follows jumps, tail calls, returns, chain exhaustion and entry policy at the 64-level chain limit.
The external domain/IP/protocol tests and legacy rule callbacks supply the connection-specific observations.
Map indirection is iterative; an invalid index or a cycle produces a rejection within a number of lookups bounded by the map table length.
The [UoT v2 schema](crates/wind-naive/src/uot/wire.vest) gives the Naive request and datagram their distinct address tags.
For an encodable address and payload, reading an encoded datagram recovers its destination, port and payload and leaves the following bytes on the stream.

The SOCKS5 UDP relay pins the preset or first observed client IP, including when the first datagram is malformed.
IPv4 and its IPv4-mapped IPv6 form match the same client. A dropped datagram preserves the reply endpoint.
A valid, unfragmented datagram within the payload limit can select a new port on that IP.

For each direction of the TCP relay, successful writes form a prefix of the bytes read. A short write leaves the
remaining suffix ready for the next poll. The relay requests shutdown for that writer only after EOF and after all
bytes read in that direction have been written. Each returned byte count is the number of acknowledged bytes modulo `usize::MAX + 1`.

The TUIC authentication state machine admits at most three attempts per connection. Credential results apply in
admission order. A successful attempt publishes one identity, and closing the connection prevents a late result from
publishing it again. Credential checks and disconnect notifications are inputs to the verified transitions.

The TUIC client scans the full 16-bit UDP association ID space once from any starting ID. Registration and cleanup
use Moka’s atomic operation for a single key. A cleanup removes only its own stream, even if a newer association
has already reused the same ID. See the [Moka single-key compute contract](https://docs.rs/moka/0.12.16/moka/future/struct.OwnedKeyEntrySelector.html#method.and_compute_with).

Install the Verus version pinned in the [workflow](.github/workflows/verus.yml) and run

```sh
cargo +1.100.0 verus verify --locked -p wind-tuic -p wind-geodata -p wind-acl -p wind-naive -p wind-socks -p wind-core --no-default-features --fwd-verus-args-to roots -- --no-cheating
```

CI runs this command for x86_64 and i686 Linux.

## QUIC backends

Both `wind-quic` and `wind-tuic` enable the `quiche` feature by default.
For a Quinn-only build, set `default-features = false` and enable `quinn`
with a Rustls provider (`ring` or `aws-lc-rs`). For example, a TUIC client
can select `features = ["client", "quinn", "ring"]`. Enable `quiche`
explicitly to include it when defaults are disabled.

Building the Quiche backend requires the target's BoringSSL C/C++ toolchain,
CMake and libclang; Windows builds also require NASM. Cross builds need the
corresponding compiler and sysroot. The workspace patches the core `quiche`,
`tokio-quiche` and `datagram-socket` crates to the same pinned Git revision of
`rust-proxy/quiche` so every backend consumer receives the same portability
fixes. The `forks/quiche` submodule is the reference and editing checkout.

## Naive / cronet

The first successful dynamic load selects the Cronet library for the process. An explicit
request for another library logs the active path once, including after a configuration
reload. Restart the process to switch libraries.

The `naive` outbound (`crates/wind-naive`) uses Chromium Cronet through the
[`cronet-rs`](https://github.com/rust-proxy/cronet-rs) bindings, which need a
`libcronet` shared library at runtime. To avoid a manual install, build with the
opt-in `download` feature:

```bash
cargo build -p wind --features download
```

`cronet-sys`'s build script then fetches the prebuilt matching the target from
[`rust-proxy/cronet-binaries`](https://github.com/rust-proxy/cronet-binaries/releases)
into `OUT_DIR` and verifies its SHA-256 against a pinned checksum. The feature is
off by default so ordinary builds never touch the network. See
[`crates/wind-naive/README.md`](crates/wind-naive/README.md) for details.

To embed a locally built Cronet archive instead of loading a shared library:

```bash
CRONET_LIB_DIR=/path/to/native/lib cargo build -p wind --features naive-static
```

On desktop, `naive-dynamic` selects runtime loading even when `naive-static` is enabled. Use a matching glibc or
musl archive on Linux, or `cronet.lib` and its generated `link_flags.txt` on
Windows MSVC. Existing Apple/Android archives also support static linking.
A supplied `CRONET_LIB_DIR` takes precedence over automatic downloads.

Windows downloads automatically match Rust's CRT. The default `/MD` archive
needs no extra `RUSTFLAGS`; it statically links Cronet and uses the MSVC runtime
DLLs. Explicit `+crt-static` builds select the `/MT` archive and should also
pass `--target`. A manually supplied archive must match the application's CRT.


### Optional static archive download

```sh
cargo build -p wind --features naive-static,naive-download
```

The download switch does not select a backend. In dynamic mode it keeps
runtime `libloading` and performs no download. With the static backend it fetches
the target's archive and verifies SHA-256 before linking. A supplied
`CRONET_LIB_DIR` overrides downloading. The legacy `download` feature retains
its existing behavior.

Static archives for Linux (glibc/musl), Windows MSVC, Apple, and Android
are pinned to the `v154.0.8037.49` release with SHA-256 verification.
For manual installs, use the matching SagerNet Chromium 154.0.8037.49 library.
Custom unpinned assets require `CRONET_DOWNLOAD_SHA256`. Windows also downloads
the matching `.link-flags.txt` and requires its pinned checksum or
`CRONET_DOWNLOAD_LINK_FLAGS_SHA256`.

## Acknowledgments

- [fast-socks5](https://github.com/dizda/fast-socks5)
- [yimu-rs](https://github.com/yfaming/yimu-rs)
