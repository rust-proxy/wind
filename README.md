# Wind

[![CodSpeed](https://img.shields.io/endpoint?url=https://codspeed.io/badge.json)](https://app.codspeed.io/rust-proxy/wind?utm_source=badge)

The [runtime state machine index](STATE-MACHINES.md) lists the transitions each component owns and links to its implementation.

## HTTP and SOCKS proxies

Each `[[inbounds]]` entry selects a listener with `type`, `tag`, and `listen_addr`.

| Inbound type | Accepted requests |
| --- | --- |
| `http` | HTTP/1 absolute-form requests and CONNECT tunnels |
| `socks` | SOCKS4/4a CONNECT, SOCKS5 CONNECT, and SOCKS5 UDP ASSOCIATE when `allow_udp` is enabled |
| `mixed` | HTTP and SOCKS on the same TCP port |

```toml
[[inbounds]]
type = "mixed"
tag = "mixed"
listen_addr = "127.0.0.1:1080"
```

HTTP Basic and SOCKS5 username/password authentication share the configured authenticator.
A listener requiring a password rejects SOCKS4/4a. A `socks` outbound connects through
a SOCKS5 proxy and supports UDP ASSOCIATE when explicitly enabled.

Cargo builds the SOCKS codecs from the [Vest schema](crates/wind-socks/src/socks.vest).
Library callers can select a listener mode with `SocksInbound::with_mode`.
The existing `SocksInbound::new` constructor defaults to SOCKS5.

The `wind-socks` helpers `ext::run_udp_proxy` and `ext::run_udp_proxy_with_mode` now take an authenticated
stream positioned immediately after the UDP ASSOCIATE command and a `wind_core::types::TargetAddr`.
Pass that address directly in place of the removed `convert_addr` and `convert_to_socks_addr` helpers.
Callers matching `Error::Socks` or `Error::SocksReply` should handle relay I/O failures through `Error::Io`.

## TUIC wire format

The [Vest schema](crates/wind-tuic/src/wire/tuic.vest) defines the header, five command bodies, four address
forms and length-delimited UDP payload. Cargo generates the codecs during the build. The Rust stream
adapter reads just the address bytes so that TCP data following a Connect request stays on the stream.

## Formal verification

The [Verus index](VERSU.md) lists the guarantees for each component, links to the production code and proofs,
and explains how to run the verifier locally.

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
