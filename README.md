# Wind

[![CI](https://github.com/rust-proxy/wind/actions/workflows/ci.yml/badge.svg)](https://github.com/rust-proxy/wind/actions/workflows/ci.yml)
[![Verus](https://github.com/rust-proxy/wind/actions/workflows/verus.yml/badge.svg)](https://github.com/rust-proxy/wind/actions/workflows/verus.yml)
[![CodSpeed](https://img.shields.io/endpoint?url=https://codspeed.io/badge.json)](https://app.codspeed.io/rust-proxy/wind?utm_source=badge)

Wind is a modular proxy framework and CLI written in Rust (Edition 2024). It provides shared transport, protocol, routing, DNS, GeoData, and ACME building blocks for proxy applications such as [TUIC](https://github.com/Itsusinn/tuic).

[Documentation (中文)](https://rust-proxy.github.io/wind/zh/) · [Documentation (EN)](https://rust-proxy.github.io/wind/en/) · [Runtime State Machines](STATE-MACHINES.md) · [Formal Verification](VERSU.md)

## Workspace layout

Wind is organized as a layered Cargo workspace:

| Crate | Kind | Responsibility |
| --- | --- | --- |
| `wind` | bin / lib | CLI entry point, configuration parsing and resolution, logging, and plugin wiring |
| `wind-sniff` | lib | TCP ClientHello inspection, SNI selection policy, and buffered replay |
| `wind-core` | lib | Core `App`, `Dispatcher`, `FlowContext`, inbound/outbound traits, TCP/UDP relay, hooks, and graceful shutdown |
| `wind-base` | lib | Reusable primitives: direct, lazy, load-balanced, loopback, resolved outbounds, and TCP/UDP tunnel inbounds |
| `wind-rule` | lib | Leaf crate for routing rule types, parsing, and matching (no internal Wind dependencies) |
| `wind-acl` | lib | nftables-shaped ACL syntax, typed IR, compiler optimizations, and routing engine |
| `wind-geodata` | lib | GeoSite/GeoIP decoding, `rkyv` zero-copy mmap snapshots, and query engine |
| `wind-dns` | lib | DNS configuration and Hickory-based resolver integration |
| `wind-socks` | lib | HTTP/1, SOCKS4/4a, SOCKS5, and mixed inbound listeners plus SOCKS5 TCP/UDP outbound |
| `wind-quic` | lib | Backend-agnostic QUIC traits and `quinn` / `quiche` adapters, plus an HTTP/3 server surface |
| `wind-tuic` | lib | TUIC v5 server and client implementations with `quinn` / `quiche` providers and HTTP/3 masquerade |
| `wind-hysteria2` | lib | Hysteria 2 outbound with HTTP/3 authentication, TCP streams and native UDP |
| `wind-naive` | lib | Chromium Cronet-backed NaiveProxy outbound with UDP-over-TCP v2 ([details](crates/wind-naive/README.md)) |
| `wind-acme` | lib | ACME resolvers, file-backed HTTP-01 provisioning/renewal, and self-signed certificate support |
| `wind-test` | lib | Shared cross-crate integration tests and benchmarks |

Normal builds resolve external dependencies from crates.io without Python or submodules. See [Maintaining Wind's crates.io forks](patches/README.md) for the pinned upstream sources, patches and packaging tools.

Two Git submodules remain as historical references:

- `forks/quiche`: previous implementation of the Quiche patches.
- `forks/rustls-acme`: historical implementation of the resolver cache format supported by `wind-acme`.

## Quick start (CLI)

Generate a starter configuration in YAML (default) or TOML and run `wind`:

```sh
cargo run -p wind -- init --format toml
cargo run -p wind -- -c config.toml
```

Useful CLI flags:

- `-c, -f, --config <PATH>`: load a `.toml`, `.yaml`, or `.yml` configuration file.
- `-C, -d, --config-dir <PATH>`: search for `config.toml` and `config.yaml` in a directory.
- `-D, --work-dir <PATH>`: change working directory before resolving relative paths.
- `-l, --log-level <LEVEL>`: set log verbosity (`trace`, `debug`, `info`, `warn`, `error`; default `info`).
- `WIND_*` environment variables override file values via Figment. Unknown keys are rejected (`deny_unknown_fields`), and TLS certificate verification is enabled by default (`skip_cert_verify = false`).

### Inbounds and outbounds

| Inbound `type` | Behavior |
| --- | --- |
| `http` | HTTP/1 absolute-form requests and `CONNECT` tunnels |
| `socks` | SOCKS4/4a `CONNECT`, SOCKS5 `CONNECT`, and SOCKS5 `UDP ASSOCIATE` (when `allow_udp` is enabled) |
| `mixed` | HTTP and SOCKS on the same TCP port |
| `tunnel` | Fixed-destination TCP or UDP port forwarder; optionally pinned to a specific `outbound` for proxy chaining |

| Outbound `type` | Behavior |
| --- | --- |
| `tuic` | TUIC v5 client over QUIC |
| `hysteria2` | TCP and native UDP over a shared, authenticated QUIC connection. UDP requires server support. |
| `naive` | NaiveProxy client over HTTP/2 or QUIC via Cronet (TCP + UoT v2) |
| `socks` | Upstream SOCKS5 proxy with optional `UDP ASSOCIATE` (`allow_udp`) |
| `load-balance` | Proxy group with health checks (`consistent-hashing`, `round-robin`, or `sticky-sessions`) |

HTTP Basic and SOCKS5 username/password authentication share the configured authenticator; listeners requiring a password reject SOCKS4/4a. The first declared outbound acts as the default route.

Example `config.toml`:

```toml
[[inbounds]]
type = "mixed"
tag = "mixed-in"
listen_addr = "127.0.0.1:1080"

[[outbounds]]
type = "tuic"
tag = "tuic-out"
server_addr = "example.com:443"
congestion_control = "bbr" # Quinn also accepts bbr3, cubic, newreno, vivace-loss and vivace-latency.
prefer-post-quantum = false # Set to true to offer X25519MLKEM768 first and retain classical fallbacks.
sni = "example.com"
uuid = "00000000-0000-0000-0000-000000000000"
password = "change-me"
```

For a [Hysteria 2](https://v2.hysteria.network/docs/developers/Protocol/) server, use the following outbound. Wind verifies the certificate using system trust and uses the host in `server_addr` as the TLS server name. Set `sni` to override that name. Setting `skip_cert_verify = true` disables certificate verification.

```toml
[[outbounds]]
type = "hysteria2"
tag = "hy2-out"
server_addr = "example.org:443"
password = "replace-me"
```

Use a server that accepts standard QUIC on a single UDP port. Port hopping and obfuscation are unsupported.

Set `upload_bytes_per_second` and `download_bytes_per_second` independently. Both default to `0` for automatic congestion control. A positive upload enables Brutal unless the server requests automatic mode. A nonzero server receive limit caps the upload rate. Wind advertises the download rate to the server. Set `disable_loss_compensation = true` to keep the client’s Brutal sending rate fixed even when packets are lost.

Configure [TLS ClientHello inspection](docs/tls-sniffer.md) to use the inner server name for routing or destination overrides.

Library callers using `wind-socks` directly can choose a listener mode with `SocksInbound::with_mode` (`SocksInbound::new` defaults to SOCKS5).

SOCKS, HTTP, mixed and TCP tunnel listeners share a default limit of 4,096 live connections and 512 per source IP. Excess connections close before a task starts. Protocol detection and SOCKS negotiation share a 15-second deadline. HTTP headers and authentication each have a 15-second timeout. Established tunnels have no handshake deadline. Library callers can share or customize limits with `TcpAdmission::new` and `with_admission`, and adjust negotiation with `SocksInbound::with_handshake_timeout`.

For library users, `AclEngine` checks each UDP destination while keeping the first outbound. Configure an ACL resolver when using destination IP rules. A hostname that reaches such a rule is resolved once and the checked address is passed to the outbound. Missing DNS configuration or lookup failure stops forwarding. Policy matching ignores one trailing DNS root dot, including on sniffed names. The resolver still receives the absolute spelling. Earlier domain matches avoid that lookup, and `no-resolve` rules only use already known addresses.

## QUIC backends

By default, `wind-quic` enables `quiche`, while `wind-tuic` enables both `quinn` and `quiche`. Enabling `quinn` automatically enables AWS-LC for `rustls`. For a Quinn-only TUIC client, disable default features and select `client` and `quinn`.

```toml
wind-tuic = { git = "https://github.com/rust-proxy/wind", default-features = false, features = ["client", "quinn"] }
```

Enable `quiche` explicitly when defaults are disabled and the Quiche backend is needed.

Building the Quiche backend requires the target's BoringSSL C/C++ toolchain, CMake, and `libclang`. Windows builds also require NASM, and cross builds require the corresponding compiler and sysroot. The `wind-tokio-quiche` package pins matching releases of `wind-quiche` and `wind-datagram-socket`.

Optional HTTP/3 masquerade forwards only the request path and query to the configured upstream origin. Redirects are relayed to the client without following them on the server.

## Naive / Cronet

The `naive` outbound (`crates/wind-naive`) uses Chromium Cronet through [`libcronet`](https://crates.io/crates/libcronet/0.2.0). By default it dynamically loads `libcronet` at runtime so ordinary builds never touch the network. The first successful dynamic load pins the Cronet library for the lifetime of the process; switching libraries requires a restart.

Build-time feature flags on the `wind` crate:

| Mode | Command | Notes |
| --- | --- | --- |
| Dynamic + auto-download | `cargo build -p wind --features download` | Fetches the target's prebuilt library from [`rust-proxy/cronet-binaries`](https://github.com/rust-proxy/cronet-binaries/releases) into `OUT_DIR` with SHA-256 verification. |
| Static (local archive) | `CRONET_LIB_DIR=/path/to/lib cargo build -p wind --features naive-static` | Links a local glibc/musl, Apple, Android, or Windows MSVC (`cronet.lib` + `link_flags.txt`) archive. `CRONET_LIB_DIR` always overrides downloads. |
| Static + auto-download | `cargo build -p wind --features naive-static,naive-download` | Downloads and verifies the pinned `v154.0.8037.49` archive (and `.link-flags.txt` on Windows). Has no effect in dynamic mode. |

Notes on linking and platform CRTs:

- On desktop, enabling `naive-dynamic` selects runtime loading even if `naive-static` is also enabled.
- On Windows, automatic downloads match Rust's CRT: default `/MD` builds need no extra `RUSTFLAGS`, while explicit `+crt-static` builds select `/MT` and should pass `--target`. Manually supplied archives must match the binary's CRT.
- Custom unpinned assets require `CRONET_DOWNLOAD_SHA256` (and `CRONET_DOWNLOAD_LINK_FLAGS_SHA256` on Windows).

See [`crates/wind-naive/README.md`](crates/wind-naive/README.md) for runtime options, library search order, UDP-over-TCP v2 framing, and Docker end-to-end tests.

## Correctness and verification

Wind documents its runtime state transitions and formally verifies core protocol, routing, and transport logic:

- **Vest binary codecs**: Cargo generates parsers and serializers at build time from Vest schemas for [Hysteria 2](crates/wind-hysteria2/src/wire.vest), [TUIC v5](crates/wind-tuic/src/wire/tuic.vest), [SOCKS4/4a/5](crates/wind-socks/src/socks.vest), and [Naive UoT v2](crates/wind-naive/src/uot/wire.vest).
- **Verus proofs**: Eight workspace crates (`wind-hysteria2`, `wind-tuic`, `wind-geodata`, `wind-acl`, `wind-naive`, `wind-socks`, `wind-core`, `wind-base`) carry machine-checked proofs verified on both `x86_64` and `i686` Linux in CI. See [VERSU.md](VERSU.md) for the full guarantee table and local verification command.
- **State machine index**: [STATE-MACHINES.md](STATE-MACHINES.md) maps every connection, stream, routing, and lifecycle state machine to its owner and regression tests.

## Development

Building the full workspace, including `wind-acme`, requires Rust 1.99.1 or later (Edition 2024). Code formatting uses nightly `rustfmt` with hard tabs (see [`rustfmt.toml`](rustfmt.toml)).

```sh
cargo +nightly fmt --all --check
cargo clippy --workspace --all-targets
cargo test --workspace
```

Initialize submodules only when working inside `forks/quiche` or `forks/rustls-acme`:

```sh
git submodule update --init --recursive
```

AI-assisted contributions must include the `Assisted-by:` commit trailer described in [LLM.md](LLM.md).

## Publishing the workspace

Pushing a `v<workspace version>` tag publishes all workspace crates to crates.io after the CI build succeeds. Configure the repository's `CARGO_REGISTRY_TOKEN` Actions secret with permission to create and update crates. Before tagging, update `workspace.package.version` and the exact internal dependency versions in the root `Cargo.toml`, refresh `Cargo.lock` and verify the archives with `cargo package --workspace --locked --registry crates-io`.

The job skips versions already on crates.io and retries rate-limited uploads when the registry supplies a retry time. [Fork releases](patches/README.md) run separately.

## License

- The `wind` CLI application crate (`crates/wind`) is licensed under **AGPL-3.0-or-later** ([LICENSE-AGPLv3](LICENSE-AGPLv3)).
- The library crates in this workspace are licensed under the [Mozilla Public License 2.0 (MPL-2.0)](LICENSE-MPL-2.0).
