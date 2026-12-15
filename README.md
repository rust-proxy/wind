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
| `wind-core` | lib | Core `App`, `Dispatcher`, `FlowContext`, inbound/outbound traits, TCP/UDP relay, [connection and traffic hooks](crates/wind-core/src/hooks/mod.rs), and graceful shutdown |
| `wind-base` | lib | Reusable primitives: direct, lazy, load-balanced, loopback, resolved outbounds, and TCP/UDP tunnel inbounds |
| `wind-rule` | lib | Leaf crate for routing rule types, parsing, and matching (no internal Wind dependencies) |
| `wind-acl` | lib | nftables-shaped ACL syntax, typed IR, compiler optimizations, and routing engine |
| `wind-geodata` | lib | DAT and MMDB import, named rule sets, `rkyv` zero-copy mmap snapshots, and query engine |
| `wind-dns` | lib | DNS configuration and Hickory-based resolver integration |
| `wind-socks` | lib | HTTP/1, SOCKS4/4a, SOCKS5, and mixed inbound listeners with [per-listener authentication](crates/wind-socks/src/auth.rs) plus SOCKS5 TCP/UDP outbound |
| `wind-quic` | lib | Backend-agnostic QUIC traits, [congestion control](crates/wind-quic/src/congestion.rs), and `quinn` / `quiche` adapters, plus an HTTP/3 server surface |
| `wind-tuic` | lib | TUIC v5 server and client implementations with [server authentication](crates/wind-tuic/src/server/auth.rs), `quinn` / `quiche` providers and HTTP/3 masquerade |
| `wind-hysteria2` | lib | Hysteria 2 outbound with HTTP/3 authentication, TCP streams and native UDP |
| `wind-naive` | lib | Chromium Cronet-backed NaiveProxy outbound with UDP-over-TCP v2 ([details](crates/wind-naive/README.md)) |
| `wind-acme` | lib | ACME resolvers, file-backed HTTP-01 provisioning/renewal, and self-signed certificate support |
| `wind-test` | lib | Shared cross-crate integration tests, benchmarks, and the [inbound factory example](crates/wind-test/examples/hooks.rs) |

Normal builds resolve external dependencies from crates.io without Python or submodules. See [Maintaining Wind's crates.io forks](patches/README.md) for the pinned upstream sources, patches and packaging tools.

## Quick start (CLI)

Run Cargo from this checkout with [rustup](https://rustup.rs/). It selects stable Rust via [`rust-toolchain.toml`](rust-toolchain.toml), and Cargo loads the required build settings from [`.cargo/config.toml`](.cargo/config.toml).

Generate a starter configuration in YAML (default) or TOML and run `wind`.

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

Earlier versions always used round-robin for UDP. A `load-balance` group now applies its configured strategy once per UDP session, using the first packet’s destination after routing. Later packets keep the same child even if their destinations change. The default remains `consistent-hashing`, so UDP traffic may shift between nodes after an upgrade. Set `strategy = "round-robin"` in the group to keep the previous rotation.

Plugin setup and listener readiness share a 30-second startup deadline. On timeout, Wind reports the stalled plugin or listener and rolls back startup. Shutdown has a separate 10-second deadline by default.

Every configured listener is required. The CLI logs `All inbounds ready` once every listener has signalled readiness. If a listener fails to start or exits unexpectedly, Wind shuts down the group, reports the inbound tag and cause, and exits with a nonzero status.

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

Implement [`AbstractInbound::listen`](crates/wind-core/src/inbound.rs) with a generic `D: SessionDispatch` and an `InboundStart<D>`. Return startup errors directly. After binding, call `let dispatcher = start.ready()` once to report readiness and obtain the dispatcher. Use `dispatcher.handle_tcpstream(ctx, stream)` for each TCP stream and `dispatcher.handle_udpstream(ctx, channels)` for each UDP association. Await the result of each call.

[`App::run_with_ready`](crates/wind-core/tests/inbound_callback.rs) invokes its callback once every listener has signalled readiness. For a [standalone listener](crates/wind-core/src/dispatcher.rs), pass the dispatcher directly with `inbound.listen(InboundStart::standalone(dispatcher)).await`.

Library callers using `wind-socks` directly can choose a listener mode with `SocksInbound::with_mode` (`SocksInbound::new` defaults to SOCKS5).

Each `App` has its own TCP admission budget. All its SOCKS, HTTP, mixed and TCP tunnel listeners, including early dependencies, share a default limit of 4,096 live connections and 512 per source IP. Excess connections close before a task starts. Protocol detection and SOCKS negotiation share a 15-second deadline. HTTP headers and authentication each have a 15-second timeout. Established tunnels have no handshake deadline. Use `App::set_tcp_admission` for the whole app, `with_admission` for individual listeners and `SocksInbound::with_handshake_timeout` for negotiation. Custom listeners can clone `start.tcp_admission()` before calling `start.ready()` and identify their protocol with `Protocol::Custom("my-protocol")`.

Wind closes a TCP relay after 30 minutes without a payload read or write in either direction. Each stream has its own timer. TCP keepalives and QUIC heartbeats do not reset it. After EOF, the separate half-close timeout still applies. Setting it to zero disables only the half-close timer.

Library callers using [`wind_core::io::copy_io` or `copy_bidirectional`](crates/wind-core/src/io.rs) must enable Tokio time. On idle timeout, both helpers return the successful write counts and an `io::ErrorKind::TimedOut` error. Drop the borrowed streams to release their resources.

For library users, `AclEngine` checks each UDP destination while keeping the first outbound. Configure an ACL resolver when using destination IP rules. A hostname that reaches such a rule is resolved once and the checked address is passed to the outbound. Missing DNS configuration or lookup failure stops forwarding. Policy matching ignores one trailing DNS root dot, including on sniffed names. The resolver still receives the absolute spelling. Earlier domain matches avoid that lookup, and `no-resolve` rules only use already known addresses.

## Migrating library callers

Use the same router type `R` and outbound type `O` for [`App<R, O>`, `Plugin<R, O>` and `Startup<R, O>`](crates/wind-core/src/app.rs). Implement `async fn build(self, startup: &mut Startup<R, O>) -> eyre::Result<()>`. Register plugins synchronously with `app.add_plugin(plugin)`. The application builds them in registration order and reports failures from `run`. Dropping the run future signals cancellation. To wait for task cleanup and the final traffic report, request shutdown and await the run future.

[`App::run` and `App::run_with_ready`](crates/wind-core/src/app.rs) leave OS signal handling to the host. Pass a shutdown future to `app.run_until(shutdown)` or `app.run_until_with_ready(shutdown, on_ready)`. The [CLI](crates/wind/src/main.rs) passes `wind_core::shutdown_signal()`.

For explicit cancellation, save [`let handle = app.handle()`](crates/wind-core/src/context.rs) before starting the application. Call `handle.cancel()` and await the running app. For a standalone [dispatcher](crates/wind-core/src/dispatcher.rs), create an `AppHandle::new()`, pass `handle.context()` to `Dispatcher::new`, then call `handle.cancel()` and `handle.wait().await` at shutdown.

To start a transport dependency during plugin setup, register its router and outbounds first. Call `startup.start_dependency(Some(name), factory)?` for a fixed outbound or pass `None` to route traffic. Wind creates a child scope and passes its `Arc<AppContext>` to the factory. Use `TunnelTcpInbound::bind` to reserve a port during setup or `from_socket` to supply a bound socket.

[`ConnectionHooks::on_connect` and `on_authenticated`](crates/wind-core/src/hooks/mod.rs) return `Result<ConnectionPermit, String>`. Return `Err(reason)` to reject a connection or `Ok(ConnectionPermit::default())` to allow it without reserving resources. Use [`ConnectionPermit::new(move || ...)`](crates/wind-test/examples/hooks.rs) to release a reservation on drop, including when a later hook rejects the connection or the operation is cancelled. Use `on_disconnect` for notifications.

Use `RouteDecision::forward(name)` for exact lookup. Unknown names return an error, and the name `"default"` has no special meaning. Use `RouteDecision::forward_default()` to select the first registered outbound. The CLI selects the first **declared** outbound by name even when dependencies change the registration order. Handle duplicate names with `?` on `Dispatcher::add_handler` and `Startup::add_outbound`. For `App::add_outbound`, duplicates surface from `run`.

Implement [`Router::route`](crates/wind-core/src/dispatcher.rs) once. Forward the entire `RouteRequest` and `RouteDecision` through wrappers to preserve SNI matching, address checks and per-packet UDP policy. For [routed TCP dials](crates/wind-core/src/connector.rs), set `ConnectRequest.destination` to `ConnectTarget::Routed(&flow)` and dial `request.target()`. Use `RoutedFlow::direct(ctx)` only when deliberately bypassing routing.

Implement [`Outbound`](crates/wind-core/src/outbound.rs) using a generic `S: AbstractTcpStream + 'static` for `handle_tcp`. Hosts that mix protocols can implement the trait on an enum, as in the [CLI](crates/wind/src/plugin.rs). To combine individual proxies with nested groups, register [`Node<O>`](crates/wind-base/src/load_balance.rs) values and build children before their parents. Groups share selection state and select a leaf once per session.

For independent dialing, declare [`TcpConnector::Stream`](crates/wind-core/src/connector.rs) and return that concrete stream from `connect_tcp`. To support direct health probes, implement `Outbound::probe_tcp` by returning `Some(wind_core::connector::probe_tcp(self, request, response).await)`. A failed dial ends the probe. Returning `None` selects the relay fallback.

Implement [`Resolver`](crates/wind-core/src/resolve.rs) with `async fn resolve` and `async fn resolve_all` returning `eyre::Result<IpAddr>` and `eyre::Result<Vec<IpAddr>>`, respectively. Pass a concrete `Arc<R>` to `DirectOutbound::new` or `AclEngine::builder(...).resolver(...)`. Both types default their resolver type parameter to `SystemResolver`. You still need to supply a resolver explicitly for ACL rules that require DNS.

Import [`wind_core::udp::DatagramReceiver`](crates/wind-core/src/udp.rs) and implement `handle_udp<R: DatagramReceiver>` with `UdpStream<R>`. Inbounds submit `UdpChannels`. For direct calls, use `UdpStream::new(tx, rx)`. Read packets with `stream.rx.recv().await`. If a competing `select!` branch wins, the next read resumes the same destination check. Shutdown wakes a pending read. An idle receiver reports cancellation through `is_closed()` and releases its input on the next read, `close()` or drop.

Library callers can change the startup deadline with `App::set_startup_timeout`. A zero startup timeout, sampling interval or reporting interval on `App` fails before plugins run. Inside plugins, propagate errors from `Startup::set_flush_interval` and `Startup::set_sample_interval` with `?`.

[`App::set_flush_interval` and `App::set_sample_interval`](crates/wind-core/src/app.rs) now operate independently. Both default to 60 seconds. Set both to keep the same custom interval. `App::run` and `run_with_ready` return an error if shutdown times out or the final traffic report exhausts its retries. Earlier application errors take precedence.

For quiche, pass one authenticator to [`TuicheInboundBuilder::authenticator`](crates/wind-tuic/src/quiche/inbound.rs). Use `Arc::new(StaticTuicAuth::from_passwords(&users))` for static credentials. For Quinn, import `wind_tuic::proto::UdpRelayMode`.

## GeoData matching

`GEOSITE,media@ads@cn,REJECT` and `reject(geosite:media@ads@cn)` select rules in `media` that carry both keys on the same domain entry. Keys match regardless of ASCII case or stored value. `!cn` is a literal key. The bare tag `media` includes all entries.

Wind matches GeoSite regexes against the ASCII-lowercased host after removing one trailing DNS root dot. It combines patterns within an attribute group into forward DFAs. Expressions that exceed the DFA budget or require unsupported features use Rust's `regex` crate. Invalid expressions fail snapshot construction and leave the previous cache intact during a rebuild.

GeoIP `reverse_match` selects addresses outside an entry's CIDRs across both IP families. Wind applies this to each entry before combining entries with the same tag.

The ACL engine and TLS sniffer bind selectors when building their policies. Rust callers can use `try_bind_geoip` and `try_bind_geosite` on an `Arc<GeoData>` to get handles that keep the snapshot alive. Reuse one `GeoSiteDomain::new(host)` per request across GeoSite `contains` calls to borrow lowercase names and fold ASCII case at most once.

### Combining databases and named rule sets

`GeoData::builder()` accepts optional, repeatable DAT and MMDB byte slices. It unions entries with the same tag or ASN. Country databases use `country.iso_code` or the codes in `sing-geoip` and `Meta-geoip0`. ASN databases use `autonomous_system_number`.

```rust
use std::{path::Path, sync::Arc};
use wind_acl::AclEngine;
use wind_geodata::{GeoData, RuleSet};

fn router(sites: &[u8], country: &[u8], asn: &[u8], path: &Path) -> eyre::Result<AclEngine> {
    let db = GeoData::builder()
        .geosite_dat(sites)
        .geoip_mmdb(country)
        .asn_mmdb(asn)
        .rule_set(
            "media",
            RuleSet::new()
                .domain_suffix("example.org")
                .ip_cidr("192.0.2.0/24".parse()?),
        )
        .open_or_build(path)?;

    AclEngine::builder("direct")
        .geodata(Arc::new(db))
        .clash_rules([
            "SRC-IP-ASN,64512,REJECT",
            "RULE-SET,media,proxy,no-resolve",
            "IP-ASN,64513,proxy,no-resolve",
        ])?
        .build()
}
```

Sets have a separate, ASCII case-insensitive namespace. Use unique names without commas, `@` or surrounding whitespace. Empty sets and unknown ACL references are errors. A set matches any listed destination domain or CIDR. Use `domain`, `domain_suffix` (including the apex), `domain_keyword` or `domain_regex` for domain entries. A top-level mixed set checks its domains before requesting DNS. With `no-resolve`, IP entries use only an already known address.

Use `build()` for memory-only storage, `open_or_build(path)` for cache reuse or `build_and_open(path)` for a forced rebuild. The builder fingerprints source types, bytes, set names and entries. The two-DAT shortcuts below use the same builder.

### Importing external rule sets

Enable the input formats you need on `wind-geodata`. Its default features are `dat` and `mmdb`. With `default-features = false` you can still build native rule sets and read any v4 snapshot. A snapshot reader needs no source decoders.

| Cargo feature | Input | Builder method or `RuleSetFormat` |
| --- | --- | --- |
| `dat` | V2Ray GeoSite and GeoIP | `geosite_dat`, `geoip_dat` |
| `mmdb` | Country and ASN | `geoip_mmdb`, `asn_mmdb` |
| `mrs` | Mihomo MRS v1 domain or IP ranges | `Mrs` |
| `srs` | sing-box binary rule sets, versions 1–5 | `Srs` |
| `clash-yaml` | Clash YAML with a `payload` or `rules` list | `ClashYaml(behavior)` |
| `clash-text` | Clash text, one rule per line | `ClashText(behavior)` |
| `sing-box-json` | sing-box JSON rule sets, versions 1–5 | `SingBoxJson` |

Choose `ClashBehavior::Domain`, `IpCidr` or `Classical` for the two Clash formats. Domain lists distinguish `+.example.org` (apex and descendants), `.example.org` (descendants only) and `*.example.org` (one extra label). The `all-formats` feature enables every decoder on `wind-geodata`. For direct ACL imports, `wind-acl` forwards the five rule-set features individually or together through its own `all-formats` feature.

`GeoData::builder().rule_set_bytes` borrows the input and decodes it on a cache miss. Destination unions use domain and IP indexes. Logical groups, inversion, TCP/UDP, source networks and port ranges compile to independent rule programs in the same file. The following example uses `mrs` and `sing-box-json`.

```rust
use std::{path::Path, sync::Arc};
use wind_acl::AclEngine;
use wind_geodata::{GeoData, RuleSetFormat};

fn import_rules(mrs: &[u8], json: &[u8], path: &Path) -> eyre::Result<AclEngine> {
    let db = GeoData::builder()
        .rule_set_bytes("media", RuleSetFormat::Mrs, mrs)
        .rule_set_bytes("restricted", RuleSetFormat::SingBoxJson, json)
        .open_or_build(path)?;
    AclEngine::builder("direct")
        .geodata(Arc::new(db))
        .clash_rules(["RULE-SET,restricted,REJECT,no-resolve", "RULE-SET,media,proxy,no-resolve"])?
        .build()
}
```

On subsequent runs, `GeoData::open(path)` needs no original files or decoders. The ACL engine binds referenced programs and executes short-circuit tests directly on the mapping. `AclEngineBuilder::rule_set_bytes` remains a memory-only shortcut. Names must be unique across both builders. Configure a resolver for destination IP rules that need DNS. Unsupported rule items such as DNS query types, AdGuard filters and platform conditions return errors. External rule-set input and decompressed binary data are each limited to 128 MiB.

### Loading GeoData

| Method | When to use it |
| --- | --- |
| `GeoData::open_or_build(geosite, geoip, path)` | Reuse a cache across restarts. Supply both original `.dat` byte slices on every call. |
| `GeoData::build_and_open(geosite, geoip, path)` | Force a rebuild and map the result. |
| `GeoData::from_bytes(geosite, geoip)` | Compile the two `.dat` byte slices entirely in memory without creating a file. |
| `GeoData::open(path)` | Memory-map an existing v4 snapshot without the original inputs. |
| `GeoData::from_snapshot_bytes(bytes)` | Copy the v4 directory and data blocks into aligned memory. Build derived indexes on demand. |

Wind maps one v4 file. `open` validates only the header and directory. GeoSite tags, GeoIP countries, ASN buckets, rule programs and the domain and IP parts of named sets have independent offsets, lengths and SHA-256 checksums. Each ASN bucket covers up to 256 consecutive numbers. On first use, Wind checks the block checksum, validates the `rkyv` archive and checks its names, offsets and ordering. For programs it also checks jump targets, row IDs and DNS requirements. Subsequent bindings share the validated block.

The ACL compiler and TLS sniffer bind only referenced selectors. `try_bind_geosite`, `try_bind_geoip`, `try_bind_asn`, `try_bind_rule_program` and `try_bind_rule_set` report damaged blocks as errors and return `Ok(None)` for unknown selectors. Use `try_geosite_lookup`, `try_geoip_lookup`, `try_asn_lookup` and `try_rule_set_lookup` for fallible direct queries. For contextual sets use `try_bind_rule_program` with a full flow context. `try_bind_rule_set` and `try_rule_set_lookup` accept only destination unions. The convenience `bind_*` and Boolean lookup adapters treat both cases as misses.

Wind appends per-category DFA tables and ordered ACL indexes on demand. Each appended block has its own directory record and checksum. Wind rebuilds damaged indexes and uses memory for missing tables when the file is read-only or the 128 MiB append budget is full. Never overwrite or truncate mapped bytes.

Use a cache path separate from the input files. Pass the original sources to `open_or_build` to replace a v1, v2 or v3 cache, refresh stale data or repair a damaged header or directory. If binding reports a damaged data block, use `build_and_open` to rebuild the file from those inputs.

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

Wind uses Rust 2024 and stable Rust for builds, tests and Clippy. The workspace enables `trait_alias` and `default_field_values` for the crates that use them. These features are unstable and can change across compiler versions.

Cargo does not inherit a dependency's `.cargo/config.toml`. If your project uses the following Wind crates directly or transitively, add this setting to your own `.cargo/config.toml` when building on stable.

```toml
[env]
RUSTC_BOOTSTRAP = "wind_core,wind_quic,wind_tuic,wind_socks,wind_naive"
```

Formatting uses nightly rustfmt with hard tabs as configured in [`rustfmt.toml`](rustfmt.toml).

```sh
cargo +nightly fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

AI-assisted contributions must include the `Assisted-by:` commit trailer described in [LLM.md](LLM.md).

## Publishing the workspace

Pushing a `v<workspace version>` tag publishes all workspace crates to crates.io after the CI build succeeds. Configure the repository's `CARGO_REGISTRY_TOKEN` Actions secret with permission to create and update crates. Before tagging, update `workspace.package.version` and the exact internal dependency versions in the root `Cargo.toml`, refresh `Cargo.lock` and verify the archives with `cargo package --workspace --locked --registry crates-io`.

The job skips versions already on crates.io and retries rate-limited uploads when the registry supplies a retry time. [Fork releases](patches/README.md) run separately.

## License

- The `wind` CLI application crate (`crates/wind`) is licensed under **AGPL-3.0-or-later** ([LICENSE-AGPLv3](LICENSE-AGPLv3)).
- The library crates in this workspace are licensed under the [Mozilla Public License 2.0 (MPL-2.0)](LICENSE-MPL-2.0).
