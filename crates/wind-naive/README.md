# wind-naive

NaiveProxy outbound for the [Wind](https://github.com/rust-proxy/wind) proxy toolkit.

Uses [libcronet 0.2](https://crates.io/crates/libcronet/0.2.0) (Chromium Cronet C API bindings) to
establish HTTP/2 or QUIC CONNECT tunnels with NaiveProxy padding protocol.

Callers can pass a `SocketPolicy` and a TCP connect timeout to
`NaiveOutbound::new_with_socket_policy`. The policy applies to every TCP and QUIC
socket in that engine. Keep separate outbounds for different interface or mark
values.

| Platform | Interface binding | Routing mark |
|----------|-------------------|--------------|
| Linux | `SO_BINDTODEVICE` by name | `SO_MARK` |
| macOS / iOS | `IP_BOUND_IF` / `IPV6_BOUND_IF` by interface index | rejected (Linux-only) |
| Windows | `IP_UNICAST_IF` / `IPV6_UNICAST_IF` by interface index | rejected (Linux-only) |
| Android / other | rejected | rejected |

An unsupported policy is an error, never a silent unbound dial. On Apple and
Windows the interface index must be nonzero.

## Usage

```toml
[dependencies]
wind-naive = "0.6"
# feature "dynamic":          prefer runtime loading on desktop (also the platform default)
# feature "static-link":      embed Cronet on desktop unless "dynamic" is enabled
# feature "download":         fetch + SHA-256-verify a prebuilt libcronet
```

```rust
use wind_naive::{NaiveOutbound, NaiveOutboundOpts};

let outbound = NaiveOutbound::new(NaiveOutboundOpts {
    server_address: "your-server.com:443".into(),
    username: Some("user".into()),
    password: Some("pass".into()),
    quic_enabled: true,
    ..Default::default()
}).await?;
```

## Configuration

### In Wind CLI (`config.yaml`)

```yaml
inbounds:
  - type: socks
    tag: socks-in
    listen_addr: "127.0.0.1:6666"

outbounds:
  - type: naive
    tag: naive-out
    server_address: "your-server.com:443"
    username: "user"
    password: "pass"
    quic_enabled: true
    quic_congestion_control: "bbr"                  # default|bbr|bbrv2|cubic|reno
    cronet_lib_path: "/usr/lib/libcronet.so"   # optional
```

For Rust callers, [`NaiveOutboundOpts`](src/lib.rs) documents the connection options. Use `host_resolver_rules` to pin a dial address while keeping the configured server name for certificate checks.

## libcronet

Dynamic builds load the SagerNet Chromium 154.0.8037.49 shared library at runtime. Supply a matching binary or enable [automatic download](#auto-downloading-libcronet). Static builds embed the matching archive.

### Quick start (Linux)

| Step | Command |
|------|---------|
| 1. Get libcronet | Download the shared library for your architecture from [cronet-binaries v154.0.8037.49](https://github.com/rust-proxy/cronet-binaries/releases/tag/v154.0.8037.49) |
| 2. Place it | `cp libcronet-linux-amd64.so /usr/local/lib/libcronet.so` (x86-64) |
| 3. Set path | `cronet_lib_path: "/usr/local/lib/libcronet.so"` in config |

### Search order

When `cronet_lib_path` is `None`, the loader tries (in order; the build-time
downloaded library, when the `download` feature is enabled, comes first):

```
0. <OUT_DIR>/libcronet-<platform>.so   ← only with `--features download`
1. /usr/local/lib/libcronet.so
2. /opt/cronet/libcronet.so
```

On Windows the default candidates are `<exe directory>\libcronet.dll` and
`<exe directory>\cronet.dll`; the current directory and `PATH` are not searched.
On every platform, an explicit `cronet_lib_path` must be an absolute path to a trusted library or directory. A failed explicit load stops initialization. No working-directory or bare library names are tried.

## TCP half-close

A client can finish uploading and still receive the response. The reverse direction also stays open when the server finishes sending first.

## UDP (UDP-over-TCP v2)

NaiveProxy's classic protocol only tunnels **TCP** (an HTTP `CONNECT` byte
stream). To carry UDP, `wind-naive` layers [sing-box's UDP-over-TCP **v2**
framing](https://github.com/sagernet/sing/tree/main/common/uot) over a single
CONNECT tunnel:

- All datagrams for one UDP association are multiplexed over **one** tunnel,
  opened to the magic authority `sp.v2.udp-over-tcp.arpa` (instead of a literal
  TCP CONNECT per packet).
- Each frame is `address ‖ u16 length ‖ payload`, so replies flow back to the
  client (no more black-holed responses), and a single tunnel can fan out to
  many destinations.

> **Server requirement:** the upstream must understand UoT v2 (e.g. a sing-box
> server with a `naive` inbound). A stock Chromium NaiveProxy server only speaks
> TCP CONNECT and will reject the magic authority.

## Building

Wind builds with stable Rust. This checkout configures `RUSTC_BOOTSTRAP` for crates that use unstable Rust features. If you depend on `wind-naive` from another workspace, add the same setting to your own `.cargo/config.toml` when using stable.

```toml
[env]
RUSTC_BOOTSTRAP = "wind_core,wind_quic,wind_tuic,wind_socks,wind_naive"
```

```bash
# Default (dynamic loading; needs a system/installed libcronet)
cargo build

# Wind CLI with the naive outbound and a build-time auto-downloaded libcronet
cargo build -p wind --features download

# Static link (macOS/iOS recommended)
cargo build --no-default-features --features static-link
```

### Auto-downloading libcronet

The `download` feature delegates to `libcronet-sys`'s build script, which fetches
the prebuilt library matching the target from
[rust-proxy/cronet-binaries](https://github.com/rust-proxy/cronet-binaries/releases)
into `OUT_DIR` and verifies its **SHA-256** against a pinned checksum. No network
is touched unless the feature is enabled. In dynamic mode the downloaded path is
tried automatically (when `cronet_lib_path` is omitted, before the fixed install paths); in static mode the archive is staged and linked automatically.

## Half-close end-to-end tests

The [half-close tests](tests/half_close_e2e.rs) check responses to EOF-delimited requests over HTTP/2 and HTTP/3 using a real Cronet library and temporary containers.

Start Docker with Linux containers. The tests pull the pinned
`ghcr.io/sagernet/sing-box:v1.14.4` image and a digest-pinned
`python:3.13-alpine` target image; no host server binary is used.
Run from the Wind repository root:

```powershell
$env:WIND_NAIVE_CRONET_LIB = 'C:\tools\libcronet-windows-amd64.dll'
cargo test -p wind-naive --test half_close_e2e --locked -- --ignored
```

Set `DOCKER_HOST` for a remote daemon (TCP/HTTP or a local socket); otherwise
the platform default Docker socket is used. Targets listen only on loopback
inside the shared container namespace; no container-to-host callback route or
`CLIENT_IP` is needed. Fixtures are uploaded rather than bind-mounted, including
with remote daemons.
On Unix, export the same variables with the corresponding shared library path.
These tests are explicitly ignored in ordinary test runs; when
selected, missing dependencies or startup failures fail the test instead of
silently skipping it. Reverse-direction half-close is also covered by the relay unit tests; this interoperability suite specifically
guards responses to EOF-delimited client requests.

## License

Licensed under the [Mozilla Public License 2.0 (MPL-2.0)](LICENSE-MPL-2.0).

### Static linking

Use `CRONET_LIB_DIR=/path/to/lib cargo build -p wind-naive --features static-link`.
The CLI forwards this as `--features naive-static`. On desktop an explicit
`dynamic` (`naive-dynamic` in the CLI) selects runtime loading when both modes are enabled. Linux glibc and musl
require different native archives. Windows requires MSVC, `cronet.lib`, and the
`link_flags.txt` generated by cronet-binaries. No runtime `cronet_lib_path` is
needed. Docker E2E tests also run without `WIND_NAIVE_CRONET_LIB` in static mode.

Windows downloads automatically match Rust's CRT. The default `/MD` archive
needs no extra `RUSTFLAGS`; it statically links Cronet and uses the MSVC runtime
DLLs. Explicit `+crt-static` builds select the `/MT` archive and should also
pass `--target`. A manually supplied archive must match the application's CRT.


### Optional static archive download

```sh
cargo build -p wind-naive --features static-link,download-static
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
