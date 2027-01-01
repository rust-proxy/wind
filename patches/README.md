# Maintaining Wind's crates.io forks

Normal Wind builds use crates.io. Only maintainers rebuilding a fork need Git, [uv](https://docs.astral.sh/uv/), Cargo and the crate's native build tools.

[manifest.toml](manifest.toml) pins the source repository, Git commit, crate list, ordered patches and Wind patch number for each group.

| Group | Changes | Release version |
| --- | --- | --- |
| `quiche` | TLS hooks, BBR tuning, connection send window, musl and 32-bit portability, and the libc version range | Each crate's upstream version followed by `-N` |
| `vest` | 32-bit support in `vest_lib`. The generator uses the upstream `vest` release. | Upstream version followed by `-N` |
| `rustls` | TLS 1.3 early exporter for QUIC | `0.23.48-1` |
| `verifier` | System certificate verification against `wind-rustls` | `0.7.0-1` |
| `quinn` | BBRv3, early exporter, idle padding and resumed handshake recovery | `0.1.0-<short SHA>.N` |

## Quiche send window

[`0003-connection-send-window.patch`](quiche/0003-connection-send-window.patch)
adds `Config::set_send_window(u64)` and the optional tokio-quiche setting
`QuicSettings::send_window`. The first registry versions with this API are
[`wind-quiche 0.30.1-2`](https://crates.io/crates/wind-quiche/0.30.1-2) and
[`wind-tokio-quiche 0.23.0-2`](https://crates.io/crates/wind-tokio-quiche/0.23.0-2).

The limit counts bytes retained across all reliable streams on one connection.
Leaving it unset adds no limit. Writes consume credit once, including data
still in flight. ACKs restore credit when the sender can discard complete
buffers in order. Stopping or resetting a stream releases its remaining
credit. Empty FINs, control frames and DATAGRAMs need no stream credit.

## Quinn patch order

Start from the official [Quinn main revision](https://github.com/quinn-rs/quinn/commit/72f03d46210409be84d57368461779e8e5e80e9a)
pinned in the manifest. Apply the patches in this order.

1. [BBRv3](quinn/0001-bbr3.patch) adapts [Tipuch's four commits](https://github.com/Tipuch/quinn/compare/c7b46a969cd315398b504792e9e9af6a15a7dcc6...0ebaf7e2c9932e432ef5e7caf916291b02d8277e)
   to the current packet space iterator. The separate `perf` tool is excluded.
2. [Early authentication](quinn/0002-early-auth.patch) keeps the bounded
   queue for resumed 0-RTT clients. Other clients use Quinn's upstream
   queue for packets that arrive before their keys.
3. [Wind rustls compatibility](quinn/0003-wind-rustls.patch) restores the
   `rustls-aws-lc-rs` feature used by Wind. Test fixtures that depend on a
   single Initial packet prefer X25519. Production TLS preferences are unchanged.
4. [Windows timer resolution](quinn/0004-windows-timer-resolution.patch)
   shares a 1 ms WinMM request among connection drivers with pacing deadlines
   less than 16 ms away. The last driver releases it when pacing stops or the
   driver exits. If Windows declines the request, normal timers remain in use.
5. [Late pacing wakeups](quinn/0005-pacer-late-wakeup.patch) let rate-based
   controllers spend accrued tokens across multiple batches after a missed
   deadline. The existing bucket capacity bounds catch-up, and each GSO
   batch still respects the controller's send quantum. Window-based pacing
   keeps its existing refill and scheduling rules.

The last two patches apply independently after the first three. To check
late wakeups in a patched Quinn checkout with its test dependencies intact,
run `cargo test -p quinn-proto --lib connection::pacing -- --nocapture`.
The simulated timer intervals measure the pacer's byte budget. Actual
Windows timer precision and network throughput require native testing.

## Quinn early authentication

These crates are normal registry dependencies. No Cargo path override or
custom compiler flag is needed. Code that passes a TLS config or certificate
resolver into Wind's Quinn APIs must use `wind-rustls`. The upstream rustls
used by HTTP and DNS has distinct types and its own provider state.

A server waiting for a fragmented ClientHello can hold up to
four encrypted 0-RTT packets of at most 1,500 bytes each from the original
peer. The first buffered packet starts a 5 ms timer. As soon as keys are
available, Quinn processes the packets through its normal decryption and
duplicate checks. Expiry, rejection or connection closure discards the queue.

A client attempting 0-RTT resumption can also hold encrypted Handshake and
1-RTT packets that arrive before their keys. The limit is 12 packets per
connection, each at most 1,500 bytes, with at most eight 1-RTT packets.
The first queued packet starts a 1,500 ms deadline. New keys release eligible
packets immediately, in arrival order within each encryption level. Processing
Handshake packets first can unlock 1-RTT packets in the same pass. A valid
Retry, expiry or connection closure clears the queue.

These buffers handle reordering within a connection. Early data remains
replayable across connections.

### Recovering a resumed handshake

During 0-RTT resumption, the client can repeat unacknowledged Initial CRYPTO
when it receives Handshake or 1-RTT packets before obtaining Handshake keys.
The server can respond to duplicate Initial CRYPTO in the same way. When
both encryption levels have ack-eliciting packets in flight, Quinn splits
its two PTO probes between Initial and Handshake. See
[RFC 9002 sections 6.2.3 and 6.2.4](https://www.rfc-editor.org/rfc/rfc9002.html#section-6.2.3).

Quinn enables bounded buffering and fast handshake recovery by default.
Set `handshake_buffer` or `fast_handshake_recovery` to false in the Quinn
transport options to disable either independently. Normal loss recovery
continues even when both are off.

With Quinn, 0-RTT and early authentication enabled, the Wind TUIC server
can send one proactive copy. Set `handshake_copy` to true and use
`handshake_copy_delay` to schedule it after the first handshake flight
(default 10 ms, zero for an immediate copy). Explicit false disables the
timer. If unspecified, `WIND_TUIC_HANDSHAKE_COPY_MS` supplies an optional
unsigned 16-bit delay in milliseconds. Without either setting the timer is off.

The timer and the early loss signal share a single attempt per endpoint
per connection, limited to eight CRYPTO frames and 2,400 bytes of CRYPTO
payload. Packet headers and padding cost extra. The copy uses fresh packet
numbers and the original offsets, subject to normal congestion control,
pacing and amplification limits. It does not duplicate application frames
or start another connection. Even a lossless path can incur the extra traffic.

## Check a change

From the Wind root, run `uv run patches/publish.py` to check all groups or `uv run patches/publish.py quiche` to check one. The script fetches a temporary checkout, applies the patches in order, rewrites package names and sibling dependencies, then runs `cargo package --workspace` with build verification. Nothing is uploaded. CI adds `--locked` to compare the resulting versions with Wind's `Cargo.lock`.

## Release a group

1. Update the full revision and the patches in the group's directory as needed. Keep package renaming in the script. Increment `patch` in the manifest and verify the group locally.
2. With Cargo credentials configured, run `uv run patches/publish.py quiche --publish` for the Quiche group. To resume a partial release, select the remaining packages with repeated `-p` arguments, for example `-p wind-tokio-quiche`.
3. Release `rustls` before `verifier` and both before `quinn`. Keep the exact registry pins in the patch manifest in sync. For a Quinn upgrade, release [quinn-congestions](https://github.com/rust-proxy/quinn-congestions) separately against the new `wind-quinn` and `wind-quinn-proto` versions.
4. Update the workspace dependencies in Wind's root `Cargo.toml`, run `cargo test --workspace`, review the lockfile diff and rerun the group check with `--locked`.
