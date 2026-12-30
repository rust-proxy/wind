# Wind Repository Guide for Agents

## Scope and instruction precedence

This file applies to the top-level Wind repository. The parent directory is a
collection of independent repositories, so run Git and Cargo commands from this
directory rather than from `rust-proxy/`.

Read `README.md`, `LLM.md`, the root `Cargo.toml`, and the relevant crate
manifest before changing code. More specific `AGENTS.md` files override this
guide.

## Repository layout

Wind is a Rust 2024 workspace. Its crates are intentionally split by layer:

| Path | Responsibility |
| --- | --- |
| `crates/wind/` | Application binary/library, CLI, configuration parsing and resolution, logging, and plugin assembly |
| `crates/wind-core/` | Shared application, dispatcher, flow, inbound/outbound, I/O, resolver, and shutdown abstractions |
| `crates/wind-base/` | Direct, lazy, load-balanced, loopback, resolved, and tunnel outbounds |
| `crates/wind-rule/` | Leaf crate for rule parsing and matching; keep it independent of other Wind crates |
| `crates/wind-acl/` | ACL syntax, typed IR, compilation, and routing engine |
| `crates/wind-geodata/` | GeoSite/GeoIP decoding, indexed snapshots, mmap loading, and queries |
| `crates/wind-dns/` | DNS configuration and Hickory-based resolver integration |
| `crates/wind-socks/` | SOCKS inbound and UDP handling |
| `crates/wind-quic/` | Backend-neutral QUIC traits and quinn/quiche adapters |
| `crates/wind-tuic/` | TUIC protocol implementation and quinn/quiche connection providers |
| `crates/wind-naive/` | Cronet-backed Naive outbound |
| `crates/wind-acme/` | ACME resolvers, HTTP-01 provisioning, and self-signed certificate support |
| `crates/wind-test/` | Shared protocol tests and benchmarks |
| `patches/` | Upstream pins, source patches and packaging tools for the crates.io forks |

Search for an existing abstraction, configuration type, test helper, or backend
implementation before adding one. Keep protocol-neutral behavior in
`wind-core` or `wind-quic`, protocol behavior in its protocol crate, and
application wiring in `crates/wind`.

## Working rules

1. Check `git status --short` before editing. Preserve unrelated changes
   and never reset or clean user work.
2. Keep changes narrow. Do not update dependencies or rewrite `Cargo.lock`
   unless the task requires it.
3. Add focused tests close to the behavior under test. Run the smallest relevant
   package or test target first, then expand validation in proportion to the
   change.
4. Preserve public APIs, configuration compatibility, defaults, and feature
   combinations unless the requested change explicitly breaks them.
5. Treat authentication, TLS verification, certificate handling, routing and
   ACL verdicts, DNS behavior, traffic accounting, QUIC/TUIC interoperability,
   and graceful shutdown as security- or compatibility-sensitive.
6. Do not expose secrets from `.env`, `config.toml`, test certificates, UUIDs,
   credentials, or configured endpoints in source, tests, logs, diffs, or task
   summaries. Use synthetic values in fixtures.
7. Do not run release, publish, deployment, live-server, remote integration,
   stress-test, or benchmark-download workflows without an explicit request.

## Rust and architecture conventions

- Build and lint with stable Rust as selected by `rust-toolchain.toml`.
  Keep `RUSTC_BOOTSTRAP` in `.cargo/config.toml` scoped to the crates using
  unstable features. Verus uses the separate toolchain in its workflow.
- Use edition 2024 idioms and nightly rustfmt with the repository's
  `rustfmt.toml` for hard tabs, grouped imports, and a 128-column limit.
- Prefer explicit error propagation with useful context. Avoid new panics in
  runtime paths; reserve `unwrap`/`expect` for tests or states whose invariant is
  locally proven.
- Keep async work cancellation-safe. New connection or session tasks must
  participate in the existing cancellation and graceful-shutdown hierarchy and
  must not leak sockets or detached tasks.
- Preserve backend neutrality. Shared TUIC semantics belong above the quinn and
  quiche providers; do not fix one backend by silently changing behavior in the
  other.
- Preserve feature hygiene. Test the smallest meaningful feature set when
  changing optional quinn, server, client, masquerade, ACME, or TLS
  provider code, and avoid making optional dependencies unconditional.
- Keep `wind-rule` a leaf crate. Routing vocabulary belongs there; ACL lowering,
  chain semantics, and verdict evaluation belong in `wind-acl`.
- Apply dependency inversion at `wind-core`. Define minimal traits and shared
  data types in `wind-core`, and have higher-level policy or inspection crates
  (such as `wind-sniff`, `wind-acl`, or `wind-geodata`) depend on `wind-core`
  to implement them rather than `wind-core` pulling in concrete
  implementations. Application/assembly crates (`crates/wind`, `tuic`,
  `breeze`, etc.) wire and inject concrete implementations into `wind-core`,
  so protocol-only consumers (like `clash-rs`) do not inherit unused transitive
  dependencies. Keep the workspace dependency graph strictly acyclic—avoid
  adding implementation crates back into `wind-core`'s `[dev-dependencies]`
  (place cross-crate integration tests in the implementation crate or
  `wind-test`, and test `wind-core` with lightweight mocks).
- Configuration has a persistent form and a resolved runtime form under
  `crates/wind/src/conf/`. When adding or changing a field, update parsing,
  defaults, resolution, validation, examples, and round-trip/regression tests as
  applicable. Do not silently change an existing default.
- Changes to the archived geodata snapshot layout require a deliberate format
  version bump and compatibility consideration. Query paths should remain
  bounded and panic-free for malformed or stale cache data.
- Never weaken certificate or hostname verification as a convenience. Any
  insecure mode must remain explicit and opt-in.

## Patched dependencies

Wind consumes the forks from crates.io. Maintain the source changes in
[`patches/`](patches/README.md) and verify them with
`uv run patches/publish.py --locked`. Keep internal dependency versions in
`[workspace.dependencies]` aligned with `workspace.package.version` at release.

## Validation

Run commands from the Wind repository root. Start with targeted checks, for
example:

```sh
cargo test -p <package> <test-name>
cargo clippy -p <package> --all-targets
```

The normal repository-level validation is:

```sh
cargo +nightly fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Use `cargo check`/`clippy` with the relevant explicit feature combinations when
changing feature-gated code. Do not assume a default-feature workspace build
covers both QUIC backends or every TLS provider.

Additional considerations:

- `wind-naive` runtime and end-to-end coverage requires the Chromium Cronet C
  shared library; report when that dependency prevents validation.
- ACME HTTP-01 and live certificate flows require network access, a domain, and
  often privileged port binding. Prefer unit tests and do not contact a real CA
  unless explicitly requested.
- Geodata benchmarks may download large external fixtures. Ordinary unit tests
  should use synthetic data instead.
- Platform-specific socket features such as TFO, MPTCP, transparent proxying,
  or interface binding require targeted validation on a supported OS.
- `just test` runs the ignored-test form and is not a substitute for
  `cargo test --workspace`.

If a check cannot run because of the platform, toolchain, network, native
library, privileges, or an external service, state exactly what ran and what
remains unverified.

## Verus

- Attach contracts and loop invariants to the production Rust with
  `#[cfg_attr(verus_only, verus_spec(...))]`. Gate proof-only imports, modules,
  `proof!` and `proof_decl!` with `#[cfg(verus_only)]`. Reserve `verus!` for
  models, lemmas and syntax the attribute macros cannot express.
- Use `returns` for an exact result of the same type, `ensures` for other
  guarantees, and `requires` only for facts the caller can establish. Prefer
  `seq[lo..hi]` and `==` in specs. Keep explicit extensional equality when
  verification needs it. Prefix reusable proof functions with `lemma_`.
- Preserve executable behavior and existing `Origin Rust:` comments. When a
  verifier limitation forces a Rust rewrite, place the reason and original
  code in a block comment immediately above the replacement.
- Keep external models narrow. Record the unverified operation and its caller
  obligations in [VERSU.md](VERSU.md). Never bypass a failed obligation with
  `assume`, `admit`, a new external body or a weaker postcondition.
- Run [the verification command](VERSU.md#running-the-verifier) on both target
  widths and run ordinary Rust tests to check the code after proof erasure.
  Review trigger warnings and the executable diff separately.

## Documentation and commits

Update public documentation and examples when changing configuration, commands,
defaults, features, or observable protocol behavior. Keep comments focused on
the invariant or compatibility reason rather than restating the code.

Keep the [Verus index](VERSU.md) in sync when adding, changing, or removing a
verified guarantee, its production entry point, or its runtime assumptions.

Do not create commits unless asked. AI-assisted code, configuration, build
script, or substantial documentation commits must include the `Assisted-by:`
trailer specified in `LLM.md`, after any sign-off line.
