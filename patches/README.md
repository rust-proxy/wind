# Maintaining Wind's crates.io forks

Normal Wind builds use crates.io. Only maintainers rebuilding a fork need Git, [uv](https://docs.astral.sh/uv/), Cargo and the crate's native build tools.

[manifest.toml](manifest.toml) pins the source repository, Git commit, crate list, ordered patches and Wind patch number for each group.

| Group | Changes | Release version |
| --- | --- | --- |
| `quiche` | TLS hooks, BBR tuning, musl and 32-bit portability, and the libc version range | Each crate's upstream version followed by `-N` |
| `vest` | 32-bit support in `vest_lib`. The generator uses the upstream `vest` release. | Upstream version followed by `-N` |
| `quinn` | The pinned Tipuch/quinn commit already includes BBRv3. | `0.1.0-<short SHA>.N` |
| `rustls` | Experimental QUIC early exporter. Verify locally with `uv run patches/publish.py rustls`. The early-auth overlay applies this same patch under the original crate name for type compatibility. | `0.23.48-1` (unpublished) |

## Check a change

From the Wind root, run `uv run patches/publish.py` to check all groups or `uv run patches/publish.py quiche` to check one. The script fetches a temporary checkout, applies the patches in order, rewrites package names and sibling dependencies, then runs `cargo package --workspace` with build verification. Nothing is uploaded. CI adds `--locked` to compare the resulting versions with Wind's `Cargo.lock`.

## Release a group

1. Update the full revision and the patches in the group's directory as needed. Keep package renaming in the script. Increment `patch` in the manifest and verify the group locally.
2. With Cargo credentials configured, run `uv run patches/publish.py quiche --publish` for the Quiche group. To resume a partial release, select the remaining packages with repeated `-p` arguments, for example `-p wind-tokio-quiche`.
3. For a Quinn upgrade, release [quinn-congestions](https://github.com/rust-proxy/quinn-congestions) separately against the new `wind-quinn` and `wind-quinn-proto` versions.
4. Update the workspace dependencies in Wind's root `Cargo.toml`, run `cargo test --workspace`, review the lockfile diff and rerun the group check with `--locked`.
