# Wind formal verification

This index links each Verus guarantee to the code that implements it and identifies the inputs supplied by the runtime. The [runtime state machine index](STATE-MACHINES.md) describes how these components interact on a live connection.

## TUIC

| Component | Verified behavior | Scope |
| --- | --- | --- |
| [TUIC v5 codec](crates/wind-tuic/src/wire/codec.rs) and [Vest schema](crates/wind-tuic/src/wire/tuic.vest) | A successfully encoded frame parses back to the same command body and consumes exactly the bytes written. The schema covers all five commands, four address forms and the length-delimited UDP payload. | The stream adapter supplies bytes to the parser. For Connect it reads only the address, leaving subsequent TCP data on the stream. |
| [Native UDP sender](crates/wind-tuic/src/proto/udp_stream.rs) and [datagram planner](crates/wind-tuic/src/udp/send_plan.rs) | `plan_datagrams` selects one datagram, fragmentation or rejection. Each planned fragment fits with its header. IDs run from zero through `total - 1`, and only fragment zero carries the destination. In ID order the slices partition the original payload exactly. | The sender supplies both header sizes and the datagram limit sampled before sending. If the first header exactly fills the limit, an empty payload succeeds in one datagram and a nonempty payload is rejected. A plan may use 255 fragments. Requiring a 256th is an error. |
| [Reassembly buffer](crates/wind-tuic/src/udp/runtime.rs), [fragment slots](crates/wind-tuic/src/udp/slots.rs) and [eviction](crates/wind-tuic/src/udp/eviction.rs) | A duplicate replaces the bytes for its ID without filling another slot. A complete group joins slots in ID order. At expiry or capacity eviction, reuse of an evicted key starts with empty slots. | The [group lifecycle proof](crates/wind-tuic/src/udp/lifecycle.rs) uses an association ID and packet ID as the key. Cleanup expires groups at or beyond their lifetime. Capacity eviction selects the least recently updated group, using traversal order to break ties. |
| [Sender-to-receiver round trip](crates/wind-tuic/src/udp/lifecycle/roundtrip.rs) | Receiving all IDs from one successful plan recovers the original bytes and destination in any arrival order, including duplicates and continuation fragments arriving before fragment zero. | The proof starts with a fresh group. All arrivals through completion belong to that plan and the group survives until delivery. |
| [Server authentication](crates/wind-tuic/src/server/authentication.rs) | Each connection admits at most three attempts. Results apply in admission order. Success publishes one identity, and closing prevents a late result from publishing another. | The [server](crates/wind-tuic/src/server/mod.rs) supplies credential outcomes and disconnect events to the transitions. |
| [Client UDP association IDs](crates/wind-tuic/src/client/association/slots.rs) | From any starting ID, a full scan visits each 16-bit ID exactly once. Registration preserves an occupied slot. Cleanup can remove only the stream that owns the slot, even after the same ID is reused. | The [association table](crates/wind-tuic/src/client/association.rs) applies each decision under [Moka’s single-key compute contract](https://docs.rs/moka/0.12.16/moka/future/struct.OwnedKeyEntrySelector.html#method.and_compute_with). |

## Routing and GeoIP

| Component | Verified behavior | Scope |
| --- | --- | --- |
| [ACL port verdict maps](crates/wind-acl/src/port_map.rs) | Folding eligible rules with disjoint ranges on the same port field preserves the matched verdict and falls through on a miss. A failed fold identifies the candidate starts the compiler can safely skip. | The [optimizer](crates/wind-acl/src/optimize.rs) uses the skip count. Its regression test separately checks the number of candidate checks. |
| [ACL named-set folding](crates/wind-acl/src/bucket.rs) and [match evaluation](crates/wind-acl/src/matches.rs) | Grouping eligible domain, IP and port leaves with the same verdict preserves their disjunction. Scalar and set evaluation agree. Opaque predicates retain their short-circuit order. | The [runtime evaluator](crates/wind-acl/src/eval.rs) supplies connection fields, leaf predicate results and legacy callback effects. |
| [ACL compiler](crates/wind-acl/src/optimize.rs), [interpreter](crates/wind-acl/src/routing.rs) and [routing equivalence proof](crates/wind-acl/src/route_equivalence.rs) | Compiling a ruleset preserves its routing decision, including the outbound or rejection reason, and the final legacy callback state. The proof covers jumps, tail calls, returns, chain exhaustion, entry policy and the 64-level chain limit. | Equivalence assumes a valid entry, valid set references and finite map lookups. The interpreter also bounds map traversal by the map table length and rejects invalid indices and cycles. |
| [GeoIP range merging and membership](crates/wind-geodata/src/ranges/intervals.rs) | For both IPv4 and IPv6, merging preserves membership and produces sorted, disjoint closed intervals with adjacent ranges coalesced. On a validated country slice, binary search agrees with a linear scan, including at interval endpoints. | The [builder](crates/wind-geodata/src/builder.rs) merges ranges. The [query path](crates/wind-geodata/src/query.rs) supplies the validated archive slice and decoded endpoints. |
| [GeoSite and GeoIP name lookup](crates/wind-geodata/src/query/search.rs) | Binary search finds a matching index exactly when a sorted category, country or domain slice contains the name. A suffix matches exactly when the whole domain or a suffix following an ASCII dot matches. Slice validation distinguishes offset overflow from an end beyond the backing array. | The [archive adapter](crates/wind-geodata/src/query.rs) reads the offsets, checks the ordering and supplies Rust string comparisons against the query. |

## Transport

| Component | Verified behavior | Scope |
| --- | --- | --- |
| [TCP relay direction](crates/wind-core/src/io/direction.rs) | Bytes acknowledged by writes form a prefix of the bytes read. A short write leaves the exact unwritten suffix. Shutdown starts only after EOF and the last buffered byte has been written. Byte counts wrap modulo `usize::MAX + 1`. | Each direction of the [bidirectional relay](crates/wind-core/src/io.rs) receives read and write outcomes from the underlying stream. |
| [Naive UoT v2 codec](crates/wind-naive/src/uot/codec.rs) and [Vest schema](crates/wind-naive/src/uot/wire.vest) | Requests and datagrams use their respective address tags. For an encodable address and payload, decoding an encoded datagram recovers the destination, port and payload and consumes exactly one frame, even with arbitrary bytes following it. | The [stream adapter](crates/wind-naive/src/uot.rs) performs I/O and converts between wire fields and Rust addresses. |
| [SOCKS wire format](crates/wind-socks/src/socks.vest) | Vest generates parsers and serializers checked against the binary schema. | The [stream adapter](crates/wind-socks/src/wire.rs) supplies frame bytes, reads NUL-terminated SOCKS4 strings, and converts decoded targets to Wind addresses outside the proofs. |
| [SOCKS5 UDP source admission](crates/wind-socks/src/udp/source.rs) | The preset or first observed client IP is pinned, even if the first frame is malformed. IPv4 and its mapped IPv6 form match. A rejection preserves the reply endpoint. An accepted frame updates it to the observed peer, or clears it for source port zero. | The [UDP relay](crates/wind-socks/src/udp.rs) supplies the peer and parser result. Admission requires an authorized source, a successful parse, fragment number zero and a payload within the limit. |

## Running the verifier

From the Wind root, use the Rust toolchain and Verus release pinned in the [verification workflow](.github/workflows/verus.yml). CI runs the following command once for each `CARGO_BUILD_TARGET`, `x86_64-unknown-linux-gnu` and `i686-unknown-linux-gnu`.

```sh
cargo verus verify --locked -p wind-tuic -p wind-geodata -p wind-acl -p wind-naive -p wind-socks -p wind-core --no-default-features --fwd-verus-args-to roots -- --no-cheating
```

Update the corresponding row when a production guarantee or its assumptions change. When adding a verified crate, enable `package.metadata.verus.verify` in its manifest and include it in the workflow and command above.
