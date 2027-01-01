# Troubleshooting stalled connections

A sender, receiver and authenticator can each be waiting for a different event. Start with the waiting side and check which peer or task should wake it. The [proof index](VERSU.md) identifies which guarantees depend on runtime behavior.

| Symptom | What to inspect | Local regression test |
| --- | --- | --- |
| A [TCP relay](crates/wind-core/src/io.rs) stays open after FIN | The other direction can still make progress. A nonzero half-close timer expires only after progress stops. | `cargo test -p wind-core --lib half_close` |
| A SOCKS5 or HTTP client never reaches its target | Check the SOCKS5 admission reply, or the HTTP request's auth result and CONNECT upgrade handoff. | `cargo test -p wind-socks --test socks_tcp` |
| A [TUIC peer](crates/wind-tuic/src/client/session.rs) disappears | The first replacement dial starts immediately. Later attempts wait for the preceding failure's backoff. | `cargo test -p wind-tuic --lib redial` |
| An HTTP/3 stream does not open or a quiche writer stalls | A pending open must resume the same future. A backpressured writer waits for the driver queue to fall below its cap. | `cargo test -p wind-quic --features h3,quiche --lib` |
| A certificate renewal fails | Check whether the challenge response was available before the order was marked ready. The [watcher](crates/wind-acme/src/http01.rs) keeps serving the current pair between retries. | `cargo test -p wind-acme --features http01 --lib` |
| TLS inspection changes the bytes delivered to the outbound | Check [prefix replay](crates/wind-core/src/sniff.rs) after a timeout or a read error. | `cargo test -p wind-core --lib replay` |
| A rule changes after saving and reloading it | Compare the target, options and nested conditions on both sides of the round trip. | `cargo test -p wind-rule nested_compounds` |
