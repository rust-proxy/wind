#![cfg_attr(
	all(
		not(verus_only),
		any(feature = "server", feature = "quiche", all(feature = "client", feature = "quinn"))
	),
	feature(default_field_values)
)]
#![cfg_attr(verus_only, feature(proc_macro_hygiene))]

//! TUIC (TCP/UDP over QUIC) — a single crate supporting both the quinn and
//! quiche (tokio-quiche) backends.
//!
//! The TUIC protocol logic is written once, generic over
//! [`wind_quic::QuicConnection`] (see [`server`] and [`client`]); the backend
//! modules are thin connection providers selected by the `quinn` and `quiche`
//! features.
//!
//! With the `server` feature, capture an `Arc<dyn TuicAuthenticator>` in
//! `App::add_inbound_with`. Pass it in `TuicInboundOpts::authenticator`
//! for Quinn or to `TuicheInbound::new` for quiche. For static credentials,
//! use `StaticTuicAuth::from_passwords`. The quiche builder accepts the same
//! authenticator via `TuicheInboundBuilder::authenticator`. Both backends
//! validate the token in the shared server before publishing the identity.
//!
//! For the local Quinn early-auth experiment, run
//! `uv run patches/early-auth/prepare.py` and pass
//! `--config patches/early-auth.toml` to Cargo on both peers. Enable
//! `zero_rtt_handshake` on the client and `zero_rtt` on the server.
//! Resumption permits early CONNECT headers. Opt into early relay with
//! `new_with_transport_and_auth` and inbound `early_auth` on both peers.
//! This permits replayable TCP and UDP side effects before TLS Finished.
//! The client retries at most 16 KiB of TCP data only on explicit QUIC
//! rejection. It never requeues early UDP packets or retries ambiguous writes.
//! Client `idle_padding_threshold` optionally pads the first application
//! datagram after inactivity to at least 1200 bytes without generating traffic.
//! A legacy server that accepts 0-RTT but only knows the ordinary exporter
//! cannot verify early tokens.

#[cfg(not(verus_only))]
pub mod proto;
pub mod udp;
#[cfg(any(verus_only, feature = "client", feature = "server", test))]
mod wire;

// Backend-neutral congestion-control config types (defined in `wind-quic`),
// re-exported so config front-ends (e.g. the TUIC server) can build a
// [`CongestionTuning`] and per-algorithm tuning without depending on
// `wind-quic` directly. Available regardless of which backend feature is on.
pub use wind_quic::{Bbr2gcConfig, BbrBwLoReductionStrategy, CongestionTuning};

#[cfg(all(feature = "server", not(verus_only)))]
pub mod active;
#[cfg(all(feature = "server", not(verus_only)))]
pub use active::ActiveConnections;

#[cfg(any(feature = "server", verus_only))]
#[path = "server/authentication.rs"]
mod authentication;

#[cfg(all(feature = "server", not(verus_only)))]
pub mod server;
#[cfg(all(feature = "server", not(verus_only)))]
pub use server::auth::{StaticTuicAuth, TuicAuthenticator};

#[cfg(all(feature = "client", not(verus_only)))]
pub mod client;

#[cfg(verus_only)]
#[path = "client/session/policy.rs"]
mod session_policy;

#[cfg(any(feature = "client", verus_only))]
#[path = "client/association/slots.rs"]
mod association_slots;

#[cfg(all(feature = "quinn", not(verus_only)))]
pub mod quinn;

#[cfg(all(feature = "quiche", not(verus_only)))]
pub mod quiche;

pub type Error = eyre::Report;
pub type Result<T> = eyre::Result<T>;
