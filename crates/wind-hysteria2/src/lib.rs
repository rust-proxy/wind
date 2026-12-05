#![cfg_attr(verus_only, feature(proc_macro_hygiene))]

include!(concat!(env!("OUT_DIR"), "/hysteria2.rs"));

#[cfg(any(feature = "client", verus_only))]
mod bandwidth;

#[cfg(any(feature = "client", verus_only))]
mod codec;
pub mod fragment;
pub mod varint;

#[cfg(feature = "client")]
mod client;
#[cfg(feature = "client")]
mod udp;
#[cfg(feature = "client")]
mod wire;
#[cfg(feature = "client")]
pub use client::{Hysteria2Options, Hysteria2Outbound, Hysteria2Session};

#[cfg(all(test, feature = "client"))]
mod tests;
