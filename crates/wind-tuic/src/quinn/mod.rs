#[cfg(feature = "client")]
pub mod tls;
pub mod utils;

pub use utils::{CongestionControl, UdpRelayMode};
pub use wind_quic::quinn::provider_with_pq_preference;

#[cfg(feature = "server")]
pub mod inbound;

#[cfg(feature = "client")]
pub mod outbound;

pub type Error = eyre::Report;
pub type Result<T> = eyre::Result<T>;
