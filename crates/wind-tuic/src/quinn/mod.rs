#[cfg(feature = "client")]
pub mod tls;
pub mod utils;

/// Congestion control traits and algorithms from Wind's Quinn backend.
pub use ::quinn::congestion;
pub use utils::CongestionControl;
pub use wind_quic::quinn::provider_with_pq_preference;

#[cfg(feature = "server")]
pub mod inbound;

#[cfg(feature = "client")]
pub mod outbound;

#[cfg(feature = "client")]
mod early_stream;

pub type Error = eyre::Report;
pub type Result<T> = eyre::Result<T>;
