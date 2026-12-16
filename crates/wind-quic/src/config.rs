//! Backend-neutral configuration inputs.
//!
//! These types carry the operator's intent without leaking any backend's native
//! configuration (rustls / boring / `quinn::TransportConfig` / `QuicSettings`).
//! Each backend maps them onto its own representation at endpoint-construction
//! time.

use std::time::Duration;

use bytesize::ByteSize;
use serde::{Deserialize, Serialize};

use crate::QuicCongestionControl;

/// BBR bandwidth-`lo` reduction strategy on a congestion event.
///
/// Backend-neutral mirror of quiche's experimental `BbrBwLoReductionStrategy`;
/// the quiche backend maps it onto the native enum.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BbrBwLoReductionStrategy {
	/// Default strategy based on `BBRBeta`.
	Default,
	/// Use min-rtt to estimate bandwidth reduction.
	MinRtt,
	/// Use inflight data to estimate bandwidth reduction.
	Inflight,
	/// Use cwnd to estimate bandwidth reduction.
	Cwnd,
}

/// Custom BBR (`bbr2_gcongestion`) tuning, the full surface of quiche's
/// experimental `BbrParams`.
///
/// Every field is optional; `None` leaves quiche's built-in default in place.
/// These knobs are *experimental* (the upstream type is `#[doc(hidden)]` and
/// may be removed) and only take effect on the quiche backend with the BBR
/// congestion controller. Lives in this backend-neutral layer because it must
/// travel through [`TransportConfig`] to reach the quiche backend — the only
/// backend that consumes it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "snake_case")]
pub struct Bbr2gcConfig {
	/// BBR startup cwnd gain.
	pub startup_cwnd_gain: Option<f32>,
	/// BBR startup pacing gain.
	pub startup_pacing_gain: Option<f32>,
	/// BBR full-bandwidth threshold.
	pub full_bw_threshold: Option<f32>,
	/// Rounds to stay in STARTUP before exiting on a bandwidth plateau.
	pub startup_full_bw_rounds: Option<usize>,
	/// Loss count needed to exit STARTUP.
	pub startup_full_loss_count: Option<usize>,
	/// BBR drain cwnd gain.
	pub drain_cwnd_gain: Option<f32>,
	/// BBR drain pacing gain.
	pub drain_pacing_gain: Option<f32>,
	/// Respect Reno coexistence.
	pub enable_reno_coexistence: Option<bool>,
	/// Avoid overestimating bandwidth on ack compression.
	pub enable_overestimate_avoidance: Option<bool>,
	/// Enable the `a0` point fix in the bandwidth sampler.
	pub choose_a0_point_fix: Option<bool>,
	/// PROBE_BW up-phase pacing gain.
	pub probe_bw_probe_up_pacing_gain: Option<f32>,
	/// PROBE_BW down-phase pacing gain.
	pub probe_bw_probe_down_pacing_gain: Option<f32>,
	/// PROBE_BW DOWN/CRUISE/REFILL cwnd gain.
	pub probe_bw_cwnd_gain: Option<f32>,
	/// PROBE_BW UP cwnd gain.
	pub probe_bw_up_cwnd_gain: Option<f32>,
	/// PROBE_RTT pacing gain.
	pub probe_rtt_pacing_gain: Option<f32>,
	/// PROBE_RTT cwnd gain.
	pub probe_rtt_cwnd_gain: Option<f32>,
	/// Rounds to stay in PROBE_BW up if bytes-in-flight doesn't drop below
	/// target.
	pub max_probe_up_queue_rounds: Option<usize>,
	/// BBR loss threshold.
	pub loss_threshold: Option<f32>,
	/// Use bytes-delivered as the estimate for `inflight_hi`.
	pub use_bytes_delivered_for_inflight_hi: Option<bool>,
	/// Decrease startup pacing at round end.
	pub decrease_startup_pacing_at_end_of_round: Option<bool>,
	/// Bandwidth-`lo` reduction strategy.
	pub bw_lo_reduction_strategy: Option<BbrBwLoReductionStrategy>,
	/// Count app-limited rounds with no bandwidth growth toward the
	/// exit-startup rounds threshold.
	pub ignore_app_limited_for_no_bandwidth_growth: Option<bool>,
	/// Initial pacing rate before an RTT estimate is available. Accepts a
	/// human-readable size like `"1.25 MB"` (interpreted as bytes/sec).
	pub initial_pacing_rate_bytes_per_second: Option<ByteSize>,
	/// Scale the pacing rate when the MSS changes during PMTUD.
	pub scale_pacing_rate_by_mss: Option<bool>,
	/// Disable the `has_stayed_long_enough_in_probe_down` early exit.
	pub disable_probe_down_early_exit: Option<bool>,
	/// Set the expected packet send time to `now` instead of the computed
	/// next-release time.
	pub time_sent_set_to_now: Option<bool>,
}

/// Quiche congestion tuning carried by [`TransportConfig`] independently of
/// the selected Cargo features. Quinn uses [`TransportConfig::initial_window`].
#[derive(Clone, Debug, Default)]
pub struct CongestionTuning {
	/// Maximum number of outstanding sent packets tracked per quiche
	/// connection. Omitting the override preserves the backend's memory limit.
	pub max_outstanding_sent_packets: Option<std::num::NonZeroUsize>,
	/// Initial congestion window in packets (quiche). Overrides
	/// [`initial_cwnd_bytes`](Self::initial_cwnd_bytes) when both are set.
	pub initial_cwnd_packets: Option<usize>,
	/// Initial window in bytes (quiche), rounded down to whole send packets
	/// and limited to 1..=20,000. Omit both window settings for the backend
	/// default.
	pub initial_cwnd_bytes: Option<u64>,
	/// Enable pacing of outgoing packets (quiche).
	pub pacing: Option<bool>,
	/// Maximum pacing rate, in bytes/sec (quiche). `None` = unlimited.
	pub max_pacing_rate: Option<u64>,
	/// Enable HyStart++ — only with cubic/reno (quiche).
	pub hystart: Option<bool>,
	/// Enable the CUBIC idle-restart fix — only with cubic (quiche).
	pub cubic_idle_restart_fix: Option<bool>,
	/// Custom BBR parameters — only with the BBR controller (quiche).
	pub bbr: Option<Bbr2gcConfig>,
}

/// Flat QUIC configuration accepted by both backends.
///
/// Both use the stream limits, idle timeout and congestion selector. Quinn
/// uses fixed windows, explicit MTU bounds and GSO. Quiche uses initial
/// windows and auto-tuning ceilings, and keeps its own UDP payload size.
/// See [`Self::enable_datagram`] and [`Self::enable_0rtt`] for role-specific
/// behavior.
#[derive(Clone, Debug)]
pub struct TransportConfig {
	/// Maximum number of concurrent peer-initiated bidirectional streams.
	pub max_concurrent_bidi_streams: u64 = 100,
	/// Maximum number of concurrent peer-initiated unidirectional streams.
	pub max_concurrent_uni_streams: u64 = 100,
	/// Maximum bytes retained for reliable streams across this connection.
	/// Includes queued and in-flight data, excludes QUIC DATAGRAMs.
	pub send_window: u64 = 8 * 1024 * 1024,
	/// Connection / per-stream receive window, in bytes. Legacy single knob;
	/// the per-direction overrides below take precedence when set. The quinn
	/// backend has no auto-tuning and uses it for the per-stream window only:
	/// its connection-level window comes from
	/// [`max_conn_receive_window`](Self::max_conn_receive_window) alone.
	pub receive_window: u64 = 8 * 1024 * 1024,
	/// Per-stream initial receive window (quiche `initial_max_stream_data_*`).
	/// `None` falls back to [`receive_window`](Self::receive_window). The quinn
	/// backend has no separate "initial" window and ignores this.
	pub init_stream_receive_window: Option<u64> = None,
	/// Per-stream maximum receive window — quiche's flow-control auto-tuning
	/// ceiling (`max_stream_window`); quinn's fixed `stream_receive_window`.
	/// `None` leaves the backend default (quiche) / falls back to
	/// [`receive_window`](Self::receive_window) (quinn).
	pub max_stream_receive_window: Option<u64> = None,
	/// Connection initial receive window (quiche `initial_max_data`). `None`
	/// falls back to [`receive_window`](Self::receive_window). The quinn
	/// backend has no separate "initial" window and ignores this.
	pub init_conn_receive_window: Option<u64> = None,
	/// Connection maximum receive window — quiche's flow-control auto-tuning
	/// ceiling (`max_connection_window`); quinn's fixed connection
	/// `receive_window`. `None` leaves the backend default.
	pub max_conn_receive_window: Option<u64> = None,
	/// Idle timeout. `None` disables the local limit. The peer can still set one.
	pub max_idle_timeout: Option<Duration> = Some(Duration::from_secs(30)),
	/// Initial MTU guess (quinn only).
	pub initial_mtu: u16 = 1200,
	/// Lower bound on the MTU (quinn only).
	pub min_mtu: u16 = 1200,
	/// Enable generic segmentation offload (quinn only; ignored by quiche).
	pub gso: bool = false,
	/// Congestion-control algorithm.
	pub congestion: QuicCongestionControl,
	/// Initial congestion window in bytes for an explicitly selected Quinn
	/// algorithm. A supplied controller factory takes priority. Quiche reads
	/// [`Self::cc`] instead.
	pub initial_window: Option<u64> = None,
	/// Quiche tuning, including packet- and byte-based initial windows.
	pub cc: CongestionTuning,
	/// Advertise support for receiving QUIC DATAGRAM frames (RFC 9221).
	/// Disabling this also disables sending on quinn. On quiche, sending
	/// remains available if the peer advertises support.
	pub enable_datagram: bool = true,
	/// Allow 0-RTT early data on servers and quiche clients. Quinn clients
	/// use [`ClientTlsConfig::enable_early_data`].
	pub enable_0rtt: bool = false,
	/// Server ALPN protocols, most-preferred first. Clients use [`ClientTlsConfig::alpn`].
	pub alpn: Vec<Vec<u8>>,
}

impl Default for TransportConfig {
	fn default() -> Self {
		Self {
			congestion: QuicCongestionControl::default(),
			cc: CongestionTuning::default(),
			alpn: vec![b"h3".to_vec()],
			..
		}
	}
}

/// Inputs with a common meaning before conversion to native transport types.
/// DATAGRAM here only describes the local receive advertisement.
#[cfg(any(feature = "quinn", feature = "quiche"))]
pub(crate) struct CommonTransport {
	pub max_concurrent_bidi_streams: u64,
	pub max_concurrent_uni_streams: u64,
	pub max_idle_timeout: Option<Duration>,
	pub congestion: QuicCongestionControl,
	pub enable_datagram: bool,
}

#[cfg(feature = "quinn")]
pub(crate) struct QuinnTransport {
	pub common: CommonTransport,
	pub send_window: u64,
	pub stream_receive_window: u64,
	pub conn_receive_window: Option<u64>,
	pub initial_mtu: u16,
	pub min_mtu: u16,
	pub gso: bool,
	pub initial_window: Option<u64>,
}

#[cfg(feature = "quiche")]
pub(crate) struct QuicheTransport<'a> {
	pub common: CommonTransport,
	pub send_window: u64,
	pub init_stream_receive_window: u64,
	pub init_conn_receive_window: u64,
	pub max_stream_receive_window: Option<u64>,
	pub max_conn_receive_window: Option<u64>,
	pub cc: &'a CongestionTuning,
	pub alpn: &'a [Vec<u8>],
	pub enable_0rtt: bool,
	pub verify_peer: Option<bool>,
}

#[cfg(any(feature = "quinn", feature = "quiche"))]
impl TransportConfig {
	fn common(&self) -> CommonTransport {
		CommonTransport {
			max_concurrent_bidi_streams: self.max_concurrent_bidi_streams,
			max_concurrent_uni_streams: self.max_concurrent_uni_streams,
			max_idle_timeout: self.max_idle_timeout,
			congestion: self.congestion,
			enable_datagram: self.enable_datagram,
		}
	}

	#[cfg(feature = "quinn")]
	pub(crate) fn quinn(&self) -> QuinnTransport {
		QuinnTransport {
			common: self.common(),
			send_window: self.send_window,
			// Only the fixed stream window inherits the legacy value.
			stream_receive_window: self.max_stream_receive_window.unwrap_or(self.receive_window),
			conn_receive_window: self.max_conn_receive_window,
			initial_mtu: self.initial_mtu,
			min_mtu: self.min_mtu,
			gso: self.gso,
			initial_window: self.initial_window,
		}
	}

	#[cfg(feature = "quiche")]
	pub(crate) fn quiche<'a>(&'a self, client: Option<&'a ClientTlsConfig>) -> QuicheTransport<'a> {
		QuicheTransport {
			common: self.common(),
			send_window: self.send_window,
			// Only the initial windows inherit the legacy value.
			init_stream_receive_window: self.init_stream_receive_window.unwrap_or(self.receive_window),
			init_conn_receive_window: self.init_conn_receive_window.unwrap_or(self.receive_window),
			max_stream_receive_window: self.max_stream_receive_window,
			max_conn_receive_window: self.max_conn_receive_window,
			cc: &self.cc,
			alpn: client.map_or(&self.alpn, |tls| &tls.alpn),
			enable_0rtt: self.enable_0rtt,
			verify_peer: client.map(|tls| tls.verify_certificate),
		}
	}
}

#[cfg(test)]
#[test]
fn transport_defaults_preserve_flow_control_and_datagrams() {
	let config = TransportConfig::default();
	assert_eq!(config.max_concurrent_bidi_streams, 100);
	assert_eq!(config.max_concurrent_uni_streams, 100);
	assert_eq!(config.send_window, 8 * 1024 * 1024);
	assert_eq!(config.receive_window, 8 * 1024 * 1024);
	assert_eq!(config.max_idle_timeout, Some(Duration::from_secs(30)));
	assert_eq!((config.initial_mtu, config.min_mtu), (1200, 1200));
	assert!(config.enable_datagram);
	assert!(!config.enable_0rtt);
	assert_eq!(config.alpn, [b"h3"]);
}

/// Where a server's certificate + private key come from.
#[derive(Clone, Debug)]
pub enum CertSource {
	/// Paths to PEM files on disk. The only form the quiche backend accepts
	/// (tokio-quiche loads credentials from file paths).
	PemPaths { cert: String, key: String },
	/// In-memory PEM bytes. Supported by the quinn backend only.
	PemBytes { cert: Vec<u8>, key: Vec<u8> },
}

/// Server-side TLS configuration.
#[derive(Clone, Debug)]
pub struct ServerTlsConfig {
	/// The certificate chain + key to present.
	pub cert: CertSource,
}

impl ServerTlsConfig {
	/// Convenience constructor for PEM file paths.
	pub fn from_pem_paths(cert: impl Into<String>, key: impl Into<String>) -> Self {
		Self {
			cert: CertSource::PemPaths {
				cert: cert.into(),
				key: key.into(),
			},
		}
	}
}

/// Client-side TLS configuration.
#[derive(Clone, Debug)]
pub struct ClientTlsConfig {
	/// Binary ECHConfigList. When set, ECH acceptance is mandatory.
	pub ech_config_list: Option<Vec<u8>>,
	/// Server name (SNI) to send and verify against.
	pub server_name: String,
	/// Verify the server certificate. Disabling it is insecure (MITM-able) and
	/// intended only for tests / explicitly-trusted setups.
	pub verify_certificate: bool,
	/// ALPN protocols to advertise, most-preferred first.
	pub alpn: Vec<Vec<u8>>,
	/// Allow 0-RTT early data on resumed quinn sessions. Requires server
	/// support and a cached ticket. Quiche clients use
	/// [`TransportConfig::enable_0rtt`].
	pub enable_early_data: bool,
}

impl ClientTlsConfig {
	/// A verifying client config for `server_name` advertising the `h3` ALPN.
	pub fn new(server_name: impl Into<String>) -> Self {
		Self {
			ech_config_list: None,
			server_name: server_name.into(),
			verify_certificate: true,
			alpn: vec![b"h3".to_vec()],
			enable_early_data: false,
		}
	}
}
