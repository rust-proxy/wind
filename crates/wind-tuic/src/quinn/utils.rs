use std::{
	fmt::{Display, Formatter, Result as FmtResult},
	str::FromStr,
	sync::Arc,
};

use serde::{Deserialize, Serialize};

/// Congestion control algorithm for QUIC
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum CongestionControl {
	#[default]
	Bbr,
	Bbr3,
	/// BBRv3 with low-queue loss tolerance for long fat networks.
	#[serde(rename = "bbr3-lfn")]
	Bbr3Lfn,
	/// PCC Vivace with the loss-based utility function.
	#[serde(rename = "vivace-loss")]
	VivaceLoss,
	/// PCC Vivace with the latency-sensitive utility function.
	#[serde(rename = "vivace-latency")]
	VivaceLatency,
	Cubic,
	NewReno,
}

impl CongestionControl {
	/// Return the effective algorithm name, as quinn will use it.
	pub fn effective_name(&self) -> &'static str {
		match self {
			Self::Bbr => "bbr",
			Self::Bbr3 => "bbr3",
			Self::Bbr3Lfn => "bbr3-lfn",
			Self::VivaceLoss => "vivace-loss",
			Self::VivaceLatency => "vivace-latency",
			Self::Cubic => "cubic",
			Self::NewReno => "new_reno",
		}
	}

	/// Parse a config string and return the effective algorithm name,
	/// applying the same fallback (`Bbr`) that the inbound uses.
	pub fn effective_from_str(s: &str) -> &'static str {
		s.parse().unwrap_or(Self::Bbr).effective_name()
	}
}

impl Display for CongestionControl {
	fn fmt(&self, f: &mut Formatter<'_>) -> FmtResult {
		f.write_str(self.effective_name())
	}
}

impl FromStr for CongestionControl {
	type Err = &'static str;

	fn from_str(s: &str) -> Result<Self, Self::Err> {
		if s.eq_ignore_ascii_case("cubic") {
			Ok(Self::Cubic)
		} else if s.eq_ignore_ascii_case("new_reno") || s.eq_ignore_ascii_case("newreno") {
			Ok(Self::NewReno)
		} else if s.eq_ignore_ascii_case("bbr") {
			Ok(Self::Bbr)
		} else if s.eq_ignore_ascii_case("bbr3") {
			Ok(Self::Bbr3)
		} else if s.eq_ignore_ascii_case("bbr3-lfn") {
			Ok(Self::Bbr3Lfn)
		} else if s.eq_ignore_ascii_case("vivace-loss") {
			Ok(Self::VivaceLoss)
		} else if s.eq_ignore_ascii_case("vivace-latency") {
			Ok(Self::VivaceLatency)
		} else {
			Err("invalid congestion control")
		}
	}
}

/// Build the quinn congestion-controller factory for `cc`.
pub fn congestion_controller_factory(
	cc: CongestionControl,
) -> Arc<dyn quinn::congestion::ControllerFactory + Send + Sync + 'static> {
	match cc {
		CongestionControl::Bbr => Arc::new(quinn_congestions::bbr::BbrConfig::default()),
		CongestionControl::Bbr3 => Arc::new(quinn::congestion::Bbr3Config::default()),
		CongestionControl::Bbr3Lfn => Arc::new(quinn_congestions::bbr3::Bbr3LfnConfig::default()),
		CongestionControl::VivaceLoss => Arc::new(quinn_congestions::vivace::VivaceConfig::Loss),
		CongestionControl::VivaceLatency => Arc::new(quinn_congestions::vivace::VivaceConfig::Latency),
		CongestionControl::Cubic => Arc::new(quinn::congestion::CubicConfig::default()),
		CongestionControl::NewReno => Arc::new(quinn::congestion::NewRenoConfig::default()),
	}
}
