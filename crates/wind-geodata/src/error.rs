use thiserror::Error;

#[derive(Debug, Error)]
pub enum GeoDataError {
	#[error("failed to decode geodata: {0}")]
	Decode(String),
	#[error("I/O error: {0}")]
	Io(#[from] std::io::Error),
	#[error("failed to serialize v5 snapshot: {0}")]
	Serialize(String),
	#[error("geodata index overflow: {0}")]
	IndexOverflow(String),
	#[error("cache file too small or truncated")]
	Truncated,
	#[error("not a wind-geodata cache file (bad magic)")]
	BadMagic,
	#[error("unsupported cache format version {0}; rebuild the cache from the original sources")]
	UnsupportedVersion(u32),
	#[error("RULE-SET {0} requires a flow context, use try_bind_rule_set and BoundRuleSet::matches")]
	FlowContextRequired(String),
	#[error("failed to validate v5 snapshot: {0}")]
	Validate(String),
}

impl GeoDataError {
	pub(crate) fn decode_context(self, context: impl std::fmt::Display) -> Self {
		match self {
			Self::Decode(message) => Self::Decode(format!("{context}: {message}")),
			other => Self::Decode(format!("{context}: {other}")),
		}
	}
}
