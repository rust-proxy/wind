//! Shared inbound hooks. Protocol inbounds authenticate peers and pass the
//! resulting [`UserId`] to connection hooks and traffic accounting.
//!
//! * **Traffic statistics** — a central, lock-free [`StatsCollector`] written
//!   as bytes flow, drained periodically to a [`TrafficSink`].
//! * **Connection management** — [`ConnectionHooks`] admit connections and
//!   grant [`ConnectionPermit`]s for the lifetime of each connection.

use std::{fmt, net::SocketAddr, sync::Arc, time::Duration};

use async_trait::async_trait;
use portable_atomic::{AtomicU64, Ordering};

mod counting;
mod stats;

pub use counting::CountingStream;
pub use stats::{StatsCollector, UserTraffic};

/// Opaque per-user identity that ties authentication, statistics and connection
/// management together. Backed by raw bytes (`Arc<[u8]>`) so identities need
/// not be valid UTF-8 (e.g. binary tokens or raw UUID bytes); cheap to clone.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct UserId(Arc<[u8]>);

impl UserId {
	pub fn new(bytes: impl Into<Arc<[u8]>>) -> Self {
		Self(bytes.into())
	}

	pub fn as_bytes(&self) -> &[u8] {
		&self.0
	}
}

impl From<String> for UserId {
	fn from(s: String) -> Self {
		Self(Arc::from(s.into_bytes().as_slice()))
	}
}

impl From<&str> for UserId {
	fn from(s: &str) -> Self {
		Self(Arc::from(s.as_bytes()))
	}
}

impl From<Vec<u8>> for UserId {
	fn from(v: Vec<u8>) -> Self {
		Self(Arc::from(v.as_slice()))
	}
}

impl From<&[u8]> for UserId {
	fn from(b: &[u8]) -> Self {
		Self(Arc::from(b))
	}
}

impl fmt::Display for UserId {
	/// Render as text when the bytes are valid UTF-8 *and* free of control
	/// characters (string-derived ids like usernames or `static:<uuid>` print
	/// verbatim), otherwise as lowercase hex.
	///
	/// The control-character guard matters: binary identities such as the
	/// panel-id encoding (`b'P'` + big-endian `i64`) or raw 16-byte UUIDs are
	/// frequently *valid* UTF-8 — small ids are mostly NUL bytes — so a plain
	/// `from_utf8` check would emit raw control bytes and garble the log panel.
	/// Falling back to hex keeps those ids readable and copy-pasteable.
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match std::str::from_utf8(&self.0) {
			Ok(s) if !s.chars().any(char::is_control) => f.write_str(s),
			_ => {
				for b in self.0.iter() {
					write!(f, "{b:02x}")?;
				}
				Ok(())
			}
		}
	}
}

/// Which inbound protocol a connection arrived on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
	Tuic,
	Socks5,
	Socks4,
	Http,
	Naive,
	/// Fixed-target port forwarder (tunnel inbound).
	Tunnel,
	/// A third-party protocol identifier for connection hooks and flows.
	/// It does not imply a rule-layer [`InboundType`](crate::rule::InboundType).
	Custom(&'static str),
}

/// Per-connection context handed to [`ConnectionHooks`].
#[derive(Clone, Debug)]
pub struct ConnInfo {
	pub remote_addr: SocketAddr,
	pub protocol: Protocol,
	/// Process-unique id from [`next_conn_id`].
	pub conn_id: u64,
}

/// A connection's reservation. Dropping it releases the reservation
/// synchronously, including when a later hook rejects the connection or a task
/// is cancelled. Use [`ConnectionPermit::default()`] to admit without reserving
/// resources.
#[must_use = "keep the permit until the connection ends"]
#[derive(Default)]
pub struct ConnectionPermit(Option<Box<dyn FnOnce() + Send>>);

impl ConnectionPermit {
	/// Register a nonblocking release action. Hooks that suspend after
	/// reserving resources should create the permit before their first
	/// subsequent await.
	pub fn new(release: impl FnOnce() + Send + 'static) -> Self {
		Self(Some(Box::new(release)))
	}
}

impl Drop for ConnectionPermit {
	fn drop(&mut self) {
		if let Some(release) = self.0.take() {
			release();
		}
	}
}

/// Connection lifecycle callbacks. All default to no-op / accept.
#[async_trait]
pub trait ConnectionHooks: Send + Sync + 'static {
	/// A new connection was accepted (post-handshake, pre-auth — no `UserId`
	/// yet). Reject to drop it.
	async fn on_connect(&self, _info: &ConnInfo) -> Result<ConnectionPermit, String> {
		Ok(ConnectionPermit::default())
	}

	/// Called once per verified identity on a connection, before publishing it.
	/// Reject to drop the connection (e.g. a per-user concurrent-connection
	/// limit).
	async fn on_authenticated(&self, _info: &ConnInfo, _user: &UserId) -> Result<ConnectionPermit, String> {
		Ok(ConnectionPermit::default())
	}

	/// Best-effort notification after connection admission. `user` is the last
	/// admitted identity, or `None` if there was none. Keep resource cleanup in
	/// the permit because rejection or cancellation can skip this notification.
	async fn on_disconnect(&self, _info: &ConnInfo, _user: Option<&UserId>) {}
}

/// Receives periodic and final batches of per-user traffic.
#[async_trait]
pub trait TrafficSink: Send + Sync + 'static {
	/// Return `Ok` to acknowledge the batch. On `Err`, the application restores
	/// the batch for the next cycle or a bounded shutdown retry. If the shared
	/// shutdown deadline interrupts submission, the unconfirmed batch stays
	/// in the collector. A sink that commits before acknowledging may need
	/// its own deduplication if the caller replays those counters.
	async fn submit(&self, batch: Vec<UserTraffic>) -> eyre::Result<()>;
}

/// Shared connection callbacks and traffic accounting for an inbound.
#[derive(Clone)]
pub struct InboundHooks {
	pub connection: Option<Arc<dyn ConnectionHooks>>,
	/// Central collector handle (set when traffic stats are enabled).
	pub stats: Option<Arc<StatsCollector>>,
	/// Interval for sampling per-connection traffic counters.
	pub sample_interval: Duration,
}

impl Default for InboundHooks {
	fn default() -> Self {
		Self {
			connection: None,
			stats: None,
			sample_interval: Duration::from_secs(60),
		}
	}
}

/// A process-unique, monotonic connection id for [`ConnInfo::conn_id`].
pub fn next_conn_id() -> u64 {
	static NEXT: AtomicU64 = AtomicU64::new(1);
	NEXT.fetch_add(1, Ordering::Relaxed)
}

/// Combines several [`ConnectionHooks`] — connect/auth reject if ANY rejects;
/// disconnect fans out to all.
pub struct FanOutConnectionHooks(pub Vec<Arc<dyn ConnectionHooks>>);

impl FanOutConnectionHooks {
	async fn admit(&self, info: &ConnInfo, user: Option<&UserId>) -> Result<ConnectionPermit, String> {
		let mut permits = Vec::new();
		for hook in &self.0 {
			let permit = match user {
				None => hook.on_connect(info).await?,
				Some(user) => hook.on_authenticated(info, user).await?,
			};
			if permit.0.is_some() {
				permits.push(permit);
			}
		}
		Ok(if permits.is_empty() {
			ConnectionPermit::default()
		} else {
			ConnectionPermit::new(move || drop(permits))
		})
	}
}

#[async_trait]
impl ConnectionHooks for FanOutConnectionHooks {
	async fn on_connect(&self, info: &ConnInfo) -> Result<ConnectionPermit, String> {
		self.admit(info, None).await
	}

	async fn on_authenticated(&self, info: &ConnInfo, user: &UserId) -> Result<ConnectionPermit, String> {
		self.admit(info, Some(user)).await
	}

	async fn on_disconnect(&self, info: &ConnInfo, user: Option<&UserId>) {
		for h in &self.0 {
			h.on_disconnect(info, user).await;
		}
	}
}

#[cfg(test)]
mod tests {
	use std::sync::atomic::{AtomicUsize, Ordering};

	use super::*;

	struct Rejecter;
	#[async_trait]
	impl ConnectionHooks for Rejecter {
		async fn on_connect(&self, _i: &ConnInfo) -> Result<ConnectionPermit, String> {
			Err("nope".into())
		}
	}

	struct Counter(Arc<AtomicUsize>);
	#[async_trait]
	impl ConnectionHooks for Counter {
		async fn on_connect(&self, _info: &ConnInfo) -> Result<ConnectionPermit, String> {
			let count = self.0.clone();
			count.fetch_add(1, Ordering::Relaxed);
			Ok(ConnectionPermit::new(move || {
				count.fetch_sub(1, Ordering::Relaxed);
			}))
		}

		async fn on_disconnect(&self, _i: &ConnInfo, _u: Option<&UserId>) {
			self.0.fetch_add(1, Ordering::Relaxed);
		}
	}

	fn info() -> ConnInfo {
		ConnInfo {
			remote_addr: "127.0.0.1:1000".parse().unwrap(),
			protocol: Protocol::Tuic,
			conn_id: next_conn_id(),
		}
	}

	#[tokio::test]
	async fn fanout_retains_all_permits_and_rolls_back_on_rejection() {
		let count = Arc::new(AtomicUsize::new(0));
		let mut hooks = FanOutConnectionHooks(vec![Arc::new(Counter(count.clone())), Arc::new(Counter(count.clone()))]);
		let accepted = hooks.on_connect(&info()).await.unwrap();
		assert_eq!(count.load(Ordering::Relaxed), 2);
		hooks.0.push(Arc::new(Rejecter));
		assert_eq!(hooks.on_connect(&info()).await.err().as_deref(), Some("nope"));
		assert_eq!(count.load(Ordering::Relaxed), 2);
		drop(accepted);
		assert_eq!(count.load(Ordering::Relaxed), 0);
	}

	#[tokio::test]
	async fn fanout_disconnect_calls_all() {
		let n = Arc::new(AtomicUsize::new(0));
		let hooks = FanOutConnectionHooks(vec![Arc::new(Counter(n.clone())), Arc::new(Counter(n.clone()))]);
		hooks.on_disconnect(&info(), None).await;
		assert_eq!(n.load(Ordering::Relaxed), 2);
	}

	#[test]
	fn display_renders_printable_ids_verbatim() {
		assert_eq!(UserId::from("alice").to_string(), "alice");
		assert_eq!(UserId::from("static:abc-123").to_string(), "static:abc-123");
		// Non-ASCII but printable text stays verbatim.
		assert_eq!(UserId::from("用户").to_string(), "用户");
	}

	#[test]
	fn display_hexes_binary_ids_without_emitting_control_bytes() {
		// The panel-id encoding (`b'P'` + big-endian i64) is valid UTF-8 for
		// small ids (mostly NUL bytes) — it must NOT print as raw control
		// bytes.
		let mut panel = vec![b'P'];
		panel.extend_from_slice(&42i64.to_be_bytes());
		let shown = UserId::from(panel).to_string();
		assert_eq!(shown, "50000000000000002a");
		assert!(!shown.chars().any(char::is_control), "log output must be control-char free");

		// Raw UUID bytes likewise fall back to hex rather than garbling.
		let bytes = 0x0123_4567_89ab_cdef_0123_4567_89ab_cdef_u128.to_be_bytes();
		assert_eq!(UserId::new(bytes).to_string(), "0123456789abcdef0123456789abcdef");
	}
}
