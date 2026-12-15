#![feature(default_field_values)]
#![cfg_attr(verus_only, feature(proc_macro_hygiene))]

//! Naive outbound using `libcronet` (Cronet-based CONNECT proxy).
//!
//! This crate provides [`NaiveOutbound`], an implementation of
//! [`wind_core::Outbound`] that tunnels TCP (and UDP-over-TCP) through
//! a NaiveProxy server via the Cronet HTTP/2 or QUIC CONNECT protocol with
//! padding.

use std::{io, sync::Arc, time::Duration};

use eyre::Context as _;
use libcronet::{
	AsyncNaiveConn,
	naive_client::{NaiveClient, NaiveClientConfig, QuicCongestionControl as CronetCongestionControl},
};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tracing::info;
use wind_core::{
	Outbound, RoutedFlow,
	tcp::{AbstractTcpStream, DuplexStream},
	udp::{DatagramReceiver, UdpPacket, UdpStream},
};
use wind_quic::QuicCongestionControl;

mod socket_policy;
mod uot;
pub use socket_policy::{SocketInterface, SocketPolicy};

/// Map the transport-agnostic [`QuicCongestionControl`] onto the `libcronet`
/// representation expected by the underlying engine.
fn to_cronet(cc: QuicCongestionControl) -> CronetCongestionControl {
	match cc {
		QuicCongestionControl::Default => CronetCongestionControl::Default,
		QuicCongestionControl::Bbr => CronetCongestionControl::Bbr,
		QuicCongestionControl::BbrV2 => CronetCongestionControl::BbrV2,
		QuicCongestionControl::Cubic => CronetCongestionControl::Cubic,
		QuicCongestionControl::Reno => CronetCongestionControl::Reno,
	}
}

/// Configuration for the Naive outbound.
#[derive(Clone, Debug, Default)]
pub struct NaiveOutboundOpts {
	/// NaiveProxy server address (host:port).
	pub server_address: String,

	/// Server name (SNI), defaults to server_address's host.
	pub server_name: Option<String>,

	/// Username for proxy authentication.
	pub username: Option<String>,

	/// Password for proxy authentication.
	pub password: Option<String>,

	/// Number of concurrent connections to the Cronet engine.
	/// 1 = single connection (default).
	pub concurrency: u32 = 1,

	/// Enable QUIC.
	pub quic_enabled: bool,

	/// QUIC congestion control algorithm.
	pub quic_congestion_control: QuicCongestionControl,

	/// PEM-encoded trusted root certificates.
	/// If `None`, the platform trust store is used.
	pub trusted_root_certificates: Option<String>,

	/// Enable ECH (Encrypted Client Hello).
	pub ech_enabled: bool,

	/// Extra headers to include in every CONNECT request.
	pub extra_headers: std::collections::HashMap<String, String>,

	/// Path to a `libcronet` shared library (`libcronet.so`, `cronet.dll`, or
	/// `libcronet.dylib`).
	///
	/// An explicit path must be absolute and disables fallback. With no path,
	/// try a verified build-time download first, then trusted install
	/// locations:
	///   - Unix: /usr/local/lib and /opt/cronet.
	///   - Windows: `libcronet.dll` and `cronet.dll` in the directory
	///     containing the running executable. The current directory and `PATH`
	///     are not searched implicitly.
	pub cronet_lib_path: Option<String>,

	/// `HostResolverRules` override for the proxy server, e.g.
	/// `MAP proxy.example.com 203.0.113.7`. Pins the dial address while
	/// `server_name` keeps driving SNI and certificate verification.
	pub host_resolver_rules: Option<String>,
}

/// An outbound that tunnels traffic through a NaiveProxy server via Cronet.
///
/// Uses `libcronet` (Chromium Cronet C API bindings) to establish HTTP/2
/// or QUIC CONNECT tunnels with NaiveProxy padding protocol.
///
/// Concurrent tunnels borrow the same running Cronet engine.
pub struct NaiveOutbound {
	client: NaiveClient,
}

// Match the previous native handshake and outstanding-write deadlines.
// Waiting for the next application byte or datagram has no idle timeout.
const CRONET_TIMEOUT: Duration = Duration::from_secs(30);
const RELAY_CHUNK: usize = u16::MAX as usize;

/// Extract the host from a `host:port` authority, handling bracketed IPv6.
///
/// `[2001:db8::1]:443` -> `2001:db8::1`, `example.com:443` -> `example.com`,
/// `1.2.3.4:443` -> `1.2.3.4`, `example.com` -> `example.com`. A naive
/// `split(':').next()` would return `[2001` for the IPv6 case, producing a
/// bogus SNI.
fn host_from_authority(authority: &str) -> &str {
	if let Some(rest) = authority.strip_prefix('[') {
		// Bracketed IPv6: the host is everything up to the closing bracket.
		if let Some(end) = rest.find(']') {
			return &rest[..end];
		}
	}
	// Otherwise strip a trailing `:port` (the last colon); no colon means the
	// whole string is the host.
	authority.rsplit_once(':').map_or(authority, |(host, _)| host)
}

impl NaiveOutbound {
	/// Create and start a new `NaiveOutbound`.
	///
	/// This spawns the Cronet engine (a blocking FFI operation) in a
	/// background blocking thread so the async caller is not stalled.
	///
	/// `cronet_lib_path` controls how `libcronet` is loaded — see
	/// [`NaiveOutboundOpts::cronet_lib_path`].
	pub async fn new(opts: NaiveOutboundOpts) -> eyre::Result<Self> {
		Self::new_inner(opts, NaiveClient::start).await
	}

	/// Create an engine whose physical TCP and QUIC sockets use this routing
	/// policy.
	///
	/// Linux applies the interface name with `SO_BINDTODEVICE` and the mark
	/// with `SO_MARK`. macOS/iOS bind by interface index with `IP_BOUND_IF` /
	/// `IPV6_BOUND_IF`; Windows uses `IP_UNICAST_IF` / `IPV6_UNICAST_IF`.
	/// Other platforms reject a policy instead of silently dialing unbound.
	pub async fn new_with_socket_policy(
		opts: NaiveOutboundOpts,
		policy: SocketPolicy,
		connect_timeout: std::time::Duration,
	) -> eyre::Result<Self> {
		if policy == SocketPolicy::default() {
			return Self::new(opts).await;
		}
		let dialer = Arc::new(socket_policy::PolicyDialer::new(policy, connect_timeout)?);
		Self::new_inner(opts, move |client| client.start_with_dialer(dialer)).await
	}

	async fn new_inner(
		opts: NaiveOutboundOpts,
		start: impl FnOnce(&mut NaiveClient) -> Result<(), libcronet::error::CronetError> + Send + 'static,
	) -> eyre::Result<Self> {
		// Load libcronet before touching any FFI.
		load_cronet(opts.cronet_lib_path.clone())?;

		let server_name = opts
			.server_name
			.clone()
			.unwrap_or_else(|| host_from_authority(&opts.server_address).to_string());

		let config = NaiveClientConfig {
			server_address: opts.server_address.clone(),
			server_name: Some(server_name),
			username: opts.username.clone(),
			password: opts.password.clone(),
			concurrency: opts.concurrency,
			extra_headers: opts.extra_headers.clone(),
			trusted_root_certificates: opts.trusted_root_certificates.clone(),
			quic_enabled: opts.quic_enabled,
			quic_congestion_control: to_cronet(opts.quic_congestion_control),
			ech_enabled: opts.ech_enabled,
			host_resolver_rules: opts.host_resolver_rules.clone(),
			..Default::default()
		};

		let client = NaiveClient::new(config).map_err(|e| eyre::eyre!("Failed to create NaiveClient: {e}"))?;

		let client = tokio::task::spawn_blocking(move || {
			let mut client = client;
			start(&mut client).map(|()| client)
		})
		.await
		.context("Spawn blocking for engine start failed")?
		.context("Failed to start Cronet engine")?;

		info!(target: "naive", "NaiveOutbound started, server={}", opts.server_address);

		Ok(Self { client })
	}

	async fn dial(&self, target: &str) -> eyre::Result<AsyncNaiveConn<'_>> {
		tokio::time::timeout(CRONET_TIMEOUT, self.client.dial_async(target))
			.await
			.wrap_err_with(|| format!("CONNECT to {target} timed out"))?
			.wrap_err_with(|| format!("CONNECT to {target} failed"))
	}
}

impl Outbound for NaiveOutbound {
	async fn handle_tcp<S: AbstractTcpStream + 'static>(&self, ctx: RoutedFlow, mut stream: S) -> eyre::Result<()> {
		let target_str = ctx.forward_target().to_string();

		info!(target: "naive_tcp", "connecting to {target_str}");

		let mut tunnel = self.dial(&target_str).await?;

		info!(target: "naive_tcp", "CONNECT tunnel established to {target_str}");

		relay_tcp(&mut stream, &mut tunnel).await?;
		Ok(())
	}

	async fn handle_udp<R: DatagramReceiver>(&self, _ctx: RoutedFlow, udp_stream: UdpStream<R>) -> eyre::Result<()> {
		self.handle_udp_with_deadline(udp_stream, None).await
	}
}

impl NaiveOutbound {
	/// Relay UDP through a **single** Naive CONNECT tunnel using UoT v2
	/// framing.
	///
	/// NaiveProxy's classic protocol only tunnels TCP, so all datagrams for
	/// this [`UdpStream`] are multiplexed over one CONNECT tunnel opened to
	/// the UoT magic authority ([`uot::MAGIC_ADDRESS`]); each packet carries
	/// its own destination/source address. This requires a UoT-v2-aware server
	/// (e.g. sing-box's naive inbound) on the other end.
	///
	/// This replaces the previous per-datagram fire-and-forget design, which
	/// paid a full TLS+CONNECT handshake per packet, could fan out unbounded
	/// tasks, and silently black-holed every reply.
	///
	/// The optional deadline applies only to establishing CONNECT.
	pub async fn handle_udp_with_deadline(
		&self,
		mut udp_stream: UdpStream<impl DatagramReceiver>,
		deadline: Option<tokio::time::Instant>,
	) -> eyre::Result<()> {
		// Defer opening the tunnel until the first datagram so idle UDP
		// associations cost nothing, and so the UoT request header can name a
		// concrete destination.
		let Some(first) = udp_stream.rx.recv().await else {
			return Ok(());
		};

		// UoT signals via the CONNECT authority; the port is informational
		// (the server matches on the magic host), so any value works.
		let magic = format!("{}:443", uot::MAGIC_ADDRESS);
		let dial = self.dial(&magic);
		let tunnel = match deadline {
			Some(deadline) => tokio::time::timeout_at(deadline, dial)
				.await
				.context("Naive UDP CONNECT timed out")??,
			None => dial.await?,
		};

		info!(target: "naive_udp", "UoT v{} tunnel established", uot::VERSION);

		relay_uot(tunnel, first, udp_stream).await?;
		Ok(())
	}
}

/// Write completion (including flush) must remain observable even when the
/// producer is idle after sending its last chunk.
async fn write_to_tunnel(writer: &mut (impl AsyncWrite + Unpin), data: &[u8]) -> io::Result<()> {
	tokio::time::timeout(CRONET_TIMEOUT, async {
		writer.write_all(data).await?;
		writer.flush().await
	})
	.await?
}

async fn relay_tcp(local: &mut impl DuplexStream, tunnel: &mut impl DuplexStream) -> io::Result<()> {
	use std::{
		future::poll_fn,
		sync::atomic::{AtomicBool, Ordering},
		task::Poll,
	};

	use tokio_util::io::InspectWriter;
	use wind_core::io::TCP_IDLE_TIMEOUT;

	// Keep Cronet's per-chunk flush and write deadline. Inspect each partial
	// write too, since write_all can stay pending while still moving bytes.
	let active = AtomicBool::new(false);
	let written = |_: &[u8]| active.store(true, Ordering::Relaxed);
	let (mut local_read, local_write) = tokio::io::split(local);
	let (mut tunnel_read, tunnel_write) = tokio::io::split(tunnel);
	let mut local_write = InspectWriter::new(local_write, written);
	let mut tunnel_write = InspectWriter::new(tunnel_write, written);
	let upload = async {
		let mut buf = vec![0; RELAY_CHUNK];
		loop {
			let n = local_read.read(&mut buf).await?;
			if n == 0 {
				return tokio::time::timeout(CRONET_TIMEOUT, tunnel_write.shutdown()).await?;
			}
			active.store(true, Ordering::Relaxed);
			write_to_tunnel(&mut tunnel_write, &buf[..n]).await?;
		}
	};
	let download = async {
		let mut buf = vec![0; RELAY_CHUNK];
		loop {
			let n = tunnel_read.read(&mut buf).await?;
			if n == 0 {
				return local_write.shutdown().await;
			}
			active.store(true, Ordering::Relaxed);
			local_write.write_all(&buf[..n]).await?;
			local_write.flush().await?;
		}
	};
	let mut relay = std::pin::pin!(async { tokio::try_join!(upload, download) });
	let mut idle = std::pin::pin!(tokio::time::sleep(TCP_IDLE_TIMEOUT));
	poll_fn(|cx| {
		if let Poll::Ready(result) = relay.as_mut().poll(cx) {
			return Poll::Ready(result.map(|_| ()));
		}
		if active.swap(false, Ordering::Relaxed) {
			idle.as_mut().reset(tokio::time::Instant::now() + TCP_IDLE_TIMEOUT);
		}
		idle.as_mut()
			.poll(cx)
			.map(|()| Err(io::Error::new(io::ErrorKind::TimedOut, "TCP relay idle timeout")))
	})
	.await
}

async fn relay_uot(tunnel: impl DuplexStream, first: UdpPacket, stream: UdpStream<impl DatagramReceiver>) -> io::Result<()> {
	use tokio::io::{AsyncBufReadExt, BufReader};

	let UdpStream { tx, mut rx } = stream;
	let (reader, mut writer) = tokio::io::split(tunnel);
	let mut reader = BufReader::new(reader);
	let mut frame = uot::encode_request(&first.target)?;
	uot::encode_packet_into(&mut frame, &first.target, &first.payload)?;
	let upload = async {
		write_to_tunnel(&mut writer, &frame).await?;
		while let Some(packet) = rx.recv().await {
			frame.clear();
			if uot::encode_packet_into(&mut frame, &packet.target, &packet.payload).is_ok() {
				write_to_tunnel(&mut writer, &frame).await?;
			}
		}
		Ok(())
	};
	let download = async {
		while !reader.fill_buf().await?.is_empty() {
			let (source, payload) = uot::read_packet(&mut reader).await?;
			let packet = UdpPacket {
				source: Some(source.clone()),
				target: source,
				payload: payload.into(),
			};
			if tx.send(packet).await.is_err() {
				break;
			}
		}
		Ok(())
	};
	tokio::select! {
		result = upload => result,
		result = download => result,
	}
}

/// Default search paths for `libcronet` (dynamic loading only).
#[cfg(target_vendor = "apple")]
const CRONET_SEARCH_PATHS: &[&str] = &["/usr/local/lib/libcronet.dylib", "/opt/cronet/libcronet.dylib"];

/// Default search paths for `libcronet` (dynamic loading only).
#[cfg(all(not(target_vendor = "apple"), not(windows)))]
const CRONET_SEARCH_PATHS: &[&str] = &["/usr/local/lib/libcronet.so", "/opt/cronet/libcronet.so"];

/// Default DLL names for `libcronet` on Windows (dynamic loading only).
///
/// [`default_cronet_paths`] resolves these against the directory containing
/// the running executable, so they do not depend on the process working
/// directory or `PATH`.
#[cfg(windows)]
const CRONET_SEARCH_PATHS: &[&str] = &["libcronet.dll", "cronet.dll"];

/// Expand the platform default library candidates.
fn default_cronet_paths() -> Vec<String> {
	#[cfg(windows)]
	{
		let exe_dir = std::env::current_exe()
			.ok()
			.and_then(|exe| exe.parent().map(std::path::Path::to_path_buf));
		windows_cronet_paths(exe_dir.as_deref())
	}
	#[cfg(not(windows))]
	{
		CRONET_SEARCH_PATHS.iter().map(|name| (*name).to_string()).collect()
	}
}

/// Windows candidates resolved against the executable's directory when it is
/// known. Without an absolute executable directory there is no safe default.
#[cfg(windows)]
fn windows_cronet_paths(exe_dir: Option<&std::path::Path>) -> Vec<String> {
	match exe_dir.filter(|dir| dir.is_absolute()) {
		Some(dir) => CRONET_SEARCH_PATHS
			.iter()
			.map(|name| dir.join(name).to_string_lossy().into_owned())
			.collect(),
		None => Vec::new(),
	}
}

fn cronet_candidates(explicit: Option<&str>) -> eyre::Result<Vec<String>> {
	if let Some(path) = explicit {
		eyre::ensure!(std::path::Path::new(path).is_absolute(), "cronet_lib_path must be absolute");
		return Ok(vec![path.to_owned()]);
	}
	let mut paths = Vec::new();
	#[cfg(feature = "download")]
	if let Some(path) = libcronet::sys::downloaded_library_path() {
		paths.push(path.to_string());
	}
	paths.extend(default_cronet_paths());
	paths.retain(|path| std::path::Path::new(path).is_absolute());
	Ok(paths)
}

/// The first successful load pins Cronet for the lifetime of this process.
fn load_cronet(path: Option<String>) -> eyre::Result<()> {
	if libcronet::sys::STATIC_LINKED {
		return Ok(());
	}
	use libcronet::sys::{load_library, loaded_library_path};

	if loaded_library_path().is_some() {
		warn_on_cronet_conflict(path.as_deref());
		return Ok(());
	}

	let paths = cronet_candidates(path.as_deref())?;
	for lib_path in &paths {
		match unsafe { load_library(lib_path) } {
			Ok(()) => {
				if let Some(active) = loaded_library_path() {
					info!(target: "naive", "Loaded libcronet from {}", active.display());
				}
				return Ok(());
			}
			Err(_) if loaded_library_path().is_some() => {
				// Another caller won initialization while we were trying this
				// candidate.
				warn_on_cronet_conflict(path.as_deref());
				return Ok(());
			}
			Err(error) => tracing::debug!(target: "naive", "libcronet not found at {lib_path}: {error}"),
		}
	}

	eyre::bail!(
		"Cannot load libcronet. Tried: {}. Set cronet_lib_path to a trusted absolute path.",
		paths.join(", ")
	)
}

fn warn_on_cronet_conflict(requested: Option<&str>) {
	static WARNED: std::sync::Once = std::sync::Once::new();
	if let Some(requested) = requested
		&& !WARNED.is_completed()
		&& let Some(active) = libcronet::sys::conflicting_library(requested.as_ref())
	{
		WARNED.call_once(|| {
			tracing::warn!(
				target: "naive",
				"Requested Cronet library {requested:?}, but {} is already active. Restart the process to use a different Cronet library.",
				active.display()
			);
		});
	}
}

#[cfg(test)]
mod library_tests;

#[cfg(test)]
mod tests {
	use tokio::sync::mpsc;

	use super::*;

	#[test]
	fn host_from_authority_handles_ipv6_and_domains() {
		assert_eq!(host_from_authority("[2001:db8::1]:443"), "2001:db8::1");
		assert_eq!(host_from_authority("[::1]:8443"), "::1");
		assert_eq!(host_from_authority("example.com:443"), "example.com");
		assert_eq!(host_from_authority("1.2.3.4:443"), "1.2.3.4");
		assert_eq!(host_from_authority("example.com"), "example.com");
	}

	#[test]
	fn test_opts_default() {
		let opts = NaiveOutboundOpts::default();
		assert!(opts.server_address.is_empty());
		assert!(opts.server_name.is_none());
		assert!(opts.username.is_none());
		assert!(opts.password.is_none());
		assert_eq!(opts.concurrency, 1);
		assert!(!opts.quic_enabled);
		assert_eq!(opts.quic_congestion_control, QuicCongestionControl::Default);
		assert!(opts.trusted_root_certificates.is_none());
		assert!(!opts.ech_enabled);
		assert!(opts.extra_headers.is_empty());
		assert!(opts.cronet_lib_path.is_none());
		assert!(opts.host_resolver_rules.is_none());
	}

	#[test]
	fn test_opts_custom() {
		let opts = NaiveOutboundOpts {
			server_address: "proxy.example.com:443".into(),
			server_name: Some("proxy.example.com".into()),
			username: Some("user".into()),
			password: Some("pass".into()),
			concurrency: 2,
			quic_enabled: true,
			quic_congestion_control: QuicCongestionControl::Bbr,
			cronet_lib_path: Some("/opt/cronet/libcronet.so.119".into()),
			host_resolver_rules: Some("MAP proxy.example.com 203.0.113.7".into()),
			..Default::default()
		};
		assert_eq!(opts.server_address, "proxy.example.com:443");
		assert_eq!(opts.server_name.unwrap(), "proxy.example.com");
		assert_eq!(opts.username.unwrap(), "user");
		assert_eq!(opts.password.unwrap(), "pass");
		assert_eq!(opts.concurrency, 2);
		assert!(opts.quic_enabled);
		assert_eq!(opts.cronet_lib_path.unwrap(), "/opt/cronet/libcronet.so.119");
		assert_eq!(opts.host_resolver_rules.unwrap(), "MAP proxy.example.com 203.0.113.7");
	}

	#[test]
	fn test_opts_with_auth() {
		let opts = NaiveOutboundOpts {
			server_address: "server.com:443".into(),
			username: Some("naive".into()),
			password: Some("+naive_password".into()),
			..Default::default()
		};
		assert_eq!(opts.server_address, "server.com:443");
		assert!(opts.username.is_some());
		assert!(opts.password.is_some());
	}

	#[test]
	fn test_opts_extra_headers() {
		let mut headers = std::collections::HashMap::new();
		headers.insert("X-Custom".into(), "value".into());

		let opts = NaiveOutboundOpts {
			server_address: "s.example.com:443".into(),
			extra_headers: headers,
			..Default::default()
		};
		assert_eq!(opts.extra_headers.get("X-Custom").unwrap(), "value");
	}

	/// With `download` enabled, `libcronet-sys`'s build script must have
	/// fetched a prebuilt and exposed a real, existing path that the loader
	/// will try.
	#[cfg(feature = "download")]
	#[test]
	fn download_feature_exposes_a_prebuilt_library() {
		let path = libcronet::sys::downloaded_library_path().expect("`download` feature should expose a prebuilt library path");
		assert!(
			std::path::Path::new(path).exists(),
			"downloaded libcronet should exist on disk: {path}"
		);
	}

	#[tokio::test]
	async fn tcp_half_close_preserves_the_opposite_direction() {
		for remote_first in [false, true] {
			let (mut local, mut app) = tokio::io::duplex(8);
			let (mut tunnel, mut peer) = tokio::io::duplex(8);
			let exchange = async {
				let (first, second) = if remote_first {
					(&mut peer, &mut app)
				} else {
					(&mut app, &mut peer)
				};
				first.write_all(b"request").await.unwrap();
				first.shutdown().await.unwrap();
				let mut data = Vec::new();
				second.read_to_end(&mut data).await.unwrap();
				assert_eq!(data, b"request");
				second.write_all(b"response").await.unwrap();
				second.shutdown().await.unwrap();
				data.clear();
				first.read_to_end(&mut data).await.unwrap();
				assert_eq!(data, b"response");
			};
			let (relay, ()) = tokio::time::timeout(Duration::from_secs(5), async {
				tokio::join!(relay_tcp(&mut local, &mut tunnel), exchange)
			})
			.await
			.unwrap();
			relay.unwrap();
		}
	}

	#[tokio::test(start_paused = true)]
	async fn tcp_idle_timeout_waits_for_the_last_payload() {
		let (mut local, mut app) = tokio::io::duplex(8);
		let (mut tunnel, mut peer) = tokio::io::duplex(8);
		let mut relay = std::pin::pin!(relay_tcp(&mut local, &mut tunnel));
		let idle = wind_core::io::TCP_IDLE_TIMEOUT;
		assert!(tokio::time::timeout(idle / 2, &mut relay).await.is_err());
		peer.write_u8(42).await.unwrap();
		assert!(tokio::time::timeout(idle * 3 / 4, &mut relay).await.is_err());
		assert_eq!(app.read_u8().await.unwrap(), 42);
		let error = tokio::time::timeout(idle / 2, relay).await.unwrap().unwrap_err();
		assert_eq!(error.kind(), io::ErrorKind::TimedOut);
	}

	#[tokio::test]
	async fn tunnel_write_error_reaches_an_idle_sender() {
		let (mut local, mut app) = tokio::io::duplex(64);
		let (mut tunnel, peer) = tokio::io::duplex(64);
		drop(peer);
		app.write_all(b"request").await.unwrap();
		let result = tokio::time::timeout(Duration::from_secs(5), relay_tcp(&mut local, &mut tunnel))
			.await
			.unwrap();
		assert_eq!(result.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
	}

	#[tokio::test]
	async fn uot_replies_and_subsequent_datagrams_share_one_tunnel() {
		use wind_core::types::TargetAddr;
		let target = TargetAddr::IPv4([192, 0, 2, 5].into(), 53);
		let packet = |data: &'static [u8]| UdpPacket {
			source: None,
			target: target.clone(),
			payload: data.into(),
		};
		let (tunnel, mut peer) = tokio::io::duplex(16);
		let (send, rx) = mpsc::channel(1);
		let (tx, mut replies) = mpsc::channel::<UdpPacket>(1);
		let exchange = async {
			let request = uot::encode_request(&target).unwrap();
			let mut actual = vec![0; request.len()];
			peer.read_exact(&mut actual).await.unwrap();
			assert_eq!(actual, request);
			assert_eq!(
				uot::read_packet(&mut peer).await.unwrap(),
				(target.clone(), b"first".to_vec())
			);
			peer.write_all(&uot::encode_packet(&target, b"reply").unwrap()).await.unwrap();
			let reply = replies.recv().await.unwrap();
			assert_eq!(reply.source.as_ref(), Some(&target));
			assert_eq!(reply.payload.as_ref(), b"reply");
			send.send(packet(b"next")).await.unwrap();
			assert_eq!(uot::read_packet(&mut peer).await.unwrap(), (target.clone(), b"next".to_vec()));
			peer.shutdown().await.unwrap();
		};
		let (relay, ()) = tokio::time::timeout(Duration::from_secs(5), async {
			tokio::join!(relay_uot(tunnel, packet(b"first"), UdpStream::new(tx, rx)), exchange)
		})
		.await
		.unwrap();
		relay.unwrap();
	}

	#[test]
	fn cronet_candidates_exclude_ambient_paths_and_disable_explicit_fallback() {
		assert!(
			cronet_candidates(None)
				.unwrap()
				.iter()
				.all(|p| std::path::Path::new(p).is_absolute())
		);
		for path in ["", "libcronet.so", "./cronet.dll", "../libcronet"] {
			assert!(cronet_candidates(Some(path)).is_err());
		}
		let dir = tempfile::tempdir().unwrap();
		let missing = dir.path().join("missing").to_string_lossy().into_owned();
		assert_eq!(cronet_candidates(Some(&missing)).unwrap(), [missing]);
	}

	#[cfg(windows)]
	#[test]
	fn windows_default_paths_live_next_to_the_executable() {
		let exe_dir = std::path::Path::new(r"C:\Program Files\clash-rs");
		let expected: Vec<String> = ["libcronet.dll", "cronet.dll"]
			.iter()
			.map(|name| exe_dir.join(name).to_string_lossy().into_owned())
			.collect();
		assert_eq!(windows_cronet_paths(Some(exe_dir)), expected);

		assert!(windows_cronet_paths(None).is_empty());
		assert!(windows_cronet_paths(Some(std::path::Path::new("."))).is_empty());
	}
}
