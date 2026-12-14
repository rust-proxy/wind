//! Drive SOCKS5 and HTTP over loopback and track permits separately from
//! disconnect notifications.

use std::{
	net::SocketAddr,
	sync::{Arc, Mutex},
	time::Duration,
};

use base64::{Engine, engine::general_purpose::STANDARD};
use tokio::{
	io::{AsyncReadExt, AsyncWriteExt},
	net::TcpStream,
	sync::{Notify, watch},
	time::timeout,
};
use tokio_util::sync::CancellationToken;
use wind_core::{
	AbstractInbound, ConnInfo, ConnectionPermit, Dispatcher, InboundStart, Outbound, RouteDecision, RouteRequest, RoutedFlow,
	Router, StatsCollector, UserId,
	hooks::{ConnectionHooks, FanOutConnectionHooks, InboundHooks},
	tcp::AbstractTcpStream,
	udp::{DatagramReceiver, UdpStream},
};
use wind_socks::{
	UserPassAuthenticator,
	inbound::{InboundMode, SocksInbound, SocksInboundOpt},
};

/// Records the connection lifecycle as `"connect"` / `"disconnect:<user|anon>"`
/// strings so ordering and fan-out can be asserted verbatim.
#[derive(Default)]
struct EventLog {
	stats: Arc<StatsCollector>,
	events: Mutex<Vec<String>>,
	changed: Notify,
}

impl EventLog {
	fn push(&self, event: String) {
		self.events.lock().unwrap().push(event);
		// `notify_one` (not `notify_waiters`) stores a permit, so a hook that
		// fires before the test starts waiting is not missed.
		self.changed.notify_one();
	}

	fn snapshot(&self) -> Vec<String> {
		self.events.lock().unwrap().clone()
	}

	async fn wait_until(&self, predicate: impl Fn(&[String]) -> bool) -> Vec<String> {
		tokio::time::timeout(Duration::from_secs(5), async {
			loop {
				let notified = self.changed.notified();
				let seen = self.snapshot();
				if predicate(&seen) {
					return seen;
				}
				notified.await;
			}
		})
		.await
		.expect("hook event did not arrive within 5s")
	}
}

struct RecordingHooks {
	log: Arc<EventLog>,
}

#[async_trait::async_trait]
impl ConnectionHooks for RecordingHooks {
	async fn on_connect(&self, _info: &ConnInfo) -> Result<ConnectionPermit, String> {
		self.log.push("connect".to_string());
		let log = self.log.clone();
		Ok(ConnectionPermit::new(move || log.push("release".into())))
	}

	async fn on_authenticated(&self, _: &ConnInfo, user: &UserId) -> Result<ConnectionPermit, String> {
		self.log.push(format!("auth:{user}"));
		let log = self.log.clone();
		let user = user.clone();
		Ok(ConnectionPermit::new(move || log.push(format!("release:{user}"))))
	}

	async fn on_disconnect(&self, _info: &ConnInfo, user: Option<&UserId>) {
		let who = user
			.map(|u| String::from_utf8_lossy(u.as_bytes()).into_owned())
			.unwrap_or_else(|| "anon".to_string());
		self.log.push(format!("disconnect:{who}"));
	}
}

struct TestUsers;

#[async_trait::async_trait]
impl UserPassAuthenticator for TestUsers {
	async fn authenticate(&self, username: &str, password: &str) -> Option<UserId> {
		(password == "pw").then(|| UserId::from(username))
	}
}

enum Policy {
	Allow,
	RejectConnect,
	RejectUser,
	WaitConnect,
	WaitUser,
}

#[async_trait::async_trait]
impl ConnectionHooks for Policy {
	async fn on_connect(&self, _: &ConnInfo) -> Result<ConnectionPermit, String> {
		match self {
			Self::WaitConnect => std::future::pending().await,
			Self::RejectConnect => Err("blocked".into()),
			_ => Ok(ConnectionPermit::default()),
		}
	}

	async fn on_authenticated(&self, _: &ConnInfo, _: &UserId) -> Result<ConnectionPermit, String> {
		match self {
			Self::WaitUser => std::future::pending().await,
			Self::RejectUser => Err("blocked".into()),
			_ => Ok(ConnectionPermit::default()),
		}
	}
}

/// Router that forwards everything to the `"default"` outbound handler.
struct ForwardRouter;

impl Router for ForwardRouter {
	async fn route(&self, _: RouteRequest<'_>) -> eyre::Result<RouteDecision<'_>> {
		Ok(RouteDecision::forward_default())
	}
}

struct HttpOrigin;

impl Outbound for HttpOrigin {
	async fn handle_tcp<S: AbstractTcpStream + 'static>(&self, _ctx: RoutedFlow, mut stream: S) -> eyre::Result<()> {
		let mut request = Vec::new();
		while !request.ends_with(b"\r\n\r\n") {
			request.push(stream.read_u8().await?);
		}
		stream.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await?;
		Ok(())
	}

	async fn handle_udp<R: DatagramReceiver>(&self, _ctx: RoutedFlow, _udp_stream: UdpStream<R>) -> eyre::Result<()> {
		unreachable!()
	}
}

/// Spawn the inbound on a free loopback port with recording hooks. Returns the
/// bound address, the cancel token, the event log, and the listen-loop handle.
async fn spawn_inbound(
	mode: InboundMode,
	policy: Policy,
) -> (
	SocketAddr,
	CancellationToken,
	Arc<EventLog>,
	tokio::task::JoinHandle<eyre::Result<()>>,
) {
	let (bound, mut addr) = watch::channel(None);
	let log = Arc::new(EventLog::default());
	let hooks = InboundHooks {
		stats: Some(log.stats.clone()),
		connection: Some(Arc::new(FanOutConnectionHooks(vec![
			Arc::new(RecordingHooks { log: log.clone() }),
			Arc::new(policy),
		]))),
		..Default::default()
	};
	let opts = SocksInboundOpt {
		listen_addr: "127.0.0.1:0".parse().unwrap(),
		public_addr: None,
		authenticator: Some(Arc::new(TestUsers)),
		skip_auth: false,
		allow_udp: false,
		inbound_tag: "test-socks".into(),
		hooks,
		bound_addr: Some(bound),
	};
	let cancel = CancellationToken::new();
	let mut dispatcher = Dispatcher::new(ForwardRouter, wind_core::AppHandle::new().context());
	dispatcher.add_handler("default", Arc::new(HttpOrigin)).unwrap();
	let inbound = SocksInbound::new(opts, cancel.clone())
		.with_mode(mode)
		.with_handshake_timeout(Duration::from_secs(1));
	let handle = tokio::spawn(async move { inbound.listen(InboundStart::standalone(dispatcher)).await });

	timeout(Duration::from_secs(5), addr.changed()).await.unwrap().unwrap();
	(addr.borrow().unwrap(), cancel, log, handle)
}

async fn send_credentials(s: &mut TcpStream, user: &str, pass: &str) {
	s.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
	let mut method = [0u8; 2];
	s.read_exact(&mut method).await.unwrap();
	assert_eq!(method, [0x05, 0x02], "server must select username/password auth");

	let mut req = vec![0x01, user.len() as u8];
	req.extend_from_slice(user.as_bytes());
	req.push(pass.len() as u8);
	req.extend_from_slice(pass.as_bytes());
	s.write_all(&req).await.unwrap();
}

/// RFC 1929 sub-negotiation; returns the status byte (0x00 = authenticated).
async fn negotiate_password(s: &mut TcpStream, user: &str, pass: &str) -> u8 {
	send_credentials(s, user, pass).await;
	let mut status = [0u8; 2];
	s.read_exact(&mut status).await.unwrap();
	status[1]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_mid_session_still_reports_the_authenticated_disconnect() {
	let (proxy, cancel, log, handle) = spawn_inbound(InboundMode::Socks5, Policy::Allow).await;

	let mut s = TcpStream::connect(proxy).await.unwrap();
	assert_eq!(negotiate_password(&mut s, "alice", "pw").await, 0x00, "auth must succeed");
	// The session is now parked reading the command request: authenticated but
	// with no CONNECT yet. This is the state graceful shutdown has to abort.
	assert_eq!(log.snapshot(), ["connect", "auth:alice"]);

	cancel.cancel();

	let res = tokio::time::timeout(Duration::from_secs(5), handle)
		.await
		.expect("listen loop did not exit within 5s of cancellation")
		.expect("listen task panicked");
	assert!(res.is_ok(), "listen returned an error on shutdown: {:?}", res.err());

	let events = log.snapshot();
	assert_eq!(
		events,
		["connect", "auth:alice", "release:alice", "release", "disconnect:alice"],
		"the cancelled session must still report exactly one disconnect, with the identity it authenticated as"
	);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_before_authentication_reports_an_anonymous_disconnect() {
	let (proxy, cancel, log, handle) = spawn_inbound(InboundMode::Socks5, Policy::Allow).await;

	// Connect but never negotiate: the session is aborted pre-auth.
	let _client = TcpStream::connect(proxy).await.unwrap();
	log.wait_until(|seen| seen.iter().any(|e| e == "connect")).await;

	cancel.cancel();

	let res = tokio::time::timeout(Duration::from_secs(5), handle)
		.await
		.expect("listen loop did not exit within 5s of cancellation")
		.expect("listen task panicked");
	assert!(res.is_ok(), "listen returned an error on shutdown: {:?}", res.err());

	let events = log.snapshot();
	assert_eq!(
		events,
		["connect", "release", "disconnect:anon"],
		"a session aborted before authenticating must report an anonymous disconnect"
	);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn second_connect_hook_rejection_or_timeout_releases_the_first_permit_without_disconnect() {
	for policy in [Policy::RejectConnect, Policy::WaitConnect] {
		let (proxy, cancel, log, handle) = spawn_inbound(InboundMode::Socks5, policy).await;
		let _client = TcpStream::connect(proxy).await.unwrap();
		log.wait_until(|events| events.len() >= 2).await;
		cancel.cancel();
		timeout(Duration::from_secs(5), handle).await.unwrap().unwrap().unwrap();
		assert_eq!(log.snapshot(), ["connect", "release"]);
	}
}

#[tokio::test]
async fn socks_command_read_error_releases_both_permits_before_disconnect() {
	let (proxy, cancel, log, handle) = spawn_inbound(InboundMode::Socks5, Policy::Allow).await;
	let mut client = TcpStream::connect(proxy).await.unwrap();
	assert_eq!(negotiate_password(&mut client, "alice", "pw").await, 0);
	client.shutdown().await.unwrap();
	let events = log.wait_until(|events| events.len() >= 5).await;
	assert_eq!(
		events,
		["connect", "auth:alice", "release:alice", "release", "disconnect:alice"]
	);
	cancel.cancel();
	timeout(Duration::from_secs(5), handle).await.unwrap().unwrap().unwrap();
}

#[tokio::test]
async fn second_user_hook_rejection_or_cancellation_rolls_back_both_stages() {
	for reject in [true, false] {
		let policy = if reject { Policy::RejectUser } else { Policy::WaitUser };
		let (proxy, cancel, log, handle) = spawn_inbound(InboundMode::Socks5, policy).await;
		let mut client = TcpStream::connect(proxy).await.unwrap();
		if reject {
			assert_ne!(negotiate_password(&mut client, "alice", "pw").await, 0);
			log.wait_until(|events| events.len() >= 5).await;
		} else {
			send_credentials(&mut client, "alice", "pw").await;
			let pending = log.wait_until(|events| events.len() >= 2).await;
			assert_eq!(pending, ["connect", "auth:alice"]);
		}
		cancel.cancel();
		timeout(Duration::from_secs(5), handle).await.unwrap().unwrap().unwrap();
		assert_eq!(
			log.snapshot(),
			["connect", "auth:alice", "release:alice", "release", "disconnect:anon"]
		);
	}
}

async fn http_status(client: &mut TcpStream, credentials: &str) -> String {
	let basic = STANDARD.encode(credentials);
	let request =
		format!("GET http://example.test/ HTTP/1.1\r\nHost: example.test\r\nProxy-Authorization: Basic {basic}\r\n\r\n");
	client.write_all(request.as_bytes()).await.unwrap();
	let mut response = Vec::new();
	while !response.ends_with(b"\r\n\r\n") {
		response.push(client.read_u8().await.unwrap());
	}
	String::from_utf8(response).unwrap().lines().next().unwrap().to_owned()
}

#[tokio::test]
async fn http_checks_every_request_and_reserves_once_per_admitted_identity() {
	let (proxy, cancel, log, handle) = spawn_inbound(InboundMode::Http, Policy::Allow).await;
	let mut client = TcpStream::connect(proxy).await.unwrap();
	timeout(Duration::from_secs(5), async {
		for credentials in ["alice:pw", "bob:pw", "alice:pw"] {
			assert_eq!(http_status(&mut client, credentials).await, "HTTP/1.1 204 No Content");
		}
		assert_eq!(log.snapshot(), ["connect", "auth:alice", "auth:bob"]);
		assert!(http_status(&mut client, "alice:wrong").await.starts_with("HTTP/1.1 407"));
	})
	.await
	.unwrap();
	for (user, requests) in [("alice", 2), ("bob", 1)] {
		let traffic = log.stats.snapshot_user(&UserId::from(user)).unwrap();
		assert_eq!(traffic.request_count, requests);
		assert!(traffic.upload > 0 && traffic.download > 0);
	}
	let mut events = log.wait_until(|events| events.len() >= 7).await;
	events[3..5].sort();
	assert_eq!(
		events,
		[
			"connect",
			"auth:alice",
			"auth:bob",
			"release:alice",
			"release:bob",
			"release",
			"disconnect:alice"
		]
	);
	cancel.cancel();
	timeout(Duration::from_secs(5), handle).await.unwrap().unwrap().unwrap();
}

#[tokio::test]
async fn http_rejection_closes_without_publishing_an_identity() {
	let (proxy, cancel, log, handle) = spawn_inbound(InboundMode::Http, Policy::RejectUser).await;
	let mut client = TcpStream::connect(proxy).await.unwrap();
	let status = timeout(Duration::from_secs(5), http_status(&mut client, "alice:pw"))
		.await
		.unwrap();
	assert!(status.starts_with("HTTP/1.1 407"));
	let events = log.wait_until(|events| events.len() >= 5).await;
	assert_eq!(
		events,
		["connect", "auth:alice", "release:alice", "release", "disconnect:anon"]
	);
	cancel.cancel();
	timeout(Duration::from_secs(5), handle).await.unwrap().unwrap().unwrap();
}
