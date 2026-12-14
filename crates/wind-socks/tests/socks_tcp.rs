//! End-to-end TCP tests for the SOCKS5 inbound, exercising the real handshake
//! over loopback: method negotiation (no-auth / RFC 1929 username-password),
//! CONNECT to IPv4 and domain targets, and the unsupported-command path.
//!
//! A minimal hand-rolled SOCKS5 client is used so the test depends only on the
//! wire protocol, not on any client library version. The inbound is wired to a
//! TCP-relay callback that dials the real target and copies bytes both ways, so
//! a successful CONNECT yields a genuine echo roundtrip.

use std::{
	net::{Ipv4Addr, SocketAddr},
	sync::Arc,
	time::Duration,
};

use tokio::{
	io::{AsyncReadExt, AsyncWriteExt},
	net::{TcpListener, TcpStream},
};
use tokio_util::sync::CancellationToken;
use wind_core::{
	AbstractInbound, Dispatcher, InboundStart, Outbound, RouteDecision, RouteRequest, RoutedFlow, Router,
	tcp::AbstractTcpStream, types::TargetAddr, udp::UdpStream,
};
use wind_socks::{
	StaticUserPass, UserPassAuthenticator,
	inbound::{InboundMode, SocksInbound, SocksInboundOpt},
};

/// Router that forwards everything to the `"default"` outbound handler.
struct ForwardRouter;

impl Router for ForwardRouter {
	async fn route(&self, _: RouteRequest<'_>) -> eyre::Result<RouteDecision<'_>> {
		Ok(RouteDecision::forward_default())
	}
}

/// Outbound handler that relays an accepted SOCKS5 TCP stream to its real
/// target and copies bytes bidirectionally.
struct RelayOutbound;

#[async_trait::async_trait]
impl Outbound for RelayOutbound {
	async fn handle_tcp(&self, ctx: RoutedFlow, mut stream: Box<dyn AbstractTcpStream + 'static>) -> eyre::Result<()> {
		let mut upstream = match ctx.forward_target() {
			TargetAddr::Domain(host, port) if host == "echo.test" => TcpStream::connect((Ipv4Addr::LOCALHOST, *port)).await?,
			target => TcpStream::connect(target.to_string()).await?,
		};
		tokio::io::copy_bidirectional(&mut stream, &mut upstream).await?;
		Ok(())
	}

	async fn handle_udp(&self, _ctx: RoutedFlow, _udp_stream: UdpStream) -> eyre::Result<()> {
		Ok(())
	}
}

/// Spawn a TCP echo server on loopback; returns its address.
async fn spawn_echo() -> SocketAddr {
	let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
	let addr = listener.local_addr().unwrap();
	tokio::spawn(async move {
		while let Ok((mut sock, _)) = listener.accept().await {
			tokio::spawn(async move {
				let mut buf = [0u8; 4096];
				loop {
					match sock.read(&mut buf).await {
						Ok(0) | Err(_) => break,
						Ok(n) => {
							if sock.write_all(&buf[..n]).await.is_err() {
								break;
							}
						}
					}
				}
			});
		}
	});
	addr
}

/// Spawn a SOCKS5 inbound with the given auth mode; returns its address and a
/// cancel token to shut it down.
async fn spawn_socks(auth: Option<Arc<dyn UserPassAuthenticator>>) -> (SocketAddr, CancellationToken) {
	spawn_listener(InboundMode::Socks5, auth, Arc::new(RelayOutbound)).await
}

async fn spawn_listener(
	mode: InboundMode,
	auth: Option<Arc<dyn UserPassAuthenticator>>,
	outbound: Arc<dyn Outbound>,
) -> (SocketAddr, CancellationToken) {
	spawn_limited(
		mode,
		auth,
		outbound,
		wind_core::TcpAdmission::default(),
		Duration::from_secs(15),
	)
	.await
}

async fn spawn_limited(
	mode: InboundMode,
	auth: Option<Arc<dyn UserPassAuthenticator>>,
	outbound: Arc<dyn Outbound>,
	admission: wind_core::TcpAdmission,
	timeout: Duration,
) -> (SocketAddr, CancellationToken) {
	let (bound, mut address) = tokio::sync::watch::channel(None);

	let opts = SocksInboundOpt {
		listen_addr: "127.0.0.1:0".parse().unwrap(),
		public_addr: None,
		authenticator: auth,
		skip_auth: false,
		allow_udp: false,
		inbound_tag: "test-socks".into(),
		hooks: Default::default(),
		bound_addr: Some(bound),
	};
	let cancel = CancellationToken::new();
	let inbound = SocksInbound::new(opts, cancel.clone())
		.with_mode(mode)
		.with_admission(admission)
		.with_handshake_timeout(timeout);
	let mut dispatcher = Dispatcher::new(ForwardRouter, wind_core::AppHandle::new().context());
	dispatcher.add_handler("default", outbound).unwrap();
	tokio::spawn(async move {
		let _ = inbound.listen(InboundStart::standalone(dispatcher.into_callback())).await;
	});

	address.changed().await.unwrap();
	(address.borrow().unwrap(), cancel)
}

/// Negotiate the no-auth method (0x00). Panics if the server doesn't select it.
async fn negotiate_no_auth(s: &mut TcpStream) {
	s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
	let mut resp = [0u8; 2];
	s.read_exact(&mut resp).await.unwrap();
	assert_eq!(resp, [0x05, 0x00], "server must select no-auth");
}

/// Run the RFC 1929 username/password sub-negotiation. Returns the status byte
/// (0x00 = success), or `Err` if the server closed the stream on rejection.
async fn negotiate_password(s: &mut TcpStream, user: &str, pass: &str) -> std::io::Result<u8> {
	s.write_all(&[0x05, 0x01, 0x02]).await?;
	let mut method = [0u8; 2];
	s.read_exact(&mut method).await?;
	if method[1] != 0x02 {
		// Server refused the username/password method outright.
		return Ok(method[1]);
	}
	let mut req = vec![0x01, user.len() as u8];
	req.extend_from_slice(user.as_bytes());
	req.push(pass.len() as u8);
	req.extend_from_slice(pass.as_bytes());
	s.write_all(&req).await?;

	let mut status = [0u8; 2];
	s.read_exact(&mut status).await?;
	Ok(status[1])
}

/// Send a CONNECT request and return the reply code (0x00 = success). The
/// inbound always replies with an IPv4 BND.ADDR, so the reply is 10 bytes.
async fn connect_request(s: &mut TcpStream, atyp_body: Vec<u8>) -> u8 {
	let mut req = vec![0x05, 0x01, 0x00];
	req.extend_from_slice(&atyp_body);
	s.write_all(&req).await.unwrap();
	let mut reply = [0u8; 10];
	s.read_exact(&mut reply).await.unwrap();
	reply[1]
}

fn ipv4_body(ip: Ipv4Addr, port: u16) -> Vec<u8> {
	let mut b = vec![0x01];
	b.extend_from_slice(&ip.octets());
	b.extend_from_slice(&port.to_be_bytes());
	b
}

fn domain_body(host: &str, port: u16) -> Vec<u8> {
	let mut b = vec![0x03, host.len() as u8];
	b.extend_from_slice(host.as_bytes());
	b.extend_from_slice(&port.to_be_bytes());
	b
}

/// Assert a connected stream echoes a payload back unchanged.
async fn assert_echo_roundtrip(s: &mut TcpStream) {
	let msg = b"hello socks5";
	s.write_all(msg).await.unwrap();
	let mut buf = [0u8; 12];
	let read = tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut buf)).await;
	assert!(read.is_ok(), "echo read timed out");
	read.unwrap().unwrap();
	assert_eq!(&buf, msg, "echoed payload must match");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_auth_tcp_connect_ipv4_echoes() {
	let echo = spawn_echo().await;
	let (proxy, _cancel) = spawn_socks(None).await;

	let mut s = TcpStream::connect(proxy).await.unwrap();
	negotiate_no_auth(&mut s).await;
	let rep = connect_request(&mut s, ipv4_body(Ipv4Addr::LOCALHOST, echo.port())).await;
	assert_eq!(rep, 0x00, "CONNECT must succeed");
	assert_echo_roundtrip(&mut s).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_auth_tcp_connect_domain_echoes() {
	let echo = spawn_echo().await;
	let (proxy, _cancel) = spawn_socks(None).await;

	let mut s = TcpStream::connect(proxy).await.unwrap();
	negotiate_no_auth(&mut s).await;
	let rep = connect_request(&mut s, domain_body("echo.test", echo.port())).await;
	assert_eq!(rep, 0x00, "CONNECT to domain target must succeed");
	assert_echo_roundtrip(&mut s).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn password_auth_accepts_correct_credentials() {
	let echo = spawn_echo().await;
	let (proxy, _cancel) = spawn_socks(Some(Arc::new(StaticUserPass::new("alice", "s3cret")))).await;

	let mut s = TcpStream::connect(proxy).await.unwrap();
	let status = negotiate_password(&mut s, "alice", "s3cret").await.unwrap();
	assert_eq!(status, 0x00, "correct credentials must authenticate");

	let rep = connect_request(&mut s, ipv4_body(Ipv4Addr::LOCALHOST, echo.port())).await;
	assert_eq!(rep, 0x00, "CONNECT must succeed after auth");
	assert_echo_roundtrip(&mut s).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn password_auth_rejects_wrong_credentials() {
	let (proxy, _cancel) = spawn_socks(Some(Arc::new(StaticUserPass::new("alice", "s3cret")))).await;

	for (name, pass) in [("alice", "wrong"), ("alice", "s3creX"), ("alicX", "s3cret")] {
		let mut s = TcpStream::connect(proxy).await.unwrap();
		let result = negotiate_password(&mut s, name, pass).await;
		assert!(!matches!(result, Ok(0)), "wrong credentials must be rejected");
	}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unsupported_command_is_rejected() {
	let (proxy, _cancel) = spawn_socks(None).await;

	let mut s = TcpStream::connect(proxy).await.unwrap();
	negotiate_no_auth(&mut s).await;

	// CMD = 0x02 (BIND) is not supported by this inbound.
	let mut req = vec![0x05, 0x02, 0x00];
	req.extend_from_slice(&ipv4_body(Ipv4Addr::LOCALHOST, 9));
	s.write_all(&req).await.unwrap();

	let mut reply = [0u8; 10];
	s.read_exact(&mut reply).await.unwrap();
	assert_ne!(reply[1], 0x00, "BIND must not be reported as success");
}

async fn http_head(s: &mut TcpStream) -> String {
	tokio::time::timeout(Duration::from_secs(3), async {
		let mut head = Vec::new();
		while !head.ends_with(b"\r\n\r\n") {
			assert!(head.len() < 32768);
			head.push(s.read_u8().await.unwrap());
		}
		String::from_utf8(head).unwrap()
	})
	.await
	.unwrap()
}

#[tokio::test]
async fn socks4_and_4a_relay_pipelined_payload_in_both_modes() {
	let echo = spawn_echo().await;
	for mode in [InboundMode::Socks, InboundMode::Mixed] {
		let (addr, token) = spawn_listener(mode, None, Arc::new(RelayOutbound)).await;
		for domain in [false, true] {
			let mut client = TcpStream::connect(addr).await.unwrap();
			let mut frame = vec![4, 1];
			frame.extend_from_slice(&echo.port().to_be_bytes());
			frame.extend_from_slice(if domain { &[0, 0, 0, 1] } else { &[127, 0, 0, 1] });
			frame.extend_from_slice(b"uid\0");
			if domain {
				frame.extend_from_slice(b"echo.test\0");
			}
			frame.extend_from_slice(b"early");
			client.write_all(&frame).await.unwrap();
			let mut reply = [0; 13];
			tokio::time::timeout(Duration::from_secs(3), client.read_exact(&mut reply))
				.await
				.unwrap()
				.unwrap();
			assert_eq!(&reply[..2], &[0, 90]);
			assert_eq!(&reply[8..], b"early");
		}
		let mut client = TcpStream::connect(addr).await.unwrap();
		negotiate_no_auth(&mut client).await;
		assert_eq!(
			connect_request(&mut client, ipv4_body(Ipv4Addr::LOCALHOST, echo.port())).await,
			0
		);
		assert_echo_roundtrip(&mut client).await;
		token.cancel();
	}
}

#[tokio::test]
async fn connector_authenticates_then_delivers_the_initial_data_once_before_later_writes() -> eyre::Result<()> {
	use wind_core::{ConnectMode, ConnectRequest};
	use wind_socks::action::{SocksOutbound, SocksOutboundOpts};

	let echo = spawn_echo().await;
	let (proxy, cancel) = spawn_socks(Some(Arc::new(StaticUserPass::new("client", "demo")))).await;
	let outbound = |password: &str| {
		SocksOutbound::new(SocksOutboundOpts {
			addr: proxy.to_string(),
			username: Some("client".into()),
			password: Some(password.into()),
			allow_udp: None,
			stream_timeout: Duration::ZERO,
			tcp_keepalive: None,
		})
	};
	let target = TargetAddr::Domain("echo.test".into(), echo.port());
	let initial = vec![0x5a; 128 * 1024];
	let request = ConnectRequest {
		mode: ConnectMode::AllowEarlyData,
		initial_data: &initial,
		..ConnectRequest::new(&target)
	};
	tokio::time::timeout(Duration::from_secs(5), async {
		assert!(
			outbound("wrong")
				.tcp_connector()
				.unwrap()
				.connect_tcp(&request)
				.await
				.is_err()
		);
		let mut stream = outbound("demo").tcp_connector().unwrap().connect_tcp(&request).await?;
		stream.write_all(b"tail").await?;
		stream.shutdown().await?;
		let mut echoed = Vec::new();
		stream.read_to_end(&mut echoed).await?;
		assert_eq!(echoed.split_at(initial.len()), (initial.as_slice(), b"tail".as_slice()));
		Ok::<_, eyre::Report>(())
	})
	.await??;
	cancel.cancel();
	Ok(())
}

#[tokio::test]
async fn http_connect_in_both_modes_through_authenticated_socks_outbound() {
	use wind_socks::action::{SocksOutbound, SocksOutboundOpts};
	let echo = spawn_echo().await;
	let (hop, hop_token) = spawn_socks(Some(Arc::new(StaticUserPass::new("client", "demo")))).await;
	for mode in [InboundMode::Http, InboundMode::Mixed] {
		let outbound = SocksOutbound::new(SocksOutboundOpts {
			addr: hop.to_string(),
			username: Some("client".into()),
			password: Some("demo".into()),
			allow_udp: None,
			stream_timeout: Duration::ZERO,
			tcp_keepalive: None,
		});
		let (addr, token) = spawn_listener(mode, None, Arc::new(outbound)).await;
		let mut client = TcpStream::connect(addr).await.unwrap();
		client
			.write_all(format!("CONNECT {echo} HTTP/1.1\r\nHost: {echo}\r\n\r\nearly").as_bytes())
			.await
			.unwrap();
		assert!(http_head(&mut client).await.starts_with("HTTP/1.1 200"));
		let mut early = [0; 5];
		tokio::time::timeout(Duration::from_secs(3), client.read_exact(&mut early))
			.await
			.unwrap()
			.unwrap();
		assert_eq!(&early, b"early");
		assert_echo_roundtrip(&mut client).await;
		token.cancel();
	}
	hop_token.cancel();
}

#[tokio::test]
async fn http_forward_streams_body_and_checks_credentials_for_every_request() {
	let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
	let upstream = origin.local_addr().unwrap();
	let (addr, token) = spawn_listener(
		InboundMode::Mixed,
		Some(Arc::new(StaticUserPass::new("u", "p"))),
		Arc::new(RelayOutbound),
	)
	.await;
	// Incorrect one-byte usernames and passwords, the same length as the
	// configured pair.
	for value in ["djpw", "dTpx"] {
		let mut invalid = TcpStream::connect(addr).await.unwrap();
		invalid
			.write_all(
				format!("GET http://{upstream}/ HTTP/1.1\r\nHost: {upstream}\r\nProxy-Authorization: Basic {value}\r\n\r\n")
					.as_bytes(),
			)
			.await
			.unwrap();
		assert!(http_head(&mut invalid).await.starts_with("HTTP/1.1 407"));
	}
	let task = tokio::spawn(async move {
		let (mut socket, _) = origin.accept().await.unwrap();
		let head = http_head(&mut socket).await.to_ascii_lowercase();
		assert!(head.starts_with("post /test?q=1 http/1.1\r\n"));
		assert!(head.contains(&format!("host: {upstream}\r\n")));
		assert!(!head.contains("proxy-authorization") && !head.contains("x-private"));
		let mut body = [0; 4];
		socket.read_exact(&mut body).await.unwrap();
		assert_eq!(&body, b"body");
		socket
			.write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
			.await
			.unwrap();
	});
	let mut client = TcpStream::connect(addr).await.unwrap();
	client
		.write_all(
			format!(
				"POST http://{upstream}/test?q=1 HTTP/1.1\r\nHost: ignored.invalid\r\nProxy-Authorization: Basic \
				 dTpw\r\nConnection: X-Private\r\nX-Private: hidden\r\nContent-Length: 4\r\n\r\nbody"
			)
			.as_bytes(),
		)
		.await
		.unwrap();
	assert!(http_head(&mut client).await.starts_with("HTTP/1.1 201"));
	let mut body = [0; 2];
	client.read_exact(&mut body).await.unwrap();
	assert_eq!(&body, b"ok");
	client
		.write_all(format!("GET http://{upstream}/ HTTP/1.1\r\nHost: {upstream}\r\n\r\n").as_bytes())
		.await
		.unwrap();
	assert!(http_head(&mut client).await.starts_with("HTTP/1.1 407"));
	task.await.unwrap();
	let mut v4 = TcpStream::connect(addr).await.unwrap();
	v4.write_all(&[4, 1, 0, 80, 127, 0, 0, 1, 0]).await.unwrap();
	let mut reply = [0; 8];
	v4.read_exact(&mut reply).await.unwrap();
	assert_eq!(reply[1], 91);
	token.cancel();
}

#[tokio::test]
async fn single_protocol_modes_reject_other_protocols() {
	let (socks, token) = spawn_listener(InboundMode::Socks, None, Arc::new(RelayOutbound)).await;
	let mut client = TcpStream::connect(socks).await.unwrap();
	client
		.write_all(b"GET http://localhost/ HTTP/1.1\r\nHost: localhost\r\n\r\n")
		.await
		.unwrap();
	let mut buf = [0; 32];
	let read = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf))
		.await
		.unwrap();
	assert!(matches!(read, Ok(0) | Err(_)));
	token.cancel();
	let (http, token) = spawn_listener(InboundMode::Http, None, Arc::new(RelayOutbound)).await;
	let mut client = TcpStream::connect(http).await.unwrap();
	client.write_all(&[5, 1, 0]).await.unwrap();
	client.shutdown().await.unwrap();
	let read = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf))
		.await
		.unwrap();
	assert!(!matches!(read, Ok(n) if n >= 2 && buf[..2] == [5,0]));
	token.cancel();
}

async fn expect_closed(stream: &mut TcpStream) {
	let mut data = Vec::new();
	let closed = tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut data)).await;
	assert!(closed.is_ok(), "session remained open past its deadline");
}

#[tokio::test]
async fn idle_detection_incomplete_auth_and_http_headers_expire() {
	let (addr, cancel) = spawn_limited(
		InboundMode::Mixed,
		Some(Arc::new(StaticUserPass::new("a", "b"))),
		Arc::new(RelayOutbound),
		wind_core::TcpAdmission::new(8, 8),
		Duration::from_millis(150),
	)
	.await;
	for partial in [b"".as_slice(), b"\x04", b"\x05\x01\x02", b"GET / HTTP/1.1\r\n"] {
		let mut stream = TcpStream::connect(addr).await.unwrap();
		stream.write_all(partial).await.unwrap();
		expect_closed(&mut stream).await;
	}
	cancel.cancel();
}

#[tokio::test]
async fn admission_precedes_peek_and_releases_after_command_timeout() {
	let limit = wind_core::TcpAdmission::new(1, 1);
	let (addr, cancel) = spawn_limited(
		InboundMode::Mixed,
		None,
		Arc::new(RelayOutbound),
		limit,
		Duration::from_secs(1),
	)
	.await;
	let mut first = TcpStream::connect(addr).await.unwrap();
	negotiate_no_auth(&mut first).await;
	let mut second = TcpStream::connect(addr).await.unwrap();
	tokio::time::timeout(Duration::from_millis(500), expect_closed(&mut second))
		.await
		.unwrap();
	expect_closed(&mut first).await;
	let mut after = TcpStream::connect(addr).await.unwrap();
	negotiate_no_auth(&mut after).await;
	cancel.cancel();
	expect_closed(&mut after).await;
}
