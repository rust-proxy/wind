use bytes::Bytes;
use tokio::{io::AsyncWriteExt, net::TcpListener, sync::mpsc, task::JoinHandle};

use super::*;

const LIMIT: Duration = Duration::from_secs(3);

#[test]
fn udp_defaults_keep_reconnect_opt_in() {
	let opts = SocksUdpOptions::default();
	assert!(!opts.reconnect);
	assert_eq!(opts.timeout, Duration::from_secs(8));
	assert_eq!(opts.buffer_size, 2048);
	assert_eq!(opts.initial_backoff, Duration::from_millis(500));
	assert_eq!(opts.max_backoff, Duration::from_secs(30));
}

fn opts(addr: SocketAddr) -> SocksOutboundOpts {
	SocksOutboundOpts {
		addr: addr.to_string(),
		username: None,
		password: None,
		allow_udp: Some(true),
		stream_timeout: Duration::ZERO,
		tcp_keepalive: None,
	}
}

struct Case {
	send: mpsc::Sender<UdpPacket>,
	replies: mpsc::Receiver<UdpPacket>,
	proxy: UdpSocket,
	peer: SocketAddr,
	_control: TcpStream,
	task: JoinHandle<eyre::Result<()>>,
}

impl Drop for Case {
	fn drop(&mut self) {
		self.task.abort();
	}
}

async fn case(hint: usize) -> eyre::Result<Case> {
	let listener = TcpListener::bind("127.0.0.1:0").await?;
	let control = TcpStream::connect(listener.local_addr()?).await?;
	let (peer_control, _) = listener.accept().await?;
	let proxy = UdpSocket::bind("127.0.0.1:0").await?;
	let udp = UdpSocket::bind("127.0.0.1:0").await?;
	// Darwin's default UDP send buffer is smaller than the 65 KB fixture.
	// Reserve room on both sockets without reducing the whole-datagram check.
	for socket in [&proxy, &udp] {
		let socket = socket2::SockRef::from(socket);
		socket.set_send_buffer_size(BUFFER_SIZE * 2)?;
		socket.set_recv_buffer_size(BUFFER_SIZE * 2)?;
	}
	udp.connect(proxy.local_addr()?).await?;
	let peer = udp.local_addr()?;
	let (send, rx) = mpsc::channel(8);
	let (tx, replies) = mpsc::channel(8);
	let task = tokio::spawn(async move { relay(&mut Association { control, udp }, &mut UdpStream::new(tx, rx), hint).await });
	Ok(Case {
		send,
		replies,
		proxy,
		peer,
		_control: peer_control,
		task,
	})
}

async fn request(case: &Case, target: TargetAddr, payload: &[u8]) -> eyre::Result<()> {
	case.send
		.send(UdpPacket {
			source: None,
			target: target.clone(),
			payload: Bytes::copy_from_slice(payload),
		})
		.await?;
	let mut buffer = vec![0; BUFFER_SIZE];
	let (size, _) = tokio::time::timeout(LIMIT, case.proxy.recv_from(&mut buffer)).await??;
	let (frag, received, data) = wire::parse_udp(&buffer[..size])?;
	assert_eq!(frag, 0);
	assert_eq!(received, target);
	assert_eq!(data, payload);
	Ok(())
}

#[tokio::test]
async fn malformed_fragmented_wrong_target_and_wrong_source_replies_are_dropped() -> eyre::Result<()> {
	let mut case = case(0).await?;
	let target: SocketAddr = "127.0.0.1:443".parse()?;
	request(&case, target.into(), b"request").await?;
	let mut valid = wire::udp_header(&target.into())?;
	valid.extend_from_slice(b"valid");
	let mut reserved = valid.clone();
	reserved[0] = 1;
	let mut fragmented = valid.clone();
	fragmented[2] = 1;
	let wrong = wire::udp_header(&SocketAddr::from(([127, 0, 0, 1], 444)).into())?;
	let domain = wire::udp_header(&TargetAddr::Domain("localhost".into(), 443))?;
	for packet in [vec![], vec![0], vec![0, 0, 0, 1], reserved, fragmented, wrong, domain] {
		case.proxy.send_to(&packet, case.peer).await?;
	}
	let attacker = UdpSocket::bind("127.0.0.1:0").await?;
	attacker.send_to(&valid, case.peer).await?;
	assert!(
		tokio::time::timeout(Duration::from_millis(50), case.replies.recv())
			.await
			.is_err()
	);
	case.proxy.send_to(&valid, case.peer).await?;
	let reply = tokio::time::timeout(LIMIT, case.replies.recv())
		.await?
		.ok_or_else(|| eyre::eyre!("missing reply"))?;
	assert_eq!(reply.payload.as_ref(), b"valid");
	assert_eq!(reply.source, Some(target.into()));
	Ok(())
}

#[tokio::test]
async fn domains_ipv6_and_extreme_buffer_hints_preserve_whole_datagrams() -> eyre::Result<()> {
	for hint in [0, 1, usize::MAX] {
		let mut case = case(hint).await?;
		for target in [
			TargetAddr::Domain("only-proxy-knows.invalid".into(), 443),
			"[::1]:443".parse::<SocketAddr>()?.into(),
		] {
			let payload = vec![0xa5; 65000];
			request(&case, target, &payload).await?;
			// Domain requests legitimately receive an IP-literal response.
			let mut packet = wire::udp_header(&"[::1]:443".parse::<SocketAddr>()?.into())?;
			packet.extend_from_slice(&payload);
			case.proxy.send_to(&packet, case.peer).await?;
			let reply = tokio::time::timeout(LIMIT, case.replies.recv())
				.await?
				.ok_or_else(|| eyre::eyre!("missing reply"))?;
			assert_eq!(reply.payload.as_ref(), payload);
		}
	}
	Ok(())
}

async fn proxy_session(port_zero: bool) -> eyre::Result<(SocksOutboundOpts, JoinHandle<eyre::Result<(TcpStream, UdpSocket)>>)> {
	let listener = TcpListener::bind("127.0.0.1:0").await?;
	let addr = listener.local_addr()?;
	let task = tokio::spawn(async move { accept_association(&listener, port_zero).await });
	Ok((opts(addr), task))
}

async fn read_association_request(listener: &TcpListener) -> eyre::Result<TcpStream> {
	let (mut stream, _) = listener.accept().await?;
	// Independent RFC 1928 peer for the outbound control handshake.
	let mut greeting = [0; 3];
	stream.read_exact(&mut greeting).await?;
	assert_eq!(greeting, [5, 1, 0]);
	stream.write_all(&[5, 0]).await?;
	let mut request = [0; 10];
	stream.read_exact(&mut request).await?;
	assert_eq!(request, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
	Ok(stream)
}

async fn accept_association(listener: &TcpListener, port_zero: bool) -> eyre::Result<(TcpStream, UdpSocket)> {
	let mut stream = read_association_request(listener).await?;
	let udp = UdpSocket::bind("127.0.0.1:0").await?;
	let port = if port_zero { 0 } else { udp.local_addr()?.port() };
	let mut reply = [5, 0, 0, 1, 0, 0, 0, 0, 0, 0];
	reply[8..].copy_from_slice(&port.to_be_bytes());
	stream.write_all(&reply).await?;
	Ok((stream, udp))
}

#[tokio::test]
async fn relays_udp_replies_after_control_connection_is_replaced() -> eyre::Result<()> {
	let listener = TcpListener::bind("127.0.0.1:0").await?;
	let options = opts(listener.local_addr()?);
	let udp = SocksUdpOptions {
		reconnect: true,
		initial_backoff: Duration::from_millis(1),
		..Default::default()
	};
	let (tx, mut replies) = mpsc::channel(1);
	let (requests, rx) = mpsc::channel(1);
	let token = CancellationToken::new();
	let client = run(&options, &udp, &token, UdpStream::new(tx, rx));
	let server = async {
		let target = SocketAddr::from(([127, 0, 0, 1], 9));
		for payload in [b"first".as_slice(), b"second"] {
			let (_control, relay) = accept_association(&listener, false).await?;
			let mut buffer = [0; 64];
			// The server may have replied before the client finished
			// negotiating. UDP sent in that window can legitimately
			// be discarded on reconnect.
			let mut tick = tokio::time::interval(Duration::from_millis(10));
			let mut sent = false;
			let (size, peer) = loop {
				tokio::select! {
					result = relay.recv_from(&mut buffer) => break result?,
					_ = tick.tick(), if !sent || payload == b"second" => {
						requests.send(UdpPacket {
							source: None,
							target: target.into(),
							payload: Bytes::copy_from_slice(payload),
						}).await?;
						sent = true;
					}
				}
			};
			let (frag, dest, data) = wire::parse_udp(&buffer[..size])?;
			assert_eq!((frag, dest, data), (0, target.into(), payload));
			relay.send_to(&buffer[..size], peer).await?;
			let reply = replies.recv().await.ok_or_else(|| eyre::eyre!("missing reply"))?;
			assert_eq!(reply.payload.as_ref(), payload);
		}
		token.cancel();
		eyre::Ok(())
	};
	tokio::time::timeout(LIMIT, async { tokio::try_join!(client, server) }).await??;
	Ok(())
}

#[tokio::test]
async fn unspecified_relay_uses_control_peer_and_zero_port_is_rejected() -> eyre::Result<()> {
	let (opts, task) = proxy_session(false).await?;
	let association = associate(&opts, &SocksUdpOptions::default()).await?;
	let (_control, udp) = tokio::time::timeout(LIMIT, task).await???;
	assert_eq!(association.udp.peer_addr()?, udp.local_addr()?);
	let (opts, task) = proxy_session(true).await?;
	assert!(associate(&opts, &SocksUdpOptions::default()).await.is_err());
	let _ = tokio::time::timeout(LIMIT, task).await???;
	Ok(())
}

#[tokio::test]
async fn setup_is_bounded_and_cancellable() -> eyre::Result<()> {
	let listener = TcpListener::bind("127.0.0.1:0").await?;
	let options = opts(listener.local_addr()?);
	let udp = SocksUdpOptions {
		timeout: Duration::from_millis(50),
		..Default::default()
	};
	assert!(
		associate(&options, &udp)
			.await
			.err()
			.is_some_and(|e| e.to_string().contains("timed out"))
	);
	let token = CancellationToken::new();
	let (tx, _replies) = mpsc::channel(1);
	let (_requests, rx) = mpsc::channel(1);
	let cancellation = async {
		tokio::task::yield_now().await;
		token.cancel();
	};
	let udp = SocksUdpOptions::default();
	let (result, ()) = tokio::join!(run(&options, &udp, &token, UdpStream::new(tx, rx)), cancellation);
	result?;
	Ok(())
}

#[tokio::test]
async fn closing_input_ends_reconnect_while_negotiation_is_pending() -> eyre::Result<()> {
	let listener = TcpListener::bind("127.0.0.1:0").await?;
	let options = opts(listener.local_addr()?);
	let udp = SocksUdpOptions {
		reconnect: true,
		initial_backoff: Duration::from_millis(1),
		..Default::default()
	};
	let (tx, _replies) = mpsc::channel(1);
	let (requests, rx) = mpsc::channel(1);
	let token = CancellationToken::new();
	let (stopped, stopped_rx) = tokio::sync::oneshot::channel();
	let client = async {
		run(&options, &udp, &token, UdpStream::new(tx, rx)).await?;
		let _ = stopped.send(());
		eyre::Ok(())
	};
	let server = async {
		let (control, relay) = accept_association(&listener, false).await?;
		drop(control);
		// Hold the second negotiation open while a disconnected packet is
		// drained.
		let stream = read_association_request(&listener).await?;
		requests
			.send(UdpPacket {
				source: None,
				target: relay.local_addr()?.into(),
				payload: Bytes::from_static(b"while reconnecting"),
			})
			.await?;
		drop(requests.reserve().await?);
		drop(requests);
		stopped_rx.await?;
		drop(stream);
		eyre::Ok(())
	};
	tokio::time::timeout(LIMIT, async { tokio::try_join!(client, server) }).await??;
	Ok(())
}

#[tokio::test]
async fn invalid_credentials_fail_before_connecting() -> eyre::Result<()> {
	let listener = TcpListener::bind("127.0.0.1:0").await?;
	for (username, password) in [
		(Some("u".into()), None),
		(None, Some("p".into())),
		(Some("".into()), Some("p".into())),
		(Some("u".repeat(256)), Some("p".into())),
	] {
		let mut options = opts(listener.local_addr()?);
		options.username = username;
		options.password = password;
		assert!(Association::connect(&options).await.is_err());
	}
	assert!(
		tokio::time::timeout(Duration::from_millis(50), listener.accept())
			.await
			.is_err()
	);
	Ok(())
}
