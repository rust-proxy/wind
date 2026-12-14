//! Backend-generic loopback smoke test.
//!
//! The same `run_case` exercise runs against both backends: open a bidi stream
//! and echo, send a uni stream, round-trip a datagram, confirm the keying
//! material matches on both ends, and close.

#![cfg(any(feature = "quinn", feature = "quiche"))]

use std::{net::SocketAddr, time::Duration};

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use wind_quic::{ClientTlsConfig, QuicConnection, QuicError, QuicSendStream, ServerTlsConfig, TransportConfig};

/// Generate a self-signed cert for `localhost` and write it to a temp dir,
/// returning `(dir, cert_path, key_path)`. The dir is returned so it outlives
/// the test (dropping it deletes the files).
fn write_self_signed() -> (tempfile::TempDir, String, String) {
	let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
	let cert_pem = generated.cert.pem();
	let key_pem = generated.signing_key.serialize_pem();

	let dir = tempfile::tempdir().unwrap();
	let cert_path = dir.path().join("cert.pem");
	let key_path = dir.path().join("key.pem");
	std::fs::write(&cert_path, cert_pem).unwrap();
	std::fs::write(&key_path, key_pem).unwrap();
	(
		dir,
		cert_path.to_string_lossy().into_owned(),
		key_path.to_string_lossy().into_owned(),
	)
}

fn configs(cert: &str, key: &str) -> (ServerTlsConfig, ClientTlsConfig, TransportConfig) {
	let server_tls = ServerTlsConfig::from_pem_paths(cert, key);
	let mut client_tls = ClientTlsConfig::new("localhost");
	client_tls.verify_certificate = false;
	let transport = TransportConfig::default();
	(server_tls, client_tls, transport)
}

fn datagram_configs() -> impl Iterator<Item = (TransportConfig, TransportConfig)> {
	let config = |enable_datagram| TransportConfig {
		enable_datagram,
		..Default::default()
	};
	[(true, true), (false, false), (true, false), (false, true)]
		.into_iter()
		.map(move |(server, client)| {
			// Both backends must take the client ALPN from ClientTlsConfig.
			let mut client = config(client);
			client.alpn.clear();
			(config(server), client)
		})
}

async fn check_datagram<C: QuicConnection>(sender: &C, receiver: &C, available: bool) {
	let payload = Bytes::from_static(b"probe");
	let limit = sender.max_datagram_size();
	let sent = sender.send_datagram(payload.clone());
	assert_eq!(limit.is_some(), available, "limit={limit:?}, send={sent:?}");
	if available {
		sent.unwrap();
		assert_eq!(receiver.read_datagram().await.unwrap(), payload);
		// Path MTU discovery can raise the initial limit during the probe.
		let oversized = Bytes::from(vec![0; 65536]);
		assert!(matches!(sender.send_datagram(oversized), Err(QuicError::Datagram(_))));
	} else {
		assert!(matches!(sent, Err(QuicError::Datagram(_))), "send={sent:?}");
	}
	assert!(sender.close_reason().is_none());
}

#[cfg(feature = "quinn")]
#[tokio::test]
async fn quinn_datagram_settings() {
	use wind_quic::quinn;

	let (_dir, cert, key) = write_self_signed();
	let (server_tls, client_tls, _) = configs(&cert, &key);
	tokio::time::timeout(Duration::from_secs(10), async {
		for (server_cfg, client_cfg) in datagram_configs() {
			let acceptor = quinn::bind_server(([127, 0, 0, 1], 0).into(), &server_tls, &server_cfg).unwrap();
			let addr = acceptor.local_addr().unwrap();
			let reusable = quinn::QuinnClient::new(&client_tls, &client_cfg).await.unwrap();
			for reuse in [false, true] {
				let (server, client) = tokio::join!(acceptor.accept(), async {
					if reuse {
						reusable.connect(addr).await
					} else {
						quinn::connect(addr, &client_tls, &client_cfg).await
					}
				});
				let (server, client) = (server.unwrap().unwrap(), client.unwrap());
				let available = server_cfg.enable_datagram && client_cfg.enable_datagram;
				check_datagram(&client, &server, available).await;
				check_datagram(&server, &client, available).await;
				client.close(0, b"done");
			}
		}
	})
	.await
	.unwrap();
}

#[cfg(feature = "quinn")]
#[tokio::test]
async fn quinn_controller_overrides_transport_for_its_client_only() {
	use wind_quic::{QuicCongestionControl, quinn::QuinnClient};

	let (_dir, cert, key) = write_self_signed();
	let (server_tls, mut client_tls, mut transport) = configs(&cert, &key);
	transport.congestion = QuicCongestionControl::Cubic;
	transport.initial_window = Some(36_000);
	transport.alpn = vec![b"wind-test".to_vec()];
	client_tls.alpn.clone_from(&transport.alpn);
	let addr = ([127, 0, 0, 1], 0).into();
	let acceptor = wind_quic::quinn::bind_server(addr, &server_tls, &transport).unwrap();
	let mut controller = quinn::congestion::NewRenoConfig::default();
	controller.initial_window(48_000);
	let endpoint = QuinnClient::new_bound_with_controller(&client_tls, &transport, addr, Some(std::sync::Arc::new(controller)))
		.await
		.unwrap();
	tokio::time::timeout(Duration::from_secs(10), async {
		let (server, client) = tokio::join!(acceptor.accept(), endpoint.connect(acceptor.local_addr().unwrap()));
		let (server, client) = (server.unwrap().unwrap(), client.unwrap());
		assert_eq!(server.inner().congestion_state().initial_window(), 36_000);
		assert_eq!(client.inner().congestion_state().initial_window(), 48_000);
		client.close(0, b"done");
	})
	.await
	.unwrap();
}

#[cfg(feature = "quiche")]
#[tokio::test]
async fn quiche_datagram_settings() {
	use wind_quic::quiche;

	let (_dir, cert, key) = write_self_signed();
	let (server_tls, client_tls, _) = configs(&cert, &key);
	tokio::time::timeout(Duration::from_secs(10), async {
		for (server_cfg, client_cfg) in datagram_configs() {
			let mut acceptor = quiche::bind_server(([127, 0, 0, 1], 0).into(), &server_tls, &server_cfg, None)
				.await
				.unwrap();
			let addr = acceptor.local_addr();
			let (server, client) = tokio::join!(acceptor.accept(), quiche::connect(addr, &client_tls, &client_cfg));
			let (server, client) = (server.unwrap(), client.unwrap());
			check_datagram(&client, &server, server_cfg.enable_datagram).await;
			check_datagram(&server, &client, client_cfg.enable_datagram).await;
			client.close(0, b"done");
		}
	})
	.await
	.unwrap();
}

#[cfg(feature = "quiche")]
#[tokio::test]
async fn quiche_outbound_datagrams_resume_alongside_stream_reset() {
	use wind_quic::quiche;

	let (_dir, cert, key) = write_self_signed();
	let (server_tls, client_tls, transport) = configs(&cert, &key);
	let mut acceptor = quiche::bind_server(([127, 0, 0, 1], 0).into(), &server_tls, &transport, None)
		.await
		.unwrap();
	let addr = acceptor.local_addr();
	tokio::time::timeout(Duration::from_secs(10), async {
		let (server, client) = tokio::join!(acceptor.accept(), quiche::connect(addr, &client_tls, &transport));
		let (server, client) = (server.unwrap(), client.unwrap());
		let mut send = client.open_uni().await.unwrap();
		send.write_u8(1).await.unwrap();
		let mut recv = server.accept_uni().await.unwrap();
		assert_eq!(recv.read_u8().await.unwrap(), 1);

		// Enqueue the whole burst and RESET before yielding to the worker.
		for byte in 0..3 {
			client.clone().send_datagram(Bytes::from(vec![byte])).unwrap();
		}
		send.reset(17);
		let err = recv.read_u8().await.unwrap_err();
		assert!(matches!(QuicError::from(err), QuicError::Reset(17)));
		let mut received = Vec::new();
		for _ in 0..3 {
			received.push(server.read_datagram().await.unwrap()[0]);
		}
		// DATAGRAM frames may be reordered on the wire.
		received.sort_unstable();
		assert_eq!(received, [0, 1, 2]);
		check_datagram(&client, &server, true).await;
		client.close(42, b"done");
		tokio::join!(server.closed(), client.closed());
		check_close_reason(&server, |e| matches!(e, QuicError::ApplicationClosed { code: 42 })).await;
	})
	.await
	.expect("RESET and both datagram bursts must reach the peer");
}

/// The shared exercise. `server` is a freshly-accepted server connection;
/// `client` is the matching client connection.
async fn run_case<C: QuicConnection>(server: C, client: C) {
	const LABEL: &[u8] = b"wind-quic-test-label";
	const CONTEXT: &[u8] = b"wind-quic-test-context";

	let server_task = tokio::spawn(async move {
		let (mut s_send, mut s_recv) = server.accept_bi().await.expect("accept_bi");
		let mut buf = [0u8; 4];
		s_recv.read_exact(&mut buf).await.expect("server read ping");
		assert_eq!(&buf, b"ping");
		s_send.write_all(b"pong").await.expect("server write pong");
		s_send.finish().expect("server finish");

		let mut u_recv = server.accept_uni().await.expect("accept_uni");
		let mut ubuf = Vec::new();
		u_recv.read_to_end(&mut ubuf).await.expect("server read uni");
		assert_eq!(ubuf.as_slice(), b"hello-uni");

		if server.max_datagram_size().is_some() {
			let dg = server.read_datagram().await.expect("server read datagram");
			server.send_datagram(dg).expect("server echo datagram");
		}

		let mut km = [0u8; 32];
		server
			.export_keying_material(&mut km, LABEL, CONTEXT)
			.await
			.expect("server export keying material");

		// Give the datagram echo time to flush before the worker can be torn
		// down by the client closing.
		tokio::time::sleep(Duration::from_millis(50)).await;
		km
	});

	let client_km = {
		let (mut c_send, mut c_recv) = client.open_bi().await.expect("open_bi");
		c_send.write_all(b"ping").await.expect("client write ping");
		c_send.finish().expect("client finish");
		let mut buf = [0u8; 4];
		c_recv.read_exact(&mut buf).await.expect("client read pong");
		assert_eq!(&buf, b"pong");

		let mut u_send = client.open_uni().await.expect("open_uni");
		u_send.write_all(b"hello-uni").await.expect("client write uni");
		u_send.finish().expect("client finish uni");

		if client.max_datagram_size().is_some() {
			client
				.send_datagram(Bytes::from_static(b"datagram-payload"))
				.expect("client send datagram");
			let echoed = client.read_datagram().await.expect("client read datagram");
			assert_eq!(&echoed[..], b"datagram-payload");
		}

		let mut km = [0u8; 32];
		client
			.export_keying_material(&mut km, LABEL, CONTEXT)
			.await
			.expect("client export keying material");
		km
	};

	let server_km = server_task.await.expect("server task");
	assert_eq!(server_km, client_km, "RFC 5705 keying material must match on both ends");

	client.close(0, b"done");
	tokio::time::timeout(Duration::from_secs(2), client.closed())
		.await
		.expect("client.closed() should resolve after close");
}

/// One-directional bulk transfer with a deliberately slow reader.
///
/// Regression guard for the quiche driver's inbound/outbound buffering rewrite.
/// The payload is many times both the per-stream channel capacity and the
/// outbound soft cap, so the sender must back-pressure through a bounded
/// `out_queue` (rather than growing it without bound), while the receiver's
/// periodic pauses drive the inbound `pending_in` buffering and re-flush path.
/// A gross break in either — lost data, an accounting bug in the queue length,
/// or a stalled re-arm — shows up here as a mismatch or a timeout.
async fn run_bulk<C: QuicConnection>(server: C, client: C) {
	const LEN: usize = 4 * 1024 * 1024;

	let server_task = tokio::spawn(async move {
		let (_s_send, mut s_recv) = server.accept_bi().await.expect("accept_bi");
		let mut buf = vec![0u8; LEN];
		let mut got = 0usize;
		let mut reads = 0u32;
		while got < LEN {
			let n = s_recv.read(&mut buf[got..]).await.expect("server read bulk");
			if n == 0 {
				break; // EOF
			}
			got += n;
			reads += 1;
			// Pause periodically so the inbound channel fills and the driver
			// buffers overflow in `pending_in`, exercising the re-flush wakeup.
			if reads.is_multiple_of(16) {
				tokio::time::sleep(Duration::from_millis(1)).await;
			}
		}
		buf.truncate(got);
		buf
	});

	let (mut c_send, _c_recv) = client.open_bi().await.expect("open_bi");
	let payload: Vec<u8> = (0..LEN).map(|i| (i % 251) as u8).collect();
	c_send.write_all(&payload).await.expect("client write bulk");
	c_send.finish().expect("client finish bulk");

	let got = tokio::time::timeout(Duration::from_secs(30), server_task)
		.await
		.expect("bulk transfer timed out (inbound re-flush stall?)")
		.expect("server task");
	assert_eq!(got.len(), LEN, "all bulk bytes must arrive");
	assert_eq!(got, payload, "bulk payload must round-trip intact");

	client.close(0, b"done");
	let _ = tokio::time::timeout(Duration::from_secs(2), client.closed()).await;
}

async fn send_contract<C: QuicConnection>(server: C, client: C) {
	use wind_quic::QuicRecvStream;

	let (mut send, mut recv) = client.open_bi().await.unwrap();
	send.write_all(b"prefix").await.unwrap();
	send.flush().await.unwrap();
	let (mut reply, mut request) = server.accept_bi().await.unwrap();
	send.write_all(b"tail").await.unwrap();
	send.finish().unwrap();
	send.finish().unwrap();
	send.shutdown().await.unwrap();
	send.shutdown().await.unwrap();
	send.flush().await.unwrap();
	assert!(send.write(b"x").await.is_err());
	let mut body = Vec::new();
	request.read_to_end(&mut body).await.unwrap();
	assert_eq!(body, b"prefixtail");
	reply.write_all(b"reply").await.unwrap();
	reply.shutdown().await.unwrap();
	reply.finish().unwrap();
	body.clear();
	recv.read_to_end(&mut body).await.unwrap();
	assert_eq!(body, b"reply");

	let mut send = client.open_uni().await.unwrap();
	send.write_all(b"x").await.unwrap();
	let mut reader = server.accept_uni().await.unwrap();
	reader.stop(33);
	// Wait for STOP_SENDING to reach the local transport without another write.
	while send.flush().await.is_ok() {
		tokio::task::yield_now().await;
	}
	assert!(matches!(send.finish(), Err(QuicError::Reset(33))));
	assert!(matches!(
		QuicError::from(send.shutdown().await.unwrap_err()),
		QuicError::Reset(33)
	));

	#[cfg(feature = "h3")]
	{
		use std::future::poll_fn;

		use h3::quic::{OpenStreams, SendStream};

		let mut conn = wind_quic::h3_adapter::client_connection(client.clone());
		let mut h3 = poll_fn(|cx| conn.poll_open_send(cx)).await.unwrap();
		for _ in 0..2 {
			poll_fn(|cx| h3.poll_finish(cx)).await.unwrap();
		}
		let mut reader = server.accept_uni().await.unwrap();
		assert_eq!(reader.read(&mut [0]).await.unwrap(), 0);
		let mut h3 = poll_fn(|cx| conn.poll_open_send(cx)).await.unwrap();
		h3.reset(7);
		assert!(poll_fn(|cx| h3.poll_finish(cx)).await.is_err());
	}

	let mut unfinished = client.open_uni().await.unwrap();
	server.close(42, b"abort");
	client.closed().await;
	for err in [
		unfinished.flush().await.unwrap_err(),
		unfinished.shutdown().await.unwrap_err(),
		unfinished.write(b"x").await.unwrap_err(),
	] {
		assert!(matches!(QuicError::from(err), QuicError::ApplicationClosed { code: 42 }));
	}
	assert!(matches!(unfinished.finish(), Err(QuicError::ApplicationClosed { code: 42 })));
}

#[cfg(feature = "quinn")]
#[tokio::test]
async fn quinn_finish_checks_the_stream_before_reporting_success() {
	use wind_quic::{QuicRecvStream, quinn};

	let (_dir, cert, key) = write_self_signed();
	let (server_tls, client_tls, transport) = configs(&cert, &key);
	let acceptor = quinn::bind_server(([127, 0, 0, 1], 0).into(), &server_tls, &transport).unwrap();
	let local = acceptor.local_addr().unwrap();
	tokio::time::timeout(Duration::from_secs(10), async {
		let (server, client) = tokio::join!(acceptor.accept(), quinn::connect(local, &client_tls, &transport));
		let (server, client) = (server.unwrap().unwrap(), client.unwrap());
		let (mut stopped, _response) = client.open_bi().await.unwrap();
		stopped.write_all(b"x").await.unwrap();
		let (_reply, mut request) = server.accept_bi().await.unwrap();
		request.stop(37);
		// Observe delivery without touching the sender. A flush or another
		// write could cache the error and mask a broken finish path.
		while client.inner().stats().frame_rx.stop_sending == 0 {
			tokio::task::yield_now().await;
		}
		assert!(matches!(stopped.finish(), Err(QuicError::Reset(37))));
		assert!(matches!(
			QuicError::from(stopped.shutdown().await.unwrap_err()),
			QuicError::Reset(37)
		));

		let (mut other, _response) = client.open_bi().await.unwrap();
		other.write_all(b"ok").await.unwrap();
		other.shutdown().await.unwrap();
		let (mut reply, mut request) = server.accept_bi().await.unwrap();
		let mut body = Vec::new();
		request.read_to_end(&mut body).await.unwrap();
		assert_eq!(body, b"ok");

		// The accepted send half has not seen a STOP. A connection error
		// still takes effect even if no write or flush has observed it.
		client.close(42, b"done");
		server.closed().await;
		assert!(matches!(reply.finish(), Err(QuicError::ApplicationClosed { code: 42 })));
		assert!(matches!(stopped.finish(), Err(QuicError::Reset(37))));
		other.finish().unwrap();
	})
	.await
	.unwrap();
}

#[cfg(feature = "quinn")]
#[tokio::test]
async fn quinn_send_contract() {
	use wind_quic::quinn;

	let (_dir, cert, key) = write_self_signed();
	let (server_tls, client_tls, mut transport) = configs(&cert, &key);
	transport.max_stream_receive_window = Some(64);
	let acceptor = quinn::bind_server(([127, 0, 0, 1], 0).into(), &server_tls, &transport).unwrap();
	let local = acceptor.local_addr().unwrap();
	tokio::time::timeout(Duration::from_secs(10), async {
		let (server, client) = tokio::join!(acceptor.accept(), quinn::connect(local, &client_tls, &transport));
		let (server, client) = (server.unwrap().unwrap(), client.unwrap());
		let mut writer = client.open_uni().await.unwrap();
		writer.write_all(&[1; 64]).await.unwrap();
		// No task switch or packet exchange between writing the full
		// window and checking local shutdown.
		tokio::select! {
			biased;
			_ = writer.write(b"cancelled") => panic!("stream window exhausted"),
			_ = std::future::ready(()) => {}
		}
		tokio::select! {
			biased;
			result = writer.shutdown() => result.unwrap(),
			_ = std::future::ready(()) => panic!("shutdown waited for an ACK"),
		}
		let mut reader = server.accept_uni().await.unwrap();
		let mut body = Vec::new();
		reader.read_to_end(&mut body).await.unwrap();
		assert_eq!(body, [1; 64]);
		send_contract(server, client).await;
	})
	.await
	.unwrap();
}

#[cfg(feature = "quiche")]
#[tokio::test]
async fn quiche_send_contract() {
	use wind_quic::quiche;

	let (_dir, cert, key) = write_self_signed();
	let (server_tls, client_tls, transport) = configs(&cert, &key);
	let mut acceptor = quiche::bind_server(([127, 0, 0, 1], 0).into(), &server_tls, &transport, None)
		.await
		.unwrap();
	let local = acceptor.local_addr();
	tokio::time::timeout(Duration::from_secs(10), async {
		let (server, client) = tokio::join!(acceptor.accept(), quiche::connect(local, &client_tls, &transport));
		send_contract(server.unwrap(), client.unwrap()).await;
	})
	.await
	.unwrap();
}

/// An explicit peer reset (`reset(code)`) must surface on the receiver as an
/// I/O error, not a clean EOF — otherwise a truncated/aborted stream looks
/// complete. Both backends must behave identically.
async fn run_reset_visibility<C: QuicConnection>(server: C, client: C) {
	let server_task = tokio::spawn(async move {
		let (mut send, mut recv) = server.accept_bi().await.expect("accept_bi");
		let mut buf = [0u8; 4];
		recv.read_exact(&mut buf).await.expect("server read ping");
		send.write_all(b"partial").await.expect("server write partial");
		// Explicitly reset the send half.
		send.reset(7);
		send.reset(9);
		assert!(send.write(b"x").await.is_err());
		assert!(send.finish().is_err());
		assert!(send.flush().await.is_err());
		assert!(send.shutdown().await.is_err());
		// Hold the connection open long enough for the reset to propagate.
		tokio::time::sleep(Duration::from_millis(200)).await;
	});

	let (mut c_send, mut c_recv) = client.open_bi().await.expect("open_bi");
	c_send.write_all(b"ping").await.expect("client write ping");

	// Reading to end must error (reset), not return a clean EOF.
	let mut buf = Vec::new();
	let res = tokio::time::timeout(Duration::from_secs(5), c_recv.read_to_end(&mut buf)).await;
	match res {
		Ok(Ok(_)) => panic!(
			"peer reset surfaced as a clean EOF ({} bytes) instead of a reset error",
			buf.len()
		),
		Ok(Err(err)) => assert!(matches!(QuicError::from(err), QuicError::Reset(7))),
		Err(_) => panic!("read_to_end timed out; reset was never surfaced"),
	}

	server_task.await.expect("server task");
	client.close(0, b"done");
	let _ = tokio::time::timeout(Duration::from_secs(2), client.closed()).await;
}

#[cfg(feature = "quinn")]
#[test_log::test(tokio::test(flavor = "multi_thread", worker_threads = 2))]
async fn quinn_loopback() {
	use wind_quic::quinn;

	let (_dir, cert, key) = write_self_signed();
	let (server_tls, client_tls, transport) = configs(&cert, &key);

	let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
	let acceptor = quinn::bind_server(addr, &server_tls, &transport).expect("bind_server");
	let local = acceptor.local_addr().expect("local_addr");

	let server_fut = async move { acceptor.accept().await.expect("incoming").expect("server conn") };
	let client_fut = quinn::connect(local, &client_tls, &transport);
	let (server_conn, client_conn) = tokio::join!(server_fut, client_fut);
	let client_conn = client_conn.expect("client connect");

	run_case(server_conn, client_conn).await;
}

#[cfg(feature = "quiche")]
#[tokio::test]
async fn quiche_waits_for_peer_stream_credit() {
	use wind_quic::quiche;

	let (_dir, cert, key) = write_self_signed();
	let (server_tls, client_tls, mut transport) = configs(&cert, &key);
	transport.max_concurrent_uni_streams = 1;
	transport.max_concurrent_bidi_streams = 1;
	let addr = ([127, 0, 0, 1], 0).into();
	let mut acceptor = quiche::bind_server(addr, &server_tls, &transport, None).await.unwrap();
	let local = acceptor.local_addr();
	tokio::time::timeout(Duration::from_secs(10), async {
		let client_transport = TransportConfig::default();
		let (server, client) = tokio::join!(acceptor.accept(), quiche::connect(local, &client_tls, &client_transport));
		let (server, client) = (server.unwrap(), client.unwrap());
		let mut uni = client.open_uni().await.unwrap();
		uni.write_all(b"A").await.unwrap();
		let mut uni_in = server.accept_uni().await.unwrap();
		assert_eq!(uni_in.read_u8().await.unwrap(), b'A');

		// A later command on the same driver is a barrier. Cancel this waiter
		// while credit is exhausted, without relying on a timer.
		tokio::select! {
			biased;
			_ = client.open_uni() => panic!("opened a second uni stream before the first finished"),
			_ = client.session() => {}
		}
		let mut next_uni = std::pin::pin!(client.open_uni());
		let (mut bi, mut bi_reply) = tokio::select! {
			biased;
			_ = &mut next_uni => panic!("uni credit is still exhausted"),
			pair = client.open_bi() => pair.unwrap(),
		};
		// Even a stream with no writes yet owns its slot.
		let mut next_bi = std::pin::pin!(client.open_bi());
		tokio::select! {
			biased;
			_ = &mut next_bi => panic!("opened a second bi stream before the first write"),
			_ = client.session() => {}
		}
		uni.finish().unwrap();
		assert_eq!(uni_in.read_to_end(&mut Vec::new()).await.unwrap(), 0);
		let mut second = next_uni.await.unwrap();
		assert_eq!(second.id(), uni.id() + 4, "cancelled open consumed a stream ID");
		second.write_all(b"B").await.unwrap();
		second.finish().unwrap();
		let mut data = Vec::new();
		server.accept_uni().await.unwrap().read_to_end(&mut data).await.unwrap();
		assert_eq!(data, b"B");

		bi.write_all(b"C").await.unwrap();
		let (mut reply, mut bi_in) = server.accept_bi().await.unwrap();
		assert_eq!(bi_in.read_u8().await.unwrap(), b'C');
		tokio::select! {
			biased;
			_ = &mut next_bi => panic!("bi credit is still exhausted"),
			_ = client.session() => {}
		}
		bi.finish().unwrap();
		assert_eq!(bi_in.read_to_end(&mut Vec::new()).await.unwrap(), 0);
		reply.finish().unwrap();
		assert_eq!(bi_reply.read_to_end(&mut Vec::new()).await.unwrap(), 0);
		let (mut second, _recv) = next_bi.await.unwrap();
		assert_eq!(second.id(), bi.id() + 4);
		second.write_all(b"D").await.unwrap();
		second.finish().unwrap();
		data.clear();
		server.accept_bi().await.unwrap().1.read_to_end(&mut data).await.unwrap();
		assert_eq!(data, b"D");
		client.close(0, b"done");
	})
	.await
	.expect("stream opens must resume when the peer grants credit");
}

#[cfg(feature = "quiche")]
#[tokio::test]
async fn quiche_close_preserves_the_cause_for_streams_and_waiters() {
	use wind_quic::quiche;

	let (_dir, cert, key) = write_self_signed();
	let (server_tls, client_tls, mut transport) = configs(&cert, &key);
	transport.max_concurrent_uni_streams = 0;
	transport.max_concurrent_bidi_streams = 1;
	let addr = ([127, 0, 0, 1], 0).into();
	let mut acceptor = quiche::bind_server(addr, &server_tls, &transport, None).await.unwrap();
	let local = acceptor.local_addr();
	tokio::time::timeout(Duration::from_secs(10), async {
		let (server, client) = tokio::join!(acceptor.accept(), quiche::connect(local, &client_tls, &transport));
		let (server, client) = (server.unwrap(), client.unwrap());
		let (mut send, mut recv) = client.open_bi().await.unwrap();
		send.write_all(b"request").await.unwrap();
		let (mut reply, _request) = server.accept_bi().await.unwrap();
		reply.write_all(b"partial").await.unwrap();
		assert_eq!(recv.read_u8().await.unwrap(), b'p');

		let mut bi = std::pin::pin!(client.open_bi());
		let mut uni = std::pin::pin!(client.open_uni());
		tokio::select! {
			biased;
			_ = &mut bi => panic!("no bi credit"),
			_ = &mut uni => panic!("no uni credit"),
			_ = client.session() => {}
		}
		server.close(42, b"abort");
		tokio::join!(client.closed(), server.closed());
		let mut tail = Vec::new();
		let read = recv.read_to_end(&mut tail).await;
		assert_eq!(tail, b"artial");
		let errors = [
			client.send_datagram(Bytes::from_static(b"late")).err(),
			client.accept_bi().await.err(),
			client.accept_uni().await.err(),
			client.read_datagram().await.err(),
			bi.await.err(),
			uni.await.err(),
			client.open_uni().await.err(),
		];
		assert!(
			errors
				.iter()
				.all(|err| matches!(err, Some(QuicError::ApplicationClosed { code: 42 }))),
			"read = {read:?}, connection errors = {errors:?}"
		);
		let error = read.expect_err("connection close without FIN must fail the read");
		assert!(matches!(
			error.get_ref().and_then(|err| err.downcast_ref::<QuicError>()),
			Some(QuicError::ApplicationClosed { code: 42 })
		));
		assert!(matches!(server.accept_uni().await, Err(QuicError::LocallyClosed)));
	})
	.await
	.expect("closing the connection must wake all waiters");
}

async fn check_close_reason<C: QuicConnection>(conn: &C, expected: fn(&QuicError) -> bool) {
	let errors = tokio::time::timeout(Duration::from_secs(2), async {
		[
			conn.close_reason(),
			conn.send_datagram(Bytes::from_static(b"late")).err(),
			conn.read_datagram().await.err(),
			conn.open_bi().await.err(),
			conn.accept_uni().await.err(),
			conn.clone().close_reason(),
		]
	})
	.await
	.expect("operations on a closed connection must resolve");
	assert!(errors.iter().all(|e| e.as_ref().is_some_and(expected)), "{errors:?}");
}

async fn idle_timeout<C: QuicConnection>(server: C, client: C) {
	assert!(client.close_reason().is_none());
	assert!(server.close_reason().is_none());
	let mut send = client.open_uni().await.unwrap();
	send.write_u8(1).await.unwrap();
	let mut recv = server.accept_uni().await.unwrap();
	assert_eq!(recv.read_u8().await.unwrap(), 1);
	let (accept, read) = tokio::join!(client.accept_uni(), server.read_datagram());
	assert!(matches!(accept, Err(QuicError::TimedOut)));
	assert!(matches!(read, Err(QuicError::TimedOut)));
	tokio::join!(client.closed(), server.closed());
	let err = recv.read_u8().await.expect_err("timeout must fail the unfinished read");
	assert!(matches!(QuicError::from(err), QuicError::TimedOut));
	for conn in [&client, &server] {
		check_close_reason(conn, |e| matches!(e, QuicError::TimedOut)).await;
	}
}

#[cfg(feature = "quinn")]
#[tokio::test]
async fn quinn_idle_timeout_reaches_connection_waiters() {
	use wind_quic::quinn;

	let (_dir, cert, key) = write_self_signed();
	let (server_tls, client_tls, mut transport) = configs(&cert, &key);
	transport.max_idle_timeout = Some(Duration::from_millis(500));
	let acceptor = quinn::bind_server(([127, 0, 0, 1], 0).into(), &server_tls, &transport).unwrap();
	let local = acceptor.local_addr().unwrap();
	tokio::time::timeout(Duration::from_secs(10), async {
		let (server, client) = tokio::join!(acceptor.accept(), quinn::connect(local, &client_tls, &transport));
		idle_timeout(server.unwrap().unwrap(), client.unwrap()).await;
	})
	.await
	.expect("idle timeout must wake connection waiters");
}

#[cfg(feature = "quiche")]
#[tokio::test]
async fn quiche_idle_timeout_reaches_connection_waiters() {
	use wind_quic::quiche;

	let (_dir, cert, key) = write_self_signed();
	let (server_tls, client_tls, mut transport) = configs(&cert, &key);
	transport.max_idle_timeout = Some(Duration::from_millis(500));
	let addr = ([127, 0, 0, 1], 0).into();
	let mut acceptor = quiche::bind_server(addr, &server_tls, &transport, None).await.unwrap();
	let local = acceptor.local_addr();
	tokio::time::timeout(Duration::from_secs(10), async {
		let (server, client) = tokio::join!(acceptor.accept(), quiche::connect(local, &client_tls, &transport));
		idle_timeout(server.unwrap(), client.unwrap()).await;
	})
	.await
	.expect("idle timeout must wake connection waiters");
}

#[cfg(feature = "quiche")]
#[tokio::test]
async fn quiche_warns_on_nonzero_close_codes() {
	use std::io::{Read, Seek};

	use wind_quic::quiche;

	let mut log = tempfile::tempfile().unwrap();
	let subscriber = test_log::tracing_subscriber::fmt()
		.with_max_level(tracing::Level::WARN)
		.with_ansi(false)
		.with_writer(std::sync::Mutex::new(log.try_clone().unwrap()))
		.finish();
	let _guard = tracing::subscriber::set_default(subscriber);
	let (_dir, cert, key) = write_self_signed();
	let (server_tls, client_tls, transport) = configs(&cert, &key);
	let addr = ([127, 0, 0, 1], 0).into();
	let mut acceptor = quiche::bind_server(addr, &server_tls, &transport, None).await.unwrap();
	let local = acceptor.local_addr();
	tokio::time::timeout(Duration::from_secs(10), async {
		for code in [0, 37] {
			let (server, client) = tokio::join!(acceptor.accept(), quiche::connect(local, &client_tls, &transport));
			let (server, client) = (server.unwrap(), client.unwrap());
			client.close(code, b"test close");
			tokio::join!(client.closed(), server.closed());
		}
	})
	.await
	.unwrap();

	log.rewind().unwrap();
	let mut output = String::new();
	log.read_to_string(&mut output).unwrap();
	let closes: Vec<_> = output
		.lines()
		.filter(|line| line.contains("QUIC connection closed with an error"))
		.collect();
	assert_eq!(closes.len(), 2, "{output}");
	for side in ["local", "peer"] {
		assert!(
			closes.iter().any(|line| line.contains(side) && line.contains("code=37")),
			"{output}"
		);
	}
}

#[cfg(feature = "quiche")]
#[test_log::test(tokio::test(flavor = "multi_thread", worker_threads = 2))]
async fn quiche_loopback() {
	use wind_quic::quiche;

	let (_dir, cert, key) = write_self_signed();
	let (server_tls, client_tls, transport) = configs(&cert, &key);

	let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
	let mut acceptor = quiche::bind_server(addr, &server_tls, &transport, None)
		.await
		.expect("bind_server");
	let local = acceptor.local_addr();

	let server_fut = async move { acceptor.accept().await.expect("server conn") };
	let client_fut = quiche::connect(local, &client_tls, &transport);
	let (server_conn, client_conn) = tokio::join!(server_fut, client_fut);
	let client_conn = client_conn.expect("client connect");

	run_case(server_conn, client_conn).await;
}

#[cfg(feature = "quinn")]
#[test_log::test(tokio::test(flavor = "multi_thread", worker_threads = 2))]
async fn quinn_bulk_transfer() {
	use wind_quic::quinn;

	let (_dir, cert, key) = write_self_signed();
	let (server_tls, client_tls, transport) = configs(&cert, &key);

	let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
	let acceptor = quinn::bind_server(addr, &server_tls, &transport).expect("bind_server");
	let local = acceptor.local_addr().expect("local_addr");

	let server_fut = async move { acceptor.accept().await.expect("incoming").expect("server conn") };
	let client_fut = quinn::connect(local, &client_tls, &transport);
	let (server_conn, client_conn) = tokio::join!(server_fut, client_fut);
	let client_conn = client_conn.expect("client connect");

	run_bulk(server_conn, client_conn).await;
}

#[cfg(feature = "quiche")]
#[test_log::test(tokio::test(flavor = "multi_thread", worker_threads = 2))]
async fn quiche_bulk_transfer() {
	use wind_quic::quiche;

	let (_dir, cert, key) = write_self_signed();
	let (server_tls, client_tls, transport) = configs(&cert, &key);

	let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
	let mut acceptor = quiche::bind_server(addr, &server_tls, &transport, None)
		.await
		.expect("bind_server");
	let local = acceptor.local_addr();

	let server_fut = async move { acceptor.accept().await.expect("server conn") };
	let client_fut = quiche::connect(local, &client_tls, &transport);
	let (server_conn, client_conn) = tokio::join!(server_fut, client_fut);
	let client_conn = client_conn.expect("client connect");

	run_bulk(server_conn, client_conn).await;
}

#[cfg(feature = "quinn")]
#[test_log::test(tokio::test(flavor = "multi_thread", worker_threads = 2))]
async fn quinn_reset_visibility() {
	use wind_quic::quinn;

	let (_dir, cert, key) = write_self_signed();
	let (server_tls, client_tls, transport) = configs(&cert, &key);

	let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
	let acceptor = quinn::bind_server(addr, &server_tls, &transport).expect("bind_server");
	let local = acceptor.local_addr().expect("local_addr");

	let server_fut = async move { acceptor.accept().await.expect("incoming").expect("server conn") };
	let client_fut = quinn::connect(local, &client_tls, &transport);
	let (server_conn, client_conn) = tokio::join!(server_fut, client_fut);
	let client_conn = client_conn.expect("client connect");

	run_reset_visibility(server_conn, client_conn).await;
}

#[cfg(feature = "quiche")]
#[test_log::test(tokio::test(flavor = "multi_thread", worker_threads = 2))]
async fn quiche_reset_visibility() {
	use wind_quic::quiche;

	let (_dir, cert, key) = write_self_signed();
	let (server_tls, client_tls, transport) = configs(&cert, &key);

	let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
	let mut acceptor = quiche::bind_server(addr, &server_tls, &transport, None)
		.await
		.expect("bind_server");
	let local = acceptor.local_addr();

	let server_fut = async move { acceptor.accept().await.expect("server conn") };
	let client_fut = quiche::connect(local, &client_tls, &transport);
	let (server_conn, client_conn) = tokio::join!(server_fut, client_fut);
	let client_conn = client_conn.expect("client connect");

	run_reset_visibility(server_conn, client_conn).await;
}

/// A zero-length keying-material export must still reach the TLS exporter and
/// succeed on the quiche backend.
///
/// The driver passes the caller's buffer to `SSL_export_keying_material` as a
/// `(ptr, len)` pair, so a zero-length export used to hand it a dangling
/// pointer (a zero-capacity `Vec` has no allocation). That only happened not to
/// fault because BoringSSL's HKDF expansion loop never runs for a zero length.
/// This test drives the whole path — including the FFI call — with an empty
/// buffer.
#[cfg(feature = "quiche")]
#[test_log::test(tokio::test(flavor = "multi_thread", worker_threads = 2))]
async fn quiche_zero_length_export_succeeds() {
	use wind_quic::quiche;

	const LABEL: &[u8] = b"wind-quic-zero-length-export";
	const CONTEXT: &[u8] = b"wind-quic-zero-length-context";

	let (_dir, cert, key) = write_self_signed();
	let (server_tls, client_tls, transport) = configs(&cert, &key);

	let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
	let mut acceptor = quiche::bind_server(addr, &server_tls, &transport, None)
		.await
		.expect("bind_server");
	let local = acceptor.local_addr();

	let server_fut = async move { acceptor.accept().await.expect("server conn") };
	let client_fut = quiche::connect(local, &client_tls, &transport);
	let (server_conn, client_conn) = tokio::join!(server_fut, client_fut);
	let client_conn = client_conn.expect("client connect");

	let mut s_out: [u8; 0] = [];
	let mut c_out: [u8; 0] = [];
	server_conn
		.export_keying_material(&mut s_out, LABEL, CONTEXT)
		.await
		.expect("server export of zero bytes");
	client_conn
		.export_keying_material(&mut c_out, LABEL, CONTEXT)
		.await
		.expect("client export of zero bytes");

	client_conn.close(0, b"done");
	let _ = tokio::time::timeout(Duration::from_secs(2), client_conn.closed()).await;
}

/// Regression: per-user traffic accounting samples `byte_stats()` one final
/// time when the connection closes. That read must still return the final
/// `(sent, recv)` *after* the connection has closed and its driver worker has
/// exited. On the quiche backend the read previously round-tripped through the
/// (now-gone) driver and returned `None`, silently dropping the connection's
/// last traffic window (and *all* traffic for connections shorter than the
/// sampler interval). The counts are now cached in shared state and finalized
/// in `on_conn_close`, so a post-close read works on both backends.
async fn byte_stats_survives_close<C: QuicConnection>(server: C, client: C) {
	const PAYLOAD: &[u8] = &[0xABu8; 16 * 1024];

	assert!(server.close_reason().is_none());
	assert!(client.close_reason().is_none());
	let server_task = tokio::spawn(async move {
		let (mut s_send, mut s_recv) = server.accept_bi().await.expect("accept_bi");
		let mut buf = vec![0u8; PAYLOAD.len()];
		s_recv.read_exact(&mut buf).await.expect("server read payload");
		s_send.write_all(&buf).await.expect("server echo payload");
		s_send.finish().expect("server finish");

		// Sample exactly as the traffic sampler does: only after the peer
		// closes.
		tokio::time::timeout(Duration::from_secs(2), server.closed())
			.await
			.expect("server.closed() should resolve");
		let stats = server.byte_stats().await;
		check_close_reason(&server, |e| matches!(e, QuicError::ApplicationClosed { code: 42 })).await;
		stats
	});

	let (mut c_send, mut c_recv) = client.open_bi().await.expect("open_bi");
	c_send.write_all(PAYLOAD).await.expect("client write payload");
	c_send.finish().expect("client finish");
	let mut echo = vec![0u8; PAYLOAD.len()];
	c_recv.read_exact(&mut echo).await.expect("client read echo");
	assert_eq!(echo, PAYLOAD, "echo round-trip");

	client.close(42, b"done");
	tokio::time::timeout(Duration::from_secs(2), client.closed())
		.await
		.expect("client.closed() should resolve");
	check_close_reason(&client, |e| matches!(e, QuicError::LocallyClosed)).await;

	let stats = server_task.await.expect("server task");
	let (sent, recv) = stats.expect("byte_stats must still return Some(..) after the connection closed");
	// The pre-fix quiche bug surfaced as `None` here; the substantive check is
	// that the final window is accounted, so both directions must be non-zero
	// and cover at least the payload the server received and echoed back.
	assert!(
		recv as usize >= PAYLOAD.len(),
		"recv wire bytes should cover the received payload: recv={recv} payload={}",
		PAYLOAD.len()
	);
	assert!(
		sent as usize >= PAYLOAD.len(),
		"sent wire bytes should cover the echoed payload: sent={sent} payload={}",
		PAYLOAD.len()
	);
}

#[cfg(feature = "quinn")]
#[test_log::test(tokio::test(flavor = "multi_thread", worker_threads = 2))]
async fn quinn_byte_stats_survives_close() {
	use wind_quic::quinn;

	let (_dir, cert, key) = write_self_signed();
	let (server_tls, client_tls, transport) = configs(&cert, &key);

	let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
	let acceptor = quinn::bind_server(addr, &server_tls, &transport).expect("bind_server");
	let local = acceptor.local_addr().expect("local_addr");

	let server_fut = async move { acceptor.accept().await.expect("incoming").expect("server conn") };
	let client_fut = quinn::connect(local, &client_tls, &transport);
	let (server_conn, client_conn) = tokio::join!(server_fut, client_fut);
	let client_conn = client_conn.expect("client connect");

	byte_stats_survives_close(server_conn, client_conn).await;
}

#[cfg(feature = "quiche")]
#[test_log::test(tokio::test(flavor = "multi_thread", worker_threads = 2))]
async fn quiche_byte_stats_survives_close() {
	use wind_quic::quiche;

	let (_dir, cert, key) = write_self_signed();
	let (server_tls, client_tls, transport) = configs(&cert, &key);

	let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
	let mut acceptor = quiche::bind_server(addr, &server_tls, &transport, None)
		.await
		.expect("bind_server");
	let local = acceptor.local_addr();

	let server_fut = async move { acceptor.accept().await.expect("server conn") };
	let client_fut = quiche::connect(local, &client_tls, &transport);
	let (server_conn, client_conn) = tokio::join!(server_fut, client_fut);
	let client_conn = client_conn.expect("client connect");

	byte_stats_survives_close(server_conn, client_conn).await;
}

/// The quiche client must bind its local UDP socket on the peer's address
/// family. It used to always bind `0.0.0.0:0`, so dialing an IPv6 peer failed
/// with an address-family mismatch before the handshake could start.
#[cfg(feature = "quiche")]
#[test_log::test(tokio::test(flavor = "multi_thread", worker_threads = 2))]
async fn quiche_connects_to_ipv6_peer() {
	use wind_quic::quiche;

	// Some environments have IPv6 disabled; that is not this test's subject.
	if tokio::net::UdpSocket::bind("[::1]:0").await.is_err() {
		eprintln!("skipping quiche_connects_to_ipv6_peer: no IPv6 loopback on this host");
		return;
	}

	let (_dir, cert, key) = write_self_signed();
	let (server_tls, client_tls, transport) = configs(&cert, &key);

	let addr: SocketAddr = "[::1]:0".parse().unwrap();
	let mut acceptor = quiche::bind_server(addr, &server_tls, &transport, None)
		.await
		.expect("bind_server on [::1]");
	let local = acceptor.local_addr();
	assert!(local.is_ipv6(), "server must be bound on IPv6: {local}");

	// Wait for the client first, bounded: a mismatched bind address family
	// fails the dial outright, and the acceptor would then wait forever for a
	// connection that can never arrive.
	let server_fut = async move { acceptor.accept().await.expect("server conn") };
	let client_conn = tokio::time::timeout(Duration::from_secs(10), quiche::connect(local, &client_tls, &transport))
		.await
		.expect("client connect to an IPv6 peer timed out")
		.expect("client connect to an IPv6 peer");
	let server_conn = tokio::time::timeout(Duration::from_secs(10), server_fut)
		.await
		.expect("server never saw the IPv6 handshake");

	let (mut c_send, mut c_recv) = client_conn.open_bi().await.expect("open_bi");
	c_send.write_all(b"ping").await.expect("client write ping");
	c_send.finish().expect("client finish");
	let (mut s_send, mut s_recv) = server_conn.accept_bi().await.expect("accept_bi");
	let mut buf = [0u8; 4];
	s_recv.read_exact(&mut buf).await.expect("server read ping");
	assert_eq!(&buf, b"ping");
	s_send.write_all(b"pong").await.expect("server write pong");
	s_send.finish().expect("server finish");
	let mut echo = [0u8; 4];
	c_recv.read_exact(&mut echo).await.expect("client read pong");
	assert_eq!(&echo, b"pong");

	client_conn.close(0, b"done");
	let _ = tokio::time::timeout(Duration::from_secs(2), client_conn.closed()).await;
}

/// Echo `payload` over a fresh bidi stream, asserting the byte-for-byte
/// round trip on both ends. Used by the address-family tests below.
#[cfg(feature = "quinn")]
async fn echo_once<C: QuicConnection>(server: &C, client: &C) {
	const PAYLOAD: &[u8] = b"family-probe";

	let server_side = async {
		let (mut s_send, mut s_recv) = server.accept_bi().await.expect("accept_bi");
		let mut buf = vec![0u8; PAYLOAD.len()];
		s_recv.read_exact(&mut buf).await.expect("server read probe");
		assert_eq!(buf.as_slice(), PAYLOAD);
		s_send.write_all(&buf).await.expect("server write echo");
		s_send.finish().expect("server finish");
	};
	let client_side = async {
		let (mut c_send, mut c_recv) = client.open_bi().await.expect("open_bi");
		c_send.write_all(PAYLOAD).await.expect("client write probe");
		c_send.finish().expect("client finish");
		let mut echo = vec![0u8; PAYLOAD.len()];
		c_recv.read_exact(&mut echo).await.expect("client read echo");
		assert_eq!(echo.as_slice(), PAYLOAD, "echo round-trip");
	};
	let (server_res, client_res) = tokio::join!(server_side, client_side);
	assert_eq!(server_res, ());
	assert_eq!(client_res, ());
}

/// Whether this host has an IPv6 loopback interface.
///
/// A host without one cannot run the address-family tests; that is not their
/// subject, so they report a skip rather than failing.
#[cfg(feature = "quinn")]
async fn has_ipv6_loopback() -> bool {
	tokio::net::UdpSocket::bind("[::1]:0").await.is_ok()
}

/// The quinn client must bind its local UDP socket on the peer's address
/// family. It used to always bind `0.0.0.0:0`, so dialing an IPv6 peer failed
/// with an address-family mismatch before the handshake could start.
#[cfg(feature = "quinn")]
#[test_log::test(tokio::test(flavor = "multi_thread", worker_threads = 2))]
async fn quinn_connects_to_ipv6_peer() {
	use wind_quic::quinn;

	if !has_ipv6_loopback().await {
		eprintln!("skipping quinn_connects_to_ipv6_peer: no IPv6 loopback on this host");
		return;
	}

	let (_dir, cert, key) = write_self_signed();
	let (server_tls, client_tls, transport) = configs(&cert, &key);

	let addr: SocketAddr = "[::1]:0".parse().unwrap();
	let acceptor = quinn::bind_server(addr, &server_tls, &transport).expect("bind_server on [::1]");
	let local = acceptor.local_addr().expect("local_addr");
	assert!(local.is_ipv6(), "server must be bound on IPv6: {local}");

	// Drive both sides concurrently and bound the whole exchange: a mismatched
	// bind address family fails the dial outright, and the acceptor would then
	// wait forever for a connection that can never arrive.
	let server_fut = async move { acceptor.accept().await.expect("incoming").expect("server conn") };
	let client_fut = quinn::connect(local, &client_tls, &transport);
	let (server_conn, client_conn) = tokio::time::timeout(Duration::from_secs(10), async {
		let (server_conn, client_conn) = tokio::join!(server_fut, client_fut);
		(server_conn, client_conn)
	})
	.await
	.expect("IPv6 handshake timed out");
	let client_conn = client_conn.expect("client connect to an IPv6 peer");

	echo_once(&server_conn, &client_conn).await;

	client_conn.close(0, b"done");
	let _ = tokio::time::timeout(Duration::from_secs(2), client_conn.closed()).await;
}

/// [`wind_quic::quinn::QuinnClient`] builds one long-lived endpoint up front,
/// so it cannot infer the peer's family the way [`wind_quic::quinn::connect`]
/// does. It must therefore expose an explicit local bind address; the default
/// stays IPv4 so existing callers keep their behavior.
#[cfg(feature = "quinn")]
#[test_log::test(tokio::test(flavor = "multi_thread", worker_threads = 2))]
async fn quinn_client_binds_the_configured_address_family() {
	use wind_quic::quinn;

	if !has_ipv6_loopback().await {
		eprintln!("skipping quinn_client_binds_the_configured_address_family: no IPv6 loopback on this host");
		return;
	}

	// A family that does not match the peer is rejected at connect time rather
	// than sent to the wrong socket, and the default remains IPv4.
	let ipv4_socket: SocketAddr = "0.0.0.0:0".parse().unwrap();
	assert_eq!(quinn::client_bind_addr("127.0.0.1:1".parse().unwrap()), ipv4_socket);
	assert_eq!(
		quinn::client_bind_addr("[::1]:1".parse().unwrap()),
		"[::]:0".parse::<SocketAddr>().unwrap()
	);

	let (_dir, cert, key) = write_self_signed();
	let (server_tls, client_tls, transport) = configs(&cert, &key);

	let ipv4_client = quinn::QuinnClient::new(&client_tls, &transport)
		.await
		.expect("default client");
	let ipv4_local = ipv4_client.local_addr().expect("local_addr");
	assert!(
		!ipv4_local.is_ipv6(),
		"QuinnClient::new must keep binding an IPv4 socket: {ipv4_local}"
	);
	assert!(
		ipv4_client.connecting("[::1]:1".parse().unwrap()).is_err(),
		"a cross-family peer must be rejected instead of dialed from the wrong socket"
	);
	drop(ipv4_client);

	// Same-family (IPv6) dial through the explicit bind address.
	let addr: SocketAddr = "[::1]:0".parse().unwrap();
	let acceptor = quinn::bind_server(addr, &server_tls, &transport).expect("bind_server on [::1]");
	let local = acceptor.local_addr().expect("local_addr");

	let server_fut = async move { acceptor.accept().await.expect("incoming").expect("server conn") };
	let client_fut = async {
		let client = quinn::QuinnClient::new_bound(&client_tls, &transport, "[::]:0".parse().unwrap())
			.await
			.expect("new_bound client");
		client.connect(local).await.expect("client connect to an IPv6 peer")
	};
	let (server_conn, client_conn) = tokio::time::timeout(Duration::from_secs(10), async {
		let (server_conn, client_conn) = tokio::join!(server_fut, client_fut);
		(server_conn, client_conn)
	})
	.await
	.expect("IPv6 handshake through QuinnClient timed out");

	echo_once(&server_conn, &client_conn).await;

	client_conn.close(0, b"done");
	let _ = tokio::time::timeout(Duration::from_secs(2), client_conn.closed()).await;
}

/// Hold the application reader until the flood observes a driver queue drop.
/// This avoids depending on architecture-specific scheduling or timer
/// resolution to make a concurrently draining reader slower than the sender.
/// Returns received, sent, final drops, and drops observed before reading.
#[cfg(feature = "quiche")]
async fn read_datagrams_during_flood(
	server: &wind_quic::quiche::QuicheConnection,
	client: &wind_quic::quiche::QuicheConnection,
) -> (usize, usize, u64, u64) {
	const BATCH: usize = 512;
	const MAX_BATCHES: usize = 64;

	let mut sent = 0;
	for _ in 0..MAX_BATCHES {
		for _ in 0..BATCH {
			server
				.send_datagram(Bytes::from_static(b"flood"))
				.expect("send datagram during flood");
		}
		sent += BATCH;
		tokio::time::sleep(Duration::from_millis(2)).await;
		if client.dropped_datagrams() > 0 {
			break;
		}
	}

	// Queuing the last batch does not mean the peer has processed it yet.
	// Keep the reader paused while the remaining datagrams are in flight.
	let dropped_at_stop = tokio::time::timeout(Duration::from_secs(30), async {
		loop {
			let drops = client.dropped_datagrams();
			if drops > 0 {
				break drops;
			}
			tokio::time::sleep(Duration::from_millis(20)).await;
		}
	})
	.await
	.unwrap_or(0);
	let mut received = 0;
	while let Ok(Ok(_)) = tokio::time::timeout(Duration::from_millis(100), client.read_datagram()).await {
		received += 1;
	}
	(received, sent, client.dropped_datagrams(), dropped_at_stop)
}

/// The quiche driver's inbound datagram queue is bounded.
///
/// `process_reads` used to drain every queued datagram into an *unbounded*
/// channel, so a handle that stopped (or lagged in) reading `read_datagram`
/// let peer-driven memory grow without bound — while the outbound side was
/// already capped at 2048. The flood below therefore has to start dropping
/// datagrams while it is still delivering them; if the queue were unbounded
/// nothing would ever be dropped, no matter how far behind the reader is.
#[cfg(feature = "quiche")]
#[test_log::test(tokio::test(flavor = "multi_thread", worker_threads = 2))]
async fn quiche_inbound_datagram_queue_is_bounded() {
	use wind_quic::quiche;

	let (_dir, cert, key) = write_self_signed();
	let (server_tls, client_tls, transport) = configs(&cert, &key);
	assert!(
		transport.enable_datagram,
		"the transport must advertise DATAGRAM support for this test to mean anything"
	);

	let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
	let mut acceptor = quiche::bind_server(addr, &server_tls, &transport, None)
		.await
		.expect("bind_server");
	let local = acceptor.local_addr();

	let server_fut = async move { acceptor.accept().await.expect("server conn") };
	let client_fut = quiche::connect(local, &client_tls, &transport);
	let (server_conn, client_conn) = tokio::time::timeout(Duration::from_secs(10), async {
		let (server_conn, client_conn) = tokio::join!(server_fut, client_fut);
		(server_conn, client_conn)
	})
	.await
	.expect("handshake timed out");
	let client_conn = client_conn.expect("client connect");
	assert!(
		client_conn.max_datagram_size().is_some(),
		"the client must have negotiated DATAGRAM support"
	);

	let (received, sent, dropped, dropped_at_stop) = tokio::time::timeout(
		Duration::from_secs(60),
		read_datagrams_during_flood(&server_conn, &client_conn),
	)
	.await
	.expect("datagram flood timed out");

	assert!(
		dropped_at_stop > 0,
		"the driver dropped nothing while the reader fell behind (sent={sent} received={received} dropped={dropped}): the \
		 inbound datagram queue is unbounded again"
	);
	assert!(
		dropped > 0,
		"a bounded inbound queue must report its drops (sent={sent} received={received})"
	);
	assert!(
		received > 0,
		"the flood has to deliver datagrams for the drop count to mean anything (sent={sent} dropped={dropped})"
	);
	assert!(
		received <= sent,
		"a receiver can never see more datagrams than were sent (sent={sent} received={received})"
	);
	assert_eq!(
		client_conn.dropped_datagrams(),
		dropped,
		"the drop counter must keep counting monotonically"
	);

	client_conn.close(0, b"done");
	let _ = tokio::time::timeout(Duration::from_secs(2), client_conn.closed()).await;
}
