// Real QUIC, including the production TUIC dialer, decoder and admission hooks.
use async_trait::async_trait;
use tokio::{net::UdpSocket, sync::mpsc, time::timeout};
use uuid::Uuid;
use wind_core::{ConnInfo, ConnectionPermit, ConnectMode, ConnectRequest, ConnectionHooks, FlowContext, TcpConnector, UserId};

use super::*;
use crate::{
	proto::{ClientProtoExt, UdpRelayMode},
	quinn::{
		CongestionControl,
		outbound::{Resumption, TuicOutbound, TuicOutboundOpts, connect_and_auth},
	},
};

#[derive(Debug, PartialEq)]
enum Event {
	Lookup,
	Admitted(UserId),
}

struct Observer(Uuid, mpsc::UnboundedSender<Event>);

#[async_trait]
impl TuicAuthenticator for Observer {
	async fn lookup(&self, id: &Uuid) -> Option<(UserId, Arc<[u8]>)> {
		self.1.send(Event::Lookup).unwrap();
		(*id == self.0).then(|| (UserId::new(id.into_bytes()), Arc::from(&b"test-secret"[..])))
	}
}

#[async_trait]
impl ConnectionHooks for Observer {
	async fn on_authenticated(&self, _: &ConnInfo, user: &UserId) -> Result<ConnectionPermit, String> {
		self.1.send(Event::Admitted(user.clone())).unwrap();
		Ok(ConnectionPermit::default())
	}
}

async fn forward(from: &UdpSocket, via: &UdpSocket, dest: SocketAddr) {
	let mut buf = vec![0; 65536];
	loop {
		let n = from.recv(&mut buf).await.unwrap();
		via.send_to(&buf[..n], dest).await.unwrap();
	}
}

#[tokio::test]
async fn zero_rtt_auth() {
	timeout(Duration::from_secs(15), run(false))
		.await
		.expect("0-RTT auth stalled");
}

#[tokio::test]
async fn initial_data_is_delivered_once_on_accept_and_rejection() {
	timeout(Duration::from_secs(15), run(true))
		.await
		.expect("initial data stalled");
}

const IDLE: Duration = Duration::from_secs(600);

fn options(peer_addr: SocketAddr, id: Uuid, config: Arc<rustls::ClientConfig>) -> TuicOutboundOpts {
	TuicOutboundOpts {
		peer_addr,
		peer_resolver: None,
		sni: "localhost".into(),
		auth: (id, Arc::from(&b"test-secret"[..])),
		zero_rtt_handshake: true,
		heartbeat: Duration::from_secs(1),
		gc_interval: Duration::from_secs(10),
		gc_lifetime: Duration::from_secs(10),
		skip_cert_verify: false,
		alpn: vec!["h3".into()],
		reconnect: Default::default(),
		client_config: Some(config),
		congestion_control: CongestionControl::Bbr,
		max_concurrent_bi_streams: None,
		max_concurrent_uni_streams: None,
		send_window: None,
		stream_receive_window: None,
		max_idle_time: Some(IDLE),
		udp_relay_mode: UdpRelayMode::Native,
		socket_factory: None,
		socket_wrapper: None,
		crypto_wrapper: None,
	}
}

fn client_crypto(tls: &TlsProvider) -> Arc<rustls::ClientConfig> {
	let TlsProvider::Files { certificate, .. } = tls else {
		unreachable!()
	};
	let mut roots = rustls::RootCertStore::empty();
	roots.add(certificate[0].clone()).unwrap();
	let mut crypto = rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
		.with_root_certificates(roots)
		.with_no_client_auth();
	crypto.alpn_protocols = vec![b"h3".to_vec()];
	crypto.enable_early_data = true;
	Arc::new(crypto)
}

fn client_config(tls: &TlsProvider) -> quinn::ClientConfig {
	quinn::ClientConfig::new(Arc::new(
		quinn::crypto::rustls::QuicClientConfig::try_from(client_crypto(tls)).unwrap(),
	))
}

fn test_client(tls: &TlsProvider, local: SocketAddr) -> Endpoint {
	let client = Endpoint::client(local).unwrap();
	client.set_default_client_config(client_config(tls));
	client
}

#[tokio::test]
async fn first_dial_cancels_without_resolving_or_starting_a_supervisor() {
	ensure_crypto_provider();
	let host = wind_core::AppHandle::new();
	let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
	let mut opts = options(silent.local_addr().unwrap(), Uuid::new_v4(), client_crypto(&self_signed_tls()));
	opts.peer_resolver = Some(Arc::new(|| panic!("only replacements may re-resolve")));
	let mut dial = std::pin::pin!(TuicOutbound::new(host.context(), opts));
	timeout(Duration::from_secs(3), async {
		let mut packet = [0; 2048];
		tokio::select! {
			_ = &mut dial => panic!("silent peer completed the handshake"),
			result = silent.recv(&mut packet) => { result.unwrap(); }
		}
		host.cancel();
		assert!(dial.await.is_err());
		assert_eq!(host.task_count(), 0);
	})
	.await
	.expect("first dial ignored shutdown");
}

#[tokio::test]
async fn connection_receive_window_applies_to_first_dial_and_reconnect() {
	timeout(Duration::from_secs(10), async {
		ensure_crypto_provider();
		let host = wind_core::AppHandle::new();
		let tls = self_signed_tls();
		let crypto = client_crypto(&tls);
		let inbound = TuicInbound::new(host.context(), TuicInboundOpts { tls, ..Default::default() });
		let endpoint = Endpoint::server(inbound.create_server_config().unwrap(), "127.0.0.1:0".parse().unwrap()).unwrap();
		let mut opts = options(endpoint.local_addr().unwrap(), Uuid::new_v4(), crypto);
		opts.zero_rtt_handshake = false;
		opts.stream_receive_window = Some(65536);
		let dial = TuicOutbound::new_with_connection_window(host.context(), opts, Default::default(), false, 32768u32.into());
		let (outbound, peer) = tokio::join!(dial, async { endpoint.accept().await.unwrap().await.unwrap() });
		let outbound = outbound.unwrap();
		let controller = outbound.connection.load().inner().congestion_state();
		assert!(controller.into_any().is::<quinn_congestions::bbr::Bbr>());
		outbound.start_poll().await.unwrap();
		async fn check(peer: quinn::Connection) {
			// The peer's first write can use only the initial connection credit,
			// even though the receive window on this stream is twice as large.
			assert_eq!(peer.accept_uni().await.unwrap().read_to_end(50).await.unwrap().len(), 50);
			let (mut send, _recv) = peer.open_bi().await.unwrap();
			assert_eq!(send.write(&[0; 65536]).await.unwrap(), 32768);
			peer.close(0u32.into(), b"rotate");
		}
		check(peer).await;
		check(endpoint.accept().await.unwrap().await.unwrap()).await;
		host.cancel();
		host.wait().await;
	})
	.await
	.expect("connection window check stalled");
}

#[tokio::test]
async fn custom_controller_overrides_preset_and_is_rebuilt_on_reconnect() {
	use std::{
		sync::atomic::{AtomicU32, Ordering},
		time::Instant,
	};

	use crate::quinn::congestion::{Controller, ControllerFactory, Cubic, CubicConfig};

	// Distinct initial windows make reusing a snapshot of the first controller observable.
	struct Factory(AtomicU32);
	impl ControllerFactory for Factory {
		fn build(self: Arc<Self>, now: Instant, mtu: u16) -> Box<dyn Controller> {
			let mut config = CubicConfig::default();
			config.initial_window(self.0.fetch_add(1200, Ordering::Relaxed).into());
			Arc::new(config).build(now, mtu)
		}
	}

	timeout(Duration::from_secs(10), async {
		ensure_crypto_provider();
		let host = wind_core::AppHandle::new();
		let tls = self_signed_tls();
		let crypto = client_crypto(&tls);
		let inbound = TuicInbound::new(host.context(), TuicInboundOpts { tls, ..Default::default() });
		let endpoint = Endpoint::server(inbound.create_server_config().unwrap(), "127.0.0.1:0".parse().unwrap()).unwrap();
		let mut opts = options(endpoint.local_addr().unwrap(), Uuid::new_v4(), crypto);
		opts.zero_rtt_handshake = false;
		let dial = TuicOutbound::builder(host.context(), opts)
			.congestion_controller_factory(Arc::new(Factory(AtomicU32::new(24000))))
			.connection_receive_window(32768u32.into())
			.build();
		let (outbound, peer) = tokio::join!(dial, async { endpoint.accept().await.unwrap().await.unwrap() });
		let outbound = outbound.unwrap();
		let first = outbound.connection.load_full();
		let state = first.inner().congestion_state();
		assert_eq!(state.initial_window(), 24000);
		assert!(state.into_any().is::<Cubic>());
		outbound.start_poll().await.unwrap();
		peer.close(0u32.into(), b"rotate");
		let peer = endpoint.accept().await.unwrap().await.unwrap();
		assert_eq!(peer.accept_uni().await.unwrap().read_to_end(50).await.unwrap().len(), 50);
		while Arc::ptr_eq(&first, &outbound.connection.load_full()) {
			tokio::task::yield_now().await;
		}
		let state = outbound.connection.load().inner().congestion_state();
		assert_eq!(state.initial_window(), 25200);
		assert!(state.into_any().is::<Cubic>());
		let (mut send, _recv) = peer.open_bi().await.unwrap();
		assert_eq!(send.write(&[0; 65536]).await.unwrap(), 32768);
		host.cancel();
		host.wait().await;
	})
	.await
	.expect("custom controller reconnect stalled");
}

#[tokio::test]
async fn reconnect_dns_rebinds_and_keeps_the_last_peer_after_another_disconnect() {
	timeout(Duration::from_secs(10), async {
		ensure_crypto_provider();
		let host = wind_core::AppHandle::new();
		let tls = self_signed_tls();
		let crypto = client_crypto(&tls);
		let inbound = TuicInbound::new(host.context(), TuicInboundOpts { tls, ..Default::default() });
		let config = inbound.create_server_config().unwrap();
		let first = Endpoint::server(config.clone(), "127.0.0.1:0".parse().unwrap()).unwrap();
		let second = Endpoint::server(config.clone(), "[::1]:0".parse().unwrap()).unwrap_or_else(|error| {
			eprintln!("IPv6 loopback unavailable ({error}), testing same-family rotation");
			Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap()
		});
		let original = first.local_addr().unwrap();
		let rotated = second.local_addr().unwrap();
		let mut opts = options(original, Uuid::new_v4(), crypto);
		opts.zero_rtt_handshake = false;
		let (bound, mut sockets) = mpsc::unbounded_channel();
		opts.socket_factory = Some(Arc::new(move |peer| {
			bound.send(peer).unwrap();
			let socket = std::net::UdpSocket::bind(SocketAddr::new(peer.ip(), 0))?;
			socket.set_nonblocking(true)?;
			Ok(socket)
		}));
		let (tx, mut lookups) = mpsc::unbounded_channel();
		opts.peer_resolver = Some(Arc::new(move || {
			let (send, recv) = tokio::sync::oneshot::channel();
			tx.send(send).unwrap();
			Box::pin(async move { recv.await.unwrap() })
		}));
		let (outbound, mut server) = tokio::join!(TuicOutbound::new(host.context(), opts), async {
			first.accept().await.unwrap().await.unwrap()
		});
		let outbound = outbound.unwrap();
		assert_eq!(sockets.try_recv().unwrap(), original);
		assert!(lookups.is_empty());
		outbound.start_poll().await.unwrap();
		for answer in [Ok(rotated), Err("DNS unavailable".into())] {
			server.close(0u32.into(), b"rotate");
			lookups.recv().await.unwrap().send(answer).unwrap();
			server = tokio::select! {
				_ = first.accept() => panic!("reconnected to the original address"),
				incoming = second.accept() => incoming.unwrap().await.unwrap(),
			};
			// Wait for the client to complete its Authenticate send before disconnecting again.
			assert_eq!(server.accept_uni().await.unwrap().read_to_end(50).await.unwrap().len(), 50);
		}
		if rotated.is_ipv6() {
			assert_eq!(sockets.try_recv().unwrap(), rotated);
		}
		assert!(sockets.is_empty());
		server.close(0u32.into(), b"shutdown during DNS");
		let lookup = lookups.recv().await.unwrap();
		host.cancel();
		host.wait().await;
		assert!(lookup.is_closed());
	})
	.await
	.expect("reconnect stalled");
}

async fn run(with_initial: bool) {
	ensure_crypto_provider();
	let local: SocketAddr = "127.0.0.1:0".parse().unwrap();
	let id = Uuid::new_v4();
	let auth = (id, Arc::<[u8]>::from(&b"test-secret"[..]));
	let (tx, mut events) = mpsc::unbounded_channel();
	let observer = Arc::new(Observer(id, tx));
	let tls = self_signed_tls();
	let client = Endpoint::client(local).unwrap();
	let config = client_config(&tls);
	client.set_default_client_config(config.clone());
	let host = wind_core::AppHandle::new();
	let ctx = host.context();
	let (bound, mut address) = watch::channel(None);
	let inbound = TuicInbound::new(
		ctx.clone(),
		TuicInboundOpts {
			listen_addr: local,
			zero_rtt: true,
			early_auth: true,
			tls,
			bound_addr: Some(bound),
			authenticator: observer.clone(),
			hooks: InboundHooks {
				connection: Some(observer),
				..Default::default()
			},
			..Default::default()
		},
	);
	use tokio::io::{AsyncReadExt, AsyncWriteExt};
	let target_tcp = tokio::net::TcpListener::bind(local).await.unwrap();
	let dest = target_tcp.local_addr().unwrap();
	let mut dispatcher = Dispatcher::new(TestRouter, ctx.clone());
	dispatcher.add_handler("default", Arc::new(latency::Forwarder(dest))).unwrap();
	let exercise = async {
		address.changed().await.unwrap();
		let server = address.borrow().unwrap();
		let mode = Resumption::new(true, true);
		let first = connect_and_auth(&client, server, "localhost", &auth, &mode).await.unwrap();
		first.inner().handshake_confirmed().await.unwrap();
		assert!(!first.inner().accepted_0rtt());
		assert_eq!(events.recv().await, Some(Event::Lookup));
		assert_eq!(events.recv().await, Some(Event::Admitted(UserId::new(id.into_bytes()))));

		// Hold server packets until both TUIC prefixes have arrived.
		// Waiting for an exporter from the completed handshake would deadlock
		// here.
		let front = UdpSocket::bind(local).await.unwrap();
		let back = UdpSocket::bind(local).await.unwrap();
		let target = wind_core::types::TargetAddr::IPv4(std::net::Ipv4Addr::LOCALHOST, dest.port());
		let mut prefixes = crate::server::CONNECT_PREFIX.subscribe();
		let request = ConnectRequest {
			mode: ConnectMode::AllowEarlyData,
			..ConnectRequest::new(&target)
		};
		let gated = async {
			let (published, resumed) = tokio::sync::oneshot::channel();
			let ready = async {
				let conn = Arc::new(connect_and_auth(&client, front.local_addr().unwrap(), "localhost", &auth, &mode).await?);
				assert!(published.send(conn.clone()).is_ok());
				Ok(conn)
			};
			// Both input paths must deliver exactly one prefix before ANY
			// server packet is allowed back to the client.
			let dial = ConnectRequest {
				initial_data: if with_initial { b"early" } else { &[] },
				..request
			};
			let mut stream = mode.connect(&dial, ready).await.unwrap();
			if !with_initial {
				stream.write_all(b"early").await.unwrap();
			}
			assert!(futures_util::poll!(std::pin::pin!(stream.flush())).is_pending());
			assert!(futures_util::poll!(std::pin::pin!(stream.write(b"next"))).is_pending());
			assert_eq!(events.recv().await, Some(Event::Lookup));
			while prefixes.recv().await.unwrap().0 != back.local_addr().unwrap() {}
			assert_eq!(events.recv().await, Some(Event::Admitted(UserId::new(id.into_bytes()))));
			let (mut peer, _) = target_tcp.accept().await.unwrap();
			let mut buf = [0; 5];
			peer.read_exact(&mut buf).await.unwrap();
			assert_eq!(&buf, b"early");
			let complete = async {
				stream.flush().await.unwrap();
				stream.write_all(b"next").await.unwrap();
				stream.shutdown().await.unwrap();
				stream.shutdown().await.unwrap();
				assert_eq!(
					stream.write(b"after FIN").await.unwrap_err().kind(),
					std::io::ErrorKind::BrokenPipe
				);
				let mut tail = Vec::new();
				peer.read_to_end(&mut tail).await.unwrap();
				assert_eq!(tail, b"next");
				peer.write_all(b"reply").await.unwrap();
				stream.read_exact(&mut buf).await.unwrap();
				assert_eq!(&buf, b"reply");
				drop(stream);
				let resumed = resumed.await.unwrap();
				assert!(resumed.inner().accepted_0rtt());
				assert!(events.try_recv().is_err());
				resumed.inner().handshake_confirmed().await.unwrap();
				resumed.inner().close(0u32.into(), b"done");
			};
			tokio::select! {
				_ = forward(&back, &front, client.local_addr().unwrap()) => unreachable!(),
				_ = complete => {}
			}
		};
		tokio::select! {
			_ = forward(&front, &back, server) => unreachable!(),
			_ = gated => {}
		}

		// A bad early token must not authenticate. A standard 1-RTT retry on
		// the very same resumed connection must still work.
		let bad = (id, Arc::<[u8]>::from(&b"wrong"[..]));
		let retry = connect_and_auth(&client, server, "localhost", &bad, &mode).await.unwrap();
		assert!(retry.inner().accepted_0rtt());
		assert_eq!(events.recv().await, Some(Event::Lookup));
		retry.send_auth(&id, &auth.1).await.unwrap();
		assert_eq!(events.recv().await, Some(Event::Lookup));
		assert_eq!(events.recv().await, Some(Event::Admitted(UserId::new(id.into_bytes()))));
		retry.inner().handshake_confirmed().await.unwrap();

		// Same certificate, fresh ticket store. The server must reject the
		// actual early stream, then receive exactly one ordinary Authenticate.
		for limited in [false, true] {
			if limited {
				// Keep the same ticket cache but cap unacknowledged bytes below
				// the early allowance, including the Authenticate and CONNECT.
				let mut transport = quinn::TransportConfig::default();
				transport.send_window(1024);
				let mut limited_config = config.clone();
				limited_config.transport_config(Arc::new(transport));
				client.set_default_client_config(limited_config);
			}
			let fresh = Endpoint::server(inbound.create_server_config().unwrap(), local).unwrap();
			let outgoing = client
				.connect(fresh.local_addr().unwrap(), "localhost")
				.unwrap()
				.into_0rtt()
				.expect("cached ticket");
			let fallback = async {
				let mut established = None;
				let ready = async {
					let conn = Arc::new(crate::quinn::outbound::authenticate_resuming(outgoing, &auth, &mode).await?);
					established = Some(conn.clone());
					Ok(conn)
				};
				let data: Vec<_> = (0..16385).map(|i| (i % 251) as u8).collect();
				let mut stream = if with_initial {
					// The limited window forces a partially enqueued combined
					// frame at rejection. Byte 16385 is never eligible for
					// 0-RTT.
					let dial = ConnectRequest {
						initial_data: &data,
						..request
					};
					mode.connect(&dial, ready).await.unwrap()
				} else {
					let mut stream = mode.connect(&request, ready).await.unwrap();
					let n = stream.write(&data).await.unwrap();
					if limited {
						assert!((1..=1024).contains(&n), "expected a short write, got {n}");
					} else {
						assert_eq!(n, 16384);
					}
					stream.write_all(&data[n..]).await.unwrap();
					stream
				};
				stream.write_all(b"tail").await.unwrap();
				stream.shutdown().await.unwrap();
				drop(stream);
				let (mut peer, _) = target_tcp.accept().await.unwrap();
				let mut buf = Vec::new();
				peer.read_to_end(&mut buf).await.unwrap();
				assert_eq!(buf, [data.as_slice(), b"tail"].concat());
				let conn = established.unwrap();
				assert!(!conn.inner().accepted_0rtt());
				while prefixes.recv().await.unwrap().0 != client.local_addr().unwrap() {}
				assert_eq!(events.recv().await, Some(Event::Lookup));
				assert_eq!(events.recv().await, Some(Event::Admitted(UserId::new(id.into_bytes()))));
				conn.inner().handshake_confirmed().await.unwrap();
				conn.inner().close(0u32.into(), b"done");
			};
			let accept = async {
				handle_connection(
					fresh.accept().await.unwrap(),
					inbound.opts.authenticator.clone(),
					Duration::from_secs(3),
					true,
					true,
					None,
					dispatcher.clone(),
					ctx.child_token(),
					inbound.opts.hooks.clone(),
					None,
					Arc::from("test"),
					Default::default(),
				)
				.await
				.unwrap();
			};
			tokio::join!(fallback, accept);
			assert!(events.try_recv().is_err());
		}

		// Simulate stream credit arriving after the handshake. The first
		// connection did not accept 0-RTT, but this ordinary stream must not be
		// opened twice.
		use crate::quinn::early_stream::Opening;
		let (publish, published) = tokio::sync::oneshot::channel();
		let initial: &[u8] = if with_initial { b"first" } else { &[] };
		let mut ordinary = Opening::resume(first.clone(), &target, Box::pin(async { Ok(published.await?) }), initial)
			.await
			.unwrap()
			.into_stream();
		let (mut peer, _) = target_tcp.accept().await.unwrap();
		assert!(futures_util::poll!(std::pin::pin!(ordinary.shutdown())).is_pending());
		assert!(publish.send(Arc::new(first.clone())).is_ok());
		ordinary.shutdown().await.unwrap();
		let mut received = Vec::new();
		peer.read_to_end(&mut received).await.unwrap();
		assert_eq!(received, initial);
		peer.write_u8(7).await.unwrap();
		assert_eq!(ordinary.read_u8().await.unwrap(), 7);

		// A later publication from another dial cannot authorize a retry.
		let (publish, published) = tokio::sync::oneshot::channel();
		let mut replaced = Opening::resume(first, &target, Box::pin(async { Ok(published.await?) }), initial)
			.await
			.unwrap()
			.into_stream();
		assert!(publish.send(Arc::new(retry)).is_ok());
		let err = replaced.flush().await.unwrap_err();
		assert!(err.to_string().contains("resumed connection was replaced"));
		assert!(replaced.write(b"late").await.is_err());
		assert!(replaced.read_u8().await.is_err());
		host.cancel();
	};
	let (result, ()) = tokio::join!(inbound.listen(InboundStart::standalone(dispatcher.clone())), exercise);
	result.unwrap();
	host.wait().await;
}


fn tcp_flow(target: &wind_core::types::TargetAddr) -> FlowContext {
	FlowContext {
		target: target.clone(),
		network: wind_core::rule::NetworkType::Tcp,
		source: None,
		inbound_tag: "test".into(),
		protocol: wind_core::Protocol::Tunnel,
		user: None,
		inbound_port: None,
		inbound_type: None,
	}
}

async fn check_live_relay(client: &TuicOutbound, echo: &tokio::net::TcpListener) {
	use tokio::io::{AsyncReadExt, AsyncWriteExt};
	use wind_core::Outbound;

	let target = wind_core::types::TargetAddr::from(echo.local_addr().unwrap());
	let data = vec![42; 16385];
	let request = ConnectRequest {
		initial_data: &data,
		..ConnectRequest::new(&target)
	};
	let mut conn = TcpConnector::connect_tcp(client, &request).await.unwrap();
	conn.write_all(b"tail").await.unwrap();
	conn.shutdown().await.unwrap();
	let (mut peer, _) = echo.accept().await.unwrap();
	let mut received = Vec::new();
	peer.read_to_end(&mut received).await.unwrap();
	assert_eq!(received, [data.as_slice(), b"tail"].concat());

	// Exercise both a pending first read and an already half-closed input.
	for eof in [false, true] {
		let (mut app, local) = tokio::io::duplex(64);
		if eof {
			app.shutdown().await.unwrap();
		}
		let (relay, ()) = tokio::join!(client.handle_tcp(wind_core::RoutedFlow::direct(tcp_flow(&target)), local), async {
			let (mut peer, _) = echo.accept().await.unwrap();
			peer.write_u8(7).await.unwrap();
			assert_eq!(app.read_u8().await.unwrap(), 7);
			if !eof {
				app.write_u8(8).await.unwrap();
				app.shutdown().await.unwrap();
				assert_eq!(peer.read_u8().await.unwrap(), 8);
			}
			assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
			peer.shutdown().await.unwrap();
		});
		relay.unwrap();
	}
}

// Exercise the public connector and the real, demand-driven supervisor. Only
// the reconnect goes through the sockets whose return path we can hold shut.
#[tokio::test]
async fn connector_keeps_demand_and_wakes_a_split_server_first_reader() {
	use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
	use wind_core::Outbound;

	ensure_crypto_provider();
	let local = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
	let id = Uuid::new_v4();
	let tls = self_signed_tls();
	let crypto = client_crypto(&tls);
	let host = wind_core::AppHandle::new();
	let ctx = host.context();
	let (bound, mut address) = watch::channel(None);
	let (events, mut auth) = mpsc::unbounded_channel();
	let observer = Arc::new(Observer(id, events));
	let inbound = TuicInbound::new(
		ctx.clone(),
		TuicInboundOpts {
			listen_addr: local,
			tls,
			zero_rtt: true,
			early_auth: true,
			bound_addr: Some(bound),
			authenticator: observer.clone(),
			hooks: InboundHooks {
				connection: Some(observer),
				..Default::default()
			},
			..Default::default()
		},
	);
	let echo = tokio::net::TcpListener::bind(local).await.unwrap();
	let dest = echo.local_addr().unwrap();
	let target = wind_core::types::TargetAddr::from(dest);
	let mut dispatcher = Dispatcher::new(TestRouter, ctx.clone());
	dispatcher.add_handler("default", Arc::new(latency::Forwarder(dest))).unwrap();
	let exercise = async {
		address.changed().await.unwrap();
		let server = address.borrow().unwrap();
		let front = UdpSocket::bind(local).await.unwrap();
		let back = UdpSocket::bind(local).await.unwrap();
		let relay = front.local_addr().unwrap();
		let mut opts = options(server, id, crypto);
		opts.peer_resolver = Some(Arc::new(move || Box::pin(async move { Ok(relay) })));
		let client = TuicOutbound::new_with_transport_and_auth(ctx.clone(), opts, Default::default(), true)
			.await
			.unwrap();
		client.start_on_demand(Duration::from_secs(5)).unwrap();
		assert!(client.start_poll().await.is_err());
		let old = client.connection.load_full();
		old.inner().handshake_confirmed().await.unwrap();
		assert_eq!(auth.recv().await, Some(Event::Lookup));
		assert_eq!(auth.recv().await, Some(Event::Admitted(UserId::new(id.into_bytes()))));
		let endpoint = SocketAddr::new(local.ip(), client.endpoint.local_addr().unwrap().port());
		check_live_relay(&client, &echo).await;
		old.inner().close(0u32.into(), b"reconnect");
		let request = ConnectRequest {
			mode: ConnectMode::AllowEarlyData,
			..ConnectRequest::new(&target)
		};
		let run = async {
			// Even FIN on the downstream side must leave the early bytes
			// readable through the production relay.
			let (mut app, local) = tokio::io::duplex(64);
			app.write_all(b"hello").await.unwrap();
			app.shutdown().await.unwrap();
			let mut first = Box::pin(client.handle_tcp(wind_core::RoutedFlow::direct(tcp_flow(&target)), local));
			let peer = tokio::select! {
				result = &mut first => panic!("relay ended before confirmation: {result:?}"),
				peer = async {
					let (mut peer, _) = echo.accept().await.unwrap();
					let mut buf = [0; 5];
					peer.read_exact(&mut buf).await.unwrap();
					assert_eq!(&buf, b"hello");
					peer
				} => peer,
			};
			assert_eq!(auth.recv().await, Some(Event::Lookup));
			assert_eq!(auth.recv().await, Some(Event::Admitted(UserId::new(id.into_bytes()))));
			assert!(Arc::ptr_eq(&old, &client.connection.load_full()));

			// Join an existing offer, then drop the original waiter. Without
			// its own demand subscription the second stream loses the
			// connection.
			let second = TcpConnector::connect_tcp(&client, &request).await.unwrap();
			let (mut greeting, _) = echo.accept().await.unwrap();
			// A default request must still wait for publication on the same
			// offer.
			let default = ConnectRequest {
				initial_data: b"held",
				..ConnectRequest::new(&target)
			};
			{
				let mut held = std::pin::pin!(TcpConnector::connect_tcp(&client, &default));
				assert!(futures_util::poll!(&mut held).is_pending());
				let (mut other, _) = echo.accept().await.unwrap();
				assert!(futures_util::poll!(std::pin::pin!(other.read_u8())).is_pending());
			}
			drop(first);
			drop(peer);
			greeting.write_all(b"ready").await.unwrap();
			let (mut reader, mut writer) = tokio::io::split(second);
			let (registered, polled) = tokio::sync::oneshot::channel();
			let read = tokio::spawn(async move {
				let mut bytes = [0; 5];
				let mut read = std::pin::pin!(reader.read_exact(&mut bytes));
				assert!(futures_util::poll!(&mut read).is_pending());
				registered.send(()).unwrap();
				read.await.unwrap();
				assert_eq!(&bytes, b"ready");
			});
			polled.await.unwrap();
			// A different writer task polls last and then goes away. A no-op
			// waker makes failure to retain the reader's waker deterministic.
			let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
			assert!(std::pin::Pin::new(&mut writer).poll_flush(&mut cx).is_pending());
			drop(writer);
			let complete = async {
				read.await.unwrap();
				assert!(client.connection.load_full().inner().accepted_0rtt());
				assert_ne!(client.connection.load().inner().stable_id(), old.inner().stable_id());
			};
			tokio::select! {
				_ = forward(&back, &front, endpoint) => unreachable!(),
				_ = complete => {}
			}
		};
		tokio::select! {
			_ = forward(&front, &back, server) => unreachable!(),
			_ = run => {}
		}
		host.cancel();
	};
	timeout(Duration::from_secs(12), async {
		let (result, ()) = tokio::join!(inbound.listen(InboundStart::standalone(dispatcher)), exercise);
		result.unwrap();
		host.wait().await;
	})
	.await
	.expect("on-demand connector stalled");
}

// A live connection survives NAT port rebinding without a second Authenticate.
#[tokio::test]
async fn live_path_migration() {
	timeout(Duration::from_secs(10), async {
		use tokio::io::{AsyncReadExt, AsyncWriteExt};

		ensure_crypto_provider();
		let local: SocketAddr = "127.0.0.1:0".parse().unwrap();
		let tls = self_signed_tls();
		let client = test_client(&tls, local);
		let opts = TuicInboundOpts {
			listen_addr: local,
			tls,
			..Default::default()
		};
		let inbound = TuicInbound::new(wind_core::AppHandle::new().context(), opts);
		let server = Endpoint::server(inbound.create_server_config().unwrap(), local).unwrap();
		let auth = (Uuid::new_v4(), Arc::<[u8]>::from(&b"test-secret"[..]));
		let mode = Resumption::new(false, false);
		let (dial, peer) = tokio::join!(
			connect_and_auth(&client, server.local_addr().unwrap(), "localhost", &auth, &mode),
			async { server.accept().await.unwrap().await.unwrap() },
		);
		let dial = dial.unwrap();
		dial.inner().handshake_confirmed().await.unwrap();
		let mut authenticate = peer.accept_uni().await.unwrap();
		assert_eq!(authenticate.read_to_end(50).await.unwrap().len(), 50);
		let (mut send, mut recv) = dial.inner().open_bi().await.unwrap();
		send.write_u8(1).await.unwrap();
		let (mut reply, mut incoming) = peer.accept_bi().await.unwrap();
		assert_eq!(incoming.read_u8().await.unwrap(), 1);
		let old = peer.remote_address();
		let socket = std::net::UdpSocket::bind(local).unwrap();
		socket.set_nonblocking(true).unwrap();
		let new = socket.local_addr().unwrap();
		assert_ne!(old.port(), new.port());
		client.rebind(socket).unwrap();
		send.write_u8(2).await.unwrap();
		assert_eq!(incoming.read_u8().await.unwrap(), 2);
		reply.write_u8(3).await.unwrap();
		assert_eq!(recv.read_u8().await.unwrap(), 3);
		assert_eq!(peer.remote_address(), new);
		assert_eq!(client.stats().outgoing_handshakes, 1);
		dial.inner().close(0u32.into(), b"done");
	})
	.await
	.expect("migration timed out");
}

mod latency {
	include!("early_auth_latency.rs");
}
