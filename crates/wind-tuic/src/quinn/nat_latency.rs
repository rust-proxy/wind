use std::{net::UdpSocket as Socket, sync::mpsc as channel};

use tokio::sync::oneshot;

use super::*;
use crate::quinn::{
	CongestionControl, UdpRelayMode,
	outbound::{TuicOutbound, TuicOutboundOpts},
};

const IDLE: Duration = Duration::from_secs(600);
const DELAY: Duration = Duration::from_millis(50);

struct Packet(Instant, Arc<Socket>, SocketAddr, Vec<u8>);

// Schedule all lanes on one dedicated timer. Datagrams in a burst share the
// same propagation delay, even when ACKs overlap with traffic in another lane.
fn deliver(rx: channel::Receiver<Packet>) {
	let mut delays = Vec::new();
	for Packet(at, socket, dest, payload) in rx {
		std::thread::sleep((at + DELAY).saturating_duration_since(Instant::now()));
		delays.push(at.elapsed());
		socket.send_to(&payload, dest).unwrap();
	}
	delays.sort_unstable();
	if !delays.is_empty() {
		println!(
			"NAT_DELAY,packets={},p50_ms={:.3},p95_ms={:.3}",
			delays.len(),
			ms(delays[delays.len() / 2]),
			ms(delays[delays.len() * 95 / 100])
		);
	}
}

fn socket() -> (Arc<Socket>, UdpSocket) {
	let s = Socket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
	s.set_nonblocking(true).unwrap();
	let reader = UdpSocket::from_std(s.try_clone().unwrap()).unwrap();
	(Arc::new(s), reader)
}

type Expire = oneshot::Sender<oneshot::Sender<u16>>;

struct Mapping {
	front: SocketAddr,
	port: u16,
	expire: Expire,
	packets: mpsc::UnboundedReceiver<(Instant, bool, usize)>,
	task: tokio::task::JoinHandle<()>,
}

fn mapping(server: SocketAddr, tx: channel::Sender<Packet>) -> Mapping {
	let (inside, input) = socket();
	let (mut outside, mut output) = socket();
	let front = inside.local_addr().unwrap();
	let port = outside.local_addr().unwrap().port();
	let (expire, mut expired) = oneshot::channel::<oneshot::Sender<u16>>();
	let (log, packets) = mpsc::unbounded_channel();
	let task = tokio::spawn(async move {
		let mut client = None;
		let mut rebound = false;
		let mut up = vec![0; 65536];
		let mut down = vec![0; 65536];
		loop {
			let packet = tokio::select! {
				command = &mut expired, if !rebound => {
					let Ok(ack) = command else { return };
					// Allocate while the old port is still reserved. Drop both
					// handles to the old mapping, leaving the client untouched.
					(outside, output) = socket();
					let new_port = outside.local_addr().unwrap().port();
					assert_ne!(new_port, port);
					rebound = true;
					ack.send(new_port).unwrap();
					continue;
				}
				result = input.recv_from(&mut up) => {
					let (n, peer) = result.unwrap();
					assert_eq!(*client.get_or_insert(peer),peer);
					Packet(Instant::now(),outside.clone(),server,up[..n].to_vec())
				}
				result = output.recv_from(&mut down) => {
					let (n, peer) = result.unwrap();
					assert_eq!(peer,server);
					Packet(Instant::now(),inside.clone(),client.unwrap(),down[..n].to_vec())
				}
			};
			if log.send((packet.0, packet.2 == server, packet.3.len())).is_err() {
				return;
			}
			tx.send(packet).unwrap();
		}
	});
	Mapping {
		front,
		port,
		expire,
		packets,
		task,
	}
}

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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "manual TUIC idle NAT rebinding benchmark at 100 ms RTT"]
async fn nat_first_byte_latency() {
	timeout(Duration::from_secs(300), measure_nat())
		.await
		.expect("NAT experiment stalled");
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

#[tokio::test]
async fn idle_padding_once_per_quiet_period() {
	const QUIET: Duration = Duration::from_millis(400);
	const PAYLOAD: &[u8] = &[0x42; 256];
	timeout(Duration::from_secs(10), async {
		ensure_crypto_provider();
		let local = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
		let tls = self_signed_tls();
		let crypto = client_crypto(&tls);
		let ctx = Arc::new(AppContext::default());
		let inbound = TuicInbound::new(
			ctx.clone(),
			TuicInboundOpts {
				listen_addr: local,
				tls,
				..Default::default()
			},
		);
		let server = Endpoint::server(inbound.create_server_config().unwrap(), local).unwrap();
		let (tx, rx) = channel::channel();
		let worker = tokio::task::spawn_blocking(move || deliver(rx));
		let mut nat = mapping(server.local_addr().unwrap(), tx);
		let opts = options(nat.front, Uuid::new_v4(), crypto);
		let transport = crate::quinn::outbound::QuinnTransportOptions {
			idle_padding_threshold: Some(QUIET),
			pmtu: Some(false),
			..Default::default()
		};
		let (client, peer) = tokio::join!(TuicOutbound::new_with_transport(ctx.clone(), opts, transport), async {
			server.accept().await.unwrap().await.unwrap()
		});
		let client = client.unwrap();
		client.start_on_demand(Duration::from_secs(2)).unwrap();
		peer.accept_uni().await.unwrap().read_to_end(50).await.unwrap();
		let conn = client.connection.load_full();
		conn.inner().handshake_confirmed().await.unwrap();
		for padded in [true, false, true] {
			if padded {
				// Handshake confirmation can precede the last ACK or session ticket.
				// An authenticated packet restarts Quinn's idle padding timer.
				loop {
					let before = conn.inner().stats().udp_rx.datagrams;
					tokio::time::sleep(QUIET + Duration::from_millis(50)).await;
					if conn.inner().stats().udp_rx.datagrams == before {
						break;
					}
				}
			}
			while nat.packets.try_recv().is_ok() {}
			conn.inner().send_datagram(bytes::Bytes::from_static(PAYLOAD)).unwrap();
			assert_eq!(&peer.read_datagram().await.unwrap()[..], PAYLOAD);
			// The proxy records the datagram before forwarding it. Ignore smaller
			// ACK-only packets that may have raced the application write.
			let (_, _, size) = std::iter::from_fn(|| nat.packets.try_recv().ok())
				.find(|&(_, up, size)| up && size >= PAYLOAD.len())
				.expect("missing client datagram");
			if padded {
				assert_eq!(size, 1200);
			} else {
				assert!(size < 1200, "unexpected repeated padding: {size} bytes");
			}
		}
		ctx.token.cancel();
		ctx.tasks.close();
		ctx.tasks.wait().await;
		nat.task.abort();
		let _ = nat.task.await;
		worker.await.unwrap();
	})
	.await
	.expect("datagram padding stalled");
}

async fn measure_nat() {
	ensure_crypto_provider();
	let local = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
	let id = Uuid::new_v4();
	let tls = self_signed_tls();
	let crypto = client_crypto(&tls);
	let ctx = Arc::new(AppContext::default());
	let (bound, mut address) = watch::channel(None);
	let (events, mut auth) = mpsc::unbounded_channel();
	let observer = Arc::new(Observer(id, events));
	let inbound = TuicInbound::new(
		ctx.clone(),
		TuicInboundOpts {
			listen_addr: local,
			tls,
			zero_rtt: true,
			max_idle_time: IDLE,
			bound_addr: Some(bound),
			hooks: InboundHooks {
				tuic_auth: Some(observer.clone()),
				connection: Some(observer),
				..Default::default()
			},
			..Default::default()
		},
	);
	let echo = TcpListener::bind(local).await.unwrap();
	let addr = echo.local_addr().unwrap();
	let target = TargetAddr::IPv4(Ipv4Addr::LOCALHOST, addr.port());
	let mut dispatcher = Dispatcher::new(TestRouter).context(ctx.clone());
	dispatcher.add_handler("default", Arc::new(Forwarder(addr)));
	let exercise = async {
		address.changed().await.unwrap();
		let server = address.borrow().unwrap();
		let (tx, rx) = channel::channel();
		let worker = tokio::task::spawn_blocking(move || deliver(rx));
		let mut lanes = Vec::new();
		let rounds = if cfg!(debug_assertions) { 1 } else { 16 };
		let quiet = Duration::from_secs(if cfg!(debug_assertions) { 2 } else { 36 });
		// Each measurement gets its own connection and exactly one first
		// request after idle. Rotate order to balance all sixteen conditions.
		for round in 0..rounds {
			for pos in 0..16 {
				let mode = (round + pos) % 16;
				let nat = mapping(server, tx.clone());
				let threshold = if cfg!(debug_assertions) { 1 } else { 30 };
				let transport = crate::quinn::outbound::QuinnTransportOptions {
					idle_padding_threshold: (mode & 8 != 0).then_some(Duration::from_secs(threshold)),
					..Default::default()
				};
				let outbound = TuicOutbound::new_with_transport(ctx.clone(), options(nat.front, id, crypto.clone()), transport)
					.await
					.unwrap();
				outbound.start_on_demand(Duration::from_secs(5)).unwrap();
				let mut stream = outbound.connect_tcp(&target).await.unwrap();
				stream.write_u8(0).await.unwrap();
				let (mut peer, _) = echo.accept().await.unwrap();
				assert_eq!(peer.read_u8().await.unwrap(), 0);
				peer.write_u8(0).await.unwrap();
				assert_eq!(stream.read_u8().await.unwrap(), 0);
				assert_eq!(auth.recv().await, Some(Event::Lookup));
				assert_eq!(auth.recv().await, Some(Event::Admitted(id.into())));
				let conn = outbound.connection.load_full();
				lanes.push((round + 1, mode, nat, outbound, stream, peer, conn));
			}
		}
		drop(tx);
		tokio::time::sleep(Duration::from_secs(2)).await;
		let snapshot: Vec<_> = lanes
			.iter_mut()
			.map(|(_, _, nat, _, _, _, conn)| {
				while nat.packets.try_recv().is_ok() {}
				conn.inner().stats()
			})
			.collect();
		let idle_start = Instant::now();
		println!(
			"NAT_IDLE,connections={},quiet_s={},max_idle_s={}",
			lanes.len(),
			quiet.as_secs(),
			IDLE.as_secs()
		);
		tokio::time::sleep(quiet).await;
		println!(
			"NAT,round,new_stream,rebind,old_port,active_port,silent_s,idle_packets,rtt_ms,target_ms,reply_ms,lost,\
			 challenge_rx,response_tx,handshakes,request_bytes,first_up_bytes,first_down_bytes,first_down_ms,padding"
		);
		let mut tasks = Vec::new();
		for ((round, mode, mut nat, outbound, mut stream, mut peer, conn), before) in lanes.into_iter().zip(snapshot) {
			let padding = mode & 8 != 0;
			let rebind = mode & 1 != 0;
			let new_stream = mode & 2 != 0;
			// Vary the application write independently of the one-byte reply.
			let bytes = if mode & 4 != 0 { 1024 } else { 1 };
			let request_body = vec![1u8; bytes];
			let active = if rebind {
				let (ack, changed) = oneshot::channel();
				nat.expire.send(ack).unwrap();
				changed.await.unwrap()
			} else {
				nat.port
			};
			let silent = idle_start.elapsed().as_secs_f64();
			let idle_packets = nat.packets.len();
			assert_eq!(idle_packets, 0);
			assert!(conn.inner().close_reason().is_none());
			let rtt = conn.inner().rtt();
			let start = Instant::now();
			let (target_at, reply_at) = timeout(Duration::from_secs(4), async {
				let echo_once = async {
					let mut next;
					let dest = if new_stream {
						next = echo.accept().await.unwrap().0;
						&mut next
					} else {
						&mut peer
					};
					assert_eq!(dest.read_u8().await.unwrap(), 1);
					let arrival = start.elapsed();
					let mut remaining = [0; 1023];
					dest.read_exact(&mut remaining[..bytes - 1]).await.unwrap();
					assert_eq!(&remaining[..bytes - 1], &request_body[1..]);
					dest.write_u8(1).await.unwrap();
					arrival
				};
				let request = async {
					let mut next;
					let src = if new_stream {
						next = outbound.connect_tcp(&target).await.unwrap();
						&mut next
					} else {
						&mut stream
					};
					src.write_all(&request_body).await.unwrap();
					assert_eq!(src.read_u8().await.unwrap(), 1);
					start.elapsed()
				};
				tokio::join!(echo_once, request)
			})
			.await
			.expect("first byte timed out");
			assert!(Arc::ptr_eq(&conn, &outbound.connection.load_full()));
			let handshakes = outbound.endpoint.stats().outgoing_handshakes;
			assert_eq!(handshakes, 1);
			assert!(auth.try_recv().is_err());
			let after = conn.inner().stats();
			let lost = after.path.lost_packets - before.path.lost_packets;
			let challenges = after.frame_rx.path_challenge - before.frame_rx.path_challenge;
			let responses = after.frame_tx.path_response - before.frame_tx.path_response;
			let (_, up, first_up) = nat.packets.try_recv().unwrap();
			assert!(up);
			if padding {
				assert_eq!(first_up, 1200);
			}
			let (first_down_at, first_down) = loop {
				let (at, up, size) = nat.packets.try_recv().unwrap();
				if !up {
					break (at, size);
				}
			};
			let first_down_ms = ms(first_down_at - start);
			println!(
				"NAT,{round},{new_stream},{rebind},{},{active},{silent:.3},{idle_packets},{:.3},{:.3},{:.3},{lost},\
				 {challenges},{responses},{handshakes},{bytes},{first_up},{first_down},{first_down_ms:.3},{padding}",
				nat.port,
				ms(rtt),
				ms(target_at),
				ms(reply_at)
			);
			tasks.push(nat.task);
			outbound.token.cancel();
			conn.inner().close(0u32.into(), b"done");
		}
		for task in tasks {
			task.abort();
			if let Err(err) = task.await {
				assert!(err.is_cancelled());
			}
		}
		worker.await.unwrap();
		ctx.token.cancel();
	};
	let (result, ()) = tokio::join!(inbound.listen(&dispatcher), exercise);
	result.unwrap();
	ctx.tasks.close();
	ctx.tasks.wait().await;
}
