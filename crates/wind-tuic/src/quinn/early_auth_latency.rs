use std::{net::Ipv4Addr, time::Instant};

use tokio::{
	io::{AsyncReadExt, AsyncWriteExt},
	net::{TcpListener, TcpStream},
};
use wind_core::{Outbound, RoutedFlow, tcp::AbstractTcpStream, types::TargetAddr, udp::{DatagramReceiver, UdpStream}};

use super::*;

mod nat {
	include!("nat_latency.rs");
}

struct Timing(mpsc::UnboundedSender<Instant>);

#[async_trait]
impl TuicAuthenticator for Timing {
	async fn lookup(&self, id: &Uuid) -> Option<(UserId, Arc<[u8]>)> {
		self.0.send(Instant::now()).unwrap();
		Some((UserId::new(id.into_bytes()), Arc::from(&b"test-secret"[..])))
	}
}

#[async_trait]
impl ConnectionHooks for Timing {
	async fn on_authenticated(&self, _: &ConnInfo, _: &UserId) -> Result<ConnectionPermit, String> {
		self.0.send(Instant::now()).unwrap();
		Ok(ConnectionPermit::default())
	}
}

pub(super) struct Forwarder(pub(super) SocketAddr);

impl Outbound for Forwarder {
	async fn handle_tcp<S: AbstractTcpStream + 'static>(&self, ctx: RoutedFlow, mut stream: S) -> eyre::Result<()> {
		assert_eq!(ctx.forward_target().to_string(), self.0.to_string());
		let mut tcp = TcpStream::connect(self.0).await?;
		tokio::io::copy_bidirectional(&mut stream, &mut tcp).await?;
		Ok(())
	}

	async fn handle_udp<R: DatagramReceiver>(&self, _: RoutedFlow, _: UdpStream<R>) -> eyre::Result<()> {
		unreachable!()
	}
}

fn ms(d: Duration) -> f64 {
	d.as_secs_f64() * 1000.0
}

// Schedule by receive time so a burst of QUIC datagrams costs one
// propagation delay. Keep the timer separate from the async receiver.
async fn delayed_path(
	client: SocketAddr,
	server: SocketAddr,
	ready: tokio::sync::oneshot::Sender<SocketAddr>,
	stop: tokio::sync::oneshot::Receiver<()>,
) {
	let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
	socket.set_nonblocking(true).unwrap();
	let input = UdpSocket::from_std(socket.try_clone().unwrap()).unwrap();
	let (tx, rx) = std::sync::mpsc::channel::<(Instant, SocketAddr, Vec<u8>)>();
	let worker = tokio::task::spawn_blocking(move || {
		let mut delays = Vec::new();
		for (received, dest, data) in rx {
			let due = received + Duration::from_millis(50);
			std::thread::sleep(due.saturating_duration_since(Instant::now()));
			delays.push(received.elapsed());
			socket.send_to(&data, dest).unwrap();
		}
		delays.sort_unstable();
		println!(
			"relay packets={} one_way_ms p50={:.3} p95={:.3}",
			delays.len(),
			ms(delays[delays.len() / 2]),
			ms(delays[delays.len() * 95 / 100])
		);
	});
	ready.send(input.local_addr().unwrap()).unwrap();
	let receive = async {
		let mut buf = vec![0; 65536];
		loop {
			let (n, peer) = input.recv_from(&mut buf).await.unwrap();
			let dest = if peer == client {
				server
			} else {
				assert_eq!(peer, server);
				client
			};
			tx.send((Instant::now(), dest, buf[..n].to_vec())).unwrap();
		}
	};
	tokio::select! {
		_ = receive => unreachable!(),
		_ = stop => {}
	}
	drop(tx);
	worker.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "manual 100 ms RTT TUIC first-byte benchmark"]
async fn zero_rtt_auth_latency() {
	timeout(Duration::from_secs(90), measure())
		.await
		.expect("latency test stalled");
}

async fn measure() {
	ensure_crypto_provider();
	let local = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
	let auth = (Uuid::new_v4(), Arc::<[u8]>::from(&b"test-secret"[..]));
	let (tx, mut times) = mpsc::unbounded_channel();
	let observer = Arc::new(Timing(tx));
	let tls = self_signed_tls();
	let client = test_client(&tls, local);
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
	let echo = TcpListener::bind(local).await.unwrap();
	let addr = echo.local_addr().unwrap();
	let target = TargetAddr::IPv4(Ipv4Addr::LOCALHOST, addr.port());
	let mut dispatcher = Dispatcher::new(TestRouter, ctx.clone());
	dispatcher.add_handler("default", Arc::new(Forwarder(addr))).unwrap();
	let exercise = async {
		address.changed().await.unwrap();
		let server = address.borrow().unwrap();
		let (ready, relay) = tokio::sync::oneshot::channel();
		let (stop, done) = tokio::sync::oneshot::channel();
		let proxy = tokio::spawn(delayed_path(client.local_addr().unwrap(), server, ready, done));
		let relay = relay.await.unwrap();
		let mut headers = crate::server::CONNECT_PREFIX.subscribe();
		println!(
			"SAMPLE,round,early_connect,early_auth,rtt_ms,connect_ms,lookup_ms,admitted_ms,target_ms,reply_ms,lost_packets"
		);
		// One cold dial and two warm-up blocks. Balance each mode across
		// positions and predecessor modes in each four-block cycle.
		let order = [[0, 1, 3, 2], [1, 2, 0, 3], [2, 3, 1, 0], [3, 0, 2, 1]];
		let rounds = if cfg!(debug_assertions) { 4 } else { 52 };
		for i in 0..(1 + 4 * (rounds + 2)) as u8 {
			let n = usize::from(i.saturating_sub(1));
			let round = n / 4;
			let index = order[round % 4][n % 4];
			let early_connect = index & 1 != 0;
			let early_auth = index & 2 != 0;
			let mode = Resumption::new(early_connect, early_auth);
			let mut established = None;
			let start = Instant::now();
			let ready = async {
				let conn = Arc::new(connect_and_auth(&client, relay, "localhost", &auth, &mode).await?);
				established = Some(conn.clone());
				Ok(conn)
			};
			let request = ConnectRequest {
				mode: ConnectMode::AllowEarlyData,
				initial_data: &[i],
				..ConnectRequest::new(&target)
			};
			let (arrival, reply) = tokio::join!(
				async {
					let (mut tcp, _) = echo.accept().await.unwrap();
					let byte = tcp.read_u8().await.unwrap();
					let arrival = start.elapsed();
					tcp.write_u8(byte).await.unwrap();
					arrival
				},
				async {
					let mut stream = mode.connect(&request, ready).await.unwrap();
					let byte = stream.read_u8().await.unwrap();
					let reply = start.elapsed();
					assert_eq!(byte, i);
					reply
				}
			);
			let conn = established.unwrap();
			let connect = loop {
				let (peer, at) = headers.try_recv().unwrap();
				if peer == relay {
					break at - start;
				}
			};
			let lookup = times.try_recv().unwrap() - start;
			let admitted = times.try_recv().unwrap() - start;
			assert!(times.try_recv().is_err());
			conn.inner().handshake_confirmed().await.unwrap();
			assert_eq!(conn.inner().accepted_0rtt(), i != 0);
			if early_connect && !early_auth {
				assert!(connect < admitted);
			}
			assert!(admitted <= arrival && connect <= arrival);
			if i >= 9 {
				let path = conn.inner().stats().path;
				println!(
					"SAMPLE,{},{early_connect},{early_auth},{:.3},{:.3},{:.3},{:.3},{:.3},{:.3},{}",
					round - 1,
					ms(conn.inner().rtt()),
					ms(connect),
					ms(lookup),
					ms(admitted),
					ms(arrival),
					ms(reply),
					path.lost_packets
				);
			}
			conn.inner().close(0u32.into(), b"done");
		}
		stop.send(()).unwrap();
		proxy.await.unwrap();
		host.cancel();
	};
	let (result, ()) = tokio::join!(inbound.listen(InboundStart::standalone(dispatcher)), exercise);
	result.unwrap();
	host.wait().await;
}
