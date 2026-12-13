// Real QUIC, including the production TUIC dialer, decoder and admission hooks.
use tokio::{net::UdpSocket, sync::mpsc, time::timeout};
use wind_core::{ConnInfo, ConnectDecision, ConnectionHooks, TuicAuthenticator, UserId};

use super::*;
use crate::{
	proto::ClientProtoExt,
	quinn::outbound::{Resumption, connect_and_auth},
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
		(*id == self.0).then(|| (UserId::from(*id), Arc::from(&b"test-secret"[..])))
	}
}

#[async_trait]
impl ConnectionHooks for Observer {
	async fn on_authenticated(&self, _: &ConnInfo, user: &UserId) -> ConnectDecision {
		self.1.send(Event::Admitted(user.clone())).unwrap();
		ConnectDecision::Accept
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
	timeout(Duration::from_secs(15), run()).await.expect("0-RTT auth stalled");
}

fn test_client(tls: &TlsProvider, local: SocketAddr) -> Endpoint {
	let mut roots = rustls::RootCertStore::empty();
	let TlsProvider::Files { certificate, .. } = tls else {
		unreachable!()
	};
	roots.add(certificate[0].clone()).unwrap();
	let mut crypto = rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
		.with_root_certificates(roots)
		.with_no_client_auth();
	crypto.enable_early_data = true;
	crypto.alpn_protocols = vec![b"h3".to_vec()];
	let client = Endpoint::client(local).unwrap();
	client.set_default_client_config(quinn::ClientConfig::new(Arc::new(
		quinn::crypto::rustls::QuicClientConfig::try_from(crypto).unwrap(),
	)));
	client
}

async fn run() {
	ensure_crypto_provider();
	let local: SocketAddr = "127.0.0.1:0".parse().unwrap();
	let id = Uuid::new_v4();
	let auth = (id, Arc::<[u8]>::from(&b"test-secret"[..]));
	let (tx, mut events) = mpsc::unbounded_channel();
	let observer = Arc::new(Observer(id, tx));
	let tls = self_signed_tls();
	let client = test_client(&tls, local);
	let ctx = Arc::new(AppContext::default());
	let (bound, mut address) = watch::channel(None);
	let inbound = TuicInbound::new(
		ctx.clone(),
		TuicInboundOpts {
			listen_addr: local,
			zero_rtt: true,
			early_auth: true,
			tls,
			bound_addr: Some(bound),
			hooks: InboundHooks {
				tuic_auth: Some(observer.clone()),
				connection: Some(observer),
				..Default::default()
			},
			..Default::default()
		},
	);
	use tokio::io::{AsyncReadExt, AsyncWriteExt};
	let target_tcp = tokio::net::TcpListener::bind(local).await.unwrap();
	let dest = target_tcp.local_addr().unwrap();
	let mut dispatcher = Dispatcher::new(TestRouter).context(ctx.clone());
	dispatcher.add_handler("default", Arc::new(latency::Forwarder(dest)));
	let exercise = async {
		address.changed().await.unwrap();
		let server = address.borrow().unwrap();
		let mode = Resumption::new(true, true);
		let first = connect_and_auth(&client, server, "localhost", &auth, &mode).await.unwrap();
		first.inner().handshake_confirmed().await.unwrap();
		assert!(!first.inner().accepted_0rtt());
		assert_eq!(events.recv().await, Some(Event::Lookup));
		assert_eq!(events.recv().await, Some(Event::Admitted(id.into())));

		// Hold server packets until both TUIC prefixes have arrived.
		// Waiting for an exporter from the completed handshake would deadlock
		// here.
		let front = UdpSocket::bind(local).await.unwrap();
		let back = UdpSocket::bind(local).await.unwrap();
		let target = wind_core::types::TargetAddr::IPv4(std::net::Ipv4Addr::LOCALHOST, dest.port());
		let mut prefixes = crate::server::CONNECT_PREFIX.subscribe();
		let gated = async {
			let dial = async {
				let mut resumed = None;
				let ready = async {
					let conn =
						Arc::new(connect_and_auth(&client, front.local_addr().unwrap(), "localhost", &auth, &mode).await?);
					resumed = Some(conn.clone());
					Ok(conn)
				};
				let (mut app, mut src) = tokio::io::duplex(64);
				app.write_all(b"early").await.unwrap();
				let streams = mode.open_with_data(&target, ready, Some(&mut src)).await.unwrap();
				(resumed.unwrap(), streams)
			};
			tokio::pin!(dial);
			tokio::select! {
				_ = &mut dial => panic!("connection published before handshake"),
				event = events.recv() => assert_eq!(event, Some(Event::Lookup)),
			}
			loop {
				tokio::select! {
					_ = &mut dial => panic!("released TCP before Finished"),
					header = prefixes.recv() => if header.unwrap().0 == back.local_addr().unwrap() {break},
				}
			}
			// The opted-in server must admit this user before it is
			// possible for the client to send Finished.
			tokio::select! {
				_ = &mut dial => panic!("client published an unconfirmed connection"),
				event = events.recv() => assert_eq!(event, Some(Event::Admitted(id.into()))),
			}
			let (mut peer, _) = target_tcp.accept().await.unwrap();
			let mut buf = [0; 5];
			peer.read_exact(&mut buf).await.unwrap();
			assert_eq!(&buf, b"early");
			let complete = async {
				let (resumed, _streams) = dial.await;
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
		assert_eq!(events.recv().await, Some(Event::Admitted(id.into())));
		retry.inner().handshake_confirmed().await.unwrap();

		// Same certificate, fresh ticket store. The server must reject the
		// actual early stream, then receive exactly one ordinary Authenticate.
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
			let (mut app, mut src) = tokio::io::duplex(32768);
			let data = vec![42; 16385];
			app.write_all(&data).await.unwrap();
			app.shutdown().await.unwrap();
			let (mut send, _recv) = mode.open_with_data(&target, ready, Some(&mut src)).await.unwrap();
			// Exactly 16 KiB went through the rejected stream and was
			// resubmitted once. The final byte still belongs to normal relay.
			assert_eq!(tokio::io::copy(&mut src, &mut send).await.unwrap(), 1);
			send.shutdown().await.unwrap();
			let (mut peer, _) = target_tcp.accept().await.unwrap();
			let mut buf = Vec::new();
			peer.read_to_end(&mut buf).await.unwrap();
			assert_eq!(buf, data);
			let conn = established.unwrap();
			assert!(!conn.inner().accepted_0rtt());
			while prefixes.recv().await.unwrap().0 != client.local_addr().unwrap() {}
			assert_eq!(events.recv().await, Some(Event::Lookup));
			assert_eq!(events.recv().await, Some(Event::Admitted(id.into())));
			conn.inner().close(0u32.into(), b"done");
		};
		let accept = async {
			handle_connection(
				fresh.accept().await.unwrap(),
				Arc::new(HashMap::new()),
				Duration::from_secs(3),
				true,
				true,
				None,
				dispatcher.clone(),
				ctx.token.child_token(),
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
		ctx.token.cancel();
	};
	let (result, ()) = tokio::join!(inbound.listen(&dispatcher), exercise);
	result.unwrap();
	ctx.tasks.close();
	ctx.tasks.wait().await;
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
		let inbound = TuicInbound::new(Arc::new(AppContext::default()), opts);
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
