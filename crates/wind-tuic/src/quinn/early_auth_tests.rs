// Real QUIC, including the production TUIC dialer, decoder and admission hooks.
use tokio::{net::UdpSocket, sync::mpsc, time::timeout};
use wind_core::{ConnInfo, ConnectDecision, ConnectionHooks, TuicAuthenticator, UserId};

use super::*;
use crate::{proto::ClientProtoExt, quinn::outbound::connect_and_auth};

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
	let dispatcher = Dispatcher::new(TestRouter);
	let exercise = async {
		address.changed().await.unwrap();
		let server = address.borrow().unwrap();
		let first = connect_and_auth(&client, server, "localhost", &auth, true).await.unwrap();
		first.inner().handshake_confirmed().await.unwrap();
		assert!(!first.inner().accepted_0rtt());
		assert_eq!(events.recv().await, Some(Event::Lookup));
		assert_eq!(events.recv().await, Some(Event::Admitted(id.into())));

		// Do not forward ANY server packets until TUIC has parsed Authenticate.
		// Waiting for an exporter from the completed handshake would deadlock
		// here.
		let front = UdpSocket::bind(local).await.unwrap();
		let back = UdpSocket::bind(local).await.unwrap();
		let gated = async {
			let dial = connect_and_auth(&client, front.local_addr().unwrap(), "localhost", &auth, true);
			tokio::pin!(dial);
			tokio::select! {
				_ = &mut dial => panic!("connection published before handshake"),
				event = events.recv() => assert_eq!(event, Some(Event::Lookup)),
			}
			// Keep both the dialer and server runnable while Finished is
			// impossible.
			tokio::select! {
				_ = &mut dial => panic!("client released the connection before Finished"),
				_ = events.recv() => panic!("identity published before Finished"),
				_ = tokio::time::sleep(Duration::from_millis(30)) => {}
			}
			let complete = async {
				let resumed = dial.await.unwrap();
				assert!(resumed.inner().accepted_0rtt());
				assert_eq!(events.recv().await, Some(Event::Admitted(id.into())));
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
		let retry = connect_and_auth(&client, server, "localhost", &bad, true).await.unwrap();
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
			let conn = crate::quinn::outbound::authenticate_resuming(outgoing, &auth).await.unwrap();
			assert!(!conn.inner().accepted_0rtt());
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

mod latency {
	include!("early_auth_latency.rs");
}
