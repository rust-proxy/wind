use tokio::{io::AsyncWriteExt, net::UdpSocket, sync::oneshot, time::timeout};
use wind_core::{App, Outbound, RouteDecision, RouteRequest, RoutedFlow, TrafficSink, UserTraffic};

use super::*;

#[tokio::test]
async fn udp_counters_release_idle_and_blocked_channels_on_session_cancel() {
	timeout(Duration::from_secs(5), async {
		for full in [false, true] {
			let stats = Arc::new(StatsCollector::new());
			let user = UserId::from("alice");
			let (client, rx) = mpsc::channel(1);
			let (tx, replies) = mpsc::channel(1);
			let (handoff, callback) = oneshot::channel();
			let cancel = CancellationToken::new();
			let counters = count_udp(UdpStream { tx, rx }, stats.clone(), user.clone(), move |stream| {
				assert!(handoff.send(stream).is_ok());
				std::future::pending::<()>()
			});
			let session = tokio::spawn(cancel.clone().run_until_cancelled_owned(counters));
			let worker = callback.await.unwrap();
			if full {
				let packet = UdpPacket {
					source: None,
					target: TargetAddr::IPv4(Ipv4Addr::LOCALHOST, 53),
					payload: "x".into(),
				};
				// Fill both outputs, block one counted send in each direction
				// and leave another packet queued behind each blocked send.
				for _ in 0..worker.rx.max_capacity() + 2 {
					client.send(packet.clone()).await.unwrap();
				}
				for _ in 0..replies.max_capacity() + 2 {
					worker.tx.send(packet.clone()).await.unwrap();
				}
				// Only one packet may remain on the callback's input.
				let _free_slots = worker.tx.reserve_many(worker.tx.max_capacity() - 1).await.unwrap();
				assert_eq!((worker.rx.capacity(), replies.capacity()), (0, 0));
				let row = stats.snapshot_user(&user).unwrap();
				assert_eq!(row.upload, worker.rx.max_capacity() as u64 + 1);
				assert_eq!(row.download, replies.max_capacity() as u64 + 1);
			}
			assert!(!session.is_finished());
			cancel.cancel();
			assert!(session.await.unwrap().is_none());
			// Neither peer has been dropped. Both forwarders must already
			// have released their receivers, senders and stats handle.
			assert!(client.is_closed() && worker.rx.is_closed());
			assert!(worker.tx.is_closed() && replies.is_closed());
			assert_eq!(Arc::strong_count(&stats), 1);
			assert_eq!(stats.reset_all().len(), usize::from(full));
			tokio::task::yield_now().await;
			assert!(stats.reset_all().is_empty());
		}
	})
	.await
	.expect("blocked UDP counters did not stop with their session");
}

struct Forward;

impl Router for Forward {
	async fn route(&self, _: RouteRequest<'_>) -> eyre::Result<RouteDecision<'_>> {
		Ok(RouteDecision::forward("relay"))
	}
}

// Hand the channels off and return success. The association must stay alive
// for replies, but its shutdown must never depend on this worker exiting.
struct Handoff(mpsc::UnboundedSender<UdpStream>);

#[async_trait]
impl Outbound for Handoff {
	async fn handle_tcp(&self, _: RoutedFlow, _: Box<dyn AbstractTcpStream>) -> eyre::Result<()> {
		unreachable!()
	}

	async fn handle_udp(&self, _: RoutedFlow, stream: UdpStream) -> eyre::Result<()> {
		self.0.send(stream).unwrap();
		Ok(())
	}
}

struct Sink(mpsc::UnboundedSender<Vec<UserTraffic>>);

#[async_trait]
impl TrafficSink for Sink {
	async fn submit(&self, batch: Vec<UserTraffic>) -> eyre::Result<()> {
		self.0.send(batch).unwrap();
		Ok(())
	}
}

async fn exercise_association(close_control: bool) -> eyre::Result<()> {
	let (bound, mut addr) = watch::channel(None);
	let (streams, mut handoff) = mpsc::unbounded_channel();
	let (sink, mut reports) = mpsc::unbounded_channel();
	let stats = Arc::new(StatsCollector::new());
	// Observe the immediate periodic tick before opening the association.
	stats.record_request(&UserId::from("initial"));
	let app = App::new()
		.set_router(Forward)
		.add_outbound("relay", Arc::new(Handoff(streams)))
		.set_stats_collector(stats.clone())
		.set_traffic_sink(Arc::new(Sink(sink)))
		.add_inbound_with(move |hooks, ctx| {
			SocksInbound::new(
				SocksInboundOpt {
					listen_addr: (Ipv4Addr::LOCALHOST, 0).into(),
					public_addr: Some(Ipv4Addr::LOCALHOST.into()),
					auth: AuthMode::Password {
						username: "alice".into(),
						password: "test".into(),
					},
					skip_auth: false,
					allow_udp: true,
					inbound_tag: "udp-test".into(),
					hooks,
					bound_addr: Some(bound),
				},
				ctx.token.clone(),
			)
			.with_socket_options(Some(false), 65535)
		});
	let ctx = app.context().clone();
	let run = tokio::spawn(app.run());
	addr.changed().await?;
	assert_eq!(reports.recv().await.unwrap()[0].user_id, UserId::from("initial"));
	let listen = addr.borrow().unwrap();
	let mut control = TcpStream::connect(listen).await?;
	let target = TargetAddr::IPv4(Ipv4Addr::LOCALHOST, 53);
	let relay = wire::client_request(&mut control, Some(("alice", "test")), 3, &target).await?;
	let TargetAddr::IPv4(ip, port) = relay else {
		panic!("expected IPv4")
	};
	let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
	let mut datagram = wire::udp_header(&target)?;
	datagram.extend_from_slice(b"first");
	client.send_to(&datagram, (ip, port)).await?;
	let mut worker = handoff.recv().await.unwrap();
	let mut packet = worker.rx.recv().await.unwrap();
	assert_eq!(packet.target, target);
	assert_eq!(packet.payload, &b"first"[..]);
	assert_eq!(ctx.tasks.len(), 2, "listener and UDP replay must share the app tracker");
	packet.payload = "response".into();
	worker.tx.send(packet).await?;
	let mut reply = [0; 64];
	let (len, _) = client.recv_from(&mut reply).await?;
	assert_eq!(wire::parse_udp(&reply[..len])?.2, b"response");

	if close_control {
		control.shutdown().await?;
		worker.tx.closed().await;
		assert!(worker.rx.recv().await.is_none());
		assert!(!ctx.token.is_cancelled());
	}
	ctx.token.cancel();
	run.await??;
	assert!(ctx.tasks.is_empty());
	assert!(worker.tx.is_closed(), "download counter survived app shutdown");
	assert!(worker.rx.is_closed(), "upload replay survived app shutdown");
	let batch = reports.recv().await.unwrap();
	assert_eq!(batch.len(), 1);
	let row = &batch[0];
	assert_eq!(row.user_id, UserId::from("alice"));
	assert_eq!((row.upload, row.download, row.request_count), (5, 8, 1));
	assert!(reports.recv().await.is_none());
	let late = UdpPacket {
		source: None,
		target,
		payload: "late".into(),
	};
	assert!(worker.tx.send(late).await.is_err());
	tokio::task::yield_now().await;
	assert!(stats.reset_all().is_empty());
	Ok(())
}

#[tokio::test]
async fn udp_counters_stop_on_app_cancellation_before_final_report() -> eyre::Result<()> {
	timeout(Duration::from_secs(5), exercise_association(false)).await?
}

#[tokio::test]
async fn udp_counters_stop_on_control_eof_while_app_is_running() -> eyre::Result<()> {
	timeout(Duration::from_secs(5), exercise_association(true)).await?
}
