//! PR1 regression tests for the SOCKS5 UDP relay:
//!
//!  * `serve_udp_with_client` MUST drop datagrams whose source IP does not
//!    match the expected client (RFC 1928 §6).
//!  * The reply header MUST identify the REMOTE host that sent the data, not
//!    the client itself (RFC 1928 §7).

use std::{
	net::{IpAddr, Ipv4Addr, SocketAddr},
	time::Duration,
};

use bytes::Bytes;
use tokio::{net::UdpSocket, sync::mpsc, time::timeout};
use wind_core::{
	types::TargetAddr,
	udp::{UdpChannels, UdpPacket},
};
use wind_socks::udp::{serve_udp_with_client, serve_udp_with_client_limit};

/// Build a minimal SOCKS5 UDP request frame: `RSV(2) FRAG(1) ATYP(1) DST.ADDR
/// DST.PORT payload`.
fn make_socks_udp_pkt(target: SocketAddr, payload: &[u8]) -> Vec<u8> {
	make_socks_udp_pkt_with_frag(0x00, target, payload)
}

/// Same as [`make_socks_udp_pkt`] but with an explicit FRAG byte.
fn make_socks_udp_pkt_with_frag(frag: u8, target: SocketAddr, payload: &[u8]) -> Vec<u8> {
	let mut buf = vec![0x00, 0x00, frag]; // RSV, RSV, FRAG
	match target {
		SocketAddr::V4(v4) => {
			buf.push(0x01);
			buf.extend_from_slice(&v4.ip().octets());
			buf.extend_from_slice(&v4.port().to_be_bytes());
		}
		SocketAddr::V6(v6) => {
			buf.push(0x04);
			buf.extend_from_slice(&v6.ip().octets());
			buf.extend_from_slice(&v6.port().to_be_bytes());
		}
	}
	buf.extend_from_slice(payload);
	buf
}

fn relay_parts() -> (
	std::net::UdpSocket,
	UdpChannels,
	mpsc::Receiver<UdpPacket>,
	mpsc::Sender<UdpPacket>,
) {
	let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind relay");
	socket.set_nonblocking(true).unwrap();
	let (tx, received) = mpsc::channel(16);
	let (replies, rx) = mpsc::channel(16);
	(socket, UdpChannels { tx, rx }, received, replies)
}

async fn spawn_relay(expected_client_ip: Option<IpAddr>) -> (SocketAddr, mpsc::Receiver<UdpPacket>, mpsc::Sender<UdpPacket>) {
	let (socket, stream, received, replies) = relay_parts();
	let addr = socket.local_addr().unwrap();
	tokio::spawn(serve_udp_with_client(socket, stream, expected_client_ip));
	(addr, received, replies)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejects_packet_from_unexpected_source_ip() {
	// Relay is told the legitimate client lives on TEST-NET-1 (192.0.2.1). Any
	// packet we send from 127.0.0.1 must be silently dropped.
	let (relay_addr, mut rx_at_upstream, _tx_at_upstream) = spawn_relay(Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))).await;

	let sender = UdpSocket::bind("127.0.0.1:0").await.expect("bind sender");
	let pkt = make_socks_udp_pkt(SocketAddr::from(([1, 1, 1, 1], 53)), b"hello-dns");
	sender.send_to(&pkt, relay_addr).await.expect("send_to");

	// The relay should drop the datagram; nothing reaches the upstream channel.
	let res = timeout(Duration::from_millis(300), rx_at_upstream.recv()).await;
	assert!(
		res.is_err(),
		"datagram from unauthorized source IP must NOT be forwarded, got {res:?}"
	);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn accepts_packet_from_expected_source_ip() {
	// Relay expects the client on 127.0.0.1 — the same IP our sender will bind
	// to.
	let (relay_addr, mut rx_at_upstream, _tx_at_upstream) = spawn_relay(Some(IpAddr::V4(Ipv4Addr::LOCALHOST))).await;

	let sender = UdpSocket::bind("127.0.0.1:0").await.expect("bind sender");
	let target = SocketAddr::from(([1, 1, 1, 1], 53));
	let pkt = make_socks_udp_pkt(target, b"hello-dns");
	sender.send_to(&pkt, relay_addr).await.expect("send_to");

	let received = timeout(Duration::from_millis(500), rx_at_upstream.recv())
		.await
		.expect("relay must forward matching-source packet")
		.expect("upstream channel closed");

	assert_eq!(received.payload.as_ref(), b"hello-dns");
	match received.target {
		TargetAddr::IPv4(ip, port) => {
			assert_eq!(ip, Ipv4Addr::new(1, 1, 1, 1));
			assert_eq!(port, 53);
		}
		other => panic!("expected IPv4 target, got {other:?}"),
	}
}

// Drive one datagram to completion before sending from a different socket.
// UDP does not order packets across senders. The relay future runs only after
// the packet is queued, and this current-thread test resumes after the relay
// yields, so its synchronous header and endpoint checks have completed.
async fn process_datagram(
	relay: std::pin::Pin<&mut impl Future<Output = std::io::Result<()>>>,
	queue: &std::net::UdpSocket,
	sender: &UdpSocket,
	frame: &[u8],
) -> eyre::Result<()> {
	async fn wait_for_queue(queue: &std::net::UdpSocket, occupied: bool) -> std::io::Result<()> {
		let mut buf = [0; 64];
		loop {
			let has_packet = match queue.peek_from(&mut buf) {
				Ok(_) => true,
				Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => false,
				Err(err) => return Err(err),
			};
			if has_packet == occupied {
				return Ok(());
			}
			tokio::task::yield_now().await;
		}
	}

	sender.send_to(frame, queue.local_addr()?).await?;
	timeout(Duration::from_secs(1), async {
		wait_for_queue(queue, true).await?;
		tokio::select! {
			result = relay => Err(std::io::Error::other(format!("relay stopped: {result:?}"))),
			result = wait_for_queue(queue, false) => result,
		}
	})
	.await??;
	Ok(())
}

// These platforms route the entire 127/8 block without configuring aliases.
#[cfg(any(windows, target_os = "linux"))]
#[tokio::test]
async fn malformed_first_packet_pins_the_observed_ip() -> eyre::Result<()> {
	let (socket, stream, mut received, _replies) = relay_parts();
	let queue = socket.try_clone()?;
	let mut relay = Box::pin(serve_udp_with_client(socket, stream, None));
	let owner = UdpSocket::bind("127.0.0.1:0").await?;
	let other = UdpSocket::bind("127.0.0.2:0").await?;
	let target = SocketAddr::from(([8, 8, 8, 8], 53));

	process_datagram(relay.as_mut(), &queue, &owner, &[0xff]).await?;
	process_datagram(relay.as_mut(), &queue, &other, &make_socks_udp_pkt(target, b"other")).await?;
	process_datagram(relay.as_mut(), &queue, &owner, &make_socks_udp_pkt(target, b"owner")).await?;
	let packet = received.try_recv()?;
	assert_eq!(packet.payload.as_ref(), b"owner");
	Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reply_header_origin_is_remote_not_client() {
	// Verify RFC 1928 §7: the ATYP/DST.ADDR/DST.PORT in the UDP reply must
	// identify the remote host that sent the data, NOT the client. The bug we
	// fixed used `current_client` (the SOCKS5 client's own address) as the
	// reply origin, which made multi-destination demuxing impossible.

	let (relay_addr, mut rx_at_upstream, tx_at_upstream) = spawn_relay(Some(IpAddr::V4(Ipv4Addr::LOCALHOST))).await;

	let sender = UdpSocket::bind("127.0.0.1:0").await.expect("bind sender");
	let client_addr = sender.local_addr().unwrap();

	// Step 1: client → relay (just to latch source addr in the relay tx_task).
	let pkt = make_socks_udp_pkt(SocketAddr::from(([1, 1, 1, 1], 53)), b"q");
	sender.send_to(&pkt, relay_addr).await.expect("send_to");
	let _ = timeout(Duration::from_millis(500), rx_at_upstream.recv())
		.await
		.expect("relay must accept matching client")
		.expect("upstream channel closed");

	// Step 2: inject a "reply" from upstream. Source is some unrelated remote.
	let remote_origin = SocketAddr::from(([9, 9, 9, 9], 4242));
	tx_at_upstream
		.send(UdpPacket {
			source: Some(TargetAddr::IPv4(Ipv4Addr::new(9, 9, 9, 9), 4242)),
			target: TargetAddr::IPv4(Ipv4Addr::new(1, 1, 1, 1), 53),
			payload: Bytes::from_static(b"reply"),
		})
		.await
		.unwrap();

	// Step 3: read it back on the client.
	let mut buf = [0u8; 256];
	let (n, from) = timeout(Duration::from_millis(500), sender.recv_from(&mut buf))
		.await
		.expect("reply must arrive")
		.expect("recv_from");
	assert_eq!(from, relay_addr, "reply must come from the relay's UDP port");

	// Parse the SOCKS5 UDP header in the reply: RSV(2) FRAG(1) ATYP(1) ADDR
	// PORT payload.
	let frame = &buf[..n];
	assert_eq!(&frame[0..2], &[0, 0], "RSV must be 00 00");
	assert_eq!(frame[2], 0, "FRAG must be 0");
	let atyp = frame[3];
	let origin_ip;
	let origin_port;
	let payload_start;
	match atyp {
		0x01 => {
			origin_ip = IpAddr::V4(Ipv4Addr::new(frame[4], frame[5], frame[6], frame[7]));
			origin_port = u16::from_be_bytes([frame[8], frame[9]]);
			payload_start = 10;
		}
		other => panic!("unexpected ATYP {other} in reply header"),
	}

	// The whole point: origin must be the REMOTE 9.9.9.9:4242, not the client's
	// own address `client_addr`.
	let remote_ip: IpAddr = remote_origin.ip();
	assert_eq!(
		origin_ip, remote_ip,
		"reply origin IP must be the remote host, not the client (was {client_addr})"
	);
	assert_eq!(origin_port, remote_origin.port(), "reply origin port must match remote");
	assert_eq!(&frame[payload_start..], b"reply");
}

#[tokio::test]
async fn only_an_accepted_packet_changes_the_reply_port() -> eyre::Result<()> {
	let (socket, stream, mut received, replies) = relay_parts();
	let relay = socket.local_addr()?;
	let queue = socket.try_clone()?;
	let first = UdpSocket::bind("127.0.0.1:0").await?;
	let migrated = UdpSocket::bind("127.0.0.1:0").await?;
	let rejected = UdpSocket::bind("127.0.0.1:0").await?;
	let target = SocketAddr::from(([1, 1, 1, 1], 53));
	const LIMIT: usize = 4;

	// Both valid frames are at the limit. The following frames come from
	// different endpoints; accepting any of them would redirect the reply.
	let expected = IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped());
	let mut server = Box::pin(serve_udp_with_client_limit(socket, stream, Some(expected), LIMIT));
	for (sender, payload) in [(&first, b"old!"), (&migrated, b"new!")] {
		process_datagram(server.as_mut(), &queue, sender, &make_socks_udp_pkt(target, payload)).await?;
		assert_eq!(received.try_recv()?.payload.as_ref(), payload);
	}
	for frame in [
		vec![0xff],
		make_socks_udp_pkt_with_frag(1, target, b"frag"),
		make_socks_udp_pkt(target, b"large"),
	] {
		process_datagram(server.as_mut(), &queue, &rejected, &frame).await?;
	}
	#[cfg(any(windows, target_os = "linux"))]
	{
		let other_ip = UdpSocket::bind("127.0.0.2:0").await?;
		process_datagram(server.as_mut(), &queue, &other_ip, &make_socks_udp_pkt(target, b"else")).await?;
	}
	assert!(matches!(received.try_recv(), Err(mpsc::error::TryRecvError::Empty)));
	replies
		.send(UdpPacket {
			source: Some(target.into()),
			target: target.into(),
			payload: Bytes::from_static(b"ack"),
		})
		.await?;
	let mut buf = [0; 64];
	let (n, from) = tokio::select! {
		result = server => eyre::bail!("relay stopped: {result:?}"),
		result = timeout(Duration::from_secs(1), migrated.recv_from(&mut buf)) => result??,
	};
	assert_eq!(from, relay);
	assert_eq!(&buf[..n], make_socks_udp_pkt(target, b"ack"));
	Ok(())
}

/// RFC 1928 §7: `FRAG` other than X'00' marks a fragment of a larger datagram.
/// This relay implements no reassembly, so such a datagram must be dropped
/// rather than forwarded as if it were stand-alone — forwarding it would hand
/// the upstream target a truncated payload under the guise of a complete one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fragmented_datagram_is_dropped() {
	let (relay_addr, mut rx_at_upstream, _tx_at_upstream) = spawn_relay(Some(IpAddr::V4(Ipv4Addr::LOCALHOST))).await;

	let sender = UdpSocket::bind("127.0.0.1:0").await.expect("bind sender");

	// FRAG = 1: one fragment the relay cannot reassemble.
	let fragment = make_socks_udp_pkt_with_frag(0x01, SocketAddr::from(([1, 1, 1, 1], 53)), b"fragment");
	sender.send_to(&fragment, relay_addr).await.expect("send_to");

	let forwarded = timeout(Duration::from_millis(300), rx_at_upstream.recv()).await;
	assert!(
		forwarded.is_err(),
		"a datagram with FRAG != 0 must be dropped, got {forwarded:?}"
	);

	// Rejecting the fragment must not disable the relay: a stand-alone
	// datagram from the same client is still forwarded.
	let standalone = make_socks_udp_pkt(SocketAddr::from(([1, 1, 1, 1], 53)), b"standalone");
	sender.send_to(&standalone, relay_addr).await.expect("send_to");

	let received = timeout(Duration::from_millis(500), rx_at_upstream.recv())
		.await
		.expect("a FRAG == 0 datagram must still be forwarded")
		.expect("upstream channel closed");
	assert_eq!(received.payload.as_ref(), b"standalone");
}
