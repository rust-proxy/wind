use std::{net::SocketAddr, sync::Arc};

use arc_swap::ArcSwapOption;
use tokio::net::UdpSocket;
use tokio_util::bytes::Bytes;
use tracing::warn;
use wind_core::{
	udp::{UdpChannels, UdpPacket},
	utils::IpBits,
};

use crate::wire::{parse_udp, udp_header};

mod source;

use source::Refusal;

pub async fn serve_udp(socket: std::net::UdpSocket, stream: UdpChannels) -> std::io::Result<()> {
	serve_udp_with_client(socket, stream, None).await
}

/// Serve the SOCKS5 UDP relay socket.
///
/// `expected_client_ip`, when supplied, is the client IP learned from the
/// associated TCP control connection (per RFC 1928 §6 the server SHOULD only
/// accept UDP from this address). When `None`, the first packet's source IP
/// is latched in instead; either way, subsequent packets from a different IP
/// are dropped and logged.
///
/// Datagrams whose `FRAG` byte is non-zero are also dropped: RFC 1928 §7
/// defines them as fragments of a larger datagram, and this relay implements no
/// reassembly, so forwarding one would truncate the payload silently.
pub async fn serve_udp_with_client(
	socket: std::net::UdpSocket,
	stream: UdpChannels,
	expected_client_ip: Option<std::net::IpAddr>,
) -> std::io::Result<()> {
	serve_udp_with_client_limit(socket, stream, expected_client_ip, 65535).await
}

/// Enforce a payload limit without truncating oversized datagrams.
pub async fn serve_udp_with_client_limit(
	socket: std::net::UdpSocket,
	stream: UdpChannels,
	expected_client_ip: Option<std::net::IpAddr>,
	max_packet_size: usize,
) -> std::io::Result<()> {
	if !(1..=65535).contains(&max_packet_size) {
		return Err(std::io::Error::new(
			std::io::ErrorKind::InvalidInput,
			"invalid SOCKS UDP packet limit",
		));
	}
	let socket = UdpSocket::from_std(socket)?;
	let UdpChannels { tx, mut rx } = stream;

	// The receive task pins the IP on first observation. The reply task only
	// gets an endpoint after a valid, unfragmented packet from that IP.
	let reply_peer = ArcSwapOption::<SocketAddr>::empty();
	let mut expected_ip = expected_client_ip.map(IpBits::from);

	let mut rx_buf = vec![0u8; 65536];

	let rx_task = async {
		loop {
			match socket.recv_from(&mut rx_buf).await {
				Ok((len, addr)) => {
					let accepted = match source::receive(
						&mut expected_ip,
						IpBits::from(addr.ip()),
						addr,
						addr.port(),
						max_packet_size,
						|| parse_udp(&rx_buf[..len]),
					) {
						Ok(accepted) => accepted,
						Err(Refusal::UnexpectedSource(ip)) => {
							warn!(target: "udp", "Dropping UDP datagram from unexpected source {addr} (expected client IP {})", std::net::IpAddr::from(ip));
							continue;
						}
						Err(Refusal::Malformed(error)) => {
							warn!(target: "udp", "Failed to parse SOCKS5 UDP header from {addr}: {error}");
							continue;
						}
						Err(Refusal::Oversized) => continue,
						Err(Refusal::Fragmented(frag)) => {
							warn!(target: "udp", "Dropping fragmented SOCKS5 UDP datagram from {addr} (FRAG={frag}; reassembly is not supported)");
							continue;
						}
					};
					reply_peer.store(accepted.reply.map(Arc::new));
					let packet = UdpPacket {
						source: None,
						target: accepted.target,
						payload: Bytes::copy_from_slice(accepted.payload),
					};
					if tx.send(packet).await.is_err() {
						break;
					}
				}
				Err(e) => {
					warn!(target: "udp", "Error receiving from socket: {}", e);
					break;
				}
			}
		}
	};

	let tx_task = async {
		while let Some(packet) = rx.recv().await {
			let Some(current_client) = reply_peer.load().as_deref().copied() else {
				continue;
			};

			// RFC 1928 §7: the reply's ATYP/DST.ADDR/DST.PORT MUST identify the
			// REMOTE host that sent the data, not the client. Prefer the
			// packet's recorded source; fall back to its target if the
			// source is unknown.
			let reply_origin = packet.source.as_ref().unwrap_or(&packet.target);

			if let Ok(mut packet_with_header) = udp_header(reply_origin) {
				if packet.payload.len() > max_packet_size {
					continue;
				}
				packet_with_header.extend_from_slice(&packet.payload);
				if let Err(e) = socket.send_to(&packet_with_header, current_client).await {
					warn!(target: "udp", "Error sending to client: {}", e);
				}
			}
		}
	};

	tokio::select! {
		_ = rx_task => {}
		_ = tx_task => {}
	}

	Ok(())
}

#[cfg(test)]
mod tests {
	use std::net::{Ipv4Addr, Ipv6Addr};

	use wind_core::types::TargetAddr;

	use super::*;

	#[test]
	fn wire_header_round_trip_preserves_the_payload_boundary() {
		let targets = [
			TargetAddr::IPv4(Ipv4Addr::LOCALHOST, 0),
			TargetAddr::IPv6(Ipv6Addr::LOCALHOST, u16::MAX),
			TargetAddr::Domain("a".repeat(255), 443),
		];
		for target in targets {
			let mut bytes = udp_header(&target).unwrap();
			let end = bytes.len();
			assert!(parse_udp(&bytes[..end - 1]).is_err());
			assert!(parse_udp(&bytes).unwrap().2.is_empty());
			bytes.extend_from_slice(&[0, 0, 0, 1, 0xff]);
			let (frag, decoded, payload) = parse_udp(&bytes).unwrap();
			assert_eq!((frag, decoded), (0, target));
			assert!(std::ptr::eq(payload, &bytes[end..]));
		}
	}

	#[test]
	fn parse_ipv4_request() {
		let mut data = vec![0x00, 0x00, 0x00, 0x01];
		data.extend_from_slice(&[192, 168, 1, 1]);
		data.extend_from_slice(&[0x1f, 0x90]); // port 8080
		data.extend_from_slice(b"payload");

		let (frag, addr, payload) = parse_udp(&data).unwrap();
		assert_eq!(frag, 0);
		assert_eq!(payload, b"payload");
		match addr {
			TargetAddr::IPv4(ip, port) => {
				assert_eq!(ip, Ipv4Addr::new(192, 168, 1, 1));
				assert_eq!(port, 8080);
			}
			_ => panic!("expected IPv4 target"),
		}
	}

	/// The parser must SURFACE the FRAG byte instead of silently normalising it
	/// to zero: the relay decides to drop fragmented datagrams (RFC 1928 §7),
	/// so a parser that reported `frag == 0` for a fragment would make the
	/// drop check impossible.
	#[test]
	fn parse_surfaces_a_non_zero_frag_byte() {
		let mut data = vec![0x00, 0x00, 0x05, 0x01];
		data.extend_from_slice(&[1, 2, 3, 4]);
		data.extend_from_slice(&[0x00, 0x35]); // port 53
		data.extend_from_slice(b"x");

		let (frag, addr, payload) = parse_udp(&data).unwrap();
		assert_eq!(frag, 5, "the FRAG byte must be reported verbatim");
		assert_eq!(payload, b"x");
		assert!(matches!(addr, TargetAddr::IPv4(_, _)));
	}

	#[test]
	fn parse_domain_request() {
		let mut data = vec![0x00, 0x00, 0x00, 0x03, 11];
		data.extend_from_slice(b"example.com");
		data.extend_from_slice(&[0x01, 0xbb]); // port 443
		data.extend_from_slice(b"hi");

		let (_, addr, payload) = parse_udp(&data).unwrap();
		assert_eq!(payload, b"hi");
		match addr {
			TargetAddr::Domain(d, p) => {
				assert_eq!(d, "example.com");
				assert_eq!(p, 443);
			}
			_ => panic!("expected domain target"),
		}
	}

	#[test]
	fn parse_ipv6_request() {
		let ip = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
		let mut data = vec![0x00, 0x00, 0x00, 0x04];
		data.extend_from_slice(&ip.octets());
		data.extend_from_slice(&[0x01, 0xbb]); // port 443

		let (_, addr, payload) = parse_udp(&data).unwrap();
		assert!(payload.is_empty());
		match addr {
			TargetAddr::IPv6(addr, port) => {
				assert_eq!(addr, ip);
				assert_eq!(port, 443);
			}
			_ => panic!("expected IPv6 target"),
		}
	}

	#[test]
	fn parse_rejects_malformed_headers() {
		// Too short for the 4-byte header.
		assert!(parse_udp(&[0x00, 0x00]).is_err());
		// Non-zero reserved bytes.
		assert!(parse_udp(&[0x01, 0x00, 0x00, 0x01]).is_err());
		// Unsupported address type.
		assert!(parse_udp(&[0x00, 0x00, 0x00, 0x05]).is_err());
		// IPv4 atyp but truncated address.
		assert!(parse_udp(&[0x00, 0x00, 0x00, 0x01, 1, 2]).is_err());
		// Domain atyp, length 5, but only one domain byte present.
		assert!(parse_udp(&[0x00, 0x00, 0x00, 0x03, 5, b'a']).is_err());
	}
}

#[cfg(test)]
mod packet_limit_tests {
	use super::*;
	#[tokio::test]
	async fn oversized_datagram_is_dropped_without_truncating_next_packet() -> eyre::Result<()> {
		let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
		socket.set_nonblocking(true)?;
		let addr = socket.local_addr()?;
		let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
		let (tx, mut received) = tokio::sync::mpsc::channel(2);
		let (_reply_tx, rx) = tokio::sync::mpsc::channel(2);
		let task = tokio::spawn(serve_udp_with_client_limit(
			socket,
			UdpChannels { tx, rx },
			Some(peer.local_addr()?.ip()),
			4,
		));
		for payload in [b"oversized".as_slice(), b"good".as_slice()] {
			let mut packet = vec![0, 0, 0, 1, 127, 0, 0, 1, 0, 9];
			packet.extend_from_slice(payload);
			peer.send_to(&packet, addr).await?;
		}
		let packet = tokio::time::timeout(std::time::Duration::from_secs(2), received.recv())
			.await?
			.ok_or_else(|| eyre::eyre!("relay stopped"))?;
		assert_eq!(packet.payload.as_ref(), b"good");
		task.abort();
		let _ = task.await;
		Ok(())
	}
	#[tokio::test]
	async fn invalid_limits_are_rejected() -> eyre::Result<()> {
		for limit in [0, 65536, usize::MAX] {
			let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
			let (tx, _) = tokio::sync::mpsc::channel(1);
			let (_, rx) = tokio::sync::mpsc::channel(1);
			assert_eq!(
				serve_udp_with_client_limit(socket, UdpChannels { tx, rx }, None, limit)
					.await
					.unwrap_err()
					.kind(),
				std::io::ErrorKind::InvalidInput
			);
		}
		Ok(())
	}
}
