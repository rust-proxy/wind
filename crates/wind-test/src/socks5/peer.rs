//! Independent SOCKS5 peer for exercising proxy servers over the wire.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use eyre::{Result, bail, ensure};
use tokio::{
	io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
	net::{TcpStream, UdpSocket, lookup_host},
};
use wind_core::types::TargetAddr;

fn append_target(frame: &mut Vec<u8>, host: &str, port: u16) -> Result<()> {
	match host.parse::<IpAddr>() {
		Ok(IpAddr::V4(ip)) => {
			frame.push(1);
			frame.extend_from_slice(&ip.octets());
		}
		Ok(IpAddr::V6(ip)) => {
			frame.push(4);
			frame.extend_from_slice(&ip.octets());
		}
		Err(_) => {
			ensure!(!host.is_empty(), "empty SOCKS5 domain");
			frame.extend_from_slice(&[3, u8::try_from(host.len())?]);
			frame.extend_from_slice(host.as_bytes());
		}
	}
	frame.extend_from_slice(&port.to_be_bytes());
	Ok(())
}

async fn read_target(reader: &mut (impl AsyncRead + Unpin)) -> Result<TargetAddr> {
	Ok(match reader.read_u8().await? {
		1 => TargetAddr::IPv4(Ipv4Addr::from(reader.read_u32().await?), reader.read_u16().await?),
		4 => TargetAddr::IPv6(Ipv6Addr::from(reader.read_u128().await?), reader.read_u16().await?),
		3 => {
			let len = reader.read_u8().await?;
			ensure!(len > 0, "empty SOCKS5 domain");
			let mut name = vec![0; usize::from(len)];
			reader.read_exact(&mut name).await?;
			TargetAddr::Domain(String::from_utf8(name)?, reader.read_u16().await?)
		}
		atyp => bail!("unknown SOCKS5 address type {atyp}"),
	})
}

pub(super) async fn request(control: &mut TcpStream, command: u8, host: &str, port: u16) -> Result<TargetAddr> {
	let mut frame = vec![5, command, 0];
	append_target(&mut frame, host, port)?;
	control.write_all(&[5, 1, 0]).await?;
	let mut method = [0; 2];
	control.read_exact(&mut method).await?;
	ensure!(method == [5, 0], "proxy did not accept SOCKS5 anonymous authentication");
	control.write_all(&frame).await?;
	let mut reply = [0; 3];
	control.read_exact(&mut reply).await?;
	ensure!(reply[0] == 5 && reply[2] == 0, "invalid SOCKS5 reply header");
	ensure!(reply[1] == 0, "SOCKS5 command {command} failed with reply {}", reply[1]);
	read_target(control).await
}

pub(super) struct Datagram {
	_control: TcpStream,
	socket: UdpSocket,
}

impl Datagram {
	pub(super) async fn associate(proxy: &str) -> Result<Self> {
		let mut control = TcpStream::connect(proxy).await?;
		let peer = control.peer_addr()?;
		let wildcard = if peer.is_ipv4() { "0.0.0.0" } else { "::" };
		let bound = request(&mut control, 3, wildcard, 0).await?;
		let mut relay = match bound {
			TargetAddr::IPv4(ip, port) => SocketAddr::new(ip.into(), port),
			TargetAddr::IPv6(ip, port) => SocketAddr::new(ip.into(), port),
			TargetAddr::Domain(name, port) => lookup_host((name.as_str(), port))
				.await?
				.next()
				.ok_or_else(|| eyre::eyre!("SOCKS5 relay domain has no addresses"))?,
		};
		ensure!(relay.port() != 0, "SOCKS5 proxy returned relay port zero");
		if relay.ip().is_unspecified() {
			relay.set_ip(peer.ip());
		}
		let socket = UdpSocket::bind(if relay.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).await?;
		socket.connect(relay).await?;
		Ok(Self {
			_control: control,
			socket,
		})
	}

	pub(super) fn local_addr(&self) -> std::io::Result<SocketAddr> {
		self.socket.local_addr()
	}

	pub(super) async fn send_to(&self, payload: &[u8], (host, port): (&str, u16)) -> Result<()> {
		let mut frame = vec![0; 3];
		append_target(&mut frame, host, port)?;
		frame.extend_from_slice(payload);
		self.socket.send(&frame).await?;
		Ok(())
	}

	pub(super) async fn recv_from(&self, out: &mut [u8]) -> Result<(usize, TargetAddr)> {
		let mut frame = vec![0; 65536];
		let len = self.socket.recv(&mut frame).await?;
		let mut payload = frame[..len]
			.strip_prefix(&[0, 0, 0])
			.ok_or_else(|| eyre::eyre!("invalid SOCKS5 UDP header"))?;
		let from = read_target(&mut payload).await?;
		ensure!(payload.len() <= out.len(), "UDP payload exceeds receive buffer");
		out[..payload.len()].copy_from_slice(payload);
		Ok((payload.len(), from))
	}
}
