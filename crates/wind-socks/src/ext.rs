use std::{
	io,
	net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

use snafu::ResultExt;
use socket2::{Domain, Socket, Type};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tracing::warn;
use wind_core::types::TargetAddr;

use crate::{Error, IoSnafu, wire};

fn udp_bind_with_mode(addr: Option<IpAddr>, dual_stack: Option<bool>) -> io::Result<Socket> {
	if let Some(addr) = addr {
		let sock_addr = SocketAddr::new(addr, 0);
		let socket = Socket::new(Domain::for_address(sock_addr), Type::DGRAM, None)?;
		if addr.is_ipv6()
			&& let Some(dual) = dual_stack
		{
			socket.set_only_v6(!dual)?;
		}
		socket.bind(&sock_addr.into())?;
		return socket.set_nonblocking(true).map(|_| socket);
	}

	const V4_UNSPEC: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
	const V6_UNSPEC: SocketAddr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);
	Socket::new(Domain::IPV6, Type::DGRAM, None)
		.and_then(|socket| socket.set_only_v6(false).map(|_| socket))
		.and_then(|socket| socket.bind(&V6_UNSPEC.into()).map(|_| socket))
		.or_else(|_| {
			Socket::new(Domain::IPV4, Type::DGRAM, None).and_then(|socket| socket.bind(&V4_UNSPEC.into()).map(|_| socket))
		})
		.and_then(|socket| socket.set_nonblocking(true).map(|_| socket))
}

pub(crate) async fn open_udp_relay(
	control: &mut (impl AsyncWrite + Unpin),
	peer_bind_ip: Option<IpAddr>,
	reply_ip: IpAddr,
	dual_stack: Option<bool>,
) -> io::Result<Socket> {
	let bound = udp_bind_with_mode(peer_bind_ip, dual_stack).and_then(|socket| {
		let addr = socket
			.local_addr()?
			.as_socket()
			.ok_or_else(|| io::Error::other("invalid UDP relay address"))?;
		Ok((socket, addr.port()))
	});
	match bound {
		Ok((socket, port)) => {
			wire::write_command(control, 0, &SocketAddr::new(reply_ip, port).into()).await?;
			Ok(socket)
		}
		Err(error) => {
			wire::write_command(control, 1, &TargetAddr::IPv4(Ipv4Addr::LOCALHOST, 0)).await?;
			Err(error)
		}
	}
}

/// Serve UDP ASSOCIATE on an authenticated stream positioned after the command.
pub async fn run_udp_proxy<T, F, R>(
	control: T,
	addr: &TargetAddr,
	peer_bind_ip: Option<IpAddr>,
	reply_ip: IpAddr,
	transfer: F,
) -> Result<T, Error>
where
	T: AsyncRead + AsyncWrite + Unpin,
	F: FnOnce(Socket) -> R,
	R: Future<Output = Result<(), Error>>,
{
	run_udp_proxy_with_mode(control, addr, peer_bind_ip, reply_ip, transfer, None).await
}

pub async fn run_udp_proxy_with_mode<T, F, R>(
	mut control: T,
	_addr: &TargetAddr,
	peer_bind_ip: Option<IpAddr>,
	reply_ip: IpAddr,
	transfer: F,
	dual_stack: Option<bool>,
) -> Result<T, Error>
where
	T: AsyncRead + AsyncWrite + Unpin,
	F: FnOnce(Socket) -> R,
	R: Future<Output = Result<(), Error>>,
{
	let socket = open_udp_relay(&mut control, peer_bind_ip, reply_ip, dual_stack)
		.await
		.context(IoSnafu)?;
	tokio::select! {
		_ = control.read_u8() => {}
		Err(error) = transfer(socket) => warn!("while UDP proxying: {error}"),
	}
	Ok(control)
}

#[cfg(test)]
mod tests {
	use std::time::Duration;

	use tokio::io::{AsyncWriteExt, BufStream, duplex};

	use super::*;

	#[tokio::test]
	async fn udp_associate_flushes_reply_and_waits_for_control_close() -> eyre::Result<()> {
		let (server, mut client) = duplex(64);
		let ip = Ipv4Addr::LOCALHOST;
		let addr = TargetAddr::IPv4(ip, 0);
		let (port_tx, port_rx) = tokio::sync::oneshot::channel();
		let association = run_udp_proxy(
			BufStream::new(server),
			&addr,
			Some(ip.into()),
			ip.into(),
			|socket| async move {
				let port = socket.local_addr().unwrap().as_socket().unwrap().port();
				port_tx.send(port).unwrap();
				Ok(())
			},
		);
		tokio::pin!(association);
		tokio::time::timeout(Duration::from_secs(3), async {
			let mut reply = [0; 10];
			tokio::select! {
				_ = &mut association => eyre::bail!("association ended before control closed"),
				result = async { client.read_exact(&mut reply).await?; eyre::Ok(port_rx.await?) } => {
					assert_eq!(&reply[..8], &[5, 0, 0, 1, 127, 0, 0, 1]);
					assert_eq!(u16::from_be_bytes([reply[8], reply[9]]), result?);
				}
			}
			client.shutdown().await?;
			association.await?;
			eyre::Ok(())
		})
		.await?
	}
}
