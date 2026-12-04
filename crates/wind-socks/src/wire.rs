//! Stream framing reads exactly one message, leaving application data on the
//! socket.
use std::{
	io,
	net::{Ipv4Addr, Ipv6Addr},
};

use tokio::{
	io::{AsyncReadExt, AsyncWrite, AsyncWriteExt},
	net::TcpStream,
};
use vest_lib::prelude::{Parser, Prepare, SerializerExt};
use wind_core::types::TargetAddr;

include!(concat!(env!("OUT_DIR"), "/socks.rs"));
use generated::*;

mod udp_frame;

fn invalid() -> io::Error {
	io::Error::new(io::ErrorKind::InvalidData, "invalid SOCKS frame")
}

macro_rules! encode {
	($fmt:expr, $value:expr) => {{
		let value = $value;
		let len = $fmt.prepare(&value).map_err(|_| invalid())?;
		let mut bytes = vec![0; len];
		$fmt.serialize(&value, &mut bytes);
		Ok::<_, io::Error>(bytes)
	}};
}

fn octets(data: &[u8]) -> io::Result<OctetString<'_>> {
	if data.is_empty() {
		return Err(invalid());
	}
	Ok(OctetString {
		length: data.len().try_into().map_err(|_| invalid())?,
		data,
	})
}

fn with_address<T>(target: &TargetAddr, f: impl FnOnce(Address<'_>) -> io::Result<T>) -> io::Result<T> {
	match target {
		TargetAddr::IPv4(ip, port) => f(Address {
			tag: AddressTag::Ipv4,
			host: AddressHost::Ipv4(&ip.octets()),
			port: *port,
		}),
		TargetAddr::IPv6(ip, port) => f(Address {
			tag: AddressTag::Ipv6,
			host: AddressHost::Ipv6(&ip.octets()),
			port: *port,
		}),
		TargetAddr::Domain(name, port) => f(Address {
			tag: AddressTag::Domain,
			host: AddressHost::Domain(octets(name.as_bytes())?),
			port: *port,
		}),
	}
}

fn target(addr: Address<'_>) -> io::Result<TargetAddr> {
	Ok(match addr.host {
		AddressHost::Ipv4(bytes) => {
			TargetAddr::IPv4(Ipv4Addr::from(<[u8; 4]>::try_from(bytes).map_err(|_| invalid())?), addr.port)
		}
		AddressHost::Ipv6(bytes) => {
			TargetAddr::IPv6(Ipv6Addr::from(<[u8; 16]>::try_from(bytes).map_err(|_| invalid())?), addr.port)
		}
		AddressHost::Domain(name) if !name.data.is_empty() => {
			TargetAddr::Domain(std::str::from_utf8(name.data).map_err(|_| invalid())?.to_owned(), addr.port)
		}
		_ => return Err(invalid()),
	})
}

#[rustfmt::skip]
pub(super) fn udp_header(addr: &TargetAddr) -> io::Result<Vec<u8>> {
	/* Keep io::Error construction in this adapter.
	 * Origin Rust: with_address(addr, |target| encode!(UdpHeaderFmt, UdpHeader { reserved: 0, frag: 0, target }))
	 */
	with_address(addr, |target| udp_frame::encode(target).map_err(|_| invalid()))
}

#[rustfmt::skip]
pub(super) fn parse_udp(bytes: &[u8]) -> io::Result<(u8, TargetAddr, &[u8])> {
	/* Vest establishes the slice bounds before borrowing the payload.
	 * Origin Rust: let (used, header) = UdpHeaderFmt.parse(&bytes).map_err(|_| invalid())?;
	 * Ok((header.frag, target(header.target)?, &bytes[used..]))
	 */
	let (header, payload) = udp_frame::split(bytes).map_err(|_| invalid())?;
	Ok((header.frag, target(header.target)?, payload))
}

async fn append(stream: &mut TcpStream, buf: &mut Vec<u8>, len: usize) -> io::Result<()> {
	let start = buf.len();
	buf.resize(start + len, 0);
	stream.read_exact(&mut buf[start..]).await?;
	Ok(())
}

pub(super) async fn read_command(stream: &mut TcpStream) -> io::Result<(u8, TargetAddr)> {
	let mut buf = vec![0; 4];
	stream.read_exact(&mut buf).await?;
	let len = match buf[3] {
		1 => 4,
		4 => 16,
		3 => {
			let len = stream.read_u8().await?;
			buf.push(len);
			usize::from(len)
		}
		_ => return Err(io::Error::new(io::ErrorKind::Unsupported, "unknown SOCKS address type")),
	};
	append(stream, &mut buf, len + 2).await?;
	let (_, frame) = CommandFmt.parse(&buf.as_slice()).map_err(|_| invalid())?;
	Ok((frame.code, target(frame.target)?))
}

pub(super) async fn write_command(stream: &mut (impl AsyncWrite + Unpin), code: u8, addr: &TargetAddr) -> io::Result<()> {
	let bytes = with_address(addr, |target| {
		encode!(
			CommandFmt,
			Command {
				version: 5,
				reserved: 0,
				code,
				target
			}
		)
	})?;
	stream.write_all(&bytes).await?;
	stream.flush().await
}

pub(super) async fn select_method(stream: &mut TcpStream, method: u8) -> io::Result<()> {
	let mut buf = vec![0; 2];
	stream.read_exact(&mut buf).await?;
	let len = usize::from(buf[1]);
	append(stream, &mut buf, len).await?;
	let (_, req) = GreetingFmt.parse(&buf.as_slice()).map_err(|_| invalid())?;
	let method = if req.methods.data.contains(&method) { method } else { 0xff };
	stream
		.write_all(&encode!(SelectionFmt, Selection { version: 5, method })?)
		.await?;
	if method == 0xff {
		return Err(invalid());
	}
	Ok(())
}

pub(super) async fn read_credentials(stream: &mut TcpStream) -> io::Result<(String, String)> {
	let mut buf = vec![0; 2];
	stream.read_exact(&mut buf).await?;
	let len = usize::from(buf[1]);
	append(stream, &mut buf, len + 1).await?;
	let plen = usize::from(buf[2 + len]);
	append(stream, &mut buf, plen).await?;
	let (_, req) = CredentialsFmt.parse(&buf.as_slice()).map_err(|_| invalid())?;
	let string = |s: &[u8]| {
		std::str::from_utf8(s)
			.ok()
			.filter(|v| !v.is_empty())
			.map(str::to_owned)
			.ok_or_else(invalid)
	};
	Ok((string(req.username.data)?, string(req.password.data)?))
}

pub(super) async fn auth_status(stream: &mut TcpStream, accepted: bool) -> io::Result<()> {
	stream
		.write_all(&encode!(
			AuthReplyFmt,
			AuthReply {
				version: 1,
				status: u8::from(!accepted)
			}
		)?)
		.await
}

pub(super) async fn client_request(
	stream: &mut TcpStream,
	auth: Option<(&str, &str)>,
	code: u8,
	addr: &TargetAddr,
) -> io::Result<TargetAddr> {
	let methods: &[u8] = if auth.is_some() { &[0, 2] } else { &[0] };
	stream
		.write_all(&encode!(
			GreetingFmt,
			Greeting {
				version: 5,
				methods: octets(methods)?
			}
		)?)
		.await?;
	let mut reply = [0; 2];
	stream.read_exact(&mut reply).await?;
	let (_, selection) = SelectionFmt.parse(&reply.as_slice()).map_err(|_| invalid())?;
	match (selection.method, auth) {
		(0, _) => {}
		(2, Some((user, pass))) => {
			let bytes = encode!(
				CredentialsFmt,
				Credentials {
					version: 1,
					username: octets(user.as_bytes())?,
					password: octets(pass.as_bytes())?
				}
			)?;
			stream.write_all(&bytes).await?;
			stream.read_exact(&mut reply).await?;
			let (_, result) = AuthReplyFmt.parse(&reply.as_slice()).map_err(|_| invalid())?;
			if result.status != 0 {
				return Err(io::Error::new(
					io::ErrorKind::PermissionDenied,
					"SOCKS authentication rejected",
				));
			}
		}
		_ => return Err(io::Error::new(io::ErrorKind::PermissionDenied, "SOCKS method rejected")),
	}
	write_command(stream, code, addr).await?;
	let (status, bound) = read_command(stream).await?;
	if status != 0 {
		return Err(io::Error::other(format!("SOCKS request rejected (REP={status})")));
	}
	Ok(bound)
}

async fn nul_string(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
	let mut value = Vec::new();
	loop {
		let byte = stream.read_u8().await?;
		if byte == 0 {
			return Ok(value);
		}
		if value.len() == 255 {
			return Err(invalid());
		}
		value.push(byte);
	}
}

pub(super) async fn read_v4(stream: &mut TcpStream) -> io::Result<TargetAddr> {
	let mut buf = [0; 8];
	stream.read_exact(&mut buf).await?;
	let (_, req) = V4RequestFmt.parse(&buf.as_slice()).map_err(|_| invalid())?;
	if req.code != 1 {
		return Err(invalid());
	}
	let _userid = nul_string(stream).await?;
	let ip: [u8; 4] = req.ip.try_into().map_err(|_| invalid())?;
	if ip[..3] == [0, 0, 0] && ip[3] != 0 {
		let name = String::from_utf8(nul_string(stream).await?).map_err(|_| invalid())?;
		if name.is_empty() {
			return Err(invalid());
		}
		Ok(TargetAddr::Domain(name, req.port))
	} else {
		Ok(TargetAddr::IPv4(ip.into(), req.port))
	}
}

pub(super) async fn v4_status(stream: &mut TcpStream, accepted: bool) -> io::Result<()> {
	let bytes = encode!(
		V4ReplyFmt,
		V4Reply {
			version: 0,
			status: if accepted { 90 } else { 91 },
			port: 0,
			ip: &[0; 4]
		}
	)?;
	stream.write_all(&bytes).await
}
