//! Bounded TLS ClientHello inspection of the proxied TCP payload.

mod config;
#[cfg(test)]
mod tests;
use std::{future::Future, io, pin::Pin, time::Duration};

use bytes::{Buf, Bytes};
pub use config::{Destination, PortSpec, Ports, TlsSniffer, TlsSnifferConfig};
use rustls_pki_types::DnsName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
pub use wind_core::sniff::{Replay, SniffOutcome, SniffResult, TcpSniffer};
use wind_core::{FlowContext, types::TargetAddr};

impl TlsSniffer {
	fn outcome(&self, hello: Option<ClientHello>) -> SniffOutcome {
		match hello.filter(|h| self.accepts(h)) {
			None => SniffOutcome::PassThrough,
			Some(h) if self.overrides_destination() => SniffOutcome::OverrideDestination(h.domain),
			Some(h) => SniffOutcome::RouteByDomain(h.domain),
		}
	}

	pub async fn inspect<S: AsyncRead + AsyncWrite + Unpin>(&self, mut stream: S) -> (SniffOutcome, Replay<S>) {
		let (hello, prefix, read_error) = sniff_reader(&mut stream, self.timeout()).await;
		(self.outcome(hello), Replay::from_parts(stream, prefix, read_error))
	}
}

impl TcpSniffer for TlsSniffer {
	fn overrides_destination(&self) -> bool {
		TlsSniffer::overrides_destination(self)
	}

	fn should_inspect(&self, ctx: &FlowContext) -> bool {
		let (destination, port) = match &ctx.target {
			TargetAddr::IPv4(ip, port) => (Destination::Ip((*ip).into()), *port),
			TargetAddr::IPv6(ip, port) => (Destination::Ip((*ip).into()), *port),
			TargetAddr::Domain(name, port) => (Destination::Domain(name), *port),
		};
		TlsSniffer::should_inspect(self, &ctx.inbound_tag, ctx.source.map(|s| s.ip()), destination, port)
	}

	fn inspect<'a>(
		&'a self,
		reader: &'a mut (dyn AsyncRead + Unpin + Send),
	) -> Pin<Box<dyn Future<Output = SniffResult> + Send + 'a>> {
		Box::pin(async move {
			let (hello, prefix, read_error) = sniff_reader(reader, self.timeout()).await;
			SniffResult {
				outcome: self.outcome(hello),
				prefix,
				read_error,
			}
		})
	}
}

const MAX_PREFIX: usize = 64 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ClientHello {
	pub domain: String,
	pub ech: bool,
}

// The caller only reads again in NeedRecord. Terminal outcomes preserve
// every consumed wire byte, independent of record or TCP segmentation.
enum Progress {
	NeedRecord,
	Identified(ClientHello),
	PassThrough,
}

#[derive(Default)]
struct HelloReader {
	next_record: usize,
	handshake: Vec<u8>,
}

impl HelloReader {
	fn advance(&mut self, wire: &[u8]) -> Progress {
		loop {
			let record = &wire[self.next_record..];
			if record.first().is_some_and(|&ty| ty != 22) || record.get(1).is_some_and(|&major| major != 3) {
				return Progress::PassThrough;
			}
			let Some(&[_, _, _, hi, lo]) = record.first_chunk::<5>() else {
				return Progress::NeedRecord;
			};
			let len = usize::from(u16::from_be_bytes([hi, lo]));
			if !(1..=16384).contains(&len) {
				return Progress::PassThrough;
			}
			let Some(payload) = record.get(5..5 + len) else {
				return Progress::NeedRecord;
			};
			self.next_record += 5 + len;
			self.handshake.extend_from_slice(payload);
			if self.handshake[0] != 1 {
				return Progress::PassThrough;
			}
			if let Some(&[_, a, b, c]) = self.handshake.first_chunk::<4>() {
				let body_len = u32::from_be_bytes([0, a, b, c]) as usize;
				if body_len > MAX_PREFIX - 4 {
					return Progress::PassThrough;
				}
				if let Some(body) = self.handshake.get(4..4 + body_len) {
					return parse_hello(body).map_or(Progress::PassThrough, Progress::Identified);
				}
			}
		}
	}
}

fn take<'a>(input: &mut &'a [u8], size: usize) -> Option<&'a [u8]> {
	let (field, rest) = input.split_at_checked(size)?;
	*input = rest;
	Some(field)
}

fn vector16<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
	let size = input.try_get_u16().ok()?;
	take(input, size.into())
}

fn vector8<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
	let size = input.try_get_u8().ok()?;
	take(input, size.into())
}

fn server_name(mut extension: &[u8]) -> Option<&str> {
	let mut names = vector16(&mut extension)?;
	if !extension.is_empty() {
		return None;
	}
	let mut domain = None;
	while !names.is_empty() {
		let kind = names.try_get_u8().ok()?;
		let name = vector16(&mut names)?;
		if kind == 0 {
			let host = std::str::from_utf8(name).ok()?;
			DnsName::try_from(host).ok()?;
			if host.ends_with('.') || host.parse::<std::net::IpAddr>().is_ok() || domain.replace(host).is_some() {
				return None;
			}
		}
	}
	domain
}

fn parse_hello(mut body: &[u8]) -> Option<ClientHello> {
	if take(&mut body, 34)?[0] != 3 {
		return None;
	} // legacy_version and random
	let session = vector8(&mut body)?;
	let ciphers = vector16(&mut body)?;
	let compression = vector8(&mut body)?;
	if session.len() > 32 || ciphers.is_empty() || ciphers.len() & 1 != 0 || !compression.contains(&0) {
		return None;
	}
	let mut extensions = vector16(&mut body)?;
	if !body.is_empty() {
		return None;
	}
	let mut domain = None;
	let mut ech = false;
	while !extensions.is_empty() {
		let kind = extensions.try_get_u16().ok()?;
		let data = vector16(&mut extensions)?;
		match kind {
			0 if domain.is_some() => return None,
			0 => domain = Some(server_name(data)?),
			0xfe0d => ech = true,
			_ => {}
		}
	}
	Some(ClientHello {
		domain: domain?.to_ascii_lowercase(),
		ech,
	})
}

async fn sniff_reader<R: AsyncRead + Unpin + ?Sized>(
	reader: &mut R,
	timeout: Duration,
) -> (Option<ClientHello>, Bytes, Option<io::Error>) {
	let mut prefix = Vec::new();
	let (hello, read_error) = match tokio::time::timeout(timeout, read_hello(reader, &mut prefix)).await {
		Ok(Ok(hello)) => (hello, None),
		Ok(Err(error)) => (None, Some(error)),
		Err(_) => (None, None),
	};
	(hello, prefix.into(), read_error)
}

async fn read_hello<R: AsyncRead + Unpin + ?Sized>(stream: &mut R, prefix: &mut Vec<u8>) -> io::Result<Option<ClientHello>> {
	let mut reader = HelloReader::default();
	let mut buffer = [0; 2048];
	while prefix.len() < MAX_PREFIX {
		let limit = buffer.len().min(MAX_PREFIX - prefix.len());
		let n = stream.read(&mut buffer[..limit]).await?;
		if n == 0 {
			break;
		}
		prefix.extend_from_slice(&buffer[..n]);
		match reader.advance(prefix) {
			Progress::NeedRecord => continue,
			Progress::Identified(hello) => return Ok(Some(hello)),
			Progress::PassThrough => break,
		}
	}
	Ok(None)
}
