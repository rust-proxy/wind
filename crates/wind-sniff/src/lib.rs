//! Bounded TLS ClientHello inspection of the proxied TCP payload.

mod config;
#[cfg(test)]
mod tests;
use std::{
	io,
	pin::Pin,
	task::{Context, Poll},
	time::Duration,
};

use bytes::{Buf, Bytes};
pub use config::{Destination, PortSpec, Ports, TlsSniffer, TlsSnifferConfig};
use rustls_pki_types::DnsName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

/// How the dispatcher should use the observed ClientHello.
pub enum SniffOutcome {
	PassThrough,
	RouteByDomain(String),
	OverrideDestination(String),
}

impl TlsSniffer {
	pub async fn inspect<S: AsyncRead + AsyncWrite + Unpin>(&self, stream: S) -> (SniffOutcome, Replay<S>) {
		let (hello, stream) = sniff(stream, self.timeout()).await;
		let outcome = match hello.filter(|h| self.accepts(h)) {
			None => SniffOutcome::PassThrough,
			Some(h) if self.overrides_destination() => SniffOutcome::OverrideDestination(h.domain),
			Some(h) => SniffOutcome::RouteByDomain(h.domain),
		};
		(outcome, stream)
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

async fn sniff<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S, timeout: Duration) -> (Option<ClientHello>, Replay<S>) {
	let mut prefix = Vec::new();
	let (hello, read_error) = match tokio::time::timeout(timeout, read_hello(&mut stream, &mut prefix)).await {
		Ok(Ok(hello)) => (hello, None),
		Ok(Err(error)) => (None, Some(error)),
		Err(_) => (None, None),
	};
	(
		hello,
		Replay {
			prefix: prefix.into(),
			read_error,
			stream,
		},
	)
}

async fn read_hello(stream: &mut (impl AsyncRead + Unpin), prefix: &mut Vec<u8>) -> io::Result<Option<ClientHello>> {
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

/// Replays bytes and errors consumed during inspection, forwarding writes and
/// half-closes directly.
pub struct Replay<S> {
	prefix: Bytes,
	read_error: Option<io::Error>,
	stream: S,
}

impl<S> Replay<S> {
	/// Use the same stream type without inspecting or buffering any bytes.
	pub fn passthrough(stream: S) -> Self {
		Self {
			prefix: Bytes::new(),
			read_error: None,
			stream,
		}
	}
}

impl<S: AsyncRead + Unpin> AsyncRead for Replay<S> {
	fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
		if buf.remaining() == 0 {
			return Poll::Ready(Ok(()));
		}
		if self.prefix.is_empty() {
			if let Some(error) = self.read_error.take() {
				return Poll::Ready(Err(error));
			}
			return Pin::new(&mut self.stream).poll_read(cx, buf);
		}
		let n = self.prefix.len().min(buf.remaining());
		buf.put_slice(&self.prefix[..n]);
		self.prefix.advance(n);
		if self.prefix.is_empty() {
			self.prefix = Bytes::new();
		}
		Poll::Ready(Ok(()))
	}
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Replay<S> {
	fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
		Pin::new(&mut self.stream).poll_write(cx, buf)
	}

	fn is_write_vectored(&self) -> bool {
		self.stream.is_write_vectored()
	}

	fn poll_write_vectored(
		mut self: Pin<&mut Self>,
		cx: &mut Context<'_>,
		bufs: &[io::IoSlice<'_>],
	) -> Poll<io::Result<usize>> {
		Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
	}

	fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
		Pin::new(&mut self.stream).poll_flush(cx)
	}

	fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
		Pin::new(&mut self.stream).poll_shutdown(cx)
	}
}
