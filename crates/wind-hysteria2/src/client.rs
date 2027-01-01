use std::{future::poll_fn, net::SocketAddr, num::NonZeroU64, sync::Arc, time::Duration};

use bytes::Bytes;
use eyre::WrapErr;
use http::{HeaderValue, Request};
use quinn_congestions::brutal::BrutalConfig;
use tokio::{
	io::{AsyncWriteExt, join},
	net::lookup_host,
	sync::Mutex,
	time::timeout,
};
use wind_core::{
	AppContext, Outbound, RoutedFlow,
	io::copy_flushed,
	tcp::AbstractTcpStream,
	types::TargetAddr,
	udp::{DatagramReceiver, UdpStream},
};
use wind_quic::{
	ClientTlsConfig, QuicConnection, TransportConfig,
	h3_adapter::client_connection,
	quinn::{QuinnClient, QuinnConnection, QuinnRecv, QuinnSend, client_bind_addr},
};

use crate::{
	bandwidth::negotiated_upload,
	udp::{self, Sessions},
	wire,
};

const SETUP_TIMEOUT: Duration = Duration::from_secs(10);

pub struct Hysteria2Options {
	server: TargetAddr,
	tls: ClientTlsConfig,
	auth: HeaderValue,
	upload_bytes_per_second: u64,
	download_bytes_per_second: u64,
	disable_loss_compensation: bool,
}

impl Hysteria2Options {
	pub fn new(server: TargetAddr, password: String, sni: Option<String>, skip_cert_verify: bool) -> eyre::Result<Self> {
		let (host, port) = match &server {
			TargetAddr::Domain(host, port) => (host.clone(), *port),
			TargetAddr::IPv4(ip, port) => (ip.to_string(), *port),
			TargetAddr::IPv6(ip, port) => (ip.to_string(), *port),
		};
		eyre::ensure!(!host.is_empty() && port != 0, "invalid Hysteria 2 server address");
		let mut tls = ClientTlsConfig::new(sni.unwrap_or(host));
		eyre::ensure!(!tls.server_name.is_empty(), "empty Hysteria 2 server name");
		tls.verify_certificate = !skip_cert_verify;
		eyre::ensure!(!password.is_empty(), "empty Hysteria 2 authentication");
		let mut auth = HeaderValue::from_str(&password).wrap_err("invalid Hysteria 2 authentication header")?;
		auth.set_sensitive(true);
		Ok(Self {
			server,
			tls,
			auth,
			upload_bytes_per_second: 0,
			download_bytes_per_second: 0,
			disable_loss_compensation: false,
		})
	}

	/// Per-direction bandwidth in bytes per second. Zero selects automatic
	/// control.
	pub fn with_bandwidth(
		mut self,
		upload_bytes_per_second: u64,
		download_bytes_per_second: u64,
		disable_loss_compensation: bool,
	) -> Self {
		self.upload_bytes_per_second = upload_bytes_per_second;
		self.download_bytes_per_second = download_bytes_per_second;
		self.disable_loss_compensation = disable_loss_compensation;
		self
	}
}

/// An authenticated client connection shared by TCP streams and UDP
/// associations.
pub struct Hysteria2Session {
	conn: QuinnConnection,
	udp: Option<Arc<Sessions>>,
}

impl Hysteria2Session {
	pub fn supports_udp(&self) -> bool {
		self.udp.is_some()
	}

	pub async fn open_tcp(&self, target: &TargetAddr) -> eyre::Result<tokio::io::Join<QuinnRecv, QuinnSend>> {
		timeout(SETUP_TIMEOUT, async {
			let (mut send, mut recv) = self.conn.open_bi().await?;
			send.write_all(&wire::tcp_request(target)?).await?;
			wire::tcp_response(&mut recv).await?;
			eyre::Ok(join(recv, send))
		})
		.await
		.wrap_err("Hysteria 2 TCP request timed out")?
	}

	/// Cap each outgoing datagram at the smaller of this limit and the current
	/// path limit.
	pub async fn relay_udp(&self, stream: UdpStream<impl DatagramReceiver>, datagram_limit: usize) -> eyre::Result<()> {
		let routes = self
			.udp
			.as_ref()
			.ok_or_else(|| eyre::eyre!("Hysteria 2 server does not support UDP relay"))?;
		udp::relay(&self.conn, routes, stream, datagram_limit).await
	}
}

impl Drop for Hysteria2Session {
	fn drop(&mut self) {
		self.conn.close(0x100, b"");
	}
}

pub struct Hysteria2Outbound {
	ctx: Arc<AppContext>,
	opts: Hysteria2Options,
	current: Mutex<Option<Arc<Hysteria2Session>>>,
}

impl Hysteria2Outbound {
	pub fn new(ctx: Arc<AppContext>, opts: Hysteria2Options) -> Self {
		Self {
			ctx,
			opts,
			current: Mutex::new(None),
		}
	}

	/// Reuse an authenticated connection or dial using the caller's DNS, TLS
	/// and socket policy. Install the supplied congestion controller before
	/// starting the QUIC handshake.
	pub async fn session_with<F, Fut, E>(&self, dial: F) -> eyre::Result<Arc<Hysteria2Session>>
	where
		F: FnOnce(Option<Arc<BrutalConfig>>) -> Fut,
		Fut: Future<Output = Result<QuinnConnection, E>>,
		E: Into<eyre::Report>,
	{
		let mut current = self.current.lock().await;
		if let Some(session) = current.as_ref()
			&& session.conn.close_reason().is_none()
		{
			return Ok(session.clone());
		}
		let brutal =
			(self.opts.upload_bytes_per_second != 0).then(|| Arc::new(BrutalConfig::new(self.opts.disable_loss_compensation)));
		let conn = dial(brutal.clone()).await.map_err(Into::into)?;
		let session = Arc::new(
			timeout(SETUP_TIMEOUT, self.authenticate(conn, brutal))
				.await
				.wrap_err("Hysteria 2 authentication timed out")??,
		);
		*current = Some(session.clone());
		Ok(session)
	}

	async fn session(&self) -> eyre::Result<Arc<Hysteria2Session>> {
		self.session_with(|brutal| self.dial(brutal)).await
	}

	async fn dial(&self, brutal: Option<Arc<BrutalConfig>>) -> eyre::Result<QuinnConnection> {
		let peers: Vec<SocketAddr> = match &self.opts.server {
			TargetAddr::Domain(host, port) => timeout(SETUP_TIMEOUT, lookup_host((host.as_str(), *port))).await??.collect(),
			TargetAddr::IPv4(ip, port) => vec![SocketAddr::from((*ip, *port))],
			TargetAddr::IPv6(ip, port) => vec![SocketAddr::from((*ip, *port))],
		};
		let mut last = eyre::eyre!("Hysteria 2 server has no addresses");
		for peer in peers {
			let dial = async {
				let client = QuinnClient::new_bound_with_controller(
					&self.opts.tls,
					&TransportConfig::default(),
					client_bind_addr(peer),
					brutal.as_ref().map(|cfg| cfg.clone() as _),
				)
				.await?;
				client.connect(peer).await
			};
			let conn = match timeout(SETUP_TIMEOUT, dial).await {
				Ok(Ok(conn)) => conn,
				Ok(Err(error)) => {
					last = error.into();
					continue;
				}
				Err(error) => {
					last = error.into();
					continue;
				}
			};
			return Ok(conn);
		}
		Err(last.wrap_err("connecting to Hysteria 2 server"))
	}

	async fn authenticate(&self, conn: QuinnConnection, brutal: Option<Arc<BrutalConfig>>) -> eyre::Result<Hysteria2Session> {
		let (mut driver, mut sender) = h3::client::builder()
			.build::<_, _, Bytes>(client_connection(conn.clone()))
			.await?;
		let request = Request::post("https://hysteria/auth")
			.header("hysteria-auth", self.opts.auth.clone())
			.header("hysteria-cc-rx", self.opts.download_bytes_per_second)
			.body(())?;
		let response = tokio::select! {
			result = async {
				let mut stream = sender.send_request(request).await?;
				stream.finish().await?;
				stream.recv_response().await
			} => result?,
			error = poll_fn(|cx| driver.poll_close(cx)) => return Err(error.into()),
		};
		if response.status().as_u16() != 233 {
			conn.close(0x101, b"authentication failed");
			eyre::bail!("Hysteria 2 authentication rejected (HTTP {})", response.status().as_u16());
		}
		if let Some(cfg) = brutal
			&& let Some(rate) = NonZeroU64::new(negotiated_upload(
				self.opts.upload_bytes_per_second,
				server_rx(response.headers().get("hysteria-cc-rx")),
			)) {
			cfg.activate(rate)
				.map_err(|_| eyre::eyre!("Hysteria 2 upload rate already negotiated"))?;
		}
		let supports_udp = response
			.headers()
			.get("hysteria-udp")
			.is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"true"));
		let udp = (supports_udp && conn.max_datagram_size().is_some()).then(|| Arc::new(Sessions::default()));
		let routes = udp.clone();
		let transport = conn.clone();
		let token = self.ctx.child_token();
		self.ctx.spawn(async move {
			// Dropping the last request sender closes the HTTP/3 connection.
			let _sender = sender;
			let datagrams = async {
				if let Some(routes) = routes {
					while let Ok(frame) = transport.read_datagram().await {
						routes.dispatch(frame);
					}
				} else {
					transport.closed().await;
				}
			};
			tokio::select! {
				_ = token.cancelled() => {},
				_ = poll_fn(|cx| driver.poll_close(cx)) => {},
				_ = datagrams => {},
			}
			transport.close(0x100, b"");
		});
		Ok(Hysteria2Session { conn, udp })
	}
}

fn server_rx(header: Option<&HeaderValue>) -> Option<u64> {
	let value = header.and_then(|v| v.to_str().ok()).unwrap_or("");
	if value == "auto" {
		None
	} else {
		// Hysteria reads an unsigned decimal, treating a missing or malformed
		// limit as zero.
		Some(if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
			0
		} else {
			value.parse().unwrap_or(u64::MAX)
		})
	}
}

impl Outbound for Hysteria2Outbound {
	async fn handle_tcp<S: AbstractTcpStream + 'static>(&self, ctx: RoutedFlow, local: S) -> eyre::Result<()> {
		let relay = async {
			let session = self.session().await?;
			let (recv, send) = session.open_tcp(ctx.forward_target()).await?.into_inner();
			let (read, write) = tokio::io::split(local);
			tokio::try_join!(
				copy_flushed(read, send, usize::MAX, None),
				copy_flushed(recv, write, usize::MAX, None),
			)?;
			Ok(())
		};
		tokio::select! { _ = self.ctx.cancelled() => Ok(()), result = relay => result }
	}

	async fn handle_udp<R: DatagramReceiver>(&self, _ctx: RoutedFlow, stream: UdpStream<R>) -> eyre::Result<()> {
		let relay = async {
			let session = self.session().await?;
			session.relay_udp(stream, 1200).await
		};
		tokio::select! { _ = self.ctx.cancelled() => Ok(()), result = relay => result }
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn negotiates_upload_from_auth_response() {
		for (header, limit, expected) in [
			(None, 100, 100),
			(Some("auto"), 100, 0),
			(Some("0"), 100, 100),
			(Some("60"), 100, 60),
			(Some("150"), 100, 100),
			(Some("60"), 0, 0),
			(Some("invalid"), 100, 100),
			(Some("+1"), 100, 100),
		] {
			let value = header.map(HeaderValue::from_static);
			assert_eq!(negotiated_upload(limit, server_rx(value.as_ref())), expected);
		}
	}
}
