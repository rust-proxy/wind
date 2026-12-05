use std::{future::poll_fn, net::SocketAddr, sync::Arc, time::Duration};

use async_trait::async_trait;
use bytes::Bytes;
use eyre::WrapErr;
use http::{HeaderValue, Request};
use tokio::{
	io::{AsyncWriteExt, copy_bidirectional, join},
	net::lookup_host,
	sync::Mutex,
	time::timeout,
};
use wind_core::{AppContext, FlowContext, Outbound, tcp::AbstractTcpStream, types::TargetAddr, udp::UdpStream};
use wind_quic::{
	ClientTlsConfig, QuicConnection, TransportConfig,
	h3_adapter::client_connection,
	quinn::{QuinnClient, QuinnConnection, client_bind_addr},
};

use crate::{
	udp::{self, Sessions},
	wire,
};

const SETUP_TIMEOUT: Duration = Duration::from_secs(10);

pub struct Hysteria2Options {
	server: TargetAddr,
	tls: ClientTlsConfig,
	auth: HeaderValue,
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
		Ok(Self { server, tls, auth })
	}
}

struct Session {
	conn: QuinnConnection,
	udp: Option<Arc<Sessions>>,
}

impl Drop for Session {
	fn drop(&mut self) {
		self.conn.close(0x100, b"");
	}
}

pub struct Hysteria2Outbound {
	ctx: Arc<AppContext>,
	opts: Hysteria2Options,
	current: Mutex<Option<Arc<Session>>>,
}

impl Hysteria2Outbound {
	pub fn new(ctx: Arc<AppContext>, opts: Hysteria2Options) -> Self {
		Self {
			ctx,
			opts,
			current: Mutex::new(None),
		}
	}

	async fn session(&self) -> eyre::Result<Arc<Session>> {
		let mut current = self.current.lock().await;
		if let Some(session) = current.as_ref()
			&& session.conn.inner().close_reason().is_none()
		{
			return Ok(session.clone());
		}
		let peers: Vec<SocketAddr> = match &self.opts.server {
			TargetAddr::Domain(host, port) => timeout(SETUP_TIMEOUT, lookup_host((host.as_str(), *port))).await??.collect(),
			TargetAddr::IPv4(ip, port) => vec![SocketAddr::from((*ip, *port))],
			TargetAddr::IPv6(ip, port) => vec![SocketAddr::from((*ip, *port))],
		};
		let mut last = eyre::eyre!("Hysteria 2 server has no addresses");
		for peer in peers {
			let dial = async {
				let client =
					QuinnClient::new_bound(&self.opts.tls, &TransportConfig::default(), client_bind_addr(peer)).await?;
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
			let session = Arc::new(
				timeout(SETUP_TIMEOUT, self.authenticate(conn))
					.await
					.wrap_err("Hysteria 2 authentication timed out")??,
			);
			*current = Some(session.clone());
			return Ok(session);
		}
		Err(last.wrap_err("connecting to Hysteria 2 server"))
	}

	async fn authenticate(&self, conn: QuinnConnection) -> eyre::Result<Session> {
		let (mut driver, mut sender) = h3::client::builder()
			.build::<_, _, Bytes>(client_connection(conn.clone()))
			.await?;
		let request = Request::post("https://hysteria/auth")
			.header("hysteria-auth", self.opts.auth.clone())
			.header("hysteria-cc-rx", "0")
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
		let supports_udp = response
			.headers()
			.get("hysteria-udp")
			.is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"true"));
		let udp = (supports_udp && conn.max_datagram_size().is_some()).then(|| Arc::new(Sessions::default()));
		let routes = udp.clone();
		let transport = conn.clone();
		let token = self.ctx.token.clone();
		self.ctx.tasks.spawn(async move {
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
		Ok(Session { conn, udp })
	}
}

#[async_trait]
impl Outbound for Hysteria2Outbound {
	async fn handle_tcp(&self, ctx: FlowContext, mut local: Box<dyn AbstractTcpStream>) -> eyre::Result<()> {
		let relay = async {
			let session = self.session().await?;
			let mut remote = timeout(SETUP_TIMEOUT, async {
				let (mut send, mut recv) = session.conn.open_bi().await?;
				send.write_all(&wire::tcp_request(&ctx.target)?).await?;
				wire::tcp_response(&mut recv).await?;
				eyre::Ok(join(recv, send))
			})
			.await
			.wrap_err("Hysteria 2 TCP request timed out")??;
			copy_bidirectional(&mut local, &mut remote).await?;
			Ok(())
		};
		tokio::select! { _ = self.ctx.token.cancelled() => Ok(()), result = relay => result }
	}

	async fn handle_udp(&self, _ctx: FlowContext, stream: UdpStream) -> eyre::Result<()> {
		let relay = async {
			let session = self.session().await?;
			let routes = session
				.udp
				.as_ref()
				.ok_or_else(|| eyre::eyre!("Hysteria 2 server does not support UDP relay"))?;
			udp::relay(&session.conn, routes, stream).await
		};
		tokio::select! { _ = self.ctx.token.cancelled() => Ok(()), result = relay => result }
	}
}
