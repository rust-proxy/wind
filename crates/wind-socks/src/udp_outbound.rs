//! SOCKS5 UDP ASSOCIATE transport, independent of any QUIC implementation.

use std::{collections::HashSet, net::SocketAddr, time::Duration};

use eyre::WrapErr;
use tokio::{
	io::AsyncReadExt,
	net::{TcpStream, UdpSocket},
};
use tokio_util::sync::CancellationToken;
use wind_core::{
	types::TargetAddr,
	udp::{DatagramReceiver, UdpPacket, UdpStream, recv_datagram},
};

use crate::{action::SocksOutboundOpts, wire};

const BUFFER_SIZE: usize = 65536;
const MAX_TARGETS: usize = 4096;

/// UDP-specific options. Existing TCP construction does not need these fields.
#[derive(Clone, Debug, Default)]
pub struct SocksUdpOptions {
	pub timeout: Duration = Duration::from_secs(8),
	pub buffer_size: usize = 2048,
	pub reconnect: bool = false,
	pub initial_backoff: Duration = Duration::from_millis(500),
	pub max_backoff: Duration = Duration::from_secs(30),
}

impl SocksUdpOptions {
	pub fn validate(&self) -> eyre::Result<()> {
		if self.timeout.is_zero() {
			eyre::bail!("SOCKS5 UDP setup timeout must be positive");
		}
		if self.reconnect && (self.initial_backoff.is_zero() || self.max_backoff.is_zero()) {
			eyre::bail!("SOCKS5 UDP reconnect backoff must be positive");
		}
		Ok(())
	}
}

pub(crate) fn authentication(opts: &SocksOutboundOpts) -> eyre::Result<Option<(&str, &str)>> {
	match (&opts.username, &opts.password) {
		(Some(username), Some(password)) if (1..=255).contains(&username.len()) && (1..=255).contains(&password.len()) => {
			Ok(Some((username.as_str(), password.as_str())))
		}
		(None, None) => Ok(None),
		_ => eyre::bail!("SOCKS5 username and password must be configured together and each contain 1 to 255 bytes"),
	}
}

struct Association {
	control: TcpStream,
	udp: UdpSocket,
}

impl Association {
	async fn connect(opts: &SocksOutboundOpts) -> eyre::Result<Self> {
		let auth = authentication(opts)?;
		let mut control = TcpStream::connect(&opts.addr)
			.await
			.wrap_err("SOCKS5 control connection failed")?;
		let peer = control.peer_addr()?;
		let unspecified: SocketAddr = if peer.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }.parse()?;
		let bound = wire::client_request(&mut control, auth, 3, &unspecified.into())
			.await
			.wrap_err("SOCKS5 UDP ASSOCIATE failed")?;
		let mut relay = match bound {
			TargetAddr::IPv4(ip, port) => SocketAddr::new(ip.into(), port),
			TargetAddr::IPv6(ip, port) => SocketAddr::new(ip.into(), port),
			TargetAddr::Domain(host, port) => tokio::net::lookup_host((host.as_str(), port))
				.await?
				.next()
				.ok_or_else(|| eyre::eyre!("SOCKS5 UDP relay has no address"))?,
		};
		if relay.port() == 0 {
			eyre::bail!("SOCKS5 UDP relay port must be nonzero");
		}
		if relay.ip().is_unspecified() {
			relay.set_ip(peer.ip());
		}
		let bind = if relay.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
		let udp = UdpSocket::bind(bind).await?;
		udp.connect(relay).await?;
		Ok(Self { control, udp })
	}
}

async fn associate(opts: &SocksOutboundOpts, udp: &SocksUdpOptions) -> eyre::Result<Association> {
	tokio::time::timeout(udp.timeout, Association::connect(opts))
		.await
		.wrap_err("SOCKS5 UDP setup timed out")?
}

pub(crate) async fn run(
	opts: &SocksOutboundOpts,
	udp: &SocksUdpOptions,
	token: &CancellationToken,
	mut stream: UdpStream<impl DatagramReceiver>,
) -> eyre::Result<()> {
	udp.validate()?;
	authentication(opts)?;
	// Dropping this future also drops the control connection, UDP socket and
	// all reconnect state. No association tasks outlive the owning stream.
	let replies = stream.tx.clone();
	let transfer = async {
		enum AssociationState {
			Relaying(Association),
			Reconnecting { backoff: Duration },
		}
		let mut state = AssociationState::Relaying(associate(opts, udp).await?);
		loop {
			state = match state {
				AssociationState::Relaying(mut association) => {
					match relay(&mut association, &mut stream, udp.buffer_size).await {
						Ok(()) => return Ok(()),
						Err(error) if !udp.reconnect => return Err(error),
						Err(error) => tracing::warn!(%error, "SOCKS5 UDP association lost"),
					}
					AssociationState::Reconnecting {
						backoff: udp.initial_backoff.min(udp.max_backoff),
					}
				}
				AssociationState::Reconnecting { backoff } => {
					let attempt = async {
						tokio::time::sleep(backoff).await;
						associate(opts, udp).await
					};
					tokio::pin!(attempt);
					let result = loop {
						tokio::select! {
							result = &mut attempt => break result,
							packet = stream.rx.recv() => {
								// Discard traffic while disconnected. Closing the input ends retries.
								if packet.is_none() { return Ok(()); }
							},
						}
					};
					match result {
						Ok(next) => AssociationState::Relaying(next),
						Err(error) => {
							tracing::warn!(%error, "SOCKS5 UDP reconnect failed");
							AssociationState::Reconnecting {
								backoff: backoff.saturating_mul(2).min(udp.max_backoff),
							}
						}
					}
				}
			};
		}
	};
	tokio::select! {
		_ = token.cancelled() => Ok(()),
		_ = replies.closed() => Ok(()),
		result = transfer => result,
	}
}

// A remote resolver may return an IP even when the request used a domain.
// Trust only the negotiated relay; never resolve that domain locally to check
// it.
fn accepts_reply(targets: &HashSet<TargetAddr>, source: &TargetAddr) -> bool {
	targets.contains(source)
		|| targets.iter().any(|target| match (target, source) {
			(TargetAddr::Domain(_, expected), TargetAddr::IPv4(_, port) | TargetAddr::IPv6(_, port)) => expected == port,
			_ => false,
		})
}

async fn relay(
	association: &mut Association,
	stream: &mut UdpStream<impl DatagramReceiver>,
	buffer_hint: usize,
) -> eyre::Result<()> {
	let capacity = buffer_hint.clamp(2048, BUFFER_SIZE);
	let mut packet = Vec::new();
	let mut targets = HashSet::new();
	let mut control_byte = [0];
	loop {
		tokio::select! {
			result = association.control.read(&mut control_byte) => {
				result?;
				eyre::bail!("SOCKS5 control connection closed or sent unexpected data");
			},
			request = stream.rx.recv() => {
				let Some(request) = request else { return Ok(()); };
				if targets.len() >= MAX_TARGETS && !targets.contains(&request.target) { continue; }
				let header = wire::udp_header(&request.target)?;
				if request.payload.len() + header.len() > 65507 { continue; }
				packet.clear();
				packet.reserve(capacity.max(header.len() + request.payload.len()));
				packet.extend_from_slice(&header);
				packet.extend_from_slice(&request.payload);
				association.udp.send(&packet).await?;
				// A single large datagram must not permanently grow this session.
				if packet.capacity() > capacity { packet = Vec::new(); }
				targets.insert(request.target);
			},
			result = recv_datagram(&association.udp) => {
				let (incoming, _) = result?;
				let Ok((0, source, payload)) = wire::parse_udp(&incoming) else { continue; };
				if !accepts_reply(&targets, &source) { continue; }
				let response = UdpPacket { source: Some(source.clone()), target: source, payload: incoming.slice_ref(payload) };
				match stream.tx.try_send(response) {
					Ok(()) | Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {},
					Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => return Ok(()),
				}
			},
		}
	}
}

#[cfg(test)]
mod tests;
