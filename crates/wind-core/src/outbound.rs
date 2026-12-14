use async_trait::async_trait;

use crate::{ConnectRequest, flow::RoutedFlow, tcp::AbstractTcpStream, udp::UdpStream};

/// Object-safe outbound handler.
///
/// Each concrete outbound strategy (direct connect, SOCKS5 proxy, TUIC, …)
/// implements this trait.  The stream types are erased via trait objects so
/// handlers can be stored in a `HashMap` and shared behind `Arc<dyn Outbound>`.
#[async_trait]
pub trait Outbound: Send + Sync + 'static {
	/// Probe through the concrete connector with
	/// [`crate::connector::probe_tcp`]. Only return `None` when the caller must
	/// use a relay. A failed probe returns `Some(Err(_))` so the request is
	/// never sent twice.
	async fn probe_tcp(&self, _request: &ConnectRequest<'_>, _response: &mut [u8]) -> Option<eyre::Result<usize>> {
		None
	}

	/// Handle an inbound TCP stream using [`RoutedFlow::forward_target`].
	///
	/// The stream is boxed and `'static` so it can be stored or sent across
	/// tasks.  All concrete `AbstractTcpStream` implementations (owned
	/// `TcpStream`, `Socks5Stream<TcpStream>`, …) satisfy this bound.
	async fn handle_tcp(&self, ctx: RoutedFlow, stream: Box<dyn AbstractTcpStream + 'static>) -> eyre::Result<()>;

	/// Select a handler once using [`RoutedFlow::forward_target`]. Each packet
	/// carries its own forwarding address.
	async fn handle_udp(&self, ctx: RoutedFlow, stream: UdpStream) -> eyre::Result<()>;
}
