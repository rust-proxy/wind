use std::convert::Infallible;

use crate::{
	ConnectRequest,
	flow::RoutedFlow,
	tcp::AbstractTcpStream,
	udp::{DatagramReceiver, UdpStream},
};

/// Handles routed flows. Hosts with multiple protocols can implement this
/// trait on an enum and share the same type across all registrations.
pub trait Outbound: Send + Sync + 'static {
	/// Probe through the concrete connector with
	/// [`crate::connector::probe_tcp`]. Only return `None` when the caller must
	/// use a relay. A failed probe returns `Some(Err(_))` so the request is
	/// never sent twice.
	fn probe_tcp(
		&self,
		_request: &ConnectRequest<'_>,
		_response: &mut [u8],
	) -> impl Future<Output = Option<eyre::Result<usize>>> + Send {
		std::future::ready(None)
	}

	/// Handle an inbound TCP stream using [`RoutedFlow::forward_target`].
	///
	/// The stream is owned so the handler may move it into a separate task.
	fn handle_tcp<S: AbstractTcpStream + 'static>(
		&self,
		ctx: RoutedFlow,
		stream: S,
	) -> impl Future<Output = eyre::Result<()>> + Send;

	/// Select a handler once using [`RoutedFlow::forward_target`]. Each packet
	/// carries its own forwarding address. The owned [`DatagramReceiver`]
	/// retains a pending policy lookup across cancelled reads and may move
	/// into a worker task.
	fn handle_udp<R: DatagramReceiver>(
		&self,
		ctx: RoutedFlow,
		stream: UdpStream<R>,
	) -> impl Future<Output = eyre::Result<()>> + Send;
}

/// An application that never registers an outbound can use this empty type.
impl Outbound for Infallible {
	async fn handle_tcp<S: AbstractTcpStream + 'static>(&self, _: RoutedFlow, _: S) -> eyre::Result<()> {
		match *self {}
	}

	async fn handle_udp<R: DatagramReceiver>(&self, _: RoutedFlow, _: UdpStream<R>) -> eyre::Result<()> {
		match *self {}
	}
}
