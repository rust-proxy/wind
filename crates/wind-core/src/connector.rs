//! Dial a TCP byte stream independently of inbound handling or relay.

use std::fmt;

use async_trait::async_trait;

use crate::{RoutedFlow, tcp::AbstractTcpStream, types::TargetAddr};

pub type BoxTcpStream = Box<dyn AbstractTcpStream + 'static>;

/// Controls when a connector may hand a stream to the caller.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ConnectMode {
	/// Wait for transport setup. Some proxies cannot confirm the final target.
	#[default]
	Established,
	/// Permit replayable writes before transport setup completes if the
	/// connector also opts in. Only use with replay-tolerant data. Drive the
	/// stream to completion with read, flush or shutdown to observe failures.
	AllowEarlyData,
}

/// A dial has exactly one source for its destination. Internal connections
/// do not need a synthetic flow.
#[derive(Clone, Copy, Debug)]
pub enum ConnectTarget<'a> {
	Direct(&'a TargetAddr),
	Routed(&'a RoutedFlow),
}

#[derive(Clone, Copy)]
pub struct ConnectRequest<'a> {
	pub destination: ConnectTarget<'a>,
	pub mode: ConnectMode,
	/// Bytes already consumed from the caller's input. On success the
	/// connector has accepted the entire slice, in order, before any writes
	/// on the returned stream. Only AllowEarlyData permits early transmission.
	pub initial_data: &'a [u8],
}

impl fmt::Debug for ConnectRequest<'_> {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.debug_struct("ConnectRequest")
			.field("destination", &self.destination)
			.field("mode", &self.mode)
			.field("initial_data_len", &self.initial_data.len())
			.finish()
	}
}

impl<'a> ConnectRequest<'a> {
	/// Address to dial, including any replacement checked by the router.
	pub fn target(&self) -> &'a TargetAddr {
		match self.destination {
			ConnectTarget::Direct(target) => target,
			ConnectTarget::Routed(flow) => flow.forward_target(),
		}
	}

	pub fn new(target: &'a TargetAddr) -> Self {
		Self {
			destination: ConnectTarget::Direct(target),
			mode: ConnectMode::Established,
			initial_data: &[],
		}
	}
}

/// Opens an owned stream without taking ownership of the downstream connection.
///
/// ```
/// use wind_core::{BoxTcpStream, ConnectRequest, TcpConnector, types::TargetAddr};
///
/// async fn dial(connector: &dyn TcpConnector, target: &TargetAddr) -> eyre::Result<BoxTcpStream> {
/// 	connector.connect_tcp(&ConnectRequest::new(target)).await
/// }
/// ```
#[async_trait]
pub trait TcpConnector: Send + Sync + 'static {
	async fn connect_tcp(&self, request: &ConnectRequest<'_>) -> eyre::Result<BoxTcpStream>;
}
