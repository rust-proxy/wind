use std::{backtrace::Backtrace, net::SocketAddr};

use snafu::Snafu;

pub mod action;
pub mod ext;
mod http;
pub mod inbound;
pub mod udp;
pub mod udp_outbound;
mod wire;

#[derive(Debug, Snafu)]
#[snafu(visibility(pub))]
pub enum Error {
	BindSocket {
		socket_addr: SocketAddr,
		source: std::io::Error,
		backtrace: Backtrace,
	},
	Io {
		source: std::io::Error,
		backtrace: Backtrace,
	},
	Callback {
		#[snafu(provide)]
		source: eyre::Report,
		backtrace: Backtrace,
	},
}
