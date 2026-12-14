#![feature(default_field_values)]

//! SOCKS and HTTP proxy listeners and SOCKS5 outbound support.
//!
//! Set [`SocksInboundOpt::authenticator`](inbound::SocksInboundOpt::authenticator)
//! to `None` for anonymous access, or supply a [`StaticUserPass`] or custom
//! [`UserPassAuthenticator`] in the inbound factory. SOCKS5 and HTTP Basic
//! share that lookup. SOCKS4 and SOCKS4a cannot supply passwords and are
//! rejected when a lookup is configured.

use std::{backtrace::Backtrace, net::SocketAddr};

use snafu::Snafu;

mod auth;
pub use auth::{StaticUserPass, UserPassAuthenticator};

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
