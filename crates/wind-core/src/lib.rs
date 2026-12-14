pub mod active;
pub mod app;
pub mod connector;
pub mod dispatcher;
pub mod flow;
pub mod hooks;
pub mod inbound;
mod interface;
pub mod io;
mod outbound;
pub mod resolve;
pub use wind_rule as rule;
pub mod signal;
pub mod types;

pub use active::ActiveConnections;
pub use app::{App, Plugin};
pub use connector::{BoxTcpStream, ConnectMode, ConnectRequest, ConnectTarget, TcpConnector};
pub use dispatcher::{Dispatcher, RouteAction, RouteDecision, RouteRequest, Router};
pub use flow::{FlowContext, RoutedFlow};
pub use hooks::{
	ConnInfo, ConnectDecision, ConnectionHooks, InboundHooks, Protocol, StaticTuicAuth, StaticUserPass, StatsCollector,
	TrafficSink, TuicAuthenticator, UserId, UserPassAuthenticator, UserTraffic,
};
pub use inbound::*;
pub use interface::*;
pub use outbound::*;
pub use resolve::{Resolver, SystemResolver};
pub use signal::shutdown_signal;
use tokio_util::{sync::CancellationToken, task::TaskTracker};

pub mod quic;
pub use wind_sniff as sniff;
pub mod tcp;
pub mod udp;
pub mod utils;

pub use quic::{QuicCongestionControl, parse_congestion_control};
pub use utils::{StackPrefer, is_private_ip};

#[cfg(test)]
mod udp_tests;

/// Shared task ownership and cancellation for one runtime.
///
/// On shutdown [`App::run`] cancels the token and waits for `tasks` until
/// the shared deadline. Inbound factories receive this context directly.
/// Pass it to [`Dispatcher::new`] so the same drain includes UDP
/// replay tasks. A private default context is independent of the app.
pub struct AppContext {
	pub tasks: TaskTracker,
	pub token: CancellationToken,
}

impl AppContext {
	/// Share the application drain while allowing an early dependency to
	/// stop independently of its parent.
	pub fn child(&self) -> std::sync::Arc<Self> {
		std::sync::Arc::new(Self {
			tasks: self.tasks.clone(),
			token: self.token.child_token(),
		})
	}
}

impl Default for AppContext {
	fn default() -> Self {
		Self {
			tasks: TaskTracker::new(),
			token: CancellationToken::new(),
		}
	}
}
