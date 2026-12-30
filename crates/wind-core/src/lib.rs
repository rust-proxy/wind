#![feature(default_field_values, trait_alias)]

/// A future that can move between executor threads.
pub trait SendFuture<T> = Future<Output = T> + Send;

pub mod active;
pub mod app;
pub mod connector;
mod context;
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
pub mod sniff;
pub mod types;

pub use active::ActiveConnections;
pub use app::{App, Plugin, Startup};
pub use connector::{ConnectMode, ConnectRequest, ConnectTarget, TcpConnector};
pub use context::{AppContext, AppHandle};
pub use dispatcher::{Dispatcher, RouteAction, RouteDecision, RouteRequest, Router, SessionDispatch};
pub use flow::{FlowContext, RoutedFlow};
pub use hooks::{
	ConnInfo, ConnectionHooks, ConnectionPermit, InboundHooks, Protocol, StatsCollector, TrafficSink, UserId, UserTraffic,
};
pub use inbound::*;
pub use interface::*;
pub use outbound::*;
pub use resolve::{Resolver, SystemResolver};
pub use signal::shutdown_signal;
pub use sniff::{NoopSniffer, Replay, SniffOutcome, SniffResult, TcpSniffer};
pub mod tcp;
pub mod udp;
pub mod utils;

pub use utils::{StackPrefer, is_private_ip};
