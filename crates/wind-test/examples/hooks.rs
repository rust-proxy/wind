//! Inject TUIC credentials through an inbound factory and share connection
//! hooks and traffic accounting.
//!
//! Demonstrates the three downstream extension points when `wind` is used as a
//! library. This example binds a loopback port and stops once ready.
//!
//! 1. **Authentication** — a custom [`TuicAuthenticator`] (here a static map,
//!    but it could hit a database or an external service).
//! 2. **Traffic statistics** — a [`TrafficSink`] that receives periodic
//!    per-user batches drained from the central collector.
//! 3. **Connection management** — a [`ConnectionHooks`] enforcing a per-user
//!    concurrent-connection limit.
//!
//! Run with `cargo run -p wind-test --example hooks`

use std::{
	collections::HashMap,
	sync::{
		Arc,
		atomic::{AtomicUsize, Ordering},
	},
};

use async_trait::async_trait;
use dashmap::DashMap;
use uuid::Uuid;
use wind_acl::AclEngine;
use wind_core::{
	App, ConnInfo, ConnectionHooks, ConnectionPermit, Outbound, RoutedFlow, TrafficSink, UserId, UserTraffic,
	tcp::AbstractTcpStream,
	udp::{DatagramReceiver, UdpStream},
};
use wind_tuic::{
	TuicAuthenticator,
	quinn::inbound::{TlsProvider, TuicInbound, TuicInboundOpts},
};

/// Authentication backed by an in-memory map (stand-in for a DB lookup).
struct MyAuth {
	users: HashMap<Uuid, Arc<[u8]>>,
}

#[async_trait]
impl TuicAuthenticator for MyAuth {
	async fn lookup(&self, uuid: &Uuid) -> Option<(UserId, Arc<[u8]>)> {
		self.users.get(uuid).map(|pw| (UserId::new(uuid.into_bytes()), pw.clone()))
	}
}

/// Traffic sink that just logs each flush cycle's batch (a real one would write
/// to a metrics system / billing panel).
struct LoggingSink;

#[async_trait]
impl TrafficSink for LoggingSink {
	async fn submit(&self, batch: Vec<UserTraffic>) -> eyre::Result<()> {
		for t in batch {
			println!(
				"[traffic] user={} up={} down={} requests={}",
				t.user_id, t.upload, t.download, t.request_count
			);
		}
		Ok(())
	}
}

/// Rejects a user's connection once it already has `limit` concurrent ones.
///
/// Dropping a user's last permit removes the row, including when a later
/// admission hook rejects the connection.
struct PerUserLimit {
	limit: usize,
	active: Arc<DashMap<UserId, usize>>,
	rejected: AtomicUsize,
}

#[async_trait]
impl ConnectionHooks for PerUserLimit {
	async fn on_authenticated(&self, _info: &ConnInfo, user: &UserId) -> Result<ConnectionPermit, String> {
		if self.limit > 0 {
			let mut count = self.active.entry(user.clone()).or_insert(0);
			if *count < self.limit {
				*count += 1;
				let active = self.active.clone();
				let user = user.clone();
				return Ok(ConnectionPermit::new(move || {
					// Decrement and remove under a single shard lock.
					active.remove_if_mut(&user, |_, count| {
						*count -= 1;
						*count == 0
					});
				}));
			}
		}
		self.rejected.fetch_add(1, Ordering::Relaxed);
		Err(format!("user {user} over connection limit"))
	}
}

/// A no-op outbound so the example assembles a complete dispatcher.
struct NoopOutbound;

impl Outbound for NoopOutbound {
	async fn handle_tcp<S: AbstractTcpStream + 'static>(&self, _ctx: RoutedFlow, _stream: S) -> eyre::Result<()> {
		Ok(())
	}

	async fn handle_udp<R: DatagramReceiver>(&self, _ctx: RoutedFlow, _stream: UdpStream<R>) -> eyre::Result<()> {
		Ok(())
	}
}

#[tokio::main]
async fn main() -> eyre::Result<()> {
	let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
	let tls = TlsProvider::Files {
		certificate: vec![cert.cert.into()],
		private_key: rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
	};
	let listen_addr = "127.0.0.1:0".parse()?;
	let mut users = HashMap::new();
	users.insert(Uuid::nil(), Arc::from(b"super-secret".as_slice()));

	let app = App::new()
		.set_router(AclEngine::builder("direct").build()?)
		.add_outbound("direct", Arc::new(NoopOutbound))
		.add_inbound_with(move |hooks, ctx| {
			TuicInbound::new(
				ctx,
				TuicInboundOpts {
					listen_addr,
					tls,
					authenticator: Arc::new(MyAuth { users }),
					hooks,
					..Default::default()
				},
			)
		})
		.set_traffic_sink(Arc::new(LoggingSink))
		.add_connection_hooks(Arc::new(PerUserLimit {
			limit: 2,
			active: Arc::default(),
			rejected: AtomicUsize::new(0),
		}));
	// Exercise the real listener, then shut down as soon as it is ready.
	let shutdown = app.handle();
	app.run_with_ready(move || {
		println!("TUIC listener ready with per-user limits and traffic reporting.");
		shutdown.cancel();
	})
	.await
}

#[cfg(test)]
mod tests {
	//! The limit hook is example code, so it is not covered by the library
	//! tests; these cases pin the two properties a copy of it must keep: the
	//! veto, and a book-keeping map that does not grow with the number of users
	//! ever seen.

	use std::sync::atomic::Ordering;

	use wind_core::Protocol;

	use super::*;

	fn limiter(limit: usize) -> PerUserLimit {
		PerUserLimit {
			limit,
			active: Arc::default(),
			rejected: AtomicUsize::new(0),
		}
	}

	fn info(conn_id: u64) -> ConnInfo {
		ConnInfo {
			remote_addr: "127.0.0.1:1000".parse().unwrap(),
			protocol: Protocol::Tuic,
			conn_id,
		}
	}

	/// A user's last disconnect must leave no row behind, otherwise a
	/// long-lived process accumulates one entry per user ever seen.
	#[tokio::test]
	async fn disconnect_of_the_last_connection_drops_the_entry() {
		let limit = limiter(2);
		let user = UserId::from("alice");

		let first = limit.on_authenticated(&info(1), &user).await.unwrap();
		let second = limit.on_authenticated(&info(2), &user).await.unwrap();
		drop(first);
		assert_eq!(limit.active.get(&user).map(|c| *c), Some(1));
		drop(second);
		assert!(limit.active.is_empty(), "a fully disconnected user must not stay in the map");

		// A one-shot user must not accumulate either.
		for conn_id in 2..100 {
			let one_shot = UserId::from(format!("user-{conn_id}"));
			drop(limit.on_authenticated(&info(conn_id), &one_shot).await.unwrap());
		}
		assert_eq!(limit.active.len(), 0);
	}

	/// Dropping the zero row must not hand a still-connected user's budget back
	/// early: with the limit reached, a new connection is still vetoed.
	#[tokio::test]
	async fn dropping_zero_rows_keeps_the_limit_enforced() {
		let limit = limiter(1);
		let user = UserId::from("bob");

		let bob = limit.on_authenticated(&info(1), &user).await.unwrap();
		// Another user disconnecting in between must not clear bob's count.
		let other = UserId::from("carol");
		drop(limit.on_authenticated(&info(2), &other).await.unwrap());

		assert!(limit.on_authenticated(&info(3), &user).await.is_err());
		assert_eq!(limit.rejected.load(Ordering::Relaxed), 1);
		assert_eq!(limit.active.get(&user).map(|c| *c), Some(1));

		// Only bob's own last disconnect frees the budget.
		drop(bob);
		assert!(limit.active.is_empty());
		drop(limit.on_authenticated(&info(4), &user).await.unwrap());
	}

	#[tokio::test]
	async fn zero_limit_rejects_without_reserving_a_row() {
		let limit = limiter(0);
		assert!(limit.on_authenticated(&info(1), &UserId::from("alice")).await.is_err());
		assert!(limit.active.is_empty());
	}
}
