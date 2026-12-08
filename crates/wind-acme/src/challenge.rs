//! A single-name order owns its HTTP-01 listener until completion or
//! cancellation.
use std::{io, net::SocketAddr};

use aster_acme::{
	challenge::ChallengeKind,
	issuance::{IssueError, ValidationRequirement},
	solver::{ChallengePublication, ChallengeSolver, ExecutionContext, ReadyResult, RestoreResult},
};
use axum::{
	Router,
	extract::{OriginalUri, State},
	http::{StatusCode, header},
	response::{IntoResponse, Response},
	routing::get,
};
use tokio::{
	net::{TcpListener, TcpSocket},
	sync::{Mutex, watch},
};
use tokio_util::task::AbortOnDropHandle;

struct Publication {
	path: String,
	content: axum::body::Bytes,
}
struct Listener {
	publication: watch::Sender<Publication>,
	tasks: Vec<AbortOnDropHandle<io::Result<()>>>,
}

async fn respond(State(current): State<watch::Receiver<Publication>>, OriginalUri(uri): OriginalUri) -> Response {
	if current.has_changed().is_err() {
		return StatusCode::NOT_FOUND.into_response();
	}
	let current = current.borrow();
	if current.path == uri.path() {
		([(header::CONTENT_TYPE, "application/octet-stream")], current.content.clone()).into_response()
	} else {
		StatusCode::NOT_FOUND.into_response()
	}
}

// Use separate sockets so IPv4 reachability is independent of the host's
// IPV6_V6ONLY default. Bind both before acknowledging the challenge.
fn bind_wildcards(port: u16) -> io::Result<Vec<TcpListener>> {
	let mut listeners = Vec::with_capacity(2);
	let mut unavailable = None;
	let mut port = port;
	for ipv6 in [true, false] {
		let socket = match if ipv6 { TcpSocket::new_v6() } else { TcpSocket::new_v4() } {
			Ok(socket) => socket,
			Err(err) => {
				unavailable = Some(err);
				continue;
			}
		};
		let addr: SocketAddr = if ipv6 {
			let options = socket2::SockRef::from(&socket);
			if !options.only_v6()? {
				options.set_only_v6(true)?;
			}
			([0u16; 8], port).into()
		} else {
			([0u8; 4], port).into()
		};
		#[cfg(unix)]
		socket.set_reuseaddr(true)?;
		match socket.bind(addr) {
			Ok(()) => {
				let listener = socket.listen(128)?;
				port = listener.local_addr()?.port();
				listeners.push(listener);
			}
			Err(err) if err.kind() == io::ErrorKind::AddrNotAvailable => unavailable = Some(err),
			Err(err) => return Err(err),
		}
	}
	if listeners.is_empty() {
		return Err(unavailable.unwrap_or_else(|| io::Error::from(io::ErrorKind::AddrNotAvailable)));
	}
	Ok(listeners)
}

#[derive(Default)]
pub(crate) struct HttpChallenge {
	listener: Mutex<Option<Listener>>,
	#[cfg(all(test, feature = "http01"))]
	reserved: Option<Mutex<Option<TcpListener>>>,
}

impl HttpChallenge {
	#[cfg(all(test, feature = "http01"))]
	pub(crate) fn prebound(socket: TcpListener) -> Self {
		Self {
			reserved: Some(Mutex::new(Some(socket))),
			..Default::default()
		}
	}

	async fn bind(&self) -> io::Result<Vec<TcpListener>> {
		#[cfg(all(test, feature = "http01"))]
		if let Some(reserved) = &self.reserved {
			let socket = reserved
				.lock()
				.await
				.take()
				.ok_or_else(|| io::Error::other("challenge listener already consumed"))?;
			return Ok(vec![socket]);
		}
		bind_wildcards(80)
	}

	async fn publish(&self, publications: &[ChallengePublication], execution: &ExecutionContext) -> Result<(), IssueError> {
		execution.check()?;
		let [item] = publications else {
			return Err(IssueError::InvalidInput("expected one HTTP-01 authorization"));
		};
		let ValidationRequirement::Http01 { path, content, .. } = &item.requirement else {
			return Err(IssueError::InvalidInput("expected HTTP-01 response"));
		};
		let response = Publication {
			path: path.clone(),
			content: content.as_bytes().to_vec().into(),
		};
		let mut state = self.listener.lock().await;
		if let Some(listener) = state.as_ref() {
			listener.publication.send_replace(response);
			return Ok(());
		}
		let bind = tokio::time::timeout_at(execution.deadline.into(), self.bind());
		let sockets = tokio::select! {
			_ = execution.cancellation.cancelled() => return Err(aster_acme::solver::SolverError::Cancelled.into()),
			result = bind => result.map_err(|_| aster_acme::solver::SolverError::DeadlineExceeded)?
				.map_err(|err| IssueError::Publication(format!("binding HTTP-01 listener: {err}")))?,
		};
		let (publication, rx) = watch::channel(response);
		let app = Router::new()
			.route("/.well-known/acme-challenge/{token}", get(respond))
			.with_state(rx.clone());
		let tasks = sockets
			.into_iter()
			.map(|socket| {
				let mut shutdown = rx.clone();
				let app = app.clone();
				AbortOnDropHandle::new(tokio::spawn(async move {
					axum::serve(socket, app)
						.with_graceful_shutdown(async move { while shutdown.changed().await.is_ok() {} })
						.await
				}))
			})
			.collect();
		*state = Some(Listener { publication, tasks });
		Ok(())
	}
}

#[async_trait::async_trait]
impl ChallengeSolver for HttpChallenge {
	fn kind(&self) -> ChallengeKind {
		ChallengeKind::Http01
	}

	async fn restore(
		&self,
		publications: &[ChallengePublication],
		execution: &ExecutionContext,
	) -> Result<RestoreResult, IssueError> {
		self.publish(publications, execution).await?;
		Ok(RestoreResult::default())
	}

	async fn ready(
		&self,
		publications: &[ChallengePublication],
		execution: &ExecutionContext,
	) -> Result<ReadyResult, IssueError> {
		self.publish(publications, execution).await?;
		Ok(ReadyResult {
			ready: true,
			..Default::default()
		})
	}

	async fn shutdown(&self) {
		if let Some(listener) = self.listener.lock().await.take() {
			drop(listener.publication);
			let _ = tokio::time::timeout(std::time::Duration::from_secs(5), async move {
				for task in listener.tasks {
					let _ = task.await;
				}
			})
			.await;
		}
	}
}

#[cfg(all(test, feature = "http01"))]
mod tests {
	use super::*;
	#[tokio::test]
	async fn wildcard_port_accepts_each_available_loopback_family() -> eyre::Result<()> {
		use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
		let listeners = bind_wildcards(0)?;
		let port = listeners[0].local_addr()?.port();
		for ip in [IpAddr::V4(Ipv4Addr::LOCALHOST), IpAddr::V6(Ipv6Addr::LOCALHOST)] {
			if TcpListener::bind((ip, 0)).await.is_err() {
				continue;
			}
			let listener = listeners
				.iter()
				.find(|listener| listener.local_addr().unwrap().is_ipv6() == ip.is_ipv6())
				.expect("missing challenge listener for available address family");
			assert_eq!(listener.local_addr()?.port(), port);
			let _peer = tokio::net::TcpStream::connect((ip, port)).await?;
			let (_, remote) = tokio::time::timeout(std::time::Duration::from_secs(2), listener.accept()).await??;
			assert_eq!(remote.ip(), ip);
		}
		Ok(())
	}
	#[tokio::test]
	async fn abandoning_an_order_releases_its_challenge_listener() -> eyre::Result<()> {
		let socket = TcpListener::bind("127.0.0.1:0").await?;
		let addr = socket.local_addr()?;
		let solver = HttpChallenge::prebound(socket);
		let item = ChallengePublication {
			identifier: aster_acme::identifier::Identifier::new("example.test")?,
			publication_id: "test".into(),
			requirement: ValidationRequirement::Http01 {
				url: "http://example.test/.well-known/acme-challenge/test".into(),
				path: "/.well-known/acme-challenge/test".into(),
				content: "test.response".into(),
			},
			plan: None,
			receipt: None,
		};
		let context = ExecutionContext {
			deadline: std::time::Instant::now() + std::time::Duration::from_secs(2),
			cancellation: Default::default(),
		};
		solver.ready(&[item], &context).await?;
		let peer = tokio::net::TcpStream::connect(addr).await?;
		let task = solver.listener.lock().await.as_ref().unwrap().tasks[0].abort_handle();
		drop(solver);
		drop(peer);
		tokio::time::timeout(std::time::Duration::from_secs(2), async {
			while !task.is_finished() {
				tokio::task::yield_now().await;
			}
		})
		.await?;
		Ok(())
	}
}
