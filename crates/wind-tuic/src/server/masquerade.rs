//! HTTP/3 masquerade: serve non-TUIC (real HTTP/3) clients as a reverse proxy.
//!
//! When the connection classifier in [`super`] decides a peer is speaking
//! actual HTTP/3 rather than TUIC (its first stream's leading bytes aren't
//! valid TUIC framing), it hands the connection here. We run a real HTTP/3
//! server over the
//! backend-agnostic [`wind_quic::h3_adapter`] and reverse-proxy every request
//! to a configured upstream site with a `reqwest` client, relaying the response
//! back. To an active prober the server is indistinguishable from a normal
//! HTTP/3 web server.

use std::{
	sync::{
		Arc, OnceLock,
		atomic::{AtomicUsize, Ordering},
	},
	time::Duration,
};

use bytes::{Buf as _, Bytes};
use http::header::HeaderName;
use reqwest::{Client, Url};
use tokio::{
	sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch},
	task::JoinSet,
};
use tokio_stream::StreamExt as _;
use tokio_util::sync::CancellationToken;
use tracing::debug;
use wind_quic::{
	PrefixedRecv, QuicConnection,
	h3_adapter::{self, H3Conn},
};

use super::{H3Phase, MasqueradeConfig};

/// Cap on a single proxied request body (bounds per-request memory).
const MAX_REQUEST_BODY_SIZE: usize = 16 * 1024 * 1024;
/// Maximum active masquerade connections in this process.
const MAX_MASQUERADE_CONNECTIONS_PROCESS_WIDE: usize = 256;
/// Maximum active masquerade requests on one connection.
const MAX_REQUESTS_PER_CONNECTION: usize = 8;
/// Maximum active masquerade requests in this process.
const MAX_REQUESTS_PROCESS_WIDE: usize = 64;
/// Maximum request-body bytes retained on one connection.
const MAX_BUFFERED_REQUEST_BYTES_PER_CONNECTION: usize = 32 * 1024 * 1024;
/// Maximum request-body bytes retained by masquerade requests in this process.
const MAX_BUFFERED_REQUEST_BYTES_PROCESS_WIDE: usize = 128 * 1024 * 1024;
/// Cap on a single proxied response body.
const MAX_RESPONSE_BODY_SIZE: usize = 64 * 1024 * 1024;
/// Maximum time spent receiving one complete request body.
const REQUEST_BODY_TIMEOUT: Duration = Duration::from_secs(30);
/// Upstream request timeout.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

fn process_connection_slots() -> &'static Arc<Semaphore> {
	static SLOTS: OnceLock<Arc<Semaphore>> = OnceLock::new();
	SLOTS.get_or_init(|| Arc::new(Semaphore::new(MAX_MASQUERADE_CONNECTIONS_PROCESS_WIDE)))
}

fn process_request_slots() -> &'static Arc<Semaphore> {
	static SLOTS: OnceLock<Arc<Semaphore>> = OnceLock::new();
	SLOTS.get_or_init(|| Arc::new(Semaphore::new(MAX_REQUESTS_PROCESS_WIDE)))
}

fn process_request_body_bytes() -> &'static Arc<AtomicUsize> {
	static BYTES: OnceLock<Arc<AtomicUsize>> = OnceLock::new();
	BYTES.get_or_init(|| Arc::new(AtomicUsize::new(0)))
}

/// Slots held for the full lifetime of one request task.
struct RequestPermit {
	_connection: OwnedSemaphorePermit,
	_process: OwnedSemaphorePermit,
}

/// Per-connection and process-wide request-task admission control.
#[derive(Clone)]
struct RequestBudget {
	connection: Arc<Semaphore>,
	process: Arc<Semaphore>,
}

impl RequestBudget {
	fn new() -> Self {
		Self::with_limits(MAX_REQUESTS_PER_CONNECTION, process_request_slots().clone())
	}

	fn with_limits(connection_limit: usize, process: Arc<Semaphore>) -> Self {
		Self {
			connection: Arc::new(Semaphore::new(connection_limit)),
			process,
		}
	}

	fn try_acquire(&self) -> eyre::Result<RequestPermit> {
		let connection = self
			.connection
			.clone()
			.try_acquire_owned()
			.map_err(|_| eyre::eyre!("masquerade connection request limit reached"))?;
		let process = self
			.process
			.clone()
			.try_acquire_owned()
			.map_err(|_| eyre::eyre!("process-wide masquerade request limit reached"))?;
		Ok(RequestPermit {
			_connection: connection,
			_process: process,
		})
	}
}

fn try_reserve_bytes(used: &AtomicUsize, amount: usize, limit: usize) -> bool {
	used.try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
		current.checked_add(amount).filter(|next| *next <= limit)
	})
	.is_ok()
}

/// Aggregate body-byte reservations released on every return, error, timeout,
/// task abort, or connection shutdown path.
struct BodyBudget {
	connection: Arc<AtomicUsize>,
	process: Arc<AtomicUsize>,
	connection_limit: usize,
	process_limit: usize,
	reserved: usize,
}

impl BodyBudget {
	fn new(connection: Arc<AtomicUsize>, process: Arc<AtomicUsize>) -> Self {
		Self::with_limits(
			connection,
			process,
			MAX_BUFFERED_REQUEST_BYTES_PER_CONNECTION,
			MAX_BUFFERED_REQUEST_BYTES_PROCESS_WIDE,
		)
	}

	fn with_limits(
		connection: Arc<AtomicUsize>,
		process: Arc<AtomicUsize>,
		connection_limit: usize,
		process_limit: usize,
	) -> Self {
		Self {
			connection,
			process,
			connection_limit,
			process_limit,
			reserved: 0,
		}
	}

	fn try_reserve(&mut self, amount: usize) -> eyre::Result<()> {
		let reserved = self
			.reserved
			.checked_add(amount)
			.ok_or_else(|| eyre::eyre!("request body reservation overflow"))?;
		if !try_reserve_bytes(&self.connection, amount, self.connection_limit) {
			return Err(eyre::eyre!(
				"masquerade connection retains more than {} request-body bytes",
				self.connection_limit
			));
		}
		if !try_reserve_bytes(&self.process, amount, self.process_limit) {
			self.connection.fetch_sub(amount, Ordering::AcqRel);
			return Err(eyre::eyre!(
				"masquerade process retains more than {} request-body bytes",
				self.process_limit
			));
		}
		self.reserved = reserved;
		Ok(())
	}
}

impl Drop for BodyBudget {
	fn drop(&mut self) {
		self.connection.fetch_sub(self.reserved, Ordering::AcqRel);
		self.process.fetch_sub(self.reserved, Ordering::AcqRel);
	}
}

/// Build the reverse-proxy client. `reqwest` validates its options here and
/// reports an unusable combination as an error, so this stays fallible instead
/// of panicking: a panic would abort the masquerade task rather than tear the
/// connection down.
fn build_client() -> Result<Client, reqwest::Error> {
	build_client_with(REQUEST_TIMEOUT, None)
}

/// [`build_client`] with an injectable user agent, so tests can drive the same
/// `ClientBuilder` chain through an option `reqwest` genuinely rejects (a
/// header value with a control byte) instead of only exercising the happy path.
fn build_client_with(timeout: Duration, user_agent: Option<&str>) -> Result<Client, reqwest::Error> {
	let builder = Client::builder().redirect(reqwest::redirect::Policy::none()).timeout(timeout);
	match user_agent {
		Some(value) => builder.user_agent(value).build(),
		None => builder.build(),
	}
}

/// The shared reverse-proxy client. Upstream-independent (it dials per request
/// URL), built once — probers are rare. `reqwest` owns TLS, roots, pooling and
/// ALPN, so there is no rustls/provider plumbing here.
///
/// The result is memoized, so a client that cannot be built at all is not
/// re-attempted (and re-reported) per request.
fn client() -> eyre::Result<Client> {
	static CLIENT: OnceLock<Result<Client, String>> = OnceLock::new();
	#[cfg(test)]
	if let Ok(result) = TEST_USER_AGENT.try_with(|agent| build_client_with(REQUEST_TIMEOUT, Some(agent))) {
		return result.map_err(|e| eyre::Report::msg(client_build_error(&e)));
	}
	CLIENT
		.get_or_init(|| build_client().map_err(|e| client_build_error(&e)))
		.clone()
		.map_err(eyre::Report::msg)
}

/// The message every client-build failure carries, so the memoized and the
/// injected path report the same thing.
fn client_build_error(err: &reqwest::Error) -> String {
	format!("could not build the masquerade reverse-proxy client: {err}")
}

/// A user agent `http` rejects (`0x0A` is a control byte), so the injection
/// below makes `reqwest` fail the build for real.
#[cfg(test)]
const REJECTED_USER_AGENT: &str = "\n";

// Limit injection to the client failure tests so other tasks can reach h3
// setup.
#[cfg(test)]
tokio::task_local! {
	static TEST_USER_AGENT: &'static str;
}

/// Run the HTTP/3 masquerade server over `conn`. The per-stream router in
/// [`super`] feeds h3 streams to `recv_rx` / `bidi_rx` and activates the router
/// on the first one. We wait for activation before building the h3 server
/// (whose setup opens our control stream + SETTINGS), so a pure-TUIC connection
/// — which never activates the router — never has h3 streams opened on it.
/// Returns when the peer disconnects or `cancel` fires.
pub(super) async fn run_masquerade<C: QuicConnection>(
	conn: C,
	recv_rx: mpsc::UnboundedReceiver<PrefixedRecv<C::RecvStream>>,
	bidi_rx: mpsc::UnboundedReceiver<(C::SendStream, PrefixedRecv<C::RecvStream>)>,
	mut activation: watch::Receiver<H3Phase>,
	cfg: MasqueradeConfig,
	cancel: CancellationToken,
) -> eyre::Result<()> {
	tokio::select! {
		_ = cancel.cancelled() => return Ok(()),
		_ = conn.closed() => return Ok(()),
		result = activation.wait_for(|phase| *phase == H3Phase::Active) => {
			if result.is_err() { return Ok(()); }
		}
	}

	// Active h3 connections, unlike parked TUIC classifiers, consume HTTP/3
	// state. Refuse activation before constructing that state when the global
	// ceiling is full; `spawn_h3_router` closes the refused connection.
	let _connection_permit = process_connection_slots()
		.clone()
		.try_acquire_owned()
		.map_err(|_| eyre::eyre!("process-wide masquerade connection limit reached"))?;

	let backend = Url::parse(&cfg.upstream).map_err(|e| eyre::eyre!("invalid masquerade upstream {:?}: {e}", cfg.upstream))?;
	// Resolved once, up front (and *outside* the parked `select!`): a client
	// that cannot be built is a plain task error, which `spawn_h3_router`
	// turns into a connection close. Building it per request instead would
	// only turn it into a `502`.
	let client = Arc::new(client()?);

	let closed_conn = conn.clone();
	let adapter = h3_adapter::server_connection(conn, recv_rx, bidi_rx);
	// Opening the control streams can block on the peer's stream limit.
	// After setup, cancellation must reach the JoinSet shutdown below.
	let mut h3conn = tokio::select! {
		_ = cancel.cancelled() => return Ok(()),
		_ = closed_conn.closed() => return Ok(()),
		result = h3::server::Connection::new(adapter) => result.map_err(|e| eyre::eyre!("h3 server setup failed: {e}"))?,
	};
	let request_budget = RequestBudget::new();
	let connection_body_bytes = Arc::new(AtomicUsize::new(0));
	let process_body_bytes = process_request_body_bytes().clone();
	let mut requests = JoinSet::new();

	let result = loop {
		let resolver = tokio::select! {
			_ = cancel.cancelled() => break Ok(()),
			_ = closed_conn.closed() => break Ok(()),
			joined = requests.join_next(), if !requests.is_empty() => {
				if let Some(Err(e)) = joined {
					debug!("masquerade request task ended unexpectedly: {e}");
				}
				continue;
			},
			res = h3conn.accept() => match res {
				Ok(Some(r)) => r,
				Ok(None) => break Ok(()),
				Err(e) => {
					debug!("masquerade accept ended: {e}");
					break Ok(());
				}
			},
		};

		let request_permit = match request_budget.try_acquire() {
			Ok(permit) => permit,
			Err(e) => break Err(e),
		};
		let backend = backend.clone();
		let client = client.clone();
		let body_budget = BodyBudget::new(connection_body_bytes.clone(), process_body_bytes.clone());
		requests.spawn(async move {
			let _request_permit = request_permit;
			if let Err(e) = handle_request::<C>(resolver, &client, &backend, body_budget).await {
				debug!("masquerade request error: {e:?}");
			}
		});
	};

	// JoinSet cancellation drops request/body permits before this connection's
	// h3 state is released, including on global shutdown and peer disconnect.
	requests.shutdown().await;
	result
}

/// Resolve one HTTP/3 request and reverse-proxy it; on any failure answer `502`
/// like a real web server rather than resetting the stream.
async fn handle_request<C: QuicConnection>(
	resolver: h3::server::RequestResolver<H3Conn<C>, Bytes>,
	client: &Arc<Client>,
	backend: &Url,
	body_budget: BodyBudget,
) -> eyre::Result<()> {
	let (request, mut stream) = resolver.resolve_request().await?;

	if let Err(e) = forward(client, backend, request, &mut stream, body_budget).await {
		debug!("masquerade upstream failed: {e}");
		let resp = http::Response::builder()
			.status(http::StatusCode::BAD_GATEWAY)
			.body(())
			.expect("502 response is valid");
		let _ = stream.send_response(resp).await;
		let _ = stream.finish().await;
	}
	Ok(())
}

/// Translate the HTTP/3 request into a `reqwest` call to `backend`, stream the
/// response body back (size-capped), and finish the stream.
async fn forward<S>(
	client: &Client,
	backend: &Url,
	request: http::Request<()>,
	stream: &mut h3::server::RequestStream<S, Bytes>,
	body_budget: BodyBudget,
) -> eyre::Result<()>
where
	S: h3::quic::BidiStream<Bytes>,
{
	let target = rewrite_target(backend, request.uri())?;
	let mut req = client.request(request.method().clone(), target);
	for (name, value) in request.headers() {
		if is_forwardable(name) {
			req = req.header(name, value);
		}
	}

	// Keep the aggregate reservation through response relay. An upstream may
	// return response headers before its request machinery has relinquished the
	// body, so releasing at `req.send()` completion could undercount retained
	// bytes. The guard still drops on every early-return and abort path.
	let (body, _body_budget) = tokio::time::timeout(REQUEST_BODY_TIMEOUT, read_request_body(stream, body_budget))
		.await
		.map_err(|_| eyre::eyre!("request body timed out after {REQUEST_BODY_TIMEOUT:?}"))??;
	if !body.is_empty() {
		req = req.body(body);
	}

	let resp = req.send().await?;

	// Reject an over-cap response *before* committing the response head, so the
	// `502` fallback in `handle_request` can still fire cleanly. (A streamed
	// response that under-reports or omits `Content-Length` is still bounded
	// mid-relay below.)
	if let Some(len) = resp.content_length()
		&& len > MAX_RESPONSE_BODY_SIZE as u64
	{
		return Err(eyre::eyre!(
			"upstream Content-Length {len} exceeds {MAX_RESPONSE_BODY_SIZE} bytes"
		));
	}

	// From here the response head is committed to the h3 stream. A later
	// failure (over-cap body, send error) must NOT become a second `502`
	// response on a stream that already sent `200` — that yields a
	// truncated-but-"successful" reply. Reset the stream instead, so the
	// prober sees an aborted response.
	if let Err(e) = relay_response(stream, resp).await {
		debug!("masquerade response failed after the head was sent; resetting h3 stream: {e}");
		stream.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
	}
	Ok(())
}

/// Send the upstream response head, stream its body back (size-capped), and
/// finish the stream. Any error leaves the already-committed response
/// incomplete; the caller resets the stream rather than sending a fresh status.
async fn relay_response<S>(stream: &mut h3::server::RequestStream<S, Bytes>, resp: reqwest::Response) -> eyre::Result<()>
where
	S: h3::quic::BidiStream<Bytes>,
{
	let mut builder = http::Response::builder().status(resp.status());
	for (name, value) in resp.headers() {
		if is_forwardable(name) {
			builder = builder.header(name, value);
		}
	}
	stream.send_response(builder.body(())?).await?;

	let mut sent = 0usize;
	let mut body_stream = resp.bytes_stream();
	while let Some(chunk) = body_stream.next().await {
		let chunk = chunk?;
		sent += chunk.len();
		if sent > MAX_RESPONSE_BODY_SIZE {
			return Err(eyre::eyre!("upstream response body exceeds {MAX_RESPONSE_BODY_SIZE} bytes"));
		}
		if !chunk.is_empty() {
			stream.send_data(chunk).await?;
		}
	}
	stream.finish().await?;
	Ok(())
}

/// Drain the HTTP/3 request body (usually empty for a probe's GET), capped.
async fn read_request_body<S>(
	stream: &mut h3::server::RequestStream<S, Bytes>,
	mut budget: BodyBudget,
) -> eyre::Result<(Bytes, BodyBudget)>
where
	S: h3::quic::BidiStream<Bytes>,
{
	let mut body = Vec::new();
	while let Some(mut chunk) = stream.recv_data().await? {
		let n = chunk.remaining();
		let new_len = body
			.len()
			.checked_add(n)
			.ok_or_else(|| eyre::eyre!("request body length overflow"))?;
		if new_len > MAX_REQUEST_BODY_SIZE {
			return Err(eyre::eyre!("request body exceeds {MAX_REQUEST_BODY_SIZE} bytes"));
		}
		// Reserve both aggregate budgets before copying attacker-controlled
		// bytes into the retained Vec. The guard follows the body into reqwest.
		budget.try_reserve(n)?;
		body.extend_from_slice(chunk.copy_to_bytes(n).as_ref());
	}
	let _ = stream.recv_trailers().await?;
	Ok((Bytes::from(body), budget))
}

/// Point the request at the backend: keep the backend's scheme/host/port,
/// append the incoming path and query.
fn rewrite_target(backend: &Url, uri: &http::Uri) -> eyre::Result<Url> {
	// HTTP/3 carries :scheme and :authority even on ordinary requests.
	// Only consume :path, never resolve it as a URL reference.
	let path = uri.path();
	eyre::ensure!(
		path.starts_with('/') && !path.starts_with("//") && !path.contains('\\'),
		"invalid masquerade path"
	);
	let mut target = backend.clone();
	target.set_path(path);
	target.set_query(uri.query());
	target.set_fragment(None);
	Ok(target)
}

/// Whether a header may cross the proxy: drops hop-by-hop headers (RFC 9110
/// §7.6.1) plus framing headers each side manages itself.
fn is_forwardable(name: &HeaderName) -> bool {
	!matches!(
		name.as_str().to_ascii_lowercase().as_str(),
		"connection"
			| "keep-alive"
			| "proxy-connection"
			| "transfer-encoding"
			| "upgrade"
			| "te"
			| "trailer"
			| "host"
			| "content-length"
	)
}

#[cfg(test)]
mod tests {
	use std::{sync::atomic::Ordering, time::Duration};

	use super::*;
	use crate::server::tests::DummyConn;

	#[test]
	fn rewrite_preserves_configured_origin() {
		let backend = Url::parse("https://upstream.example:8443/base?old").unwrap();
		for input in ["//other.example/path", "/\\other.example/", "*", "other.example:443"] {
			if let Ok(uri) = input.parse() {
				assert!(rewrite_target(&backend, &uri).is_err(), "{input}");
			}
		}
		for input in ["/a%20b?x=1", "https://public.example/a%20b?x=1"] {
			let url = rewrite_target(&backend, &input.parse().unwrap()).unwrap();
			assert_eq!(url.as_str(), "https://upstream.example:8443/a%20b?x=1");
		}
	}

	#[tokio::test]
	async fn proxy_returns_redirect_without_following_it() {
		use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
		let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
		let url = format!("http://{}/", listener.local_addr().unwrap());
		let serve = async {
			let (mut stream, _) = listener.accept().await.unwrap();
			// Drain the headers to avoid a TCP reset on Windows.
			let mut headers = BufReader::new(&mut stream).lines();
			loop {
				let line = headers.next_line().await.unwrap().expect("incomplete request headers");
				if line.is_empty() {
					break;
				}
			}
			stream
				.write_all(b"HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
				.await
				.unwrap();
		};
		let client = build_client_with(Duration::from_secs(2), None).unwrap();
		let (response, ()) = tokio::join!(client.get(url).send(), serve);
		assert_eq!(response.unwrap().status(), http::StatusCode::FOUND);
	}

	/// Request slots reject excess work at both scopes and every permit is
	/// returned when its request finishes.
	#[test]
	fn request_slots_bound_connection_and_process_fanout() {
		let process = Arc::new(Semaphore::new(2));
		let first_connection = RequestBudget::with_limits(1, process.clone());
		let second_connection = RequestBudget::with_limits(1, process.clone());
		let third_connection = RequestBudget::with_limits(1, process);

		let first = first_connection.try_acquire().expect("the first request fits both budgets");
		assert!(
			first_connection.try_acquire().is_err(),
			"a connection cannot exceed its request-task ceiling"
		);
		let second = second_connection
			.try_acquire()
			.expect("another connection can use the remaining process slot");
		assert!(
			third_connection.try_acquire().is_err(),
			"a third connection cannot exceed the process-wide ceiling"
		);

		drop(first);
		third_connection
			.try_acquire()
			.expect("dropping a finished request returns both permits");
		drop(second);
	}

	/// Body reservations reject both aggregate limits and RAII returns bytes on
	/// ordinary completion and early errors.
	#[test]
	fn request_body_budgets_reject_excess_and_release_bytes() {
		let process = Arc::new(AtomicUsize::new(0));
		let first_connection = Arc::new(AtomicUsize::new(0));
		let second_connection = Arc::new(AtomicUsize::new(0));

		{
			let mut first = BodyBudget::with_limits(first_connection.clone(), process.clone(), 8, 10);
			first.try_reserve(8).expect("the first body fits both byte budgets");

			let mut same_connection = BodyBudget::with_limits(first_connection.clone(), process.clone(), 8, 10);
			assert!(
				same_connection.try_reserve(1).is_err(),
				"the per-connection retained-byte limit is aggregate"
			);

			let mut other_connection = BodyBudget::with_limits(second_connection.clone(), process.clone(), 8, 10);
			assert!(
				other_connection.try_reserve(3).is_err(),
				"the process-wide retained-byte limit spans connections"
			);
			assert_eq!(
				second_connection.load(Ordering::Acquire),
				0,
				"a failed process reservation rolls its connection reservation back"
			);
		}

		assert_eq!(
			first_connection.load(Ordering::Acquire),
			0,
			"completion releases connection bytes"
		);
		assert_eq!(process.load(Ordering::Acquire), 0, "completion releases process bytes");
		BodyBudget::with_limits(second_connection, process, 8, 10)
			.try_reserve(8)
			.expect("released capacity is available to a later request");
	}

	/// The production builder accepts the options this module configures, so
	/// the fallible path stays a real (not a never-taken) branch.
	#[test]
	fn the_reverse_proxy_client_builds_with_the_configured_options() {
		build_client().expect("a timeout-only reqwest client builds");
	}

	/// `build_client` reporting an error must reach the caller as `Err`, not as
	/// a panic: the previous `.expect(...)` aborted the masquerade task,
	/// leaving the connection neither served nor closed.
	#[test]
	fn a_client_build_failure_is_reported_as_an_error() {
		let client = || TEST_USER_AGENT.sync_scope(REJECTED_USER_AGENT, client);
		let rejected =
			build_client_with(REQUEST_TIMEOUT, Some(REJECTED_USER_AGENT)).expect_err("an unusable option must fail the build");

		let err = client().expect_err("the failed client build must surface as an error");
		let message = err.to_string();
		assert_eq!(message, client_build_error(&rejected), "the error must name the failing step");
		assert!(
			message.contains(&rejected.to_string()),
			"the error must carry reqwest's own message, got {message}"
		);
		assert_eq!(
			message,
			client()
				.expect_err("the failure stays memoized instead of being rebuilt per request")
				.to_string(),
			"the memoized failure must be identical"
		);
	}

	async fn run_active(conn: DummyConn, cancel: CancellationToken) -> eyre::Result<()> {
		let (_uni_tx, uni_rx) = mpsc::unbounded_channel();
		let (_bidi_tx, bidi_rx) = mpsc::unbounded_channel();
		let (_phase, activation) = watch::channel(H3Phase::Active);
		run_masquerade(
			conn,
			uni_rx,
			bidi_rx,
			activation,
			MasqueradeConfig {
				upstream: "https://example.com".to_owned(),
			},
			cancel,
		)
		.await
	}

	#[tokio::test(start_paused = true)]
	async fn cancellation_interrupts_blocked_h3_setup() {
		let opened = CancellationToken::new();
		let cancel = CancellationToken::new();
		let task = tokio::spawn(run_active(DummyConn::with_blocked_uni(opened.clone()), cancel.clone()));
		let limit = Duration::from_secs(1);
		tokio::time::timeout(limit, opened.cancelled()).await.unwrap();
		cancel.cancel();
		tokio::time::timeout(limit, task).await.unwrap().unwrap().unwrap();
	}

	/// A client that cannot be built is not a per-request 502: the masquerade
	/// task fails, which is what closes the connection instead of stranding
	/// it.
	#[tokio::test]
	async fn a_client_build_failure_fails_the_task_rather_than_stranding_the_connection() {
		let result = tokio::time::timeout(
			Duration::from_secs(5),
			TEST_USER_AGENT.scope(
				REJECTED_USER_AGENT,
				run_active(DummyConn::default(), CancellationToken::new()),
			),
		)
		.await
		.expect("the masquerade must resolve, not hang or panic, when the client cannot be built");

		let err = result.expect_err("the task must report the failed client build");
		assert!(
			err.to_string().contains("masquerade reverse-proxy client"),
			"the task must report the client-build failure itself, got {err}"
		);
	}
}
