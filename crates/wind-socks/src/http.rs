use std::{convert::Infallible, net::IpAddr, sync::Mutex};

use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty, combinators::BoxBody};
use hyper::{
	HeaderMap, Method, Request, Response, StatusCode, Uri,
	body::Incoming,
	header::{self, HeaderValue},
	service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::{net::TcpStream, task::JoinSet};
use wind_core::{FlowContext, SessionDispatch, types::TargetAddr};

use crate::inbound::{SessionAdmission, SocksInboundOpt, dispatch_tcp};

type Body = BoxBody<Bytes, hyper::Error>;

fn empty(status: StatusCode) -> Response<Body> {
	let mut res = Response::new(Empty::new().map_err(|never| match never {}).boxed());
	*res.status_mut() = status;
	res
}

fn credentials(headers: &HeaderMap) -> Option<(String, String)> {
	let (scheme, value) = headers.get(header::PROXY_AUTHORIZATION)?.to_str().ok()?.split_once(' ')?;
	if !scheme.eq_ignore_ascii_case("Basic") {
		return None;
	}
	let decoded = String::from_utf8(STANDARD.decode(value.trim()).ok()?).ok()?;
	let (user, pass) = decoded.split_once(':')?;
	Some((user.into(), pass.into()))
}

fn destination(uri: &Uri, connect: bool) -> Option<TargetAddr> {
	if connect {
		if uri.scheme().is_some() || uri.path_and_query().is_some() {
			return None;
		}
	} else if uri.scheme_str() != Some("http") {
		return None;
	}
	let authority = uri.authority()?;
	if authority.as_str().contains('@') {
		return None;
	}
	let host = authority.host();
	let port = match authority.port() {
		Some(port) => port.as_u16(),
		None if !connect && authority.as_str() == host => 80,
		None => return None,
	};
	let host = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(host);
	Some(match host.parse::<IpAddr>() {
		Ok(IpAddr::V4(ip)) => TargetAddr::IPv4(ip, port),
		Ok(IpAddr::V6(ip)) => TargetAddr::IPv6(ip, port),
		Err(_) if !host.is_empty() => TargetAddr::Domain(host.into(), port),
		_ => return None,
	})
}

fn remove_hop_headers(headers: &mut HeaderMap) {
	let names: Vec<_> = headers
		.get_all(header::CONNECTION)
		.iter()
		.chain(headers.get_all("proxy-connection").iter())
		.filter_map(|value| value.to_str().ok())
		.flat_map(|value| value.split(','))
		.filter_map(|name| header::HeaderName::from_bytes(name.trim().as_bytes()).ok())
		.collect();
	for name in names {
		headers.remove(name);
	}
	for name in [
		"connection",
		"proxy-connection",
		"keep-alive",
		"proxy-authorization",
		"proxy-authenticate",
		"te",
		"trailer",
		"transfer-encoding",
		"upgrade",
	] {
		headers.remove(name);
	}
}

enum HttpPhase {
	Forwarding,
	UpgradePending(hyper::upgrade::OnUpgrade, FlowContext),
}

pub(super) async fn serve(
	stream: TcpStream,
	cb: impl SessionDispatch,
	ctx: FlowContext,
	opts: &SocksInboundOpt,
	admission: &mut SessionAdmission<'_>,
	handshake_timeout: std::time::Duration,
) -> eyre::Result<()> {
	// The connection owns its upstream drivers. Dropping it cancels the
	// drivers even if a client disconnects in the middle of a streamed body.
	let drivers = Mutex::new(JoinSet::new());
	let phase = Mutex::new(HttpPhase::Forwarding);
	let admission = tokio::sync::Mutex::new(admission);
	let service = service_fn(|mut req: Request<Incoming>| {
		let cb = cb.clone();
		let mut ctx = ctx.clone();
		let (drivers, phase, admission) = (&drivers, &phase, &admission);
		async move {
			if let Some(auth) = &opts.authenticator {
				if let Some((user, pass)) = credentials(req.headers()) {
					ctx.user = tokio::time::timeout(handshake_timeout, async {
						admission.lock().await.authenticate(auth.as_ref(), &user, &pass).await
					})
					.await
					.unwrap_or(None);
				}
				if ctx.user.is_none() {
					let mut res = empty(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
					// Do not retain an unauthenticated keep-alive connection to
					// drain a body.
					res.headers_mut()
						.insert(header::CONNECTION, HeaderValue::from_static("close"));
					res.headers_mut()
						.insert(header::PROXY_AUTHENTICATE, HeaderValue::from_static("Basic realm=\"Wind\""));
					return Ok::<_, Infallible>(res);
				}
			}
			let connect = req.method() == Method::CONNECT;
			let Some(target) = destination(req.uri(), connect) else {
				return Ok(empty(StatusCode::BAD_REQUEST));
			};
			ctx.target = target;
			if connect {
				*phase.lock().unwrap() = HttpPhase::UpgradePending(hyper::upgrade::on(&mut req), ctx);
				return Ok(empty(StatusCode::OK));
			}
			// Construct a fresh origin-form request for this destination. Hyper
			// owns message framing on both sides, including chunked bodies.
			let uri = req.uri();
			let Some(host) = uri.authority().and_then(|a| HeaderValue::from_str(a.as_str()).ok()) else {
				return Ok(empty(StatusCode::BAD_REQUEST));
			};
			let path = uri.path_and_query().cloned();
			*req.uri_mut() = path.map(Uri::from).unwrap_or_else(|| Uri::from_static("/"));
			remove_hop_headers(req.headers_mut());
			req.headers_mut().insert(header::HOST, host);
			req.headers_mut()
				.insert(header::CONNECTION, HeaderValue::from_static("close"));
			let (client, upstream) = tokio::io::duplex(32 * 1024);
			let Ok((mut sender, conn)) = hyper::client::conn::http1::handshake(TokioIo::new(client)).await else {
				return Ok(empty(StatusCode::BAD_GATEWAY));
			};
			{
				let mut tasks = drivers.lock().unwrap();
				while tasks.try_join_next().is_some() {}
				let stats = opts.hooks.stats.clone();
				tasks.spawn(async move {
					if let Err(err) = dispatch_tcp(cb, ctx, upstream, stats).await {
						tracing::debug!(%err, "HTTP upstream closed");
					}
				});
				tasks.spawn(async move {
					let _ = conn.await;
				});
			}
			match sender.send_request(req).await {
				Ok(mut res) => {
					remove_hop_headers(res.headers_mut());
					Ok(res.map(BodyExt::boxed))
				}
				Err(_) => Ok(empty(StatusCode::BAD_GATEWAY)),
			}
		}
	});
	hyper::server::conn::http1::Builder::new()
		.timer(TokioTimer::new())
		.header_read_timeout(handshake_timeout)
		.max_buf_size(32 * 1024)
		.serve_connection(TokioIo::new(stream), service)
		.with_upgrades()
		.await?;
	if let HttpPhase::UpgradePending(upgrade, ctx) = phase.into_inner().unwrap() {
		dispatch_tcp(cb, ctx, TokioIo::new(upgrade.await?), opts.hooks.stats.clone()).await?;
	}
	Ok(())
}
