use std::sync::Arc;

use wind_core::{RouteDecision, RouteRequest, Router};

pub struct LoggingRouter<R>(pub R);

impl<R: Router> Router for LoggingRouter<R> {
	async fn route(&self, request: RouteRequest<'_>) -> eyre::Result<RouteDecision<'_>> {
		tracing::debug!(target = %request.context().target, "routing");
		self.0.route(request).await
	}
}

pub fn client_hello(domain: &'static str) -> Vec<u8> {
	let tls = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
		.with_safe_default_protocol_versions()
		.unwrap()
		.with_root_certificates(rustls::RootCertStore::empty())
		.with_no_client_auth();
	let mut client = rustls::ClientConnection::new(Arc::new(tls), domain.try_into().unwrap()).unwrap();
	let mut data = Vec::new();
	client.write_tls(&mut data).unwrap();
	data
}
