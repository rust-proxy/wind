use wind_core::{RouteDecision, RouteRequest, Router};

pub struct LoggingRouter<R>(pub R);

impl<R: Router> Router for LoggingRouter<R> {
	async fn route(&self, request: RouteRequest<'_>) -> eyre::Result<RouteDecision<'_>> {
		tracing::debug!(target = %request.context().target, "routing");
		self.0.route(request).await
	}
}
