use std::{future::Future, sync::Arc};

use tokio::task::JoinHandle;
use tokio_util::{
	sync::{CancellationToken, DropGuard},
	task::TaskTracker,
};

/// Host control over one task group. Use [`crate::App::handle`] for an app,
/// or [`Self::new`] for an independent dispatcher or protocol client. Pass
/// only [`Self::context`] to components.
#[derive(Clone)]
pub struct AppHandle {
	context: Arc<AppContext>,
}

impl Default for AppHandle {
	fn default() -> Self {
		Self::new()
	}
}

impl AppHandle {
	pub fn new() -> Self {
		Self {
			context: Arc::new(AppContext {
				tasks: TaskTracker::new(),
				token: CancellationToken::new(),
			}),
		}
	}

	pub fn context(&self) -> Arc<AppContext> {
		self.context.clone()
	}

	/// Request cooperative shutdown. For an app, await [`crate::App::run`]
	/// to finish draining tasks and flushing traffic.
	pub fn cancel(&self) {
		self.context.token.cancel();
	}

	pub fn is_cancelled(&self) -> bool {
		self.context.is_cancelled()
	}

	pub async fn cancelled(&self) {
		self.context.cancelled().await;
	}

	pub fn task_count(&self) -> usize {
		self.context.tasks.len()
	}

	/// Close and drain an independent group once all producers have stopped.
	/// Does not request cancellation or wait for application-level reporting.
	pub async fn wait(&self) {
		self.context.tasks.close();
		self.context.tasks.wait().await;
	}

	pub(crate) fn cancel_on_drop(&self) -> DropGuard {
		self.context.token.clone().drop_guard()
	}
}

/// A component may track work and observe shutdown, but cannot stop the
/// application or close its task tracker.
///
/// ```compile_fail
/// fn stop(ctx: &wind_core::AppContext) {
///     ctx.cancel();
/// }
/// ```
pub struct AppContext {
	tasks: TaskTracker,
	token: CancellationToken,
}

impl AppContext {
	pub fn spawn<F>(&self, future: F) -> JoinHandle<F::Output>
	where
		F: Future + Send + 'static,
		F::Output: Send + 'static,
	{
		self.tasks.spawn(future)
	}

	pub async fn cancelled(&self) {
		self.token.cancelled().await;
	}

	pub fn is_cancelled(&self) -> bool {
		self.token.is_cancelled()
	}

	/// Local cancellation never propagates to the parent or siblings.
	pub fn child_token(&self) -> CancellationToken {
		self.token.child_token()
	}

	pub(crate) fn child_scope(&self) -> (Arc<Self>, DropGuard) {
		let token = self.child_token();
		let guard = token.clone().drop_guard();
		(
			Arc::new(Self {
				tasks: self.tasks.clone(),
				token,
			}),
			guard,
		)
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[tokio::test]
	async fn child_cancellation_is_local_and_host_shutdown_drains_tracked_work() {
		let owner = AppHandle::new();
		let independent = AppHandle::new();
		let root = owner.context();
		let sibling = root.child_token();
		let (child, guard) = root.child_scope();
		let local = child.child_token();
		child.spawn(async move { local.cancelled().await });
		assert_eq!(owner.task_count(), 1);
		drop(guard);
		assert!(child.is_cancelled());
		assert!(!root.is_cancelled() && !sibling.is_cancelled());
		owner.cancel();
		owner.wait().await;
		assert!(sibling.is_cancelled());
		assert_eq!(owner.task_count(), 0);
		assert!(!independent.is_cancelled());
	}
}
