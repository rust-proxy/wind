use super::*;

struct PausedHook {
	entered: Notify,
	resume: Notify,
	accept: bool,
}

#[async_trait::async_trait]
impl ConnectionHooks for PausedHook {
	async fn on_authenticated(&self, _info: &ConnInfo, _user: &UserId) -> ConnectDecision {
		self.entered.notify_one();
		self.resume.notified().await;
		if self.accept {
			ConnectDecision::Accept
		} else {
			ConnectDecision::Reject("late rejection".into())
		}
	}
}

#[tokio::test]
async fn disconnect_while_auth_hook_is_pending_ignores_its_result() {
	for accept in [true, false] {
		let (conn, observations) = DummyConn::observed();
		let uuid = Uuid::new_v4();
		let auth = Arc::new(CountingAuth {
			known: Some(uuid),
			password: Arc::from(&b"pw"[..]),
			lookups: AtomicUsize::new(0),
		});
		let hook = Arc::new(PausedHook {
			entered: Notify::new(),
			resume: Notify::new(),
			accept,
		});
		let active = ActiveConnections::new();
		let mut ctx = auth_test_ctx_with_hooks(conn, auth.clone(), hook.clone());
		ctx.active = Some(active.clone());

		let teardown = async {
			hook.entered.notified().await;
			ctx.finish_authentication();
			hook.resume.notify_one();
		};
		tokio::time::timeout(Duration::from_secs(2), async {
			let (result, ()) = tokio::join!(handle_auth(&ctx, uuid, [0xAB; 32]), teardown);
			result.expect("a hook returning after teardown must finish without another error");
		})
		.await
		.expect("the admitted authentication must finish after its hook resumes");

		assert_eq!(ctx.user(), None);
		assert_eq!(active.count_for(&UserId::new(uuid.into_bytes())), 0);
		assert!(!ensure_authed(&ctx).await);
		let retry = tokio::time::timeout(Duration::from_secs(2), handle_auth(&ctx, uuid, [0xAB; 32]))
			.await
			.expect("a retry after disconnect must not wait for the hook");
		assert!(retry.is_err());
		assert_eq!(auth.lookups.load(Ordering::SeqCst), 1);
		assert!(observations.closes.lock().unwrap().is_empty());
	}
}
