use wind_core::hooks::FanOutConnectionHooks;

use super::*;

struct PausedHook {
	entered: Notify,
	resume: Notify,
	accept: bool,
}

#[async_trait::async_trait]
impl ConnectionHooks for PausedHook {
	async fn on_authenticated(&self, _info: &ConnInfo, _user: &UserId) -> Result<ConnectionPermit, String> {
		self.entered.notify_one();
		self.resume.notified().await;
		if self.accept {
			Ok(ConnectionPermit::default())
		} else {
			Err("late rejection".into())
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
		let reservations = Arc::new(Reservations::default());
		let hooks = Arc::new(FanOutConnectionHooks(vec![reservations.clone(), hook.clone()]));
		let mut ctx = auth_test_ctx_with_hooks(conn, auth.clone(), hooks);
		ctx.active = Some(active.clone());

		let teardown = async {
			hook.entered.notified().await;
			assert_eq!(reservations.0.load(Ordering::SeqCst), 1);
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
		assert_eq!(reservations.0.load(Ordering::SeqCst), 0);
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

#[tokio::test(start_paused = true)]
async fn cancelling_a_blocked_authentication_releases_both_stages() {
	let traffic = Arc::new(TestTraffic {
		user: Uuid::new_v4(),
		..Default::default()
	});
	let hook = Arc::new(PausedHook {
		entered: Notify::new(),
		resume: Notify::new(),
		accept: true,
	});
	let reservations = Arc::new(Reservations::default());
	let cancel = CancellationToken::new();
	let task = tokio::spawn(serve_connection(
		DummyConn {
			traffic: Some(traffic.clone()),
			..Default::default()
		},
		"127.0.0.1:12345".parse().unwrap(),
		Arc::new(crate::StaticTuicAuth::new([(traffic.user, Arc::from([]))].into())),
		Duration::from_secs(5),
		Dispatcher::<_, std::convert::Infallible>::new(TestRouter, wind_core::AppHandle::new().context()).into_callback(),
		cancel.clone(),
		None,
		InboundHooks {
			connection: Some(Arc::new(FanOutConnectionHooks(vec![reservations.clone(), hook.clone()]))),
			..Default::default()
		},
		None,
		Arc::from("test"),
	));
	let limit = Duration::from_secs(1);
	tokio::time::timeout(limit, hook.entered.notified()).await.unwrap();
	assert_eq!(reservations.0.load(Ordering::SeqCst), 2);
	cancel.cancel();
	tokio::time::timeout(limit, task).await.unwrap().unwrap();
	assert_eq!(reservations.0.load(Ordering::SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn stalled_connect_hook_is_bounded_by_the_auth_timeout() {
	struct Wait;
	#[async_trait::async_trait]
	impl ConnectionHooks for Wait {
		async fn on_connect(&self, _: &ConnInfo) -> Result<ConnectionPermit, String> {
			future::pending().await
		}
	}
	let (conn, observations) = DummyConn::observed();
	let reservations = Arc::new(Reservations::default());
	let task = serve_connection(
		conn,
		"127.0.0.1:12345".parse().unwrap(),
		Arc::new(crate::StaticTuicAuth::new(Default::default())),
		Duration::from_secs(1),
		Dispatcher::<_, std::convert::Infallible>::new(TestRouter, wind_core::AppHandle::new().context()).into_callback(),
		CancellationToken::new(),
		None,
		InboundHooks {
			connection: Some(Arc::new(FanOutConnectionHooks(vec![reservations.clone(), Arc::new(Wait)]))),
			..Default::default()
		},
		None,
		Arc::from("test"),
	);
	let mut task = std::pin::pin!(task);
	assert!(futures_util::poll!(&mut task).is_pending());
	assert_eq!(reservations.0.load(Ordering::SeqCst), 1);
	tokio::time::timeout(Duration::from_secs(2), task).await.unwrap();
	assert_eq!(reservations.0.load(Ordering::SeqCst), 0);
	assert_eq!(*observations.closes.lock().unwrap(), [(0, b"auth timeout".to_vec())]);
}
