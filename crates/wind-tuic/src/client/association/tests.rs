#[tokio::test]
async fn stale_owner_cannot_dissociate_or_remove_a_reused_id() {
	let sessions = UdpSessions::new();
	let opened_uni = CancellationToken::new();
	let connection = DummyConn::with_blocked_uni(opened_uni.clone());
	let (tx, _rx) = mpsc::channel(1);
	let options = options();
	let cancel = CancellationToken::new();
	let register = || RegisteredAssociation::register(7, sessions.clone(), connection.clone(), tx.clone(), &options, &cancel);
	let stale = register().await.unwrap().unwrap();

	// Release the slot while retaining its owner, then reuse the same wire ID
	// on the same connection. A Dissociate from either owner names ID 7.
	sessions.slots.lock().remove(&stale.id);
	let current = register().await.unwrap().unwrap();
	assert_eq!((stale.id, current.id), (7, 7));
	assert!(!Arc::ptr_eq(&stale.stream, &current.stream));

	// A matching owner's Dissociate is polled before shutdown. Shutdown then
	// releases the blocked open, so a broken ownership check cannot hang us.
	let shutdown = CancellationToken::new();
	shutdown.cancel();
	stale.finish(&shutdown).await;
	assert!(!opened_uni.is_cancelled(), "stale owner tried to dissociate the reused ID");
	assert!(Arc::ptr_eq(&sessions.get(&7).unwrap(), &current.stream));

	current.finish(&shutdown).await;
	assert!(opened_uni.is_cancelled(), "current owner must attempt dissociation");
	assert!(sessions.get(&7).is_none());
}

#[tokio::test(start_paused = true)]
async fn registration_wraps_past_an_id_while_dissociation_is_blocked() {
	let sessions = UdpSessions::new();
	let opened_uni = CancellationToken::new();
	let cancel = CancellationToken::new();
	let shutdown = CancellationToken::new();
	let (tx, _rx) = mpsc::channel(1);
	let options = options();
	let register = |conn| RegisteredAssociation::register(u16::MAX, sessions.clone(), conn, tx.clone(), &options, &cancel);
	let old = register(DummyConn::with_blocked_uni(opened_uni.clone()))
		.await
		.unwrap()
		.unwrap();
	let old_stream = old.stream.clone();
	let finish = old.finish(&shutdown);
	tokio::pin!(finish);
	tokio::select! {
		_ = &mut finish => panic!("dissociation must remain blocked"),
		_ = opened_uni.cancelled() => {}
	}

	// Keep the old slot occupied while its notification is pending.
	// The registration deadline expires before we cancel or release it.
	let new = tokio::time::timeout(Duration::from_secs(1), register(DummyConn::default()))
		.await
		.expect("registration blocked on the occupied ID")
		.unwrap()
		.unwrap();
	assert_eq!(new.id, 0);
	assert!(Arc::ptr_eq(&sessions.get(&u16::MAX).unwrap(), &old_stream));
	assert!(Arc::ptr_eq(&sessions.get(&0).unwrap(), &new.stream));

	shutdown.cancel();
	finish.await;
	assert!(sessions.get(&u16::MAX).is_none());
	assert!(Arc::ptr_eq(&sessions.get(&0).unwrap(), &new.stream));
	new.finish(&shutdown).await;
	assert!(sessions.get(&0).is_none());
}

#[tokio::test(start_paused = true)]
async fn interrupted_dissociation_releases_only_its_own_slot() {
	let sessions = UdpSessions::new();
	let opened = CancellationToken::new();
	let cancel = CancellationToken::new();
	let (tx, _rx) = mpsc::channel(1);
	let options = options();
	let register = |id| {
		RegisteredAssociation::register(
			id,
			sessions.clone(),
			DummyConn::with_blocked_uni(opened.clone()),
			tx.clone(),
			&options,
			&cancel,
		)
	};
	let first = register(1).await.unwrap().unwrap();
	let second = register(2).await.unwrap().unwrap();
	sessions.slots.lock().reserve(128);
	let mut finish = Box::pin(first.finish(&cancel));
	assert!(futures_util::poll!(&mut finish).is_pending());
	assert!(opened.is_cancelled());
	assert_eq!(sessions.entry_count(), 2);
	drop(finish);
	assert_eq!(sessions.entry_count(), 1);
	assert!(sessions.slots.lock().capacity() < 128);
	assert!(Arc::ptr_eq(&sessions.get(&2).unwrap(), &second.stream));
	drop(second);
	assert_eq!(sessions.entry_count(), 0);
}
