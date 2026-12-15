use std::{io::Cursor, time::Duration};

use tokio::io::{self, AsyncReadExt, AsyncWriteExt};
use wind_core::io::{TCP_IDLE_TIMEOUT as IDLE, copy_bidirectional, copy_io};

#[tokio::test(start_paused = true)]
async fn idle_relay_times_out_without_eof_and_releases_both_streams() {
	assert_eq!(IDLE, Duration::from_secs(30 * 60));
	let (mut client, mut a) = io::duplex(8);
	let (mut b, mut server) = io::duplex(8);
	let relay = tokio::spawn(async move { copy_bidirectional(&mut a, &mut b, Duration::from_secs(60)).await });
	tokio::task::yield_now().await;
	tokio::time::advance(IDLE - Duration::from_secs(1)).await;
	assert!(!relay.is_finished());
	let (up, down, error) = tokio::time::timeout(Duration::from_secs(2), relay).await.unwrap().unwrap();
	assert_eq!((up, down), (0, 0));
	assert_eq!(error.unwrap().kind(), io::ErrorKind::TimedOut);
	assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
	assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
}

#[tokio::test(start_paused = true)]
async fn partial_write_renews_the_deadline_but_fin_does_not() {
	let (mut client, mut a) = io::duplex(8);
	let (mut b, mut server) = io::duplex(1);
	client.write_all(b"ab").await.unwrap();
	let mut relay = std::pin::pin!(copy_io(&mut a, &mut b));
	assert!(tokio::time::timeout(IDLE / 2, &mut relay).await.is_err());
	assert_eq!(server.read_u8().await.unwrap(), b'a');
	// Only the second write can make progress now.
	assert!(tokio::time::timeout(IDLE * 3 / 4, &mut relay).await.is_err());
	assert_eq!(server.read_u8().await.unwrap(), b'b');
	client.shutdown().await.unwrap();
	let (up, down, error) = tokio::time::timeout(IDLE / 2, relay).await.unwrap();
	assert_eq!((up, down), (2, 0));
	assert_eq!(error.unwrap().kind(), io::ErrorKind::TimedOut);
}

#[tokio::test(start_paused = true)]
async fn idle_deadline_tracks_one_way_traffic_and_stalled_writes() {
	for reverse in [false, true] {
		let (mut sender, mut a) = io::duplex(8);
		let (mut b, mut receiver) = io::duplex(1);
		let relay = tokio::spawn(async move {
			if reverse {
				copy_io(&mut b, &mut a).await
			} else {
				copy_io(&mut a, &mut b).await
			}
		});
		tokio::task::yield_now().await;
		for byte in 0..3 {
			tokio::time::advance(IDLE * 2 / 3).await;
			sender.write_u8(byte).await.unwrap();
			assert_eq!(receiver.read_u8().await.unwrap(), byte);
		}
		// Only one byte fits. Reading the next chunk renews the deadline
		// even though the blocked writer cannot acknowledge it.
		sender.write_u8(3).await.unwrap();
		tokio::task::yield_now().await;
		tokio::time::advance(IDLE / 2).await;
		sender.write_all(b"blocked").await.unwrap();
		tokio::task::yield_now().await;
		tokio::time::advance(IDLE - Duration::from_secs(1)).await;
		assert!(!relay.is_finished());
		let (up, down, error) = tokio::time::timeout(Duration::from_secs(2), relay).await.unwrap().unwrap();
		assert_eq!((up, down), if reverse { (0, 4) } else { (4, 0) });
		assert_eq!(error.unwrap().kind(), io::ErrorKind::TimedOut);
	}
}

#[tokio::test]
async fn short_writes_preserve_each_direction_across_buffer_refills() {
	// The cursors fill the relay's 64 KiB buffers immediately. Each simplex
	// pipe accepts only a short prefix until its reader releases capacity.
	let upload: Vec<_> = (0..2 * 65536 + 31).map(|i: u32| (i % 251) as u8).collect();
	let reply: Vec<_> = (0..65536 + 19).map(|i: u32| (i % 239) as u8).collect();
	let (mut uploaded, upload_sink) = io::simplex(997);
	let (mut downloaded, reply_sink) = io::simplex(503);
	let mut a = io::join(Cursor::new(&upload), reply_sink);
	let mut b = io::join(Cursor::new(&reply), upload_sink);
	let mut received_upload = Vec::new();
	let mut received_reply = Vec::new();

	let ((up, down, error), upload_eof, reply_eof) = tokio::time::timeout(Duration::from_secs(3), async {
		tokio::join!(
			copy_io(&mut a, &mut b),
			uploaded.read_to_end(&mut received_upload),
			downloaded.read_to_end(&mut received_reply),
		)
	})
	.await
	.expect("both short-write streams must reach EOF");
	assert!(error.is_none(), "{error:?}");
	assert_eq!((up, down), (upload.len(), reply.len()));
	assert_eq!((upload_eof.unwrap(), reply_eof.unwrap()), (up, down));
	assert_eq!(received_upload, upload);
	assert_eq!(received_reply, reply);
}
