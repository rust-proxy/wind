use std::{io::Cursor, time::Duration};

use tokio::io::{self, AsyncReadExt};
use wind_core::io::copy_io;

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
