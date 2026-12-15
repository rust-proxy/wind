use std::{hint::black_box, io::Cursor, time::Duration};

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use tokio::{io::join, runtime::Builder};
use wind_core::io::copy_bidirectional;

fn tcp_relay(c: &mut Criterion) {
	let runtime = Builder::new_current_thread().enable_time().build().unwrap();
	let mut group = c.benchmark_group("tcp/relay");
	for (case, upload, download) in [
		("small_duplex", 4096, 4096),
		("multibuffer_duplex", 256 * 1024, 256 * 1024),
		("small_request_large_reply", 1024, 256 * 1024),
	] {
		let request = vec![0x35; upload];
		let reply = vec![0xca; download];
		let mut received_request = vec![0; upload];
		let mut received_reply = vec![0; download];
		let mut transfer = || {
			let mut client = join(request.as_slice(), Cursor::new(received_reply.as_mut_slice()));
			let mut server = join(reply.as_slice(), Cursor::new(received_request.as_mut_slice()));
			runtime.block_on(copy_bidirectional(&mut client, &mut server, Duration::ZERO))
		};
		let (sent, received, error) = transfer();
		assert!(error.is_none());
		assert_eq!((sent, received), (upload, download));
		group.throughput(Throughput::Bytes((upload + download) as u64));
		group.bench_function(case, |b| b.iter(&mut transfer));
		assert_eq!(black_box(&received_request), &request);
		assert_eq!(black_box(&received_reply), &reply);
	}
	group.finish();
}

criterion_group!(benches, tcp_relay);
criterion_main!(benches);
