//! Run with `cargo run --locked -p wind-core --example dispatch_baseline`.
//! Compare the same target, compiler and profile. The future size is inline
//! storage only. Heap allocations include the echo handler and any pinned
//! stream storage.

use std::{
	alloc::{GlobalAlloc, Layout, System},
	net::Ipv4Addr,
	sync::{
		Arc,
		atomic::{AtomicUsize, Ordering::Relaxed},
	},
};

use bytes::Bytes;
use tokio::{
	io::{AsyncReadExt, AsyncWriteExt, duplex},
	sync::mpsc,
};
use wind_core::{
	AppHandle, Dispatcher, FlowContext, Outbound, Protocol, RouteDecision, RouteRequest, RoutedFlow, Router, SessionDispatch,
	rule::NetworkType,
	tcp::AbstractTcpStream,
	types::TargetAddr,
	udp::{DatagramReceiver, UdpChannels, UdpPacket, UdpStream},
};

struct CountingAllocator;

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;
static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);
static BYTES: AtomicUsize = AtomicUsize::new(0);

// SAFETY: Forward the original layout and pointer to System. GlobalAlloc's
// default alloc_zeroed and realloc also go through alloc.
unsafe impl GlobalAlloc for CountingAllocator {
	unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
		ALLOCATIONS.fetch_add(1, Relaxed);
		BYTES.fetch_add(layout.size(), Relaxed);
		unsafe { System.alloc(layout) }
	}

	unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
		unsafe { System.dealloc(ptr, layout) }
	}
}

struct Echo;

impl Router for Echo {
	async fn route(&self, request: RouteRequest<'_>) -> eyre::Result<RouteDecision<'_>> {
		let mut decision = RouteDecision::forward("echo");
		// Make later policy checks observable without doing DNS lookups.
		if let RouteRequest::UdpPacket(ctx) = request
			&& let TargetAddr::Domain(_, port) = ctx.target
		{
			decision.checked_target = Some(TargetAddr::IPv4(Ipv4Addr::LOCALHOST, port));
		}
		Ok(decision)
	}
}

impl Outbound for Echo {
	async fn handle_tcp<S: AbstractTcpStream + 'static>(&self, _: RoutedFlow, mut stream: S) -> eyre::Result<()> {
		let byte = stream.read_u8().await?;
		stream.write_u8(byte).await?;
		Ok(())
	}

	async fn handle_udp<R: DatagramReceiver>(&self, _: RoutedFlow, mut stream: UdpStream<R>) -> eyre::Result<()> {
		while let Some(packet) = stream.rx.recv().await {
			stream.tx.send(packet).await?;
		}
		Ok(())
	}
}

fn flow(network: NetworkType) -> FlowContext {
	FlowContext {
		target: TargetAddr::IPv4(Ipv4Addr::LOCALHOST, 443),
		network,
		source: None,
		inbound_tag: Arc::from("baseline"),
		protocol: Protocol::Custom("echo"),
		user: None,
		inbound_port: None,
		inbound_type: None,
	}
}

async fn measure<F: Future<Output = eyre::Result<()>>>(dispatch: impl FnOnce() -> F) -> eyre::Result<(usize, usize, usize)> {
	ALLOCATIONS.store(0, Relaxed);
	BYTES.store(0, Relaxed);
	dispatch().await?;
	Ok((ALLOCATIONS.load(Relaxed), BYTES.load(Relaxed), size_of::<F>()))
}

async fn sample(dispatcher: &impl SessionDispatch, report: bool) -> eyre::Result<()> {
	let (mut client, mut stream) = duplex(8);
	// Reserve both duplex buffers before the measurement.
	stream.write_u8(0).await?;
	client.read_u8().await?;
	client.write_u8(42).await?;
	let ctx = flow(NetworkType::Tcp);
	let (allocs, bytes, future) = measure(|| dispatcher.handle_tcpstream(ctx, stream)).await?;
	assert_eq!(client.read_u8().await?, 42);
	if report {
		println!("tcp allocations={allocs} allocated_bytes={bytes} future_bytes={future}");
	}

	for packets in [1, 8] {
		let (send, rx) = mpsc::channel(packets);
		let (tx, mut replies) = mpsc::channel(packets);
		let ports = 443..443 + packets as u16;
		for port in ports.clone() {
			send.send(UdpPacket {
				source: None,
				target: TargetAddr::Domain("echo.invalid".into(), port),
				payload: Bytes::from_static(b"echo"),
			})
			.await?;
		}
		drop(send);
		let ctx = flow(NetworkType::Udp);
		let (allocs, bytes, future) = measure(|| dispatcher.handle_udpstream(ctx, UdpChannels { tx, rx })).await?;
		for port in ports {
			let reply = replies.try_recv()?;
			let expected = if port == 443 {
				TargetAddr::Domain("echo.invalid".into(), port)
			} else {
				TargetAddr::IPv4(Ipv4Addr::LOCALHOST, port)
			};
			assert_eq!(reply.target, expected);
			assert_eq!(reply.payload, &b"echo"[..]);
		}
		if report {
			println!("udp packets={packets} allocations={allocs} allocated_bytes={bytes} future_bytes={future}");
		}
	}
	Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> eyre::Result<()> {
	let handle = AppHandle::new();
	let mut dispatcher = Dispatcher::new(Echo, handle.context());
	dispatcher.add_handler("echo", Arc::new(Echo))?;
	sample(&dispatcher, false).await?; // Warm up tracing and the runtime.
	sample(&dispatcher, true).await?;
	handle.cancel();
	handle.wait().await;
	Ok(())
}
