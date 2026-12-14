use std::{
	collections::HashMap,
	sync::Mutex,
	time::{Duration, Instant},
};

use bytes::{Bytes, BytesMut};
use tokio::sync::mpsc;
use wind_core::{
	types::TargetAddr,
	udp::{DatagramReceiver, UdpPacket, UdpStream},
};
use wind_quic::{QuicConnection, quinn::QuinnConnection};

use crate::{
	codec,
	fragment::{MAX_PAYLOAD, plan},
	wire,
};

const MAX_GROUPS: usize = 16;
const LIFETIME: Duration = Duration::from_secs(5);

#[derive(Default)]
pub(crate) struct Sessions {
	table: Mutex<SessionTable>,
}

#[derive(Default)]
struct SessionTable {
	next: u32,
	routes: HashMap<u32, mpsc::Sender<Bytes>>,
}

impl Sessions {
	pub(crate) fn dispatch(&self, frame: Bytes) {
		let Some((session, frame)) = wire::split_session(frame) else {
			return;
		};
		if let Some(tx) = self.table.lock().unwrap_or_else(|e| e.into_inner()).routes.get(&session) {
			let _ = tx.try_send(frame);
		}
	}

	fn register(&self) -> eyre::Result<(Registration<'_>, mpsc::Receiver<Bytes>)> {
		let mut table = self.table.lock().unwrap_or_else(|e| e.into_inner());
		let id = table.next;
		table.next = id
			.checked_add(1)
			.ok_or_else(|| eyre::eyre!("Hysteria 2 session IDs exhausted"))?;
		let (tx, rx) = mpsc::channel(64);
		table.routes.insert(id, tx);
		Ok((Registration { id, sessions: self }, rx))
	}
}

struct Registration<'a> {
	id: u32,
	sessions: &'a Sessions,
}

impl Drop for Registration<'_> {
	fn drop(&mut self) {
		self.sessions
			.table
			.lock()
			.unwrap_or_else(|e| e.into_inner())
			.routes
			.remove(&self.id);
	}
}

struct Group {
	created: Instant,
	target: TargetAddr,
	parts: Vec<Option<Bytes>>,
	size: usize,
	received: usize,
}

#[derive(Default)]
struct Reassembly(HashMap<u16, Group>);

impl Reassembly {
	fn receive(&mut self, frame: Bytes, now: Instant) -> Option<UdpPacket> {
		let wire::Fragment {
			packet,
			index,
			count,
			target,
			payload: frame,
		} = wire::decode_fragment(frame)?;
		let index = usize::from(index);
		let count = usize::from(count);
		if (count != 1 && index >= count) || frame.len() > MAX_PAYLOAD {
			return None;
		}
		let payload = if count == 1 {
			frame
		} else {
			self.0.retain(|_, group| now.duration_since(group.created) < LIFETIME);
			if self.0.len() >= MAX_GROUPS && !self.0.contains_key(&packet) {
				return None;
			}
			let group = self.0.entry(packet).or_insert_with(|| Group {
				created: now,
				target: target.clone(),
				parts: vec![None; count],
				size: 0,
				received: 0,
			});
			if group.target != target || group.parts.len() != count {
				self.0.remove(&packet);
				return None;
			}
			if group.parts[index].is_some() {
				return None;
			}
			group.size += frame.len();
			if group.size > MAX_PAYLOAD {
				self.0.remove(&packet);
				return None;
			}
			group.parts[index] = Some(frame);
			group.received += 1;
			if group.received != count {
				return None;
			}
			let group = self.0.remove(&packet)?;
			let mut payload = BytesMut::with_capacity(group.size);
			for part in group.parts {
				payload.extend_from_slice(&part?);
			}
			payload.freeze()
		};
		Some(UdpPacket {
			source: Some(target.clone()),
			target,
			payload,
		})
	}
}

fn send(conn: &QuinnConnection, session: u32, packet: u16, request: UdpPacket, datagram_limit: usize) -> eyre::Result<()> {
	let address = request.target.to_string();
	let (header, mut frame) = wire::udp_header(session, packet, &address)?;
	let mtu = conn
		.max_datagram_size()
		.ok_or_else(|| eyre::eyre!("peer lacks QUIC datagrams"))?
		.min(datagram_limit);
	let Some((stride, count)) = plan(request.payload.len(), header, mtu) else {
		return Ok(());
	};
	frame.body.count = count;
	for index in 0..count {
		let start = usize::from(index) * stride;
		frame.body.index = index;
		frame.body.payload = &request.payload[start..(start + stride).min(request.payload.len())];
		let bytes = codec::encode_datagram(&frame).map_err(|err| eyre::eyre!("invalid Hysteria 2 UDP datagram: {err}"))?;
		conn.send_datagram(Bytes::from(bytes))?;
	}
	Ok(())
}

pub(crate) async fn relay(
	conn: &QuinnConnection,
	sessions: &Sessions,
	mut stream: UdpStream<impl DatagramReceiver>,
	datagram_limit: usize,
) -> eyre::Result<()> {
	let (session, mut incoming) = sessions.register()?;
	let mut groups = Reassembly::default();
	let mut packet = 0u16;
	loop {
		tokio::select! {
			_ = conn.closed() => eyre::bail!("Hysteria 2 connection closed"),
			_ = stream.tx.closed() => return Ok(()),
			request = stream.rx.recv() => {
				let Some(request) = request else { return Ok(()); };
				send(conn, session.id, packet, request, datagram_limit)?;
				packet = packet.wrapping_add(1);
			}
			frame = incoming.recv() => {
				let Some(frame) = frame else { return Ok(()); };
				if let Some(reply) = groups.receive(frame, Instant::now()) {
					let _ = stream.tx.try_send(reply);
				}
			}
		}
	}
}

#[cfg(test)]
mod tests;
