//! Client IP pinning and reply endpoint selection for the SOCKS5 UDP receive
//! path.

#[cfg(verus_only)]
use vstd::prelude::*;
use wind_core::utils::IpBits;

#[cfg_attr(verus_only, verus_verify)]
pub(super) enum Refusal<E> {
	UnexpectedSource(IpBits),
	Malformed(E),
	Oversized,
	Fragmented(u8),
}

#[cfg_attr(verus_only, verus_verify)]
pub(super) struct Accepted<'a, P, T> {
	pub(super) reply: Option<P>,
	pub(super) target: T,
	pub(super) payload: &'a [u8],
}

type Parsed<'a, T, E> = Result<(u8, T, &'a [u8]), E>;
type Decision<'a, P, T, E> = Result<Accepted<'a, P, T>, Refusal<E>>;

// Prove the publication rule for each concrete parser result, including errors.
#[cfg_attr(verus_only, verus_spec(d => ensures handles(parsed, peer, port, limit, d)))]
fn classify<'a, P, T, E>(parsed: Parsed<'a, T, E>, peer: P, port: u16, limit: usize) -> Decision<'a, P, T, E> {
	match parsed {
		Err(error) => Err(Refusal::Malformed(error)),
		Ok((_, _, bytes)) if bytes.len() > limit => Err(Refusal::Oversized),
		Ok((frag, ..)) if frag != 0 => Err(Refusal::Fragmented(frag)),
		Ok((_, target, payload)) => Ok(Accepted {
			reply: if port == 0 { None } else { Some(peer) },
			target,
			payload,
		}),
	}
}

/// The parser is called only after the source has been latched and authorized.
/// It supplies its actual target and borrowed payload; no payload length is
/// supplied separately.
#[cfg_attr(verus_only, verus_spec(d =>
	requires
		// A parser need not even be callable for an unauthorized source.
		match *old(expected) {
			Some(ip) => ip.host_key() == observed.host_key() ==> call_requires(parse, ()),
			None => call_requires(parse, ()),
		},
	ensures
		*final(expected) == match *old(expected) { Some(ip) => Some(ip), None => Some(observed) },
		match *final(expected) {
			Some(ip) if ip.host_key() != observed.host_key() => {
				&&& d == Err::<Accepted<'a, P, T>, Refusal<E>>(Refusal::UnexpectedSource(ip))
				&&& forall|old: Option<P>| #[trigger] reply_after(old, d) == old
			},
			_ => exists|parsed: Parsed<'a, T, E>| #[trigger] call_ensures(parse, (), parsed)
				&& handles(parsed, peer, port, limit, d),
		},
))]
pub(super) fn receive<'a, P, T, E, F: FnOnce() -> Parsed<'a, T, E>>(
	expected: &mut Option<IpBits>,
	observed: IpBits,
	peer: P,
	port: u16,
	limit: usize,
	parse: F,
) -> Decision<'a, P, T, E> {
	match *expected {
		Some(ip) if !ip.same_host(observed) => return Err(Refusal::UnexpectedSource(ip)),
		None => *expected = Some(observed),
		_ => {}
	}
	let parsed = parse();
	classify(parsed, peer, port, limit)
}

#[cfg(verus_only)]
verus! {

pub(super) open spec fn reply_after<P, T, E>(previous: Option<P>, decision: Decision<'_, P, T, E>) -> Option<P> {
	match decision {
		Ok(accepted) => accepted.reply,
		Err(_) => previous,
	}
}

pub(super) open spec fn admits<T, E>(parsed: Parsed<'_, T, E>, limit: usize) -> bool {
	parsed matches Ok((frag, _, bytes)) && frag == 0 && bytes.len() <= limit
}

// A rejection leaves the concurrent reply slot untouched. Publication on acceptance
// uses the complete OS endpoint (including an IPv6 scope ID and flow info).
pub(super) open spec fn handles<P, T, E>(parsed: Parsed<'_, T, E>, peer: P, port: u16, limit: usize, d: Decision<'_, P, T, E>) -> bool {
	&&& d.is_ok() == admits(parsed, limit)
	&&& forall|old: Option<P>| #[trigger] reply_after(old, d) ==
		if admits(parsed, limit) { if port == 0 { None } else { Some(peer) } } else { old }
	&&& (d matches Ok(a) ==> parsed matches Ok((_, t, bytes)) && a.target == t && a.payload == bytes)
}

} // verus!

#[cfg(test)]
mod tests {
	use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};

	use super::*;

	#[test]
	fn full_ipv6_reply_endpoint_and_source_port_zero() {
		let ip = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
		let mut expected = None;
		for port in [7381, 0] {
			let peer = SocketAddr::V6(SocketAddrV6::new(ip, port, 0x10203, 7));
			let parse = || Ok::<_, ()>((0, (), b"x".as_slice()));
			let Ok(frame) = receive(&mut expected, IpBits::from(peer.ip()), peer, peer.port(), 1, parse) else {
				panic!("a complete packet from the pinned IP must be forwarded");
			};
			assert_eq!(frame.reply, (port != 0).then_some(peer));
			assert_eq!(frame.payload, b"x");
		}
	}

	#[test]
	fn unexpected_source_skips_the_parser_after_a_malformed_first_frame() {
		let mut expected = None;
		let first = IpBits::V4(0xc000_0201);
		let other = IpBits::V4(0xc000_0202);
		let bad = || Err::<(u8, (), &[u8]), _>("malformed");
		assert!(matches!(
			receive(&mut expected, first, (), 10, 4, bad),
			Err(Refusal::Malformed(_))
		));
		let never = || -> Parsed<'static, (), ()> { panic!("unexpected source reached the parser") };
		assert!(matches!(
			receive(&mut expected, other, (), 20, 4, never),
			Err(Refusal::UnexpectedSource(_))
		));
	}
}
