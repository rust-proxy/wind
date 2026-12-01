//! Client IP pinning and reply endpoint selection for the SOCKS5 UDP receive
//! path.

use std::net::IpAddr;

use vstd::prelude::*;

#[rustfmt::skip]
verus! {

#[derive(Clone, Copy, Debug)]
pub(super) enum SourceIp {
    V4(u32),
    V6(u128),
}

impl SourceIp {
    // A dual-stack socket observes an IPv4 client as ::ffff:a.b.c.d.
    pub(super) open spec fn key(self) -> int {
        match self {
            Self::V4(ip) => 0xffff_0000_0000 + ip as int,
            Self::V6(ip) => ip as int,
        }
    }

    pub(super) fn same_host(self, other: Self) -> (same: bool)
        ensures same == (self.key() == other.key()),
    {
        let bits = |ip: Self| -> (n: u128)
            ensures n == ip.key(),
        {
            match ip {
                Self::V4(v4) => 0xffff_0000_0000 + v4 as u128,
                Self::V6(v6) => v6,
            }
        };
        bits(self) == bits(other)
    }
}

pub(super) enum Refusal<E> {
    UnexpectedSource(SourceIp),
    Malformed(E),
    Oversized,
    Fragmented(u8),
}

pub(super) struct Accepted<'a, P, T> {
    pub(super) reply: Option<P>,
    pub(super) target: T,
    pub(super) payload: &'a [u8],
}

type Parsed<'a, T, E> = Result<(u8, T, &'a [u8]), E>;
type Decision<'a, P, T, E> = Result<Accepted<'a, P, T>, Refusal<E>>;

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

// Prove the publication rule for each concrete parser result, including errors.
fn classify<'a, P, T, E>(parsed: Parsed<'a, T, E>, peer: P, port: u16, limit: usize)
    -> (d: Decision<'a, P, T, E>)
    ensures handles(parsed, peer, port, limit, d),
{
    match parsed {
        Err(error) => Err(Refusal::Malformed(error)),
        Ok((_, _, bytes)) if bytes.len() > limit => Err(Refusal::Oversized),
        Ok((frag, _, _)) if frag != 0 => Err(Refusal::Fragmented(frag)),
        Ok((_, target, payload)) => Ok(Accepted {
            reply: if port == 0 { None } else { Some(peer) },
            target,
            payload,
        }),
    }
}

/// The parser is called only after the source has been latched and authorized.
/// It supplies its actual target and borrowed payload; no payload length is supplied separately.
pub(super) fn receive<'a, P, T, E, F: FnOnce() -> Parsed<'a, T, E>>(
    expected: &mut Option<SourceIp>, observed: SourceIp, peer: P, port: u16, limit: usize, parse: F,
) -> (d: Decision<'a, P, T, E>)
    requires
        // A parser need not even be callable for an unauthorized source.
        match *old(expected) {
            Some(ip) => ip.key() == observed.key() ==> call_requires(parse, ()),
            None => call_requires(parse, ()),
        },
    ensures
        *final(expected) == match *old(expected) { Some(ip) => Some(ip), None => Some(observed) },
        match *final(expected) {
            Some(ip) if ip.key() != observed.key() => {
                &&& d == Err::<Accepted<'a, P, T>, Refusal<E>>(Refusal::UnexpectedSource(ip))
                &&& forall|old: Option<P>| #[trigger] reply_after(old, d) == old
            },
            _ => exists|parsed: Parsed<'a, T, E>| #[trigger] call_ensures(parse, (), parsed)
                && handles(parsed, peer, port, limit, d),
        },
{
    match *expected {
        Some(ip) if !ip.same_host(observed) => return Err(Refusal::UnexpectedSource(ip)),
        None => *expected = Some(observed),
        _ => {},
    }
    let parsed = parse();
    let decision = classify(parsed, peer, port, limit);
    assert(handles(parsed, peer, port, limit, decision));
    decision
}

} // verus!

// std::net owns the address representation. Convert only the bits used for
// authorization; the original SocketAddr travels separately to the reply task.
impl From<IpAddr> for SourceIp {
	fn from(ip: IpAddr) -> Self {
		match ip {
			IpAddr::V4(v4) => Self::V4(v4.to_bits()),
			IpAddr::V6(v6) => Self::V6(v6.to_bits()),
		}
	}
}

impl From<SourceIp> for IpAddr {
	fn from(ip: SourceIp) -> Self {
		match ip {
			SourceIp::V4(v4) => Self::V4(v4.into()),
			SourceIp::V6(v6) => Self::V6(v6.into()),
		}
	}
}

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
			let Ok(frame) = receive(&mut expected, SourceIp::from(peer.ip()), peer, peer.port(), 1, parse) else {
				panic!("a complete packet from the pinned IP must be forwarded");
			};
			assert_eq!(frame.reply, (port != 0).then_some(peer));
			assert_eq!(frame.payload, b"x");
		}
	}

	#[test]
	fn unexpected_source_skips_the_parser_after_a_malformed_first_frame() {
		let mut expected = None;
		let first = SourceIp::V4(0xc000_0201);
		let other = SourceIp::V4(0xc000_0202);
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
