use std::net::IpAddr;

#[cfg(verus_only)]
use vstd::prelude::*;

#[cfg_attr(verus_only, verus_verify)]
#[derive(Clone, Copy, Debug)]
pub enum IpBits {
	V4(u32),
	V6(u128),
}

#[cfg_attr(verus_only, verus_verify)]
impl IpBits {
	/// A dual-stack socket observes an IPv4 client as `::ffff:a.b.c.d`.
	#[inline]
	#[cfg_attr(verus_only, verus_spec(returns self.host_key() == other.host_key()))]
	pub fn same_host(self, other: Self) -> bool {
		self.mapped_bits() == other.mapped_bits()
	}

	#[cfg_attr(verus_only, verus_spec(bits => ensures bits == self.host_key()))]
	fn mapped_bits(self) -> u128 {
		match self {
			Self::V4(ip) => 0xffff_0000_0000 + ip as u128,
			Self::V6(ip) => ip,
		}
	}
}

impl From<IpAddr> for IpBits {
	#[inline]
	fn from(ip: IpAddr) -> Self {
		match ip {
			IpAddr::V4(v4) => Self::V4(v4.to_bits()),
			IpAddr::V6(v6) => Self::V6(v6.to_bits()),
		}
	}
}

impl From<IpBits> for IpAddr {
	#[inline]
	fn from(ip: IpBits) -> Self {
		match ip {
			IpBits::V4(v4) => Self::V4(v4.into()),
			IpBits::V6(v6) => Self::V6(v6.into()),
		}
	}
}

#[cfg(verus_only)]
verus! {
impl IpBits {
	pub open spec fn host_key(self) -> int {
		match self {
			Self::V4(ip) => 0xffff_0000_0000 + ip as int,
			Self::V6(ip) => ip as int,
		}
	}
}
}

#[cfg(test)]
mod tests {
	use std::net::{Ipv4Addr, Ipv6Addr};

	use super::*;

	#[test]
	fn same_host_matches_only_ipv4_mapped_ipv6() {
		let v4 = Ipv4Addr::new(192, 168, 1, 1);
		let native = IpBits::from(IpAddr::V4(v4));
		let mapped = IpBits::from(IpAddr::V6(v4.to_ipv6_mapped()));
		assert!(native.same_host(mapped));
		assert!(mapped.same_host(native));
		assert!(!native.same_host(IpBits::from(IpAddr::V6(v4.to_ipv6_compatible()))));
		let v6 = IpBits::from("2001:db8::1".parse::<IpAddr>().unwrap());
		assert!(v6.same_host(v6));
		assert!(!v6.same_host(native));
	}

	#[test]
	fn bit_conversion_preserves_address_family() {
		let v4 = Ipv4Addr::new(192, 0, 2, 1);
		for ip in [
			IpAddr::V4(v4),
			IpAddr::V6(v4.to_ipv6_mapped()),
			IpAddr::V6(Ipv6Addr::LOCALHOST),
		] {
			assert_eq!(IpAddr::from(IpBits::from(ip)), ip);
		}
	}
}
