//! DNS resolution helpers.
//!
//! Canonical implementations live in [`wind_core::resolve`]; this module
//! re-exports them so `wind_base::resolve::*` keeps working for existing
//! callers.

pub use wind_core::resolve::{resolve_target, resolve_target_with_preference};

#[cfg(test)]
mod tests {
	use std::net::IpAddr;

	use wind_core::{resolve::Resolver, types::TargetAddr};

	use super::*;

	/// Resolver that returns a fixed IP for any host.
	struct FixedResolver(IpAddr);

	impl Resolver for FixedResolver {
		async fn resolve(&self, _host: &str) -> eyre::Result<IpAddr> {
			Ok(self.0)
		}

		async fn resolve_all(&self, _host: &str) -> eyre::Result<Vec<IpAddr>> {
			Ok(vec![self.0])
		}
	}

	/// Resolver that panics if used — proves IP-literal targets never hit DNS.
	struct PanicResolver;

	impl Resolver for PanicResolver {
		async fn resolve(&self, _host: &str) -> eyre::Result<IpAddr> {
			panic!("resolver must not be called for IP-literal targets")
		}

		async fn resolve_all(&self, _host: &str) -> eyre::Result<Vec<IpAddr>> {
			panic!("resolver must not be called for IP-literal targets")
		}
	}

	#[tokio::test]
	async fn ip_literal_targets_bypass_the_resolver() {
		let v4 = resolve_target(&TargetAddr::IPv4("192.168.1.1".parse().unwrap(), 8080), &PanicResolver)
			.await
			.unwrap();
		assert_eq!(v4.to_string(), "192.168.1.1:8080");

		let v6 = resolve_target(&TargetAddr::IPv6("::1".parse().unwrap(), 443), &PanicResolver)
			.await
			.unwrap();
		assert!(v6.ip().is_ipv6());
		assert_eq!(v6.port(), 443);
	}

	#[tokio::test]
	async fn domain_targets_use_the_resolver_and_keep_the_port() {
		let resolver = FixedResolver("203.0.113.7".parse().unwrap());
		let s = resolve_target(&TargetAddr::Domain("example.com".into(), 443), &resolver)
			.await
			.unwrap();
		assert_eq!(s.to_string(), "203.0.113.7:443");
	}
}
