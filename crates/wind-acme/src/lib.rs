//! HTTP-01 certificate management using AsterACME.
//! The resolver and file-backed entry points share the same issuance service.
#[cfg(any(feature = "resolver", feature = "http01"))]
mod account;
#[cfg(any(feature = "resolver", feature = "http01"))]
mod cache;
#[cfg(any(feature = "resolver", feature = "http01"))]
mod challenge;
#[cfg(feature = "http01")]
pub mod http01;
#[cfg(any(feature = "resolver", feature = "http01"))]
mod issuance;
#[cfg(any(feature = "resolver", feature = "http01"))]
mod output;
#[cfg(any(feature = "resolver", feature = "http01"))]
mod pem;
#[cfg(feature = "resolver")]
pub mod resolver;
#[cfg(feature = "http01")]
pub mod selfsigned;
#[cfg(any(feature = "resolver", feature = "http01"))]
mod state;
#[cfg(feature = "resolver")]
pub use resolver::{CertPem, start_acme_with_cert};

/// Check if a domain name is valid for ACME certificate issuance.
pub fn is_valid_domain(hostname: &str) -> bool {
	if hostname.is_empty() || hostname.len() > 253 {
		return false;
	}

	hostname.split('.').all(|label| {
		!label.is_empty()
			&& label.len() <= 63
			&& label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
			&& !label.starts_with('-')
			&& !label.ends_with('-')
	}) && hostname.contains('.')
		&& !hostname.starts_with('.')
		&& !hostname.ends_with('.')
}

#[cfg(test)]
mod tests {
	use super::*;

	#[cfg(feature = "http01")]
	pub(super) fn pem_tempdir() -> std::io::Result<tempfile::TempDir> {
		// Resolve links in the system temp path before testing the PEM writer,
		// which deliberately rejects linked output directories.
		tempfile::tempdir_in(std::env::temp_dir().canonicalize()?)
	}

	#[test]
	fn test_domain_validation() {
		assert!(is_valid_domain("example.com"));
		assert!(is_valid_domain("sub.domain.co.uk"));
		assert!(is_valid_domain("a-b.c-d.com"));
		assert!(is_valid_domain("xn--eckwd4c7c.xn--zckzah.jp"));

		assert!(!is_valid_domain(".leading.dot"));
		assert!(!is_valid_domain("trailing.dot."));
		assert!(!is_valid_domain("double..dot"));
		assert!(!is_valid_domain("-leading-hyphen.com"));
		assert!(!is_valid_domain("trailing-hyphen-.com"));
		assert!(!is_valid_domain("space in.domain"));
		assert!(!is_valid_domain(""));
		assert!(!is_valid_domain(&"a".repeat(254)));
		assert!(!is_valid_domain("no-tld"));
	}
}
