//! Hot-reloadable TLS for the quiche backend.
//!
//! tokio-quiche loads the certificate into the BoringSSL `SSL_CTX` **once** at
//! `listen()` time and reuses that context for every connection, so a renewed
//! certificate on disk is never picked up without a restart.
//!
//! We work around this through the only TLS customization seam tokio-quiche
//! exposes — [`ConnectionHook::create_custom_ssl_context_builder`]. The hook
//! installs a per-handshake `select_certificate` callback that serves the
//! *current* certificate from a hot-swappable [`CertStore`]. Calling
//! [`CertStore::update`] changes the certificate used by all **subsequent**
//! handshakes with no listener restart; in-flight connections keep the
//! certificate they negotiated.
//!
//! This is pure QUIC-TLS infrastructure (boring-based) — independent of any
//! application protocol — so it lives in `wind-quic` and is shared by every
//! quiche-backed server. `wind-quic` exposes it so quiche servers can opt into
//! live certificate rotation (e.g. ACME renewal); quinn/rustls has no
//! equivalent seam.

use std::sync::Arc;

use arc_swap::ArcSwap;
use boring::{
	error::ErrorStack,
	hpke::HpkeKey,
	pkey::{PKey, Private},
	ssl::{SelectCertError, SslContextBuilder, SslEchKeys, SslMethod, SslOptions, SslRef, SslVersion},
	x509::X509,
};
use eyre::{WrapErr as _, eyre};
use foreign_types_shared::ForeignTypeRef as _;
use tokio_quiche::{
	quic::ConnectionHook,
	settings::{Hooks, TlsCertificatePaths},
};

const HYBRID_FIRST_GROUPS: &str = "X25519MLKEM768:X25519:P-256:P-384";

/// A parsed leaf certificate, its intermediate chain, and the private key.
struct CurrentCert {
	leaf: X509,
	chain: Vec<X509>,
	key: PKey<Private>,
}

fn parse(cert_pem: &[u8], key_pem: &[u8]) -> eyre::Result<CurrentCert> {
	let mut stack = X509::stack_from_pem(cert_pem).wrap_err("parsing certificate chain PEM")?;
	if stack.is_empty() {
		return Err(eyre!("certificate PEM contained no certificates"));
	}
	let leaf = stack.remove(0);
	let key = PKey::private_key_from_pem(key_pem).wrap_err("parsing private key PEM")?;
	eyre::ensure!(
		leaf.public_key()?.public_eq(&key),
		"certificate does not match its private key"
	);
	Ok(CurrentCert { leaf, chain: stack, key })
}

/// A hot-swappable certificate handle shared between the QUIC listener and any
/// renewal source (e.g. ACME). Cheap to clone (`Arc`).
#[derive(Clone)]
pub struct CertStore {
	inner: Arc<ArcSwap<CurrentCert>>,
	ech_keys: Option<Arc<SslEchKeys>>,
	prefer_post_quantum: bool,
}

impl CertStore {
	/// Build a store from a leaf+chain PEM and a private-key PEM.
	pub fn from_pem(cert_pem: &[u8], key_pem: &[u8]) -> eyre::Result<Self> {
		Ok(Self {
			inner: Arc::new(ArcSwap::from_pointee(parse(cert_pem, key_pem)?)),
			ech_keys: None,
			prefer_post_quantum: false,
		})
	}

	/// Prefer hybrid key exchange while keeping the classical groups available.
	pub fn with_prefer_post_quantum(mut self, prefer: bool) -> Self {
		self.prefer_post_quantum = prefer;
		self
	}

	/// Enable ECH with a binary ECHConfig and its raw X25519 private key.
	/// The key is independent of the certificate and survives certificate
	/// reloads.
	pub fn with_ech_key(mut self, config: &[u8], private_key: &[u8]) -> eyre::Result<Self> {
		// Despite its name, boring 5's constructor uses X25519 (see its API
		// docs).
		let key = HpkeKey::dhkem_p256_sha256(private_key).wrap_err("invalid ECH private key")?;
		let mut keys = SslEchKeys::builder().wrap_err("creating ECH keys")?;
		keys.add_key(true, config, key)
			.wrap_err("invalid ECH config or mismatched key")?;
		self.ech_keys = Some(Arc::new(keys.build()));
		Ok(self)
	}

	/// Replace the served certificate. Subsequent handshakes use the new
	/// certificate; existing connections keep the one they negotiated.
	pub fn update(&self, cert_pem: &[u8], key_pem: &[u8]) -> eyre::Result<()> {
		self.inner.store(Arc::new(parse(cert_pem, key_pem)?));
		Ok(())
	}

	/// Select the current identity for each new BoringSSL handshake.
	pub fn configure_certificate_selection(&self, builder: &mut SslContextBuilder) {
		let store = self.clone();
		builder.set_select_certificate_callback(move |mut hello| {
			store.install(hello.ssl_mut()).map_err(|_| SelectCertError::ERROR)
		});
	}

	/// Use this store for new connections accepted by a tokio-quiche listener.
	pub fn server_hooks(&self) -> Hooks {
		Hooks {
			connection_hook: Some(Arc::new(self.clone())),
		}
	}

	/// Install the current certificate onto a per-connection `SslRef`.
	fn install(&self, ssl: &mut SslRef) -> Result<(), ErrorStack> {
		let cur = self.inner.load();
		// SAFETY: ssl is exclusively borrowed for this handshake. Remove the
		// chain inherited from the context before installing the renewed chain.
		unsafe { boring_sys::SSL_clear_chain_certs(ssl.as_ptr()) };
		ssl.set_certificate(&cur.leaf)?;
		ssl.set_private_key(&cur.key)?;
		for cert in &cur.chain {
			ssl.add_chain_cert(cert)?;
		}
		Ok(())
	}
}

impl ConnectionHook for CertStore {
	fn requires_custom_ssl_context(&self) -> bool {
		true
	}

	fn configure_ssl_context(&self, builder: &mut SslContextBuilder) -> tokio_quiche::QuicResult<()> {
		if self.prefer_post_quantum {
			builder.set_curves_list(HYBRID_FIRST_GROUPS)?;
			// BoringSSL would otherwise use the client's group ordering. Its
			// TLS 1.3 cipher selector is independent of this flag (QUIC is
			// 1.3-only).
			builder.set_options(SslOptions::CIPHER_SERVER_PREFERENCE);
		}
		if let Some(keys) = &self.ech_keys {
			builder.set_ech_keys(keys)?;
		}
		Ok(())
	}

	fn create_custom_ssl_context_builder(&self, _settings: TlsCertificatePaths<'_>) -> Option<SslContextBuilder> {
		let mut builder = SslContextBuilder::new(SslMethod::tls()).ok()?;
		// QUIC mandates TLS 1.3.
		builder.set_min_proto_version(Some(SslVersion::TLS1_3)).ok()?;
		builder.set_max_proto_version(Some(SslVersion::TLS1_3)).ok()?;

		// Seed the context with an initial certificate so it is valid even
		// before the per-handshake callback runs.
		{
			let cur = self.inner.load();
			builder.set_certificate(&cur.leaf).ok()?;
			builder.set_private_key(&cur.key).ok()?;
			for cert in &cur.chain {
				builder.add_extra_chain_cert(cert.clone()).ok()?;
			}
		}

		// Per-handshake: install the *current* certificate so renewals are
		// picked up without rebuilding the context.
		self.configure_certificate_selection(&mut builder);

		Some(builder)
	}
}

/// Applies endpoint-local settings before the client's first handshake flight.
pub(crate) struct ClientTlsHook {
	pub ech_config_list: Option<Vec<u8>>,
	pub prefer_post_quantum: bool,
}

impl ConnectionHook for ClientTlsHook {
	fn create_custom_ssl_context_builder(&self, _: TlsCertificatePaths<'_>) -> Option<SslContextBuilder> {
		None
	}

	fn configure_client_ssl(&self, ssl: &mut SslRef) -> tokio_quiche::QuicResult<()> {
		if self.prefer_post_quantum {
			ssl.set_curves_list(HYBRID_FIRST_GROUPS)?;
		}
		if let Some(list) = &self.ech_config_list {
			ssl.set_ech_config_list(list)?;
		}
		Ok(())
	}
}

#[cfg(test)]
mod tests {
	use std::{
		net::{TcpListener, TcpStream},
		time::Duration,
	};

	use boring::ssl::{Ssl, SslVerifyMode};
	use tokio_quiche::settings::CertificateKind;

	use super::*;

	// Test the actual hook against a client that prefers classical exchange.
	// Reading the negotiated group distinguishes a real preference from merely
	// including ML-KEM in an already-supported group list.
	#[test]
	fn pq_preference_server_negotiates_hybrid_or_classical_fallback() -> eyre::Result<()> {
		let generated = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
		let cert = generated.cert.pem();
		let store = CertStore::from_pem(cert.as_bytes(), generated.signing_key.serialize_pem().as_bytes())?;
		for (prefer, offered, expected) in [
			(false, "X25519:X25519MLKEM768", "X25519"),
			(true, "X25519:X25519MLKEM768", "X25519MLKEM768"),
			(true, "X25519", "X25519"),
		] {
			let store = store.clone().with_prefer_post_quantum(prefer);
			let mut server = store
				.create_custom_ssl_context_builder(TlsCertificatePaths {
					cert: "",
					private_key: "",
					kind: CertificateKind::X509,
				})
				.expect("in-memory server context");
			store.configure_ssl_context(&mut server).expect("configure server groups");
			let server = Ssl::new(&server.build())?;
			let mut client = SslContextBuilder::new(SslMethod::tls())?;
			client.set_curves_list(offered)?;
			client.set_verify(SslVerifyMode::PEER);
			client.cert_store_mut().add_cert(X509::from_pem(cert.as_bytes())?)?;
			let client = Ssl::new(&client.build())?;
			let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
			let socket = TcpStream::connect(listener.local_addr()?)?;
			let (peer, _) = listener.accept()?;
			for sock in [&socket, &peer] {
				sock.set_read_timeout(Some(Duration::from_secs(5)))?;
				sock.set_write_timeout(Some(Duration::from_secs(5)))?;
			}
			let worker = std::thread::spawn(move || server.accept(peer).expect("server handshake").ssl().curve_name());
			let stream = client.connect(socket).expect("verified client handshake");
			assert_eq!(stream.ssl().curve_name(), Some(expected));
			assert_eq!(worker.join().expect("server worker"), Some(expected));
		}
		Ok(())
	}
}
