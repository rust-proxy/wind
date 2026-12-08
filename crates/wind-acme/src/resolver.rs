//! Publish a single identity to rustls and to consumers of the historical
//! combined PEM.
use std::{
	path::{Path, PathBuf},
	sync::Arc,
	time::Duration,
};

use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};
use eyre::{Context, Result};
use rustls::{
	crypto::CryptoProvider,
	pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
	server::{ClientHello, ResolvesServerCert},
	sign::CertifiedKey,
};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::{
	account::LegacyKey,
	issuance::{Directory, Issuer},
	pem::{Validity, stage_pem},
};

/// PKCS#8 private key followed by its certificate chain, in PEM format.
pub type CertPem = Arc<Vec<u8>>;

#[derive(Debug)]
struct Resolver(watch::Receiver<Option<Arc<CertifiedKey>>>);
impl ResolvesServerCert for Resolver {
	fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
		if hello.alpn().is_some_and(|protocols| protocols.eq([b"acme-tls/1".as_slice()])) {
			return None;
		}
		self.0.borrow().clone()
	}
}

fn crypto_provider() -> Result<CryptoProvider> {
	#[cfg(feature = "aws-lc-rs")]
	let provider = rustls::crypto::aws_lc_rs::default_provider();
	#[cfg(all(not(feature = "aws-lc-rs"), feature = "ring"))]
	let provider = rustls::crypto::ring::default_provider();
	#[cfg(not(any(feature = "aws-lc-rs", feature = "ring")))]
	let provider = CryptoProvider::get_default()
		.ok_or_else(|| eyre::eyre!("install a rustls CryptoProvider for the ACME resolver"))?
		.as_ref()
		.clone();
	Ok(provider)
}

struct Publication {
	key: watch::Sender<Option<Arc<CertifiedKey>>>,
	pem: watch::Sender<Option<CertPem>>,
	provider: CryptoProvider,
}

impl Publication {
	fn publish(&self, pem: CertPem) -> Result<OffsetDateTime> {
		let chain = CertificateDer::pem_slice_iter(&pem).collect::<Result<Vec<_>, _>>()?;
		let leaf = chain
			.first()
			.ok_or_else(|| eyre::eyre!("empty cached ACME certificate chain"))?;
		let (_, cert) = x509_parser::parse_x509_certificate(leaf)?;
		let due = Validity::from_cert(&cert).resolver_renew_at();
		let key = CertifiedKey::from_der(chain, PrivateKeyDer::from_pem_slice(&pem)?, &self.provider)?;
		self.key.send_replace(Some(Arc::new(key)));
		self.pem.send_replace(Some(pem));
		Ok(due)
	}
}

// Matches rustls-acme DirCache for a single contact or domain.
fn cache_hash(value: &str, directory: Directory) -> String {
	let digest = Sha256::new()
		.chain_update(value)
		.chain_update([0])
		.chain_update(directory.url())
		.finalize();
	BASE64_URL_SAFE_NO_PAD.encode(digest)
}

enum NextAttempt {
	Due(OffsetDateTime),
	Retry(Duration),
}
impl NextAttempt {
	fn delay(&self) -> Duration {
		match self {
			Self::Due(at) => (*at - OffsetDateTime::now_utc()).try_into().unwrap_or_default(),
			Self::Retry(delay) => *delay,
		}
	}

	fn failed(self) -> Self {
		Self::Retry(match self {
			Self::Due(_) => Duration::from_secs(1),
			Self::Retry(delay) => (delay * 2).min(Duration::from_secs(1 << 16)),
		})
	}
}

async fn renew(issuer: Issuer, cache: PathBuf, publication: Publication) {
	let mut next = NextAttempt::Due(OffsetDateTime::now_utc());
	match tokio::fs::read(&cache).await {
		Ok(bytes) => match publication.publish(Arc::new(bytes)) {
			Ok(due) => {
				info!(domain = issuer.hostname, renew_at = %due, "loaded cached ACME resolver identity");
				next = NextAttempt::Due(due);
			}
			Err(error) => warn!(%error,"ignoring invalid ACME resolver cache"),
		},
		Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
		Err(error) => warn!(%error,"could not read ACME resolver cache"),
	}
	loop {
		tokio::time::sleep(next.delay()).await;
		let result = async {
			let pair = issuer.obtain(Validity::resolver_renew_at).await?;
			let mut bytes = pair.key;
			bytes.push(b'\n');
			bytes.extend(pair.chain);
			let pem = Arc::new(bytes);
			let due = publication.publish(pem.clone())?;
			let path = cache.clone();
			if let Err(error) = tokio::task::spawn_blocking(move || -> Result<()> {
				let (file, path) = stage_pem(&path, &pem, true)?;
				file.persist(path)?;
				Ok(())
			})
			.await?
			{
				warn!(%error,"serving issued certificate; could not update resolver cache");
			}
			Ok::<_, eyre::Report>(due)
		}
		.await;
		next = match result {
			Ok(due) => {
				info!(domain = issuer.hostname, renew_at = %due, "updated ACME resolver identity");
				NextAttempt::Due(due)
			}
			Err(error) => {
				let retry = next.failed();
				warn!(
					domain = issuer.hostname,
					error = %format_args!("{error:#}"),
					delay = ?retry.delay(),
					"ACME resolver renewal failed"
				);
				retry
			}
		};
	}
}

/// Start background HTTP-01 renewal. The PEM channel starts empty and publishes
/// on cache load and issuance. The cancellation token owns the worker's
/// lifetime.
pub async fn start_acme_with_cert(
	cancel: CancellationToken,
	hostname: &str,
	acme_email: &str,
	cache_dir: &Path,
	production: bool,
) -> Result<(Arc<dyn ResolvesServerCert>, watch::Receiver<Option<CertPem>>)> {
	eyre::ensure!(crate::is_valid_domain(hostname), "Invalid domain name: {hostname}");
	tokio::fs::create_dir_all(cache_dir)
		.await
		.context("creating ACME cache directory")?;
	let contact = if acme_email.is_empty() {
		format!("mailto:admin@{hostname}")
	} else {
		format!("mailto:{acme_email}")
	};
	let directory = Directory::from_staging(!production);
	let cert = cache_dir.join(format!("cached_cert_{}", cache_hash(hostname, directory)));
	let account = cache_hash(&contact, directory);
	let root = cache_dir.join(format!("acme_{account}"));
	let legacy = LegacyKey::Pkcs8(cache_dir.join(format!("cached_account_{account}")));
	let hostname = hostname.to_owned();
	let (pem, rx) = watch::channel(None);
	let (key, keys) = watch::channel(None);
	let provider = crypto_provider()?;
	tokio::spawn(async move {
		let issuer = Issuer {
			hostname,
			contact: Some(contact),
			directory,
			root,
			legacy,
		};
		tokio::select! {
			biased;
			_ = cancel.cancelled() => {},
			_ = renew(issuer, cert, Publication { pem, key, provider }) => {},
		}
	});
	Ok((Arc::new(Resolver(keys)), rx))
}

#[cfg(test)]
mod tests {
	use super::*;

	#[tokio::test]
	async fn legacy_cache_seeds_resolver_and_cancellation_closes_subscription() -> Result<()> {
		let temp = tempfile::tempdir()?;
		let domain = "www.example.test";
		let contact = "mailto:admin@www.example.test";
		let directory = Directory::Staging;
		assert_eq!(cache_hash(contact, directory), "hHATzV1SbeQmCUYxA3T5lT_S-6EebXy04f00JERN7_A");
		let cache = temp.path().join("cached_cert_VfqNsCKKqbJF1tpV7vj33FBWdITJqYzlx6Qxf_OWQEQ");
		let now = OffsetDateTime::now_utc();
		let mut params = rcgen::CertificateParams::new(vec![domain.into()])?;
		params.not_before = now - time::Duration::days(1);
		params.not_after = now + time::Duration::days(89);
		let key = rcgen::KeyPair::generate()?;
		let cert = params.self_signed(&key)?;
		let blob = format!("{}\n{}", key.serialize_pem(), cert.pem());
		std::fs::write(cache, &blob)?;
		let cancel = CancellationToken::new();
		let (resolver, mut rx) = start_acme_with_cert(cancel.clone(), domain, "", temp.path(), false).await?;
		tokio::time::timeout(Duration::from_secs(2), rx.changed()).await??;
		assert_eq!(rx.borrow_and_update().as_deref().unwrap(), blob.as_bytes());
		// Drive a TLS handshake entirely in memory using the returned resolver.
		let provider = Arc::new(crypto_provider()?);
		let mut trust = rustls::RootCertStore::empty();
		trust.add(cert.der().clone())?;
		let client = rustls::ClientConfig::builder_with_provider(provider.clone())
			.with_safe_default_protocol_versions()?
			.with_root_certificates(trust)
			.with_no_client_auth();
		let server = rustls::ServerConfig::builder_with_provider(provider)
			.with_safe_default_protocol_versions()?
			.with_no_client_auth()
			.with_cert_resolver(resolver);
		let mut client = rustls::ClientConnection::new(Arc::new(client), domain.try_into()?)?;
		let mut server = rustls::ServerConnection::new(Arc::new(server))?;
		let mut transfer = Vec::new();
		for _ in 0..4 {
			client.write_tls(&mut transfer)?;
			server.read_tls(&mut transfer.as_slice())?;
			server.process_new_packets()?;
			transfer.clear();
			server.write_tls(&mut transfer)?;
			client.read_tls(&mut transfer.as_slice())?;
			client.process_new_packets()?;
			transfer.clear();
			if !client.is_handshaking() && !server.is_handshaking() {
				break;
			}
		}
		assert!(!client.is_handshaking() && !server.is_handshaking());
		assert_eq!(client.peer_certificates(), Some(std::slice::from_ref(cert.der())));

		cancel.cancel();
		assert!(tokio::time::timeout(Duration::from_secs(2), rx.changed()).await?.is_err());
		Ok(())
	}
	#[test]
	fn resolver_renews_at_two_thirds_and_caps_retry_delay() {
		let from = OffsetDateTime::UNIX_EPOCH;
		let validity = Validity {
			not_before: from,
			not_after: from + time::Duration::days(90),
		};
		assert_eq!(validity.resolver_renew_at(), from + time::Duration::days(60));
		let mut attempt = NextAttempt::Due(from).failed();
		assert_eq!(attempt.delay(), Duration::from_secs(1));
		for _ in 0..24 {
			attempt = attempt.failed();
		}
		assert_eq!(attempt.delay(), Duration::from_secs(1 << 16));
	}
}
