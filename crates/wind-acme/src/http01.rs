//! File-backed HTTP-01 provisioning and certificate subscriptions.
use std::{
	path::{Path, PathBuf},
	sync::Arc,
};

use eyre::Result;
use tokio::sync::watch;
use tracing::{instrument, warn};

pub use crate::pem::CertificatePem;
use crate::{issuance::Issuer, pem::Validity};

/// Supply an initial identity and watch for subsequent HTTP-01 renewals. A
/// still-valid cached certificate can serve traffic while an order is retried.
/// The worker checks daily and renews within 30 days of expiry. Failed checks
/// retry after one hour. Use one watcher per certificate/key path pair and
/// clone the receiver for additional consumers. Dropping the last receiver
/// cancels any pending challenge and releases its listener.
pub async fn watch_acme_cert(
	hostname: &str,
	email: Option<&str>,
	cert_path: &Path,
	key_path: &Path,
	staging: bool,
) -> Result<watch::Receiver<Arc<CertificatePem>>> {
	let files = CertificateFiles::new(hostname, email, cert_path, key_path, staging);
	let (initial, schedule) = match files.cached().await? {
		Cached::Fresh(pem) => (pem, RenewalCheck::Daily),
		Cached::Expiring(pem) => (pem, RenewalCheck::Due),
		Cached::Unavailable => (files.issue().await?, RenewalCheck::Daily),
	};
	let (sender, receiver) = watch::channel(Arc::new(initial));
	tokio::spawn(async move {
		tokio::select! {
			biased;
			_ = sender.closed() => {}
			_ = renew_loop(&sender, schedule, ||files.current_or_renew()) => {}
		}
	});
	Ok(receiver)
}

const CHECK_INTERVAL: std::time::Duration = std::time::Duration::from_secs(24 * 60 * 60);
const RETRY_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60 * 60);

#[derive(Clone, Copy)]
enum RenewalCheck {
	Due,
	Daily,
	Retry,
}

impl RenewalCheck {
	fn delay(self) -> std::time::Duration {
		match self {
			Self::Due => std::time::Duration::ZERO,
			Self::Daily => CHECK_INTERVAL,
			Self::Retry => RETRY_INTERVAL,
		}
	}
}

async fn renew_loop<F: Future<Output = Result<CertificatePem>>>(
	sender: &watch::Sender<Arc<CertificatePem>>,
	mut schedule: RenewalCheck,
	refresh: impl Fn() -> F,
) {
	loop {
		tokio::time::sleep(schedule.delay()).await;
		schedule = match refresh().await {
			Ok(pem) => {
				sender.send_if_modified(|current| {
					if **current == pem {
						return false;
					}
					*current = Arc::new(pem);
					true
				});
				RenewalCheck::Daily
			}
			Err(err) => {
				warn!(error = %format_args!("{err:#}"), "HTTP-01 renewal check failed; retrying in one hour");
				RenewalCheck::Retry
			}
		};
	}
}

/// Provision (or renew) an ACME certificate via HTTP-01, writing the PEM cert
/// chain and private key to disk. If a fresh certificate already exists on disk
/// (more than 30 days from expiry) this is a no-op.
#[instrument(name = "acme", skip_all, fields(hostname = %hostname))]
pub async fn ensure_acme_cert(
	hostname: &str,
	email: Option<&str>,
	cert_path: &Path,
	key_path: &Path,
	staging: bool,
) -> Result<()> {
	CertificateFiles::new(hostname, email, cert_path, key_path, staging)
		.current_or_renew()
		.await?;
	Ok(())
}

enum Cached {
	Fresh(CertificatePem),
	Expiring(CertificatePem),
	Unavailable,
}

struct CertificateFiles {
	issuer: Issuer,
	cert: PathBuf,
	key: PathBuf,
}
impl CertificateFiles {
	fn new(hostname: &str, email: Option<&str>, cert: &Path, key: &Path, staging: bool) -> Self {
		Self {
			issuer: Issuer::files(hostname, email, key, staging),
			cert: cert.to_owned(),
			key: key.to_owned(),
		}
	}

	async fn cached(&self) -> Result<Cached> {
		let now = time::OffsetDateTime::now_utc();
		Ok(match CertificatePem::cached(&self.cert, &self.key).await? {
			Some((pem, validity)) if validity.file_renew_at() > now => Cached::Fresh(pem),
			Some((pem, validity)) if validity.not_after > now => Cached::Expiring(pem),
			_ => Cached::Unavailable,
		})
	}

	async fn issue(&self) -> Result<CertificatePem> {
		self.issuer
			.obtain(Validity::file_renew_at)
			.await?
			.install(&self.cert, &self.key)
			.await
	}

	async fn current_or_renew(&self) -> Result<CertificatePem> {
		match self.cached().await? {
			Cached::Fresh(pem) => Ok(pem),
			Cached::Expiring(_) | Cached::Unavailable => self.issue().await,
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::pem::persist_pair;

	#[tokio::test(start_paused = true)]
	async fn renewal_retries_without_replacing_the_live_pair_and_skips_unchanged_pairs() {
		use std::sync::atomic::{AtomicUsize, Ordering};
		let pair = |generation| CertificatePem {
			chain: vec![generation],
			key: vec![generation],
		};
		let (sender, mut receiver) = watch::channel(Arc::new(pair(1)));
		let attempts = Arc::new(AtomicUsize::new(0));
		let count = attempts.clone();
		let task = tokio::spawn(async move {
			renew_loop(&sender, RenewalCheck::Due, || {
				std::future::ready(match count.fetch_add(1, Ordering::SeqCst) {
					0 => Err(eyre::eyre!("temporary CA failure")),
					_ => Ok(pair(2)),
				})
			})
			.await;
		});
		tokio::task::yield_now().await;
		tokio::time::advance(std::time::Duration::from_secs(1)).await;
		tokio::task::yield_now().await;
		assert_eq!(attempts.load(Ordering::SeqCst), 1);
		assert!(!receiver.has_changed().unwrap());
		assert_eq!(receiver.borrow().key, [1]);
		tokio::time::advance(RETRY_INTERVAL).await;
		receiver.changed().await.unwrap();
		assert_eq!(receiver.borrow_and_update().chain, [2]);
		tokio::time::advance(CHECK_INTERVAL).await;
		tokio::task::yield_now().await;
		assert_eq!(attempts.load(Ordering::SeqCst), 3);
		assert!(!receiver.has_changed().unwrap());
		task.abort();
	}

	#[tokio::test]
	async fn watcher_seeds_from_a_matching_pair_and_releases_it_on_drop() -> Result<()> {
		let dir = crate::tests::pem_tempdir()?;
		let (cert, key) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
		crate::selfsigned::ensure_self_signed_cert_files("localhost", &cert, &key).await?;
		let receiver = watch_acme_cert("localhost", None, &cert, &key, true).await?;
		let initial = Arc::downgrade(&receiver.borrow());
		let disk = tokio::fs::read(&cert).await?;
		assert_eq!(receiver.borrow().chain, disk);
		drop(receiver);
		tokio::task::yield_now().await;
		assert!(initial.upgrade().is_none());
		let mut broken_chain = disk.clone();
		broken_chain.extend_from_slice(b"-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n");
		tokio::fs::write(&cert, broken_chain).await?;
		assert!(CertificatePem::cached(&cert, &key).await?.is_none());
		tokio::fs::write(&cert, disk).await?;
		tokio::fs::write(&key, rcgen::KeyPair::generate()?.serialize_pem()).await?;
		assert!(CertificatePem::cached(&cert, &key).await?.is_none());
		Ok(())
	}

	#[test]
	fn renews_when_certificate_expires_within_thirty_days() {
		let now = time::OffsetDateTime::now_utc();
		for days in [-1, 10, 30, 45] {
			let validity = Validity {
				#[cfg(feature = "resolver")]
				not_before: now - time::Duration::days(60),
				not_after: now + time::Duration::days(days),
			};
			assert_eq!(validity.file_renew_at() <= now, days <= 30);
		}
	}

	#[tokio::test]
	async fn expiring_cached_certificate_is_available_before_background_issuance() -> Result<()> {
		let mut params = rcgen::CertificateParams::new(vec!["example.test".to_owned()])?;
		params.not_after = time::OffsetDateTime::now_utc() + time::Duration::days(2);
		let key = rcgen::KeyPair::generate()?;
		let pem = CertificatePem {
			chain: params.self_signed(&key)?.pem().into_bytes(),
			key: key.serialize_pem().into_bytes(),
		};
		let dir = crate::tests::pem_tempdir()?;
		let (cert, key) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
		persist_pair(&cert, &key, &pem)?;
		let receiver = watch_acme_cert("example.test", None, &cert, &key, true).await?;
		assert_eq!(receiver.borrow().chain, pem.chain);
		Ok(())
	}

	#[test]
	fn parses_certificate_not_after_from_pem() {
		let not_after = time::OffsetDateTime::now_utc() + time::Duration::days(42);
		let mut params = rcgen::CertificateParams::new(vec!["example.com".to_string()]).unwrap();
		params.not_after = not_after;
		let key_pair = rcgen::KeyPair::generate().unwrap();
		let cert = params.self_signed(&key_pair).unwrap();

		let pem = CertificatePem {
			chain: cert.pem().into_bytes(),
			key: key_pair.serialize_pem().into_bytes(),
		};
		let parsed = pem.validity().unwrap().not_after;
		assert_eq!(parsed.unix_timestamp(), not_after.unix_timestamp());
	}
}
