use std::path::Path;

use eyre::{Context, Result};
use tracing::warn;
use x509_parser::pem::Pem;

#[cfg(feature = "http01")]
use crate::output::Output;

/// A complete PEM certificate chain and its corresponding private key.
/// Intentionally does not implement Debug to keep the private key out of logs.
#[derive(PartialEq, Eq)]
pub struct CertificatePem {
	pub chain: Vec<u8>,
	pub key: Vec<u8>,
}

pub(crate) struct Validity {
	#[cfg(feature = "resolver")]
	pub(crate) not_before: time::OffsetDateTime,
	pub(crate) not_after: time::OffsetDateTime,
}
impl Validity {
	#[cfg(feature = "http01")]
	pub(crate) fn file_renew_at(&self) -> time::OffsetDateTime {
		self.not_after - time::Duration::days(30)
	}

	pub(crate) fn from_cert(cert: &x509_parser::certificate::X509Certificate<'_>) -> Self {
		Self {
			#[cfg(feature = "resolver")]
			not_before: cert.validity().not_before.to_datetime(),
			not_after: cert.validity().not_after.to_datetime(),
		}
	}

	#[cfg(feature = "resolver")]
	pub(crate) fn resolver_renew_at(&self) -> time::OffsetDateTime {
		self.not_after - (self.not_after - self.not_before) / 3
	}
}
impl CertificatePem {
	pub(crate) fn validity(&self) -> Result<Validity> {
		use rcgen::PublicKeyData as _;
		let mut chain = Pem::iter_from_buffer(&self.chain);
		let pem = chain.next().ok_or_else(|| eyre::eyre!("empty certificate chain"))??;
		let cert = pem.parse_x509().context("parsing certificate DER")?;
		for issuer in chain {
			issuer?.parse_x509().context("parsing intermediate certificate DER")?;
		}
		let key = rcgen::KeyPair::from_pem(std::str::from_utf8(&self.key)?).context("parsing private key")?;
		eyre::ensure!(
			cert.public_key().raw == key.subject_public_key_info(),
			"certificate/key mismatch"
		);
		Ok(Validity::from_cert(&cert))
	}

	pub(crate) async fn selected(active: &Path) -> Result<Option<(Self, Validity)>> {
		Self::cached(&active.join("fullchain.pem"), &active.join("private-key.pem")).await
	}

	pub(crate) async fn cached(cert: &Path, key: &Path) -> Result<Option<(Self, Validity)>> {
		let pair = tokio::try_join!(tokio::fs::read(cert), tokio::fs::read(key));
		let (chain, key) = match pair {
			Ok(pair) => pair,
			Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
			Err(e) => return Err(e).context("reading cached certificate/key"),
		};
		let pem = Self { chain, key };
		match pem.validity() {
			Ok(expiry) => Ok(Some((pem, expiry))),
			Err(err) => {
				warn!(error = %err, "unusable cached certificate/key; provisioning a replacement");
				Ok(None)
			}
		}
	}
}

#[cfg(feature = "http01")]
pub(crate) fn persist_pair(cert: &Path, key: &Path, pem: &CertificatePem) -> Result<()> {
	let cert = Output::open(cert)?;
	let key = Output::open(key)?;
	eyre::ensure!(cert.path != key.path, "certificate and private key require distinct paths");
	let mut lock_path = key.path.as_os_str().to_owned();
	lock_path.push(".install-lock");
	eyre::ensure!(
		cert.path.as_os_str() != lock_path,
		"certificate path conflicts with the private key install lock"
	);
	let _lock = Output::open(Path::new(&lock_path))?
		.lock()
		.context("locking certificate/key installation")?;
	let cert_file = cert.stage(&pem.chain, false)?;
	let key_file = key.stage(&pem.key, true)?;
	let previous = match aster_acme_cli_storage::state_file::open_regular(&key.path) {
		Ok(mut file) => {
			use std::io::Read;
			let mut bytes = Vec::new();
			file.read_to_end(&mut bytes)?;
			Some(key.stage(&bytes, true)?)
		}
		Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
		Err(e) => return Err(e).context("backing up current private key"),
	};
	key_file.publish().context("installing renewed private key")?;
	if let Err(err) = cert_file.publish() {
		match previous {
			Some(old) => old.publish().context("restoring previous private key")?,
			None => key.remove().context("removing unpublished private key")?,
		}
		return Err(err).context("installing renewed certificate");
	}
	Ok(())
}


impl CertificatePem {
	#[cfg(feature = "http01")]
	pub(crate) async fn install(self, cert: &Path, key: &Path) -> Result<Self> {
		let (cert, key) = (cert.to_owned(), key.to_owned());
		tokio::task::spawn_blocking(move || {
			persist_pair(&cert, &key, &self)?;
			Ok(self)
		})
		.await?
	}
}

#[cfg(all(test, feature = "http01"))]
mod tests {
	use super::*;
	#[test]
	fn failed_certificate_install_restores_the_old_key() -> Result<()> {
		let dir = tempfile::tempdir()?;
		let key = dir.path().join("key.pem");
		let cert = dir.path().join("cert.pem");
		let pair = CertificatePem {
			key: b"new key".to_vec(),
			chain: b"new cert".to_vec(),
		};
		std::fs::create_dir(&cert)?; // Cannot replace a directory with a certificate file.
		assert!(persist_pair(&cert, &key, &pair).is_err());
		assert!(!key.exists());
		std::fs::write(&key, b"previous key")?;
		assert!(persist_pair(&cert, &key, &pair).is_err());
		assert_eq!(std::fs::read(&key)?, b"previous key");
		std::fs::remove_dir(&cert)?;
		persist_pair(&cert, &key, &pair)?;
		assert_eq!(std::fs::read(cert)?, pair.chain);
		assert_eq!(std::fs::read(key)?, pair.key);
		Ok(())
	}


	#[cfg(unix)]
	#[test]
	fn pem_links_are_rejected_and_late_swaps_cannot_redirect_publication() -> Result<()> {
		use std::os::unix::fs::symlink;
		let dir = tempfile::tempdir()?;
		let link = dir.path().join("cert.pem");
		let outside = tempfile::tempdir()?;
		let victim = outside.path().join("other.pem");
		symlink(&victim, &link)?;
		assert!(Output::open(&link).is_err());
		std::fs::remove_file(&link)?;
		let output = Output::open(&link)?;
		let staged = output.stage(b"new", false)?;
		std::fs::write(&victim, b"old")?;
		symlink(&victim, &link)?;
		staged.publish()?;
		assert_eq!(std::fs::read(&victim)?, b"old");
		assert_eq!(std::fs::read(&link)?, b"new");
		let nested = dir.path().join("nested");
		let moved = dir.path().join("moved");
		let pinned = Output::open(&nested.join("other.pem"))?;
		let pending = pinned.stage(b"pinned", true)?;
		std::fs::rename(&nested, &moved)?;
		symlink(outside.path(), &nested)?;
		assert!(Output::open(&nested.join("other.pem")).is_err());
		pending.publish()?;
		assert_eq!(std::fs::read(&victim)?, b"old");
		assert_eq!(std::fs::read(moved.join("other.pem"))?, b"pinned");
		Ok(())
	}

	#[tokio::test]
	async fn self_signed_replaces_a_mismatched_cached_key() -> Result<()> {
		let dir = tempfile::tempdir()?;
		let cert = dir.path().join("cert.pem");
		let key = dir.path().join("key.pem");
		crate::selfsigned::ensure_self_signed_cert_files("localhost", &cert, &key).await?;
		tokio::fs::write(&key, rcgen::KeyPair::generate()?.serialize_pem()).await?;
		crate::selfsigned::ensure_self_signed_cert_files("localhost", &cert, &key).await?;
		assert!(CertificatePem::cached(&cert, &key).await?.is_some());
		#[cfg(unix)]
		{
			use std::os::unix::fs::PermissionsExt as _;
			assert_eq!(std::fs::metadata(key)?.permissions().mode() & 0o777, 0o600);
		}
		Ok(())
	}
}
