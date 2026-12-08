use std::path::{Path, PathBuf};

use eyre::{Context, Result};
use tracing::warn;
use x509_parser::pem::Pem;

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
	let (cert_file, cert) = stage_pem(cert, &pem.chain, false)?;
	let (key_file, key) = stage_pem(key, &pem.key, true)?;
	eyre::ensure!(cert != key, "certificate and private key require distinct paths");
	// Keep the two renames and rollback serialized across concurrent file
	// publishers.
	let mut lock_path = key.as_os_str().to_owned();
	lock_path.push(".install-lock");
	eyre::ensure!(
		cert.as_os_str() != lock_path,
		"certificate path conflicts with the private key install lock"
	);
	let lock = std::fs::OpenOptions::new()
		.read(true)
		.write(true)
		.create(true)
		.truncate(false)
		.open(lock_path)?;
	lock.lock().context("locking certificate/key installation")?;
	let previous = match std::fs::read(&key) {
		Ok(bytes) => Some(stage_pem(&key, &bytes, true)?.0),
		Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
		Err(e) => return Err(e).context("backing up current private key"),
	};
	// Publish the expiry last. A failed rename restores the old key. If the
	// process dies between renames, cached() detects the mismatch on restart.
	key_file.persist(&key).context("installing renewed private key")?;
	if let Err(err) = cert_file.persist(cert) {
		match previous {
			Some(old) => {
				old.persist(key).context("restoring previous private key")?;
			}
			None => std::fs::remove_file(key).context("removing unpublished private key")?,
		}
		return Err(err).context("installing renewed certificate");
	}
	Ok(())
}

// Resolve final links without requiring the destination file to exist. Each
// relative link is interpreted from its own parent. Bound traversal for cycles.
fn pem_target(path: &Path) -> Result<PathBuf> {
	let mut path = path.to_owned();
	let mut hops = 0;
	loop {
		match std::fs::symlink_metadata(&path) {
			Ok(meta) if meta.is_symlink() => {
				eyre::ensure!(hops < 40, "too many symbolic links resolving PEM target");
				hops += 1;
				let target = std::fs::read_link(&path)?;
				path.pop();
				path.push(target);
			}
			Ok(_) => return Ok(path),
			Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(path),
			Err(err) => return Err(err).context("resolving PEM target"),
		}
	}
}

pub(super) fn stage_pem(path: &Path, contents: &[u8], private: bool) -> Result<(tempfile::NamedTempFile, PathBuf)> {
	use std::io::Write as _;
	let path = pem_target(path)?;
	let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
	std::fs::create_dir_all(dir)?;
	let path = dir
		.canonicalize()?
		.join(path.file_name().ok_or_else(|| eyre::eyre!("missing PEM filename"))?);
	let mut builder = tempfile::Builder::new();
	#[cfg(unix)]
	if !private {
		use std::os::unix::fs::PermissionsExt as _;
		let mode = match std::fs::metadata(&path) {
			Ok(meta) => meta.permissions().mode() & 0o666,
			Err(err) if err.kind() == std::io::ErrorKind::NotFound => 0o666,
			Err(err) => return Err(err.into()),
		};
		builder.permissions(std::fs::Permissions::from_mode(mode));
	}
	#[cfg(not(unix))]
	let _ = private;
	let mut file = builder.prefix(".acme-").tempfile_in(dir)?;
	file.write_all(contents)?;
	file.as_file().sync_all()?;
	Ok((file, path))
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
	#[tokio::test]
	async fn self_signed_provisions_dangling_links_in_place() -> Result<()> {
		use std::os::unix::fs::{PermissionsExt, symlink};
		let dir = tempfile::tempdir()?;
		let root = dir.path();
		let cert = root.join("cert.pem");
		let key = root.join("key.pem");
		std::fs::create_dir(root.join("links"))?;
		std::fs::create_dir(root.join("live"))?;
		symlink("links/leaf", &cert)?;
		symlink("../live/chain.pem", root.join("links/leaf"))?;
		symlink(root.join("live/private.pem"), &key)?;
		crate::selfsigned::ensure_self_signed_cert_files("localhost", &cert, &key).await?;
		assert_eq!(std::fs::read_link(&cert)?, Path::new("links/leaf"));
		assert_eq!(std::fs::read_link(root.join("links/leaf"))?, Path::new("../live/chain.pem"));
		assert_eq!(std::fs::read_link(&key)?, root.join("live/private.pem"));
		assert!(
			CertificatePem::cached(&root.join("live/chain.pem"), &root.join("live/private.pem"))
				.await?
				.is_some()
		);
		assert_eq!(std::fs::metadata(key)?.permissions().mode() & 0o777, 0o600);
		Ok(())
	}

	#[cfg(unix)]
	#[test]
	fn cyclic_pem_links_fail_without_replacement() -> Result<()> {
		use std::os::unix::fs::symlink;
		let dir = tempfile::tempdir()?;
		let link = dir.path().join("cert.pem");
		symlink("cert.pem", &link)?;
		assert!(stage_pem(&link, b"fixture", false).is_err());
		assert_eq!(std::fs::read_link(link)?, Path::new("cert.pem"));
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
