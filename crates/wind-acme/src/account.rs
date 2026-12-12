//! Account identity is scoped to the CA directory. Import existing Wind keys on
//! first use.
use std::{io::ErrorKind, path::PathBuf, sync::Arc, time::Duration};

use aster_acme::{
	account::{AccountRecord, AccountService, RegistrationOptions},
	crypto::{JwsSigner, key::SoftwareSigningKey},
	issuance::IssueIdentity,
	storage::account::{AccountLease, AccountStore, AccountStoreError, AccountStoreErrorKind},
	transport::AcmeClient,
};
use aster_acme_protocol::url::AcmeUrl;
#[cfg(feature = "http01")]
use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};
use eyre::{Context, Result};
#[cfg(feature = "http01")]
use serde::Deserialize;

use crate::state::StateLock;


pub(crate) const LEASE_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const ACCOUNT: &str = "wind";

#[derive(Clone)]
pub(crate) enum LegacyKey {
	#[cfg(feature = "http01")]
	AccountJson(PathBuf),
	#[cfg(feature = "resolver")]
	Pkcs8(PathBuf),
}

impl LegacyKey {
	fn read(&self, _directory: &str) -> Result<Option<SoftwareSigningKey>> {
		let path = match self {
			#[cfg(feature = "http01")]
			Self::AccountJson(path) => path,
			#[cfg(feature = "resolver")]
			Self::Pkcs8(path) => path,
		};
		let raw = match crate::cache::read(path, crate::cache::LEGACY_KEY_LIMIT) {
			Ok(raw) => raw,
			Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
			Err(e) => return Err(e).context("reading legacy ACME account key"),
		};
		match self {
			#[cfg(feature = "resolver")]
			Self::Pkcs8(_) => Ok(Some(SoftwareSigningKey::from_pkcs8(&raw)?)),
			#[cfg(feature = "http01")]
			Self::AccountJson(_) => {
				#[derive(Deserialize)]
				struct Stored {
					directory_url: String,
					credentials: Credentials,
				}
				#[derive(Deserialize)]
				struct Credentials {
					directory: Option<String>,
					key_pkcs8: String,
				}
				let Ok(stored) = serde_json::from_slice::<Stored>(&raw) else {
					tracing::warn!("ignoring damaged legacy ACME account JSON");
					return Ok(None);
				};
				if stored.directory_url != _directory
					|| stored.credentials.directory.as_deref().is_some_and(|url| url != _directory)
				{
					return Ok(None);
				}
				let signer = BASE64_URL_SAFE_NO_PAD
					.decode(stored.credentials.key_pkcs8)
					.ok()
					.and_then(|der| SoftwareSigningKey::from_pkcs8(&der).ok());
				if signer.is_none() {
					tracing::warn!("ignoring damaged legacy ACME account key");
				}
				Ok(signer)
			}
		}
	}
}

// One registration owns the directory lock from signer selection through the
// final metadata read. This also serializes legacy-key import with new
// registrations.
struct AccountFiles(StateLock);

fn store_error(error: impl std::fmt::Display) -> AccountStoreError {
	AccountStoreError {
		kind: AccountStoreErrorKind::Other,
		message: error.to_string(),
	}
}

impl AccountFiles {
	fn signer(&self, legacy: &LegacyKey, directory: &str) -> Result<SoftwareSigningKey> {
		match self.0.dir.read("account.pk8", 64 * 1024) {
			Ok(der) => return Ok(SoftwareSigningKey::from_pkcs8(&der)?),
			Err(e) if e.kind() == ErrorKind::NotFound => {}
			Err(e) => return Err(e.into()),
		}
		let legacy_key = legacy.read(directory)?;
		let key = match self.0.dir.read("account.json", 256 * 1024) {
			Ok(bytes) => {
				let record: AccountRecord = serde_json::from_slice(&bytes)?;
				let key = legacy_key.ok_or_else(|| eyre::eyre!("registered ACME account is missing its signer"))?;
				eyre::ensure!(
					record.directory_url.as_str() == directory && record.key_thumbprint == key.jwk()?.thumbprint()?,
					"legacy key does not match the registered ACME account"
				);
				key
			}
			Err(err) if err.kind() == ErrorKind::NotFound => match legacy_key {
				Some(key) => key,
				None => SoftwareSigningKey::generate(Default::default())?,
			},
			Err(err) => return Err(err.into()),
		};
		self.0.dir.atomic_write("account.pk8", &key.to_pkcs8()?)?;
		Ok(key)
	}
}
#[async_trait::async_trait]
impl AccountStore for AccountFiles {
	async fn lock_account(&self, _: &AcmeUrl, _: &str) -> Result<Arc<dyn AccountLease>, AccountStoreError> {
		Ok(self.0.file.clone())
	}

	async fn load(&self, directory: &AcmeUrl, thumbprint: &str) -> Result<Option<AccountRecord>, AccountStoreError> {
		let dir = self.0.dir.clone();
		let bytes = tokio::task::spawn_blocking(move || dir.read("account.json", 256 * 1024))
			.await
			.map_err(store_error)?;
		match bytes {
			Ok(bytes) => {
				let record: AccountRecord = serde_json::from_slice(&bytes).map_err(store_error)?;
				if &record.directory_url != directory || record.key_thumbprint != thumbprint {
					return Err(store_error("ACME account identity mismatch"));
				}
				Ok(Some(record))
			}
			Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
			Err(e) => Err(store_error(e)),
		}
	}

	async fn save(&self, record: &AccountRecord, lease: &Arc<dyn AccountLease>) -> Result<(), AccountStoreError> {
		let bytes = serde_json::to_vec(record).map_err(store_error)?;
		let dir = self.0.dir.clone();
		let lease = lease.clone();
		tokio::task::spawn_blocking(move || {
			let _lease = lease;
			dir.atomic_write("account.json", &bytes)
		})
		.await
		.map_err(store_error)?
		.map_err(store_error)
	}
}

pub(crate) async fn identity(
	client: Arc<AcmeClient>,
	root: PathBuf,
	legacy: LegacyKey,
	contact: Option<String>,
) -> Result<IssueIdentity> {
	let directory = client.directory_url().as_str().to_owned();
	let (store, signer) = tokio::task::spawn_blocking(move || -> Result<_> {
		let store = AccountFiles(StateLock::acquire(&root, "account.lock")?);
		let signer = store.signer(&legacy, &directory)?;
		Ok((Arc::new(store), Arc::new(signer)))
	})
	.await??;
	let service = AccountService::new(client.clone(), store.clone());
	service
		.register_or_recover(
			signer.as_ref(),
			RegistrationOptions {
				contacts: contact.into_iter().collect(),
				terms_accepted: true,
				..Default::default()
			},
		)
		.await
		.context("registering or recovering ACME account")?;
	let account = store
		.load(client.directory_url(), &signer.jwk()?.thumbprint()?)
		.await?
		.ok_or_else(|| eyre::eyre!("missing registered ACME account"))?;
	Ok(IssueIdentity { account, signer })
}

#[cfg(all(test, feature = "http01"))]
mod tests {
	use super::*;
	#[test]
	fn legacy_accounts_are_scoped_to_the_directory_and_damaged_json_is_ignored() -> Result<()> {
		let temp = tempfile::tempdir()?;
		let path = temp.path().join("cert.account.json");
		let legacy = LegacyKey::AccountJson(path.clone());
		assert!(legacy.read("staging")?.is_none());
		std::fs::write(&path, b"{")?;
		assert!(legacy.read("staging")?.is_none());
		let key = SoftwareSigningKey::generate(Default::default())?;
		std::fs::write(
			&path,
			serde_json::to_vec(&serde_json::json!({
				"directory_url":"staging","credentials":{"key_pkcs8":BASE64_URL_SAFE_NO_PAD.encode(key.to_pkcs8()?)}
			}))?,
		)?;
		assert!(legacy.read("production")?.is_none());
		let store = AccountFiles(StateLock::acquire(temp.path(), "account.lock")?);
		assert_eq!(store.signer(&legacy, "staging")?.jwk()?, key.jwk()?);
		std::fs::remove_file(path)?;
		assert_eq!(store.signer(&legacy, "staging")?.jwk()?, key.jwk()?);
		#[cfg(unix)]
		{
			use std::os::unix::fs::PermissionsExt as _;
			assert_eq!(
				std::fs::metadata(temp.path().join("account.pk8"))?.permissions().mode() & 0o777,
				0o600
			);
		}
		Ok(())
	}
}
