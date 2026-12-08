//! Process-wide file leases for a CA account and for Wind's generation
//! selection.
use std::{fs::File, path::Path, sync::Arc};

use aster_acme_cli_storage::state_file::{StateDirectory, prepare_directory};
use eyre::{Context, Result};

pub(crate) struct StateLock {
	pub(crate) dir: Arc<StateDirectory>,
	pub(crate) file: Arc<File>,
}

impl StateLock {
	/// Fail promptly on contention so callers can keep serving their cached
	/// pair.
	pub(crate) fn acquire(root: &Path, name: &str) -> Result<Self> {
		std::fs::create_dir_all(root)?;
		prepare_directory(root)?;
		let dir = Arc::new(StateDirectory::open(root)?);
		let file = Arc::new(dir.open_lock(name)?);
		file.try_lock()
			.wrap_err_with(|| format!("acquiring ACME state lock {name}"))?;
		Ok(Self { dir, file })
	}
}
