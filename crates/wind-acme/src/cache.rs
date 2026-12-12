//! Bound all legacy and published identity reads, including rollback copies.
use std::{
	fs::File,
	io::{self, Read},
	path::Path,
};

pub(super) const PEM_LIMIT: usize = 1024 * 1024;
pub(super) const LEGACY_KEY_LIMIT: usize = 256 * 1024;

pub(super) fn read_file(file: File, limit: usize) -> io::Result<Vec<u8>> {
	let meta = file.metadata()?;
	let oversized = || io::Error::new(io::ErrorKind::InvalidData, "ACME file exceeds size limit");
	if !meta.is_file() {
		return Err(io::Error::other("ACME file is not regular"));
	}
	if meta.len() > limit as u64 {
		return Err(oversized());
	}
	// A regular file can grow after the metadata check.
	let mut bytes = Vec::new();
	file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
	if bytes.len() > limit {
		return Err(oversized());
	}
	Ok(bytes)
}

pub(super) fn read(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
	// open_regular rejects final links/reparse points and opens nonblocking
	// on Unix so a named pipe cannot stall the worker before fstat.
	read_file(aster_acme_cli_storage::state_file::open_regular(path)?, limit)
}

pub(super) async fn read_pem(path: &Path) -> io::Result<Vec<u8>> {
	let path = path.to_owned();
	tokio::task::spawn_blocking(move || read(&path, PEM_LIMIT)).await?
}

#[cfg(test)]
mod tests {
	use super::*;

	#[tokio::test]
	async fn cache_limits_apply_to_regular_files_only() -> io::Result<()> {
		let root = tempfile::tempdir()?;
		let path = root.path().join("identity");
		assert!(read_pem(root.path()).await.is_err());
		assert_eq!(read_pem(&path).await.unwrap_err().kind(), io::ErrorKind::NotFound);
		let file = File::create(&path)?;
		file.set_len(LEGACY_KEY_LIMIT as u64 + 1)?;
		assert_eq!(read(&path, LEGACY_KEY_LIMIT).unwrap_err().kind(), io::ErrorKind::InvalidData);
		file.set_len(PEM_LIMIT as u64)?;
		assert_eq!(read_pem(&path).await?.len(), PEM_LIMIT);
		file.set_len(PEM_LIMIT as u64 + 1)?;
		assert_eq!(read_pem(&path).await.unwrap_err().kind(), io::ErrorKind::InvalidData);
		Ok(())
	}

	#[cfg(unix)]
	#[test]
	fn cache_rejects_symlinks_and_pipes() -> io::Result<()> {
		let dir = tempfile::tempdir()?;
		let file = dir.path().join("file");
		let link = dir.path().join("link");
		std::fs::write(&file, b"fixture")?;
		std::os::unix::fs::symlink(file, &link)?;
		assert!(read(&link, PEM_LIMIT).is_err());
		let pipe = dir.path().join("pipe");
		// The POSIX utility also works on macOS, where rustix lacks mkfifoat.
		assert!(std::process::Command::new("mkfifo").arg(&pipe).status()?.success());
		assert!(read(&pipe, PEM_LIMIT).is_err());
		Ok(())
	}
}
