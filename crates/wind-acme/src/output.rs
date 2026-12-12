//! Keep the output directory pinned from staging through publication and
//! rollback.
#[cfg(any(unix, feature = "http01"))]
use std::fs::File;
use std::{
	io::{self, Write},
	path::{Path, PathBuf},
};

#[cfg(windows)]
use aster_acme_cli_storage::state_file::windows_guard::DirectoryGuard;
#[cfg(unix)]
use rustix::fs::{self, AtFlags, Mode, OFlags};

pub(crate) struct Output {
	pub path: PathBuf,
	#[cfg(unix)]
	dir: File,
	#[cfg(windows)]
	_guard: DirectoryGuard,
}

#[cfg(unix)]
fn open_directory(parent: &Path) -> io::Result<File> {
	use std::os::unix::fs::MetadataExt;
	let flags = OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::RDONLY;
	let mut dir = fs::open(".", flags, Mode::empty())?;
	for part in parent.components() {
		let name = part.as_os_str();
		dir = match fs::openat(&dir, name, flags, Mode::empty()) {
			Err(rustix::io::Errno::NOENT) => {
				match fs::mkdirat(&dir, name, Mode::RWXU) {
					Ok(()) | Err(rustix::io::Errno::EXIST) => {}
					Err(err) => return Err(err.into()),
				}
				fs::openat(&dir, name, flags, Mode::empty())?
			}
			other => other?,
		};
	}
	let file = File::from(dir);
	let meta = file.metadata()?;
	if meta.uid() != rustix::process::geteuid().as_raw() || meta.mode() & 0o022 != 0 {
		return Err(io::Error::new(
			io::ErrorKind::PermissionDenied,
			"PEM output directory must be owner-controlled",
		));
	}
	Ok(file)
}

impl Output {
	pub fn open(path: &Path) -> io::Result<Self> {
		let path = std::path::absolute(path)?;
		let parent = path.parent().ok_or_else(|| io::Error::other("missing PEM filename"))?;
		let name = path.file_name().ok_or_else(|| io::Error::other("missing PEM filename"))?;
		#[cfg(unix)]
		let dir = open_directory(parent)?;
		#[cfg(windows)]
		let guard = {
			let mut ancestors: Vec<_> = parent.ancestors().collect();
			let mut guard = DirectoryGuard::open(ancestors.pop().unwrap_or(parent))?;
			for path in ancestors.into_iter().rev() {
				match std::fs::create_dir(path) {
					Ok(()) => (),
					Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
					Err(e) => return Err(e),
				}
				guard.pin(path)?;
			}
			guard
		};
		#[cfg(not(any(unix, windows)))]
		std::fs::create_dir_all(parent)?;
		let path = parent.canonicalize()?.join(name);
		match std::fs::symlink_metadata(&path) {
			Ok(meta) if meta.is_symlink() => return Err(io::Error::other("linked PEM output")),
			#[cfg(windows)]
			Ok(meta) if std::os::windows::fs::MetadataExt::file_attributes(&meta) & 0x400 != 0 => {
				return Err(io::Error::other("reparse point at PEM output"));
			}
			Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
			_ => (),
		}
		Ok(Self {
			path,
			#[cfg(unix)]
			dir,
			#[cfg(windows)]
			_guard: guard,
		})
	}

	#[cfg(unix)]
	fn name(&self) -> &std::ffi::OsStr {
		self.path.file_name().expect("validated output filename")
	}

	#[cfg(feature = "http01")]
	pub fn lock(&self) -> io::Result<File> {
		#[cfg(unix)]
		let file = File::from(fs::openat(
			&self.dir,
			self.name(),
			OFlags::CREATE | OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
			Mode::RUSR | Mode::WUSR,
		)?);
		#[cfg(not(unix))]
		let file = {
			let mut options = std::fs::OpenOptions::new();
			#[cfg(windows)]
			std::os::windows::fs::OpenOptionsExt::custom_flags(&mut options, 0x0020_0000);
			options.create(true).truncate(false).read(true).write(true).open(&self.path)?
		};
		if !file.metadata()?.is_file() {
			return Err(io::Error::other("invalid PEM installation lock"));
		}
		file.lock()?;
		Ok(file)
	}

	#[cfg(feature = "http01")]
	pub fn read_previous(&self) -> io::Result<Vec<u8>> {
		#[cfg(unix)]
		let file = File::from(fs::openat(
			&self.dir,
			self.name(),
			OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
			Mode::empty(),
		)?);
		#[cfg(not(unix))]
		let file = aster_acme_cli_storage::state_file::open_regular(&self.path)?;
		crate::cache::read_file(file, crate::cache::PEM_LIMIT)
	}

	#[cfg(feature = "http01")]
	pub fn remove(&self) -> io::Result<()> {
		#[cfg(unix)]
		return Ok(fs::unlinkat(&self.dir, self.name(), AtFlags::empty())?);
		#[cfg(not(unix))]
		std::fs::remove_file(&self.path)
	}

	pub fn stage(&self, contents: &[u8], private: bool) -> io::Result<Staged<'_>> {
		#[cfg(unix)]
		{
			let mode = if private {
				0o600
			} else {
				match fs::statat(&self.dir, self.name(), AtFlags::SYMLINK_NOFOLLOW) {
					Ok(stat) => stat.st_mode & 0o666,
					Err(rustix::io::Errno::NOENT) => 0o666,
					Err(e) => return Err(e.into()),
				}
			};
			let name = format!(".acme-{}", uuid::Uuid::new_v4());
			let mut file = File::from(fs::openat(
				&self.dir,
				name.as_str(),
				OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::WRONLY | OFlags::CLOEXEC,
				Mode::from_raw_mode(mode),
			)?);
			let staged = Staged {
				output: self,
				temp: Some(name),
			};
			file.write_all(contents)?;
			file.sync_all()?;
			Ok(staged)
		}
		#[cfg(not(unix))]
		{
			let _ = private;
			let mut temp = tempfile::Builder::new()
				.prefix(".acme-")
				.tempfile_in(self.path.parent().expect("validated PEM parent"))?;
			temp.write_all(contents)?;
			temp.as_file().sync_all()?;
			Ok(Staged { output: self, temp })
		}
	}
}

pub(crate) struct Staged<'a> {
	output: &'a Output,
	#[cfg(unix)]
	temp: Option<String>,
	#[cfg(not(unix))]
	temp: tempfile::NamedTempFile,
}

impl Staged<'_> {
	#[cfg(unix)]
	pub fn publish(mut self) -> io::Result<()> {
		let dir = &self.output.dir;
		fs::renameat(dir, self.temp.as_deref().expect("staged name"), dir, self.output.name())?;
		self.temp = None;
		Ok(())
	}

	#[cfg(not(unix))]
	pub fn publish(self) -> io::Result<()> {
		self.temp.persist(&self.output.path)?;
		Ok(())
	}
}

#[cfg(unix)]
impl Drop for Staged<'_> {
	fn drop(&mut self) {
		if let Some(name) = self.temp.as_deref() {
			let _ = fs::unlinkat(&self.output.dir, name, AtFlags::empty());
		}
	}
}
