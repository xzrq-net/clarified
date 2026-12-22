//! Where the locks and the cache live, and the per-filesystem run lock held
//! during apply (docs/design.md "Cache", Locks).
//!
//! All are files in one `clarified` directory: under `/var/cache` for euid 0,
//! `$XDG_CACHE_HOME` or `$HOME/.cache` for anyone else. It is created private
//! (0700), since the cache holds hashes of file contents. Beyond that, who may
//! change what in it is up to the filesystem's permissions: nothing here
//! guards data.
//!
//! A lock is `flock(LOCK_EX | LOCK_NB)`: a held one fails at once with
//! [`LockError::Held`] rather than waiting. An apply can run for hours, so a
//! bounded wait would almost always end in the same failure, only later.
//! The kernel drops the lock when the holder exits, however it exits. Lock
//! files are never written to or removed.

use std::ffi::OsString;
use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use crate::sys::{Errno, FsInfo};

/// The run lock of one filesystem, held until dropped.
#[derive(Debug)]
pub struct RunLock {
    _file: File,
    fsid: [u8; 16],
    path: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LockError {
    /// Not root, and neither `XDG_CACHE_HOME` nor `HOME` is an absolute path.
    NoHome,
    /// Another process holds the lock.
    Held { path: PathBuf },
    /// A call on `path` failed.
    Io { path: PathBuf, errno: Errno },
}

impl fmt::Display for LockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LockError::NoHome => write!(f, "HOME is not set to an absolute path"),
            LockError::Held { path } => write!(f, "{}: held by another run", path.display()),
            LockError::Io { path, errno } => write!(f, "{}: {errno}", path.display()),
        }
    }
}

impl std::error::Error for LockError {}

impl RunLock {
    /// Takes the run lock of filesystem `fs`.
    pub fn acquire(fs: &FsInfo) -> Result<RunLock, LockError> {
        RunLock::acquire_in(&directory()?, fs)
    }

    /// Takes the run lock of filesystem `fs` in the directory `dir`.
    pub fn acquire_in(dir: &Path, fs: &FsInfo) -> Result<RunLock, LockError> {
        let path = dir.join(format!("{}.lock", fs.uuid()));
        Ok(RunLock {
            _file: lock(&path)?,
            fsid: fs.fsid,
            path,
        })
    }

    /// The filesystem (`FsInfo::fsid`) this lock is for.
    pub fn fsid(&self) -> [u8; 16] {
        self.fsid
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// The `clarified` directory, created if missing.
pub(crate) fn directory() -> Result<PathBuf, LockError> {
    // SAFETY: geteuid has no preconditions.
    let euid = unsafe { libc::geteuid() };
    let env = |name| std::env::var_os(name);
    let base = base(euid, env("XDG_CACHE_HOME"), env("HOME")).ok_or(LockError::NoHome)?;
    fs::create_dir_all(&base).map_err(|e| io_error(&base, &e))?;
    let dir = base.join("clarified");
    match DirBuilder::new().mode(0o700).create(&dir) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => Err(io_error(&dir, &e)),
        _ => Ok(dir),
    }
}

/// Root ignores the environment, which `sudo` can pass on from the user.
fn base(euid: u32, xdg: Option<OsString>, home: Option<OsString>) -> Option<PathBuf> {
    if euid == 0 {
        return Some(PathBuf::from("/var/cache"));
    }
    let absolute = |dir: Option<OsString>| dir.map(PathBuf::from).filter(|d| d.is_absolute());
    absolute(xdg).or_else(|| Some(absolute(home)?.join(".cache")))
}

/// Takes the lock on the file `path`, created if missing, until it is dropped.
pub(crate) fn lock(path: &Path) -> Result<File, LockError> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(false).mode(0o600);
    let file = options.open(path).map_err(|e| io_error(path, &e))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(LockError::Held {
            path: path.to_owned(),
        }),
        Err(TryLockError::Error(e)) => Err(io_error(path, &e)),
    }
}

pub(crate) fn io_error(path: &Path, error: &io::Error) -> LockError {
    LockError::Io {
        path: path.to_owned(),
        errno: Errno::from_io_error(error).unwrap_or(Errno::IO),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_directories() {
        let base = |euid, xdg: Option<&str>, home: Option<&str>| {
            base(euid, xdg.map(Into::into), home.map(Into::into))
        };
        let path = |p: &str| Some(PathBuf::from(p));
        assert_eq!(base(0, Some("/xdg"), Some("/home/u")), path("/var/cache"));
        assert_eq!(base(1000, Some("/xdg"), None), path("/xdg"));
        for xdg in [None, Some(""), Some("relative")] {
            assert_eq!(base(1000, xdg, Some("/home/u")), path("/home/u/.cache"));
        }
        assert_eq!(base(1000, None, Some("relative")), None);
        assert_eq!(base(1000, None, None), None);
    }
}
