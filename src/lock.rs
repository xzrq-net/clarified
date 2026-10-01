//! The per-filesystem run lock held during apply (docs/design.md "Cache",
//! Locks), and the trust check for the directory it lives in.
//!
//! The lock is `<uuid>.lock` in a `clarified` directory under the runtime
//! directory: `/run` for euid 0, `$XDG_RUNTIME_DIR` for anyone else. The
//! runtime directory's path must be absolute, without `..` and without
//! symlinks (a symlink in a directory someone else controls could be
//! retargeted between runs, giving each its own lock). Before anything is
//! created or opened there, the runtime directory and each of its ancestors
//! (found through `..` from the opened directory) must be owned by root or the
//! effective user and not be group- or world-writable: then nobody else can
//! swap anything in the chain. The `clarified` directory must be owned by
//! the effective user with mode 0700, and the lock file must be a regular
//! file owned by the effective user with mode 0600. Neither is followed if it
//! is a symlink. Nothing is ever written to the lock file or removed.
//!
//! The lock is `flock(LOCK_EX | LOCK_NB)`: a held lock fails at once with
//! [`LockError::Held`] rather than waiting. An apply can run for hours, so a
//! bounded wait would almost always end in the same failure, only later.
//! The kernel drops the lock when the holder exits, however it exits.

use std::fmt;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Component, Path, PathBuf};

use rustix::fs::{CWD, FileType, FlockOperation, Mode, OFlags, ResolveFlags};

use crate::sys::{Errno, FsInfo};

/// The run lock of one filesystem, held until dropped.
#[derive(Debug)]
pub struct RunLock {
    _file: OwnedFd,
    fsid: [u8; 16],
    path: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LockError {
    /// Not root, and `XDG_RUNTIME_DIR` is unset, empty or not absolute.
    NoRuntimeDir,
    /// `path` fails the trust check: `problem` says how.
    Untrusted {
        path: PathBuf,
        problem: &'static str,
    },
    /// Another process holds the lock.
    Held { path: PathBuf },
    /// A call on `path` failed.
    Io { path: PathBuf, errno: Errno },
}

impl fmt::Display for LockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LockError::NoRuntimeDir => write!(f, "XDG_RUNTIME_DIR is not set to an absolute path"),
            LockError::Untrusted { path, problem } => {
                write!(f, "{}: untrusted: {problem}", path.display())
            }
            LockError::Held { path } => write!(
                f,
                "{}: another clarified run is applying on this filesystem",
                path.display()
            ),
            LockError::Io { path, errno } => write!(f, "{}: {errno}", path.display()),
        }
    }
}

impl std::error::Error for LockError {}

impl RunLock {
    /// Takes the run lock of filesystem `fs` in the default runtime
    /// directory: `/run` for euid 0, `$XDG_RUNTIME_DIR` otherwise.
    pub fn acquire(fs: &FsInfo) -> Result<RunLock, LockError> {
        let runtime_dir = if geteuid() == 0 {
            PathBuf::from("/run")
        } else {
            match std::env::var_os("XDG_RUNTIME_DIR") {
                Some(dir) if Path::new(&dir).is_absolute() => PathBuf::from(dir),
                _ => return Err(LockError::NoRuntimeDir),
            }
        };
        RunLock::acquire_in(&runtime_dir, fs)
    }

    /// Takes the run lock of filesystem `fs` under `runtime_dir`, which must
    /// pass the trust check.
    pub fn acquire_in(runtime_dir: &Path, fs: &FsInfo) -> Result<RunLock, LockError> {
        let euid = geteuid();
        let normal = |c: Component<'_>| matches!(c, Component::RootDir | Component::Normal(_));
        if !runtime_dir.is_absolute() || !runtime_dir.components().all(normal) {
            return Err(untrusted(runtime_dir, "not an absolute path without .."));
        }
        // O_PATH: the checks and the *at calls below need no read access.
        let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let resolve = ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;
        let runtime = match rustix::fs::openat2(CWD, runtime_dir, flags, Mode::empty(), resolve) {
            Ok(fd) => fd,
            Err(Errno::LOOP) => return Err(untrusted(runtime_dir, "a symlink on the path")),
            Err(errno) => {
                let path = runtime_dir.to_owned();
                return Err(LockError::Io { path, errno });
            }
        };
        check_ancestors(runtime.as_fd(), runtime_dir, euid)?;

        let dir_path = runtime_dir.join("clarified");
        let dir = open_private_dir(runtime.as_fd(), &dir_path, euid)?;
        let path = dir_path.join(format!("{}.lock", fs.uuid()));
        let file = open_lock_file(dir.as_fd(), &path, euid)?;
        match rustix::fs::flock(&file, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => {}
            Err(Errno::WOULDBLOCK) => return Err(LockError::Held { path }),
            Err(errno) => return Err(LockError::Io { path, errno }),
        }
        Ok(RunLock {
            _file: file,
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

fn geteuid() -> u32 {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() }
}

/// Owned by root or `euid`, and not writable by group or others (which also
/// rules out sticky world-writable directories like /tmp).
fn trusted_owner_and_mode(stat: &rustix::fs::Stat, euid: u32) -> Result<(), &'static str> {
    if stat.st_uid != 0 && stat.st_uid != euid {
        return Err("owned by another user");
    }
    if stat.st_mode & 0o022 != 0 {
        return Err("writable by group or others");
    }
    Ok(())
}

/// Checks `dir` (opened from `path`) and every directory above it, up to
/// the process's root.
fn check_ancestors(dir: BorrowedFd<'_>, path: &Path, euid: u32) -> Result<(), LockError> {
    let mut current = rustix::io::dup(dir).map_err(|errno| LockError::Io {
        path: path.to_owned(),
        errno,
    })?;
    // `path` names the first; the rest are shown relative to it.
    let mut shown = path.to_owned();
    // Bounded: PATH_MAX allows at most 2048 levels.
    for _ in 0..4096 {
        let io = |errno| LockError::Io {
            path: shown.clone(),
            errno,
        };
        let stat = rustix::fs::fstat(&current).map_err(io)?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
            return Err(untrusted(&shown, "not a directory"));
        }
        trusted_owner_and_mode(&stat, euid).map_err(|problem| untrusted(&shown, problem))?;
        let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let parent = rustix::fs::openat(&current, "..", flags, Mode::empty()).map_err(io)?;
        let parent_stat = rustix::fs::fstat(&parent).map_err(io)?;
        if (parent_stat.st_dev, parent_stat.st_ino) == (stat.st_dev, stat.st_ino) {
            return Ok(());
        }
        current = parent;
        shown.push("..");
    }
    Err(LockError::Io {
        path: path.to_owned(),
        errno: Errno::LOOP,
    })
}

fn untrusted(path: &Path, problem: &'static str) -> LockError {
    LockError::Untrusted {
        path: path.to_owned(),
        problem,
    }
}

/// Opens (creating if needed) the `clarified` directory in `parent`, never
/// through a symlink, and checks it is the user's and private.
fn open_private_dir(parent: BorrowedFd<'_>, path: &Path, euid: u32) -> Result<OwnedFd, LockError> {
    let io = |errno| LockError::Io {
        path: path.to_owned(),
        errno,
    };
    let name = path.file_name().expect("joined a name");
    let created = match rustix::fs::mkdirat(parent, name, Mode::from_raw_mode(0o700)) {
        Ok(()) => true,
        Err(Errno::EXIST) => false,
        Err(errno) => return Err(io(errno)),
    };
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let resolve = ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS | ResolveFlags::BENEATH;
    let dir =
        rustix::fs::openat2(parent, name, flags, Mode::empty(), resolve).map_err(|errno| {
            match errno {
                Errno::LOOP | Errno::NOTDIR => untrusted(path, "not a directory"),
                errno => io(errno),
            }
        })?;
    if created {
        // The umask may have narrowed it; it must be exactly 0700.
        rustix::fs::fchmod(&dir, Mode::from_raw_mode(0o700)).map_err(io)?;
    }
    let stat = rustix::fs::fstat(&dir).map_err(io)?;
    if stat.st_uid != euid {
        return Err(untrusted(path, "owned by another user"));
    }
    if stat.st_mode & 0o7777 != 0o700 {
        return Err(untrusted(path, "mode is not 0700"));
    }
    Ok(dir)
}

/// Opens (creating if needed) the lock file in `dir`, never through a
/// symlink and never blocking (a FIFO would block a read-only open), and
/// checks it is the user's private regular file. Opened read-only: `flock`
/// needs no write access, and nothing is ever written.
fn open_lock_file(dir: BorrowedFd<'_>, path: &Path, euid: u32) -> Result<OwnedFd, LockError> {
    let io = |errno| LockError::Io {
        path: path.to_owned(),
        errno,
    };
    let name = path.file_name().expect("joined a name");
    let base = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let mode = Mode::from_raw_mode(0o600);
    let (file, created) =
        match rustix::fs::openat(dir, name, base | OFlags::CREATE | OFlags::EXCL, mode) {
            Ok(file) => (file, true),
            Err(Errno::EXIST) => match rustix::fs::openat(dir, name, base, Mode::empty()) {
                Ok(file) => (file, false),
                Err(Errno::LOOP) => return Err(untrusted(path, "a symlink")),
                Err(errno) => return Err(io(errno)),
            },
            Err(errno) => return Err(io(errno)),
        };
    if created {
        rustix::fs::fchmod(&file, mode).map_err(io)?;
    }
    let stat = rustix::fs::fstat(&file).map_err(io)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(untrusted(path, "not a regular file"));
    }
    if stat.st_uid != euid {
        return Err(untrusted(path, "owned by another user"));
    }
    if stat.st_mode & 0o7777 != 0o600 {
        return Err(untrusted(path, "mode is not 0600"));
    }
    Ok(file)
}
