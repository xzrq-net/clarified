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
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::path::{Component, Path, PathBuf};

use rustix::fs::{CWD, FileType, FlockOperation, Mode, OFlags, ResolveFlags};

use crate::sys::{self, Errno, FsInfo};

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
    ///
    /// Root inside a user namespace usually sees `/run` owned by the
    /// overflow uid, which fails the trust check; then `$XDG_RUNTIME_DIR` is
    /// used if set, and otherwise the `/run` error is returned.
    pub fn acquire(fs: &FsInfo) -> Result<RunLock, LockError> {
        let xdg = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|dir| dir.is_absolute());
        if geteuid() != 0 {
            let dir = xdg.ok_or(LockError::NoRuntimeDir)?;
            return RunLock::acquire_in(&dir, fs);
        }
        match (RunLock::acquire_in(Path::new("/run"), fs), xdg) {
            (Err(LockError::Untrusted { .. }), Some(dir)) => RunLock::acquire_in(&dir, fs),
            (result, _) => result,
        }
    }

    /// Takes the run lock of filesystem `fs` under `runtime_dir`, which must
    /// pass the trust check.
    pub fn acquire_in(runtime_dir: &Path, fs: &FsInfo) -> Result<RunLock, LockError> {
        let euid = geteuid();
        let runtime = open_trusted_dir(runtime_dir, euid)?;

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

pub(crate) fn geteuid() -> u32 {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() }
}

/// Owned by root or `euid`, never writable by others. Group write is allowed
/// only for the user-cache exception; strict callers pass None. Sticky
/// world-writable directories like /tmp are refused under either policy.
fn trusted_owner_and_mode(
    stat: &rustix::fs::Stat,
    euid: u32,
    allowed_group: Option<u32>,
) -> Result<(), &'static str> {
    if stat.st_uid != 0 && stat.st_uid != euid {
        return Err("owned by another user");
    }
    if stat.st_mode & 0o002 != 0
        || (stat.st_mode & 0o020 != 0 && allowed_group != Some(stat.st_gid))
    {
        return Err("writable by group or others");
    }
    Ok(())
}

/// Checks `dir` (opened from `path`) and every directory above it, up to
/// the process's root. Equal (dev, ino) alone does not identify that root:
/// a directory bound onto its own child has the same inode on a different
/// mount, and ancestors above the bind mount still require checks.
pub(crate) fn check_ancestors(
    dir: BorrowedFd<'_>,
    path: &Path,
    euid: u32,
) -> Result<(), LockError> {
    check_ancestors_impl(dir, path, euid, None)
}

/// User-cache exception only: the effective group may write ancestors.
/// Root and the run lock always use the strict policy above.
pub(crate) fn check_user_cache_ancestors(
    dir: BorrowedFd<'_>,
    path: &Path,
    euid: u32,
    egid: u32,
) -> Result<(), LockError> {
    check_ancestors_impl(dir, path, euid, (euid != 0).then_some(egid))
}

fn check_ancestors_impl(
    dir: BorrowedFd<'_>,
    path: &Path,
    euid: u32,
    allowed_group: Option<u32>,
) -> Result<(), LockError> {
    let mut current = rustix::io::fcntl_dupfd_cloexec(dir, 0).map_err(|errno| LockError::Io {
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
        trusted_owner_and_mode(&stat, euid, allowed_group)
            .map_err(|problem| untrusted(&shown, problem))?;
        let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let parent = rustix::fs::openat(&current, "..", flags, Mode::empty()).map_err(io)?;
        let parent_stat = rustix::fs::fstat(&parent).map_err(io)?;
        if (parent_stat.st_dev, parent_stat.st_ino) == (stat.st_dev, stat.st_ino)
            && sys::statx(parent.as_fd()).map_err(io)?.mnt_id
                == sys::statx(current.as_fd()).map_err(io)?.mnt_id
        {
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
pub(crate) fn open_private_dir(
    parent: BorrowedFd<'_>,
    path: &Path,
    euid: u32,
) -> Result<OwnedFd, LockError> {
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
    let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let resolve = ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS | ResolveFlags::BENEATH;
    let dir =
        rustix::fs::openat2(parent, name, flags, Mode::empty(), resolve).map_err(|errno| {
            match errno {
                Errno::LOOP | Errno::NOTDIR => untrusted(path, "not a directory"),
                errno => io(errno),
            }
        })?;
    let stat = rustix::fs::fstat(&dir).map_err(io)?;
    if stat.st_uid != euid {
        return Err(untrusted(path, "owned by another user"));
    }
    if created {
        // Even mode 0000 is pinnable with O_PATH. Fix the new directory
        // before opening for reading; fchmod alone does not accept O_PATH.
        chmod_pinned_dir(dir.as_fd()).map_err(io)?;
    }
    let stat = private_stat(dir.as_fd(), 0o700).map_err(io)?;
    if stat.st_uid != euid {
        return Err(untrusted(path, "owned by another user"));
    }
    if stat.st_mode & 0o7777 != 0o700 {
        return Err(untrusted(path, "mode is not 0700"));
    }
    sys::reopen(dir.as_fd(), OFlags::RDONLY | OFlags::DIRECTORY).map_err(io)
}

fn chmod_pinned_dir(fd: BorrowedFd<'_>) -> Result<(), Errno> {
    // rustix's chmodat uses fchmodat, which does not support AT_EMPTY_PATH.
    // SAFETY: the path is a valid NUL-terminated string and fd pins the
    // directory. Integers are widened to syscall(2)'s argument type.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_fchmodat2,
            libc::c_long::from(fd.as_raw_fd()),
            c"".as_ptr(),
            0o700 as libc::c_long,
            libc::c_long::from(libc::AT_EMPTY_PATH),
        )
    };
    if ret < 0 {
        Err(Errno::from_io_error(&std::io::Error::last_os_error())
            .expect("a failed syscall sets errno"))
    } else {
        Ok(())
    }
}

/// Another first opener may see the interval between creation with a
/// restrictive umask and the creator's chmod. Retry once for a strictly
/// narrower mode; never repair a pre-existing object or accept wider modes.
pub(crate) fn private_stat(fd: BorrowedFd<'_>, mode: u32) -> Result<rustix::fs::Stat, Errno> {
    let stat = rustix::fs::fstat(fd)?;
    let actual = stat.st_mode & 0o7777;
    if actual != mode && actual & !mode == 0 {
        std::thread::sleep(std::time::Duration::from_millis(10));
        rustix::fs::fstat(fd)
    } else {
        Ok(stat)
    }
}

/// Opens (creating if needed) the lock file in `dir` and checks it is the
/// user's private regular file. An existing one is pinned with `O_PATH`
/// (never following a symlink) and checked before it is opened, so nothing
/// else (a FIFO, a device) is ever opened. Opened read-only: `flock` needs
/// no write access, and nothing is ever written.
pub(crate) fn open_lock_file(
    dir: BorrowedFd<'_>,
    path: &Path,
    euid: u32,
) -> Result<OwnedFd, LockError> {
    let io = |errno| LockError::Io {
        path: path.to_owned(),
        errno,
    };
    let name = path.file_name().expect("joined a name");
    let mode = Mode::from_raw_mode(0o600);
    let create =
        OFlags::RDONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    // Either a new file, open, or an existing one, pinned.
    let (fd, pinned) = match rustix::fs::openat(dir, name, create, mode) {
        Ok(file) => {
            // O_EXCL made a new regular file; the umask may have narrowed it.
            rustix::fs::fchmod(&file, mode).map_err(io)?;
            (file, false)
        }
        Err(Errno::EXIST) => {
            let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let pin = rustix::fs::openat(dir, name, flags, Mode::empty()).map_err(io)?;
            (pin, true)
        }
        Err(errno) => return Err(io(errno)),
    };
    let stat = private_stat(fd.as_fd(), 0o600).map_err(io)?;
    match FileType::from_raw_mode(stat.st_mode) {
        FileType::RegularFile => {}
        FileType::Symlink => return Err(untrusted(path, "a symlink")),
        _ => return Err(untrusted(path, "not a regular file")),
    }
    if stat.st_uid != euid {
        return Err(untrusted(path, "owned by another user"));
    }
    if stat.st_mode & 0o7777 != 0o600 {
        return Err(untrusted(path, "mode is not 0600"));
    }
    if pinned {
        // The checked regular file itself, opened read-only.
        return sys::reopen(fd.as_fd(), OFlags::RDONLY | OFlags::NONBLOCK).map_err(io);
    }
    Ok(fd)
}

/// Shared by the run lock and cache. No component may redirect resolution;
/// the opened ancestors, rather than path-based metadata, establish trust.
pub(crate) fn open_trusted_dir(path: &Path, euid: u32) -> Result<OwnedFd, LockError> {
    let normal = |c: Component<'_>| matches!(c, Component::RootDir | Component::Normal(_));
    if !path.is_absolute() || !path.components().all(normal) {
        return Err(untrusted(path, "not an absolute path without .."));
    }
    let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let resolve = ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;
    let dir = match rustix::fs::openat2(CWD, path, flags, Mode::empty(), resolve) {
        Ok(fd) => fd,
        Err(Errno::LOOP) => return Err(untrusted(path, "a symlink on the path")),
        Err(errno) => {
            return Err(LockError::Io {
                path: path.to_owned(),
                errno,
            });
        }
    };
    check_ancestors(dir.as_fd(), path, euid)?;
    Ok(dir)
}
