use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use rustix::fs::{AtFlags, FileType, FlockOperation, Mode, OFlags, RenameFlags, ResolveFlags};

use super::{
    CacheFile, Data, Error, Invalid, LoadStatus, MAX_FILE_BYTES, SaveReport, format, io, untrusted,
};
use crate::lock;
use crate::sys::{self, Errno, FsInfo};

/// One locked read/update/save transaction. No descriptors for writing cache
/// contents escape this module. The separate lock file is never renamed or
/// unlinked, including on errors. Dropping the handle releases its flock.
pub struct Cache {
    dir: OwnedFd,
    lock: OwnedFd,
    dir_path: PathBuf,
    path: PathBuf,
    lock_path: PathBuf,
    euid: u32,
    egid: u32,
    owner: format::Owner,
    temp_prefix: String,
    status: LoadStatus,
    /// Lock, initial cache inode, latest replacement: at most three pins.
    files: Vec<(OwnedFd, CacheFile)>,
    /// Loaded hints, empty for missing/ignored files. Mutate these while the
    /// handle holds the lock, then call `save`.
    pub data: Data,
}

impl fmt::Debug for Cache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cache")
            .field("path", &self.path)
            .field("status", &self.status)
            .field("fingerprints", &self.data.fingerprints.len())
            .field("rejections", &self.data.rejections.len())
            .field("pinned_files", &self.files.len())
            .finish_non_exhaustive()
    }
}

struct Loaded {
    file: OwnedFd,
    bytes: Result<Vec<u8>, Invalid>,
}

impl Cache {
    /// Locate, trust-check, exclusively lock (nonblocking), then load.
    /// An invalid cache returns a handle with empty data and an `Ignored`
    /// status; a trust or I/O failure returns an error. Report either.
    /// An empty, otherwise trusted regular file is an explicit reset:
    /// it loads as Missing with fresh data and may be replaced on save.
    /// User-cache paths accept root/user-owned symlinks and ancestors writable
    /// by the effective group; root cache and run-lock paths remain strict.
    pub fn open(fs: &FsInfo) -> Result<Self, Error> {
        let euid = lock::geteuid();
        let egid = getegid();
        let base = location(
            euid,
            std::env::var_os("XDG_CACHE_HOME"),
            std::env::var_os("HOME"),
        )?;
        let parent = create_base(&base, euid, egid)?;
        let dir_path = base.join("clarified");
        let dir = if euid == 0 {
            lock::open_private_dir(parent.as_fd(), &dir_path, euid)?
        } else {
            let pin = user_cache_dir(&dir_path, euid, egid, true)?;
            let stat = rustix::fs::fstat(&pin).map_err(|e| io(&dir_path, e))?;
            if stat.st_uid != euid {
                return Err(untrusted(&dir_path, "owned by another user"));
            }
            if stat.st_mode & 0o7777 != 0o700 {
                return Err(untrusted(&dir_path, "mode is not 0700"));
            }
            sys::reopen(pin.as_fd(), OFlags::RDONLY | OFlags::DIRECTORY)
                .map_err(|e| io(&dir_path, e))?
        };
        sync_dir(parent.as_fd()).map_err(|errno| io(&base, errno))?;
        let path = dir_path.join(format!("{}.cache", fs.uuid()));
        let lock_path = dir_path.join(format!("{}.cache.lock", fs.uuid()));
        let lock = lock::open_lock_file(dir.as_fd(), &lock_path, euid)?;
        check_file(lock.as_fd(), &lock_path, euid)?;
        match rustix::fs::flock(&lock, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => {}
            Err(Errno::WOULDBLOCK) => return Err(Error::Held(lock_path)),
            Err(errno) => return Err(io(&lock_path, errno)),
        }
        let lock_key = file_key(lock.as_fd()).map_err(|errno| io(&lock_path, errno))?;
        let lock_pin =
            rustix::io::fcntl_dupfd_cloexec(&lock, 0).map_err(|errno| io(&lock_path, errno))?;
        let mut cache = Self {
            dir,
            lock,
            dir_path,
            path,
            lock_path,
            euid,
            egid,
            owner: format::Owner::of(fs),
            temp_prefix: format!(".cache-{}-", fs.uuid()),
            status: LoadStatus::Missing,
            files: vec![(lock_pin, lock_key)],
            data: Data::default(),
        };
        cache.check_trust()?;
        cache.remove_stale_temps()?;
        if let Some(loaded) = cache.read()? {
            cache.status = match loaded.bytes {
                Ok(bytes) if bytes.is_empty() => LoadStatus::Missing,
                bytes => match bytes.and_then(|bytes| format::decode(&bytes, cache.owner)) {
                    Ok(data) => {
                        cache.data = data;
                        LoadStatus::Loaded
                    }
                    Err(reason) => LoadStatus::Ignored(reason),
                },
            };
            cache.remember(loaded.file)?;
        }
        Ok(cache)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }
    /// Result of the initial load, retained even after a successful save.
    pub fn load_status(&self) -> &LoadStatus {
        &self.status
    }

    /// Lock, initial cache inode and current replacement on their actual
    /// filesystem (at most three). Refresh these keys after every save:
    /// intermediate replacements are unpinned when superseded.
    /// Match the superblock first, then `(subvol, ino)` on btrfs. No mount-id
    /// comparison: bind mounts must not bypass exclusion.
    pub fn files(&self) -> impl Iterator<Item = CacheFile> + '_ {
        self.files.iter().map(|(_, key)| *key)
    }

    /// Expire unseen entries and atomically replace the cache, while holding
    /// its lock. Rechecks trust and existing magic on every save.
    /// Refuses wrong magic, other filesystems, unknown formats
    /// and oversized files. An empty trusted file or recognizable corrupt
    /// cache is replaceable; nonempty files without our magic are preserved.
    ///
    /// Writes an O_EXCL/0600 temporary file in the checked directory, fsyncs
    /// it, renames it, then fsyncs the directory. Failure before rename leaves
    /// the old file intact; failure after rename means the new file may be
    /// visible but crash durability is unknown. Report the error in either
    /// case. Failed saves never write through an existing inode.
    /// In-memory entries are normalized before I/O, even on a later failure.
    /// Report the returned invalid/evicted counts on success; on failure,
    /// report the error and proceed uncached.
    pub fn save(&mut self) -> Result<SaveReport, Error> {
        self.save_inner(|| {})
    }

    /// Deterministic race injection for the VM tests. All trust/replacement
    /// checks still run after the hook, before rename.
    #[cfg(feature = "vm-tests")]
    #[doc(hidden)]
    pub fn save_with_hook(&mut self, before_replace: impl FnOnce()) -> Result<SaveReport, Error> {
        self.save_inner(before_replace)
    }

    fn save_inner(&mut self, before_replace: impl FnOnce()) -> Result<SaveReport, Error> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Clock)?
            .as_secs();
        self.check_trust()?;
        let existing = self.current()?;
        let report = format::prepare(&mut self.data, now, MAX_FILE_BYTES);
        let bytes = format::encode(&self.data, self.owner);
        let mut temp = Temp::create(self.dir.as_fd(), &self.dir_path, &self.temp_prefix)?;
        let mut file = File::from(temp.file);
        file.write_all(&bytes)
            .map_err(|e| io(&self.path, errno(e)))?;
        // Not held while the existing file is read below: each can be 1 GiB.
        drop(bytes);
        file.sync_all().map_err(|e| io(&self.path, errno(e)))?;
        let new_pin = sys::reopen(file.as_fd(), OFlags::PATH).map_err(|e| io(&self.path, e))?;
        let new_key = file_key(new_pin.as_fd()).map_err(|e| io(&self.path, e))?;
        before_replace();
        // Checks apply immediately before replacement, too. A trusted owner
        // can have changed permissions or replaced a file since load.
        self.check_trust()?;
        let current = self.replaceable()?;
        if !same_optional(existing.as_ref(), current.as_ref())? {
            return Err(untrusted(&self.path, "changed during save"));
        }
        let rename_flags = if current.is_none() {
            RenameFlags::NOREPLACE
        } else {
            RenameFlags::empty()
        };
        rustix::fs::renameat_with(
            &self.dir,
            &temp.cleanup.name,
            &self.dir,
            self.path.file_name().unwrap(),
            rename_flags,
        )
        .map_err(|e| io(&self.path, e))?;
        temp.cleanup.active = false;
        // Retain the installed inode even if the directory fsync fails.
        if self.files.len() == 3 {
            self.files[2] = (new_pin, new_key);
        } else {
            self.files.push((new_pin, new_key));
        }
        rustix::fs::fsync(&self.dir).map_err(|e| io(&self.dir_path, e))?;
        Ok(report)
    }

    /// Only our uuid's exact reserved temp namespace, under its exclusive
    /// lock. unlinkat never follows a link, and other uuids may be saving.
    fn remove_stale_temps(&self) -> Result<(), Error> {
        let mut entries =
            rustix::fs::Dir::read_from(&self.dir).map_err(|e| io(&self.dir_path, e))?;
        let mut removed = false;
        for entry in &mut entries {
            let entry = entry.map_err(|e| io(&self.dir_path, e))?;
            let name = entry.file_name();
            if stale_name(name.to_bytes(), self.temp_prefix.as_bytes()) {
                match rustix::fs::unlinkat(&self.dir, name, AtFlags::empty()) {
                    Ok(()) => removed = true,
                    Err(Errno::NOENT | Errno::ISDIR) => {}
                    Err(e) => return Err(io(&self.dir_path, e)),
                }
            }
        }
        if removed {
            rustix::fs::fsync(&self.dir).map_err(|e| io(&self.dir_path, e))?;
        }
        Ok(())
    }

    fn remember(&mut self, file: OwnedFd) -> Result<(), Error> {
        let key = file_key(file.as_fd()).map_err(|e| io(&self.path, e))?;
        self.files.push((file, key));
        Ok(())
    }

    fn check_trust(&self) -> Result<(), Error> {
        if lock::geteuid() != self.euid {
            return Err(untrusted(&self.dir_path, "effective user changed"));
        }
        if self.euid != 0 && getegid() != self.egid {
            return Err(untrusted(&self.dir_path, "effective group changed"));
        }
        let stat = rustix::fs::fstat(&self.dir).map_err(|e| io(&self.dir_path, e))?;
        if stat.st_uid != self.euid || stat.st_mode & 0o7777 != 0o700 {
            return Err(untrusted(&self.dir_path, "directory owner or mode changed"));
        }
        let named = if self.euid == 0 {
            lock::open_trusted_dir(&self.dir_path, self.euid)?
        } else {
            user_cache_dir(&self.dir_path, self.euid, self.egid, false)?
        };
        if !same(self.dir.as_fd(), named.as_fd()).map_err(|e| io(&self.dir_path, e))? {
            return Err(untrusted(&self.dir_path, "directory was replaced"));
        }
        check_file(self.lock.as_fd(), &self.lock_path, self.euid)?;
        let named = pin(self.dir.as_fd(), &self.lock_path)?
            .ok_or_else(|| untrusted(&self.lock_path, "lock file was removed"))?;
        if !same(self.lock.as_fd(), named.as_fd()).map_err(|e| io(&self.lock_path, e))? {
            return Err(untrusted(&self.lock_path, "lock file was replaced"));
        }
        Ok(())
    }

    /// Pins the cache file, if there is one, and checks its type, owner, mode
    /// and link count.
    fn current(&self) -> Result<Option<OwnedFd>, Error> {
        let pin = pin(self.dir.as_fd(), &self.path)?;
        if let Some(pin) = &pin {
            check_file(pin.as_fd(), &self.path, self.euid)?;
        }
        Ok(pin)
    }

    fn read(&self) -> Result<Option<Loaded>, Error> {
        let Some(pin) = self.current()? else {
            return Ok(None);
        };
        // Only a checked regular inode reaches an I/O open. NONBLOCK avoids
        // waiting for a lease; NOATIME is permitted because we own it.
        let fd = sys::reopen(
            pin.as_fd(),
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOATIME,
        )
        .map_err(|e| io(&self.path, e))?;
        let mut file = File::from(fd);
        let bytes = read_bytes(&mut file).map_err(|e| io(&self.path, errno(e)))?;
        Ok(Some(Loaded { file: pin, bytes }))
    }

    /// [`Cache::current`], refusing a file whose contents a save must not
    /// replace. Reads all of it, so call it once, right before replacing.
    fn replaceable(&self) -> Result<Option<OwnedFd>, Error> {
        let Some(loaded) = self.read()? else {
            return Ok(None);
        };
        if let Err(reason) = loaded.bytes.and_then(|bytes| {
            if bytes.is_empty() {
                Ok(())
            } else {
                format::inspect(&bytes, self.owner).map(|_| ())
            }
        }) && !reason.replaceable()
        {
            return Err(Error::Preserve {
                path: self.path.clone(),
                reason,
            });
        }
        Ok(Some(loaded.file))
    }
}

fn location(euid: u32, xdg: Option<OsString>, home: Option<OsString>) -> Result<PathBuf, Error> {
    if euid == 0 {
        return Ok(PathBuf::from("/var/cache"));
    }
    if let Some(xdg) = xdg.map(PathBuf::from).filter(|p| p.is_absolute()) {
        return Ok(xdg);
    }
    let home = home
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or(Error::NoHome)?;
    Ok(home.join(".cache"))
}

fn getegid() -> u32 {
    // SAFETY: getegid has no preconditions; no NSS/database lookup.
    unsafe { libc::getegid() }
}

/// Root's parents are administrator-managed and strict. User paths use the
/// own-group fallback: gid == egid, without trying to enumerate NSS membership.
/// This is not proof of a private group: a shared primary group can affect
/// hints, causing extra work/missed opportunities, never authorizing dedupe.
/// Only non-root caches use this exception. Their final directory/files stay
/// private (0700/0600); no group's members can read its hashes of file contents.
fn create_base(path: &Path, euid: u32, egid: u32) -> Result<OwnedFd, Error> {
    if euid == 0 {
        return lock::open_trusted_dir(path, euid).map_err(Into::into);
    }
    user_cache_dir(path, euid, egid, true)
}

/// Resolve user-cache directories one component at a time. A symlink is
/// pinned without following it, owner-checked, then read through its fd.
/// Relative targets start at the held parent; absolute targets restart at
/// the process root. Every target directory and its actual ancestor chain
/// passes the same checks, including .. in symlink targets and bind aliases.
/// User-supplied paths still cannot contain ..; only resolved links may.
fn user_cache_dir(path: &Path, euid: u32, egid: u32, create: bool) -> Result<OwnedFd, Error> {
    if !path.is_absolute()
        || !path
            .components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
    {
        return Err(untrusted(path, "not an absolute path without .."));
    }
    const MAX_PATH: usize = libc::PATH_MAX as usize;
    if path.as_os_str().len() >= MAX_PATH {
        return Err(io(path, Errno::NAMETOOLONG));
    }
    let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let resolve = ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;
    let root =
        rustix::fs::open("/", flags | OFlags::DIRECTORY, Mode::empty()).map_err(|e| io(path, e))?;
    let mut dir = rustix::io::fcntl_dupfd_cloexec(&root, 0).map_err(|e| io(path, e))?;
    let mut shown = PathBuf::from("/");
    lock::check_user_cache_ancestors(dir.as_fd(), &shown, euid, egid)?;
    let mut pending: VecDeque<OsString> = path
        .components()
        .filter(|c| !matches!(c, Component::RootDir))
        .map(|c| c.as_os_str().to_owned())
        .collect();
    let mut links = 0;
    while let Some(name) = pending.pop_front() {
        if name == OsStr::new("/") {
            dir = rustix::io::fcntl_dupfd_cloexec(&root, 0).map_err(|e| io(path, e))?;
            shown = PathBuf::from("/");
            lock::check_user_cache_ancestors(dir.as_fd(), &shown, euid, egid)?;
            continue;
        }
        let next_path = shown.join(&name);
        let next = match rustix::fs::openat2(&dir, &name, flags, Mode::empty(), resolve) {
            Ok(pin) => pin,
            Err(Errno::NOENT) if create => {
                // Parent is already checked. Reuse the shared creation and
                // umask handling; only create a normal directory component.
                let created = lock::open_private_dir(dir.as_fd(), &next_path, euid)?;
                sync_dir(dir.as_fd()).map_err(|e| io(&shown, e))?;
                created
            }
            Err(e) => return Err(io(&next_path, e)),
        };
        let stat = if create {
            // Another first opener may have just mkdir'd this component
            // under a restrictive umask. Keep the shared one-retry policy.
            lock::private_stat(next.as_fd(), 0o700)
        } else {
            rustix::fs::fstat(&next)
        }
        .map_err(|e| io(&next_path, e))?;
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::Directory => {
                lock::check_user_cache_ancestors(next.as_fd(), &next_path, euid, egid)?;
                dir = next;
                shown = next_path;
            }
            FileType::Symlink => {
                if stat.st_uid != 0 && stat.st_uid != euid {
                    return Err(untrusted(&next_path, "symlink owned by another user"));
                }
                links += 1;
                if links > 40 {
                    return Err(io(&next_path, Errno::LOOP));
                }
                let mut target = [0u8; MAX_PATH];
                let len = rustix::fs::readlinkat_raw(&next, "", &mut target[..])
                    .map_err(|e| io(&next_path, e))?;
                if len == 0 {
                    return Err(io(&next_path, Errno::NOENT));
                }
                if len == MAX_PATH {
                    return Err(io(&next_path, Errno::NAMETOOLONG));
                }
                let target = Path::new(OsStr::from_bytes(&target[..len]));
                for component in target.components().rev() {
                    pending.push_front(component.as_os_str().to_owned());
                }
                if pending.iter().map(|n| n.len() + 1).sum::<usize>() >= MAX_PATH {
                    return Err(io(&next_path, Errno::NAMETOOLONG));
                }
            }
            _ => return Err(untrusted(&next_path, "not a directory")),
        }
    }
    Ok(dir)
}

fn sync_dir(dir: BorrowedFd<'_>) -> Result<(), Errno> {
    let fd = rustix::fs::openat(
        dir,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    rustix::fs::fsync(fd)
}

fn pin(dir: BorrowedFd<'_>, path: &Path) -> Result<Option<OwnedFd>, Error> {
    match rustix::fs::openat(
        dir,
        path.file_name().unwrap(),
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => Ok(Some(fd)),
        Err(Errno::NOENT) => Ok(None),
        Err(e) => Err(io(path, e)),
    }
}

fn check_file(fd: BorrowedFd<'_>, path: &Path, euid: u32) -> Result<(), Error> {
    let st = rustix::fs::fstat(fd).map_err(|e| io(path, e))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(untrusted(path, "not a regular file"));
    }
    if st.st_uid != euid {
        return Err(untrusted(path, "owned by another user"));
    }
    if st.st_mode & 0o7777 != 0o600 {
        return Err(untrusted(path, "mode is not 0600"));
    }
    if st.st_nlink != 1 {
        return Err(untrusted(path, "link count is not one"));
    }
    Ok(())
}

fn same(a: BorrowedFd<'_>, b: BorrowedFd<'_>) -> Result<bool, Errno> {
    let (a, b) = (sys::statx(a)?, sys::statx(b)?);
    Ok((a.mnt_id, a.dev, a.ino) == (b.mnt_id, b.dev, b.ino))
}
fn same_optional(a: Option<&OwnedFd>, b: Option<&OwnedFd>) -> Result<bool, Error> {
    match (a, b) {
        (None, None) => Ok(true),
        (Some(a), Some(b)) => {
            same(a.as_fd(), b.as_fd()).map_err(|e| io(Path::new("cache inode"), e))
        }
        _ => Ok(false),
    }
}
fn file_key(fd: BorrowedFd<'_>) -> Result<CacheFile, Errno> {
    let stat = sys::statx(fd)?;
    Ok(CacheFile {
        superblock: sys::mount_info(stat.mnt_id)?.superblock,
        subvol: stat.subvol,
        ino: stat.ino,
    })
}
fn errno(e: std::io::Error) -> Errno {
    Errno::from_io_error(&e).unwrap_or(Errno::IO)
}

/// Bound allocation by stat size AND a fixed maximum. Read exactly that
/// length then probe one extra byte, so growth cannot cause an unbounded read.
fn read_bytes(file: &mut File) -> std::io::Result<Result<Vec<u8>, Invalid>> {
    let size = file.metadata()?.len();
    if size == 0 {
        // A checked private regular file at EOF is an explicit cache reset.
        // If it grew meanwhile, preserve it rather than calling it corrupt.
        return Ok(if file.read(&mut [0])? == 0 {
            Ok(Vec::new())
        } else {
            Err(Invalid::WrongMagic)
        });
    }
    let mut magic = [0; 16];
    if let Err(e) = file.read_exact(&mut magic) {
        return if e.kind() == std::io::ErrorKind::UnexpectedEof {
            Ok(Err(Invalid::WrongMagic))
        } else {
            Err(e)
        };
    }
    if &magic != format::MAGIC {
        return Ok(Err(Invalid::WrongMagic));
    }
    if size > MAX_FILE_BYTES as u64 {
        return Ok(Err(Invalid::TooLarge));
    }
    if size < 16 {
        return Ok(Err(Invalid::Corrupt("file changed during read")));
    }
    let mut bytes = vec![0; size as usize];
    bytes[..16].copy_from_slice(&magic);
    if let Err(e) = file.read_exact(&mut bytes[16..]) {
        return if e.kind() == std::io::ErrorKind::UnexpectedEof {
            Ok(Err(Invalid::Corrupt("file shrank during read")))
        } else {
            Err(e)
        };
    }
    if file.read(&mut [0])? != 0 {
        return Ok(Err(Invalid::Corrupt("file grew during read")));
    }
    Ok(Ok(bytes))
}

fn stale_name(name: &[u8], prefix: &[u8]) -> bool {
    let Some(suffix) = name
        .strip_prefix(prefix)
        .and_then(|s| s.strip_suffix(b".tmp"))
    else {
        return false;
    };
    let Some(dash) = suffix.iter().position(|&b| b == b'-') else {
        return false;
    };
    let (pid, seq) = (&suffix[..dash], &suffix[dash + 1..]);
    !pid.is_empty()
        && !seq.is_empty()
        && pid.iter().all(u8::is_ascii_digit)
        && seq.iter().all(u8::is_ascii_digit)
}

struct Temp<'a> {
    file: OwnedFd,
    cleanup: Cleanup<'a>,
}
struct Cleanup<'a> {
    dir: BorrowedFd<'a>,
    name: String,
    active: bool,
}
impl Drop for Cleanup<'_> {
    fn drop(&mut self) {
        if self.active {
            let _ = rustix::fs::unlinkat(self.dir, self.name.as_str(), AtFlags::empty());
        }
    }
}
impl<'a> Temp<'a> {
    fn create(dir: BorrowedFd<'a>, path: &Path, prefix: &str) -> Result<Self, Error> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        // Cleanup on lock acquisition removed old files for this uuid.
        // O_EXCL still refuses anything that appeared since then.
        for _ in 0..128 {
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let name = format!("{prefix}{}-{n}.tmp", std::process::id());
            let mode = Mode::from_raw_mode(0o600);
            let flags =
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            match rustix::fs::openat(dir, name.as_str(), flags, mode) {
                Ok(file) => {
                    let cleanup = Cleanup {
                        dir,
                        name,
                        active: true,
                    };
                    rustix::fs::fchmod(&file, mode).map_err(|e| io(path, e))?;
                    return Ok(Self { file, cleanup });
                }
                Err(Errno::EXIST) => continue,
                Err(e) => return Err(io(path, e)),
            }
        }
        Err(io(path, Errno::EXIST))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cache_locations() {
        let loc = |uid, xdg: Option<&str>, home: Option<&str>| {
            location(uid, xdg.map(Into::into), home.map(Into::into))
        };
        assert_eq!(
            loc(0, Some("/evil"), Some("/evil")).unwrap(),
            Path::new("/var/cache")
        );
        assert_eq!(
            loc(1000, Some("/custom"), None).unwrap(),
            Path::new("/custom")
        );
        for xdg in [None, Some(""), Some("relative")] {
            assert_eq!(
                loc(1000, xdg, Some("/home/user")).unwrap(),
                Path::new("/home/user/.cache")
            );
        }
        assert!(matches!(
            loc(1000, None, Some("relative")),
            Err(Error::NoHome)
        ));
        assert!(matches!(loc(1000, None, None), Err(Error::NoHome)));
    }
}
