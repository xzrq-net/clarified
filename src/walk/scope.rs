//! The PATH and `--exclude` arguments, resolved once (docs/design.md "Walk
//! and scope").

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use rustix::fs::{CWD, FileType, OFlags, ResolveFlags, StatVfsMountFlags};

use super::look::{open_dir, open_file};
use super::{InodeKey, PIN, STRICT};
use crate::mode::Mode;
use crate::sys::uapi::{BTRFS_EMPTY_SUBVOL_DIR_OBJECTID, BTRFS_SUPER_MAGIC};
use crate::sys::{self, Errno, FsInfo, Mount, Pin, Stat, Superblock};

/// Where the walk starts: a PATH argument.
#[derive(Debug)]
pub struct Root {
    /// The resolved inode, opened for real (directory, or read-only file):
    /// the base for re-walking admission paths, the fd for ioctls, and the
    /// mount fd for opening by handle.
    pub(super) fd: OwnedFd,
    pub(super) stat: Stat,
    /// For display: the resolved PATH.
    path: Vec<u8>,
    readonly_mount: bool,
    /// Its mount is ID-mapped: owners are not the filesystem's own.
    pub(super) idmapped: bool,
}

impl Root {
    /// The resolved path, for display.
    pub fn path(&self) -> &[u8] {
        &self.path
    }

    /// The resolved inode, open (not `O_PATH`).
    pub fn fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    pub fn is_dir(&self) -> bool {
        self.stat.file_type == FileType::Directory
    }

    /// The mount the walk stays on (unique mount id).
    pub fn mnt_id(&self) -> u64 {
        self.stat.mnt_id
    }

    /// Its mount, for opening files by handle.
    pub(super) fn mount(&self) -> Mount<'_> {
        Mount::known(self.fd.as_fd(), &self.stat)
    }

    pub fn readonly_mount(&self) -> bool {
        self.readonly_mount
    }

    pub(super) fn key(&self) -> InodeKey {
        inode_key(&self.stat)
    }
}

/// An `--exclude` path. The pin keeps the inode alive while the walk runs.
#[derive(Debug)]
pub(super) struct Exclude {
    _pin: OwnedFd,
    /// `None` if it is on another filesystem: it can match nothing.
    pub(super) key: Option<InodeKey>,
    pub(super) path: Vec<u8>,
    pub(super) reached: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ScopeError {
    NoPaths,
    /// Resolving, opening or examining the path failed.
    Path {
        path: Vec<u8>,
        errno: Errno,
    },
    /// A PATH argument that is neither a directory nor a regular file.
    NotDirectoryOrFile {
        path: Vec<u8>,
    },
    /// A regular file whose directory, needed to check it against the
    /// excludes, could not be found.
    DirectoryUnknown {
        path: Vec<u8>,
    },
    NotBtrfs {
        path: Vec<u8>,
    },
    /// Not on the same btrfs filesystem as the first PATH.
    OtherFilesystem {
        path: Vec<u8>,
    },
    /// A PATH argument is, or lies under, an excluded path.
    RootExcluded {
        root: Vec<u8>,
        exclude: Vec<u8>,
    },
    /// The PATHs are on several mounts, and the one `path` is on is
    /// ID-mapped.
    MixedIdMappings {
        path: Vec<u8>,
    },
    /// Some owners may not be mapped, and the uid that the kernel shows for those can't
    /// be read: they couldn't be told from an owner who has it.
    UnmappedOwners(Errno),
    /// Probing the mode failed (not with `EPERM`, which means unprivileged).
    Probe(Errno),
    /// The kernel's statx lacks fields the tool requires.
    KernelTooOld,
    /// A syscall the tool requires failed in a way that means it is
    /// unavailable here (missing, or refused by a seccomp filter).
    Unsupported {
        syscall: &'static str,
        errno: Errno,
    },
}

/// The resolved arguments: what the walk may admit, and the mode it runs in.
#[derive(Debug)]
pub struct Scope {
    roots: Vec<Root>,
    pub(super) excludes: Vec<Exclude>,
    fs: FsInfo,
    /// The filesystem instance every root is on.
    mode: Mode,
    /// What statx reports for owners that aren't mapped, if there can be any.
    pub(super) unmapped_uid: Option<u32>,
}

impl Scope {
    /// Resolves each path once, normally: symlinks in user-typed paths are
    /// the user's choice. Every PATH must be a directory or regular file on
    /// one btrfs filesystem; a PATH repeated (as the same inode) counts once.
    /// An exclude may be anything; one the walk never reaches (say, on
    /// another filesystem) is reported then. Probes the [`Mode`].
    ///
    /// Holds one fd per root and exclude for the run ([`Scope::held_fds`]).
    /// The soft `RLIMIT_NOFILE` is left as it is; the CLI raises it to the
    /// hard limit at startup.
    pub fn resolve(
        paths: &[impl AsRef<OsStr>],
        excludes: &[impl AsRef<OsStr>],
    ) -> Result<Scope, ScopeError> {
        let mut roots: Vec<Root> = Vec::new();
        let mut parents = Vec::new();
        let mut superblock = None;
        for path in paths {
            let path = path.as_ref().as_bytes();
            let (root, parent, sb) = resolve_root(path)?;
            if *superblock.get_or_insert(sb) != sb {
                return Err(ScopeError::OtherFilesystem { path: path.into() });
            }
            if !roots.iter().any(|r| r.key() == root.key()) {
                roots.push(root);
                parents.push(parent);
            }
        }
        let Some(superblock) = superblock else {
            return Err(ScopeError::NoPaths);
        };
        check_owners_comparable(&roots)?;
        let unmapped_uid = unmapped_uid(&roots)?;
        let excludes = excludes
            .iter()
            .map(|p| resolve_exclude(p.as_ref().as_bytes(), superblock))
            .collect::<Result<Vec<_>, _>>()?;
        for (root, parent) in roots.iter().zip(&parents) {
            let ancestors = ancestors(root, parent.as_ref())?;
            check_not_excluded(&root.path, &ancestors, &excludes)?;
        }
        let first = roots[0].fd.as_fd();
        let fs = sys::fs_info(first).map_err(path_error(&roots[0].path))?;
        let mode = Mode::probe(first).map_err(ScopeError::Probe)?;
        Ok(Scope {
            roots,
            excludes,
            fs,
            mode,
            unmapped_uid,
        })
    }

    pub fn roots(&self) -> &[Root] {
        &self.roots
    }

    /// The resolved `--exclude` paths, for display.
    pub fn exclusions(&self) -> impl Iterator<Item = &[u8]> {
        self.excludes.iter().map(|e| e.path.as_slice())
    }

    /// The mount points below a PATH where the same filesystem is mounted again, as
    /// absolute paths: the walk skips them, which is easily missed. Without those
    /// under an exclude, and mounts that a PATH is on. Only for display: what can't
    /// be told is left out.
    pub fn skipped_mounts(&self) -> Vec<Vec<u8>> {
        let under = |point: &[u8], dir: &[u8]| {
            Path::new(OsStr::from_bytes(point)).starts_with(OsStr::from_bytes(dir))
        };
        let mut found = BTreeSet::new();
        for root in &self.roots {
            let below = sys::same_filesystem_below(root.mnt_id()).unwrap_or_default();
            found.extend(below.into_iter().filter_map(|(mnt_id, point)| {
                let skipped = under(&point, &root.path)
                    && !self.excludes.iter().any(|e| under(&point, &e.path))
                    && !self.roots.iter().any(|r| r.mnt_id() == mnt_id)
                    && leads_to_mount(&point, mnt_id);
                skipped.then_some(point)
            }));
        }
        found.into_iter().collect()
    }

    pub fn fs_info(&self) -> &FsInfo {
        &self.fs
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// An open (non-`O_PATH`) fd on the filesystem, for ioctls.
    pub fn fs_fd(&self) -> BorrowedFd<'_> {
        self.roots[0].fd.as_fd()
    }

    /// The fds the scope holds open for the run.
    pub fn held_fds(&self) -> usize {
        self.roots.len() + self.excludes.len()
    }

    /// Notes that the walk came by the exclude of inode `key`.
    pub(super) fn reached(&mut self, key: InodeKey) {
        for exclude in self.excludes.iter_mut().filter(|e| e.key == Some(key)) {
            exclude.reached = true;
        }
    }
}

/// Whether `path` leads to mount `mnt_id`, rather than to another that hides it.
fn leads_to_mount(path: &[u8], mnt_id: u64) -> bool {
    sys::openat2(CWD, path, PIN, ResolveFlags::NO_SYMLINKS)
        .and_then(|pin| sys::statx(pin.as_fd()))
        .is_ok_and(|stat| stat.mnt_id == mnt_id)
}

/// `(subvol, ino)` of a file statx found on btrfs.
fn inode_key(stat: &Stat) -> InodeKey {
    (stat.subvol.expect("btrfs reports subvolume ids"), stat.ino)
}

/// For statmount about the mount of a path just resolved: `ENOSYS` means
/// the syscall is missing or filtered (`EPERM` can't otherwise happen for a
/// mount reachable from the caller's root).
fn statmount_error(path: &[u8]) -> impl Fn(Errno) -> ScopeError + '_ {
    move |errno| match errno {
        Errno::NOSYS | Errno::PERM => ScopeError::Unsupported {
            syscall: "statmount",
            errno,
        },
        errno => ScopeError::Path {
            path: path.into(),
            errno,
        },
    }
}

fn path_error(path: &[u8]) -> impl Fn(Errno) -> ScopeError + '_ {
    move |errno| ScopeError::Path {
        path: path.into(),
        errno,
    }
}

/// Resolves a PATH argument: the root, a pin of the directory it was found
/// in (file roots only, for the exclude check), and its filesystem.
fn resolve_root(path: &[u8]) -> Result<(Root, Option<OwnedFd>, Superblock), ScopeError> {
    let err = path_error(path);
    let pin = sys::openat2(CWD, path, OFlags::PATH, ResolveFlags::empty()).map_err(&err)?;
    // Checked on the pin, before any open or ioctl; first with fstatfs,
    // which every kernel has, so that what an old kernel lacks isn't reported
    // for a path that isn't on btrfs anyway.
    let magic = rustix::fs::fstatfs(&pin).map_err(&err)?.f_type;
    if magic as u64 != BTRFS_SUPER_MAGIC {
        return Err(ScopeError::NotBtrfs { path: path.into() });
    }
    let pin = Pin::new(pin).map_err(|errno| match errno {
        Errno::OPNOTSUPP => ScopeError::KernelTooOld,
        errno => err(errno),
    })?;
    let stat = *pin.stat();
    if stat.subvol.is_none() {
        // The stand-in for a subvolume that a snapshot left out has none.
        return Err(if stat.ino == BTRFS_EMPTY_SUBVOL_DIR_OBJECTID {
            ScopeError::NotBtrfs { path: path.into() }
        } else {
            ScopeError::KernelTooOld
        });
    }
    let mount = sys::mount_info(stat.mnt_id).map_err(statmount_error(path))?;
    if mount.superblock.magic != BTRFS_SUPER_MAGIC {
        return Err(ScopeError::NotBtrfs { path: path.into() });
    }
    let (fd, parent) = match stat.file_type {
        FileType::Directory => (open_dir(pin.as_fd()), None),
        FileType::RegularFile => match directory_of(path, &stat).map_err(&err)? {
            Some(parent) => (open_file(&pin), Some(parent)),
            None => return Err(ScopeError::DirectoryUnknown { path: path.into() }),
        },
        _ => return Err(ScopeError::NotDirectoryOrFile { path: path.into() }),
    };
    let fd = fd.map_err(&err)?;
    let root = Root {
        path: sys::fd_path(fd.as_fd()).map_err(&err)?,
        readonly_mount: mount_readonly(fd.as_fd()).map_err(&err)?,
        idmapped: mount.idmapped,
        fd,
        stat,
    };
    Ok((root, parent, mount.superblock))
}

fn mount_readonly(fd: BorrowedFd<'_>) -> sys::Result<bool> {
    let flags = rustix::fs::fstatvfs(fd)?.f_flag;
    Ok(flags.contains(StatVfsMountFlags::RDONLY))
}

/// Pins the directory that holds the regular file `path` names, whose statx
/// is `file`. Symlinks in the final component are followed here, one at a
/// time, so that the directory is the one holding the actual file.
///
/// `None` if that leads to another file than `file`. A magic link
/// (`/proc/self/fd/N`) leads to its file directly, but reads as a path, which
/// names something else if a mount hides the file or it was moved.
fn directory_of(path: &[u8], file: &Stat) -> sys::Result<Option<OwnedFd>> {
    let (mut base, mut path) = (None::<OwnedFd>, path.to_vec());
    // Linux's own limit on symlinks per resolution (MAXSYMLINKS).
    for _ in 0..40 {
        let base_fd = base.as_ref().map_or(CWD, |b| b.as_fd());
        let Some((dir, name)) = split_last(&path) else {
            return Ok(None); // a directory
        };
        let dir_flags = OFlags::PATH | OFlags::DIRECTORY;
        let parent = sys::openat2(base_fd, dir, dir_flags, ResolveFlags::empty())?;
        let pin = sys::openat2(parent.as_fd(), name, PIN, ResolveFlags::empty())?;
        let found = sys::statx(pin.as_fd())?;
        if found.file_type != FileType::Symlink {
            let key = |s: &Stat| (s.mnt_id, s.subvol, s.ino);
            return Ok((key(&found) == key(file)).then_some(parent));
        }
        // A relative target resolves from the symlink's directory; an
        // absolute one ignores the base.
        path = rustix::fs::readlinkat(parent.as_fd(), name, Vec::new())?.into_bytes();
        base = Some(parent);
    }
    Err(Errno::LOOP)
}

/// `path` split into its directory and final name; `None` if the final
/// component is empty, `.` or `..`.
fn split_last(path: &[u8]) -> Option<(&[u8], &[u8])> {
    let trimmed = path.strip_suffix(b"/").unwrap_or(path);
    if trimmed.ends_with(b"/") {
        return None; // "a//": treat as a directory path
    }
    let (dir, name) = match trimmed.iter().rposition(|&b| b == b'/') {
        Some(0) => (&b"/"[..], &trimmed[1..]),
        Some(i) => (&trimmed[..i], &trimmed[i + 1..]),
        None => (&b"."[..], trimmed),
    };
    let names_a_directory = trimmed.len() < path.len() || matches!(name, b"" | b"." | b"..");
    (!names_a_directory).then_some((dir, name))
}

fn resolve_exclude(path: &[u8], superblock: Superblock) -> Result<Exclude, ScopeError> {
    let err = path_error(path);
    let pin = sys::openat2(CWD, path, OFlags::PATH, ResolveFlags::empty()).map_err(&err)?;
    let stat = sys::statx(pin.as_fd()).map_err(&err)?;
    let same_fs = stat.subvol.is_some()
        && sys::mount_info(stat.mnt_id)
            .map_err(statmount_error(path))?
            .superblock
            == superblock;
    Ok(Exclude {
        path: sys::fd_path(pin.as_fd()).map_err(&err)?,
        _pin: pin,
        key: same_fs.then(|| inode_key(&stat)),
        reached: false,
    })
}

/// Refuses roots whose owners can't be compared. statx reports owners as
/// the mount maps them, so through two mounts with different ID mappings
/// two owners can read as the same uid, and their files would be paired.
/// One mount maps no two owners to one uid. Mappings themselves can't be
/// compared, so any on one of several mounts is refused.
fn check_owners_comparable(roots: &[Root]) -> Result<(), ScopeError> {
    let one_mount = roots.iter().all(|r| r.mnt_id() == roots[0].mnt_id());
    match roots.iter().find(|r| r.idmapped) {
        Some(root) if !one_mount => Err(ScopeError::MixedIdMappings {
            path: root.path.clone(),
        }),
        _ => Ok(()),
    }
}

/// The uid that stands for owners which can't be told apart, if there can be any: those
/// that the process's user namespace or an ID-mapped mount doesn't map.
fn unmapped_uid(roots: &[Root]) -> Result<Option<u32>, ScopeError> {
    if all_uids_mapped() && !roots.iter().any(|r| r.idmapped) {
        return Ok(None);
    }
    overflow_uid().map(Some).map_err(ScopeError::UnmappedOwners)
}

/// The uid statx reports for owners it can't map (`from_kuid_munged`).
fn overflow_uid() -> sys::Result<u32> {
    let text = sys::read_procfs("/proc/sys/kernel/overflowuid")?;
    let text = std::str::from_utf8(&text).map_err(|_| Errno::INVAL)?;
    text.trim().parse().map_err(|_| Errno::INVAL)
}

/// Whether this process's user namespace maps every uid to itself, as the
/// initial one does.
fn all_uids_mapped() -> bool {
    sys::read_procfs("/proc/self/uid_map").is_ok_and(|map| {
        let fields = map.split(u8::is_ascii_whitespace).filter(|f| !f.is_empty());
        fields.eq([&b"0"[..], b"0", b"4294967295"])
    })
}

/// Refuses a root that is, or lies under, an exclude: `ancestors` are the
/// root's own key and those above it. The walk checks only the entries it
/// finds, never its root, so it would ignore such an exclude.
fn check_not_excluded(
    root: &[u8],
    ancestors: &[InodeKey],
    excludes: &[Exclude],
) -> Result<(), ScopeError> {
    let excluded = |key| excludes.iter().find(|e| e.key == Some(key));
    match ancestors.iter().find_map(|&key| excluded(key)) {
        None => Ok(()),
        Some(exclude) => Err(ScopeError::RootExcluded {
            root: root.into(),
            exclude: exclude.path.clone(),
        }),
    }
}

/// `root` and the directories above it, nearest first, looking up through
/// `..` from the root's directory (`parent` for a file root) until the root
/// of its mount: the walk can't reach above that either. A file root whose
/// directory is on another mount (the file is bind-mounted there) has no
/// ancestors on its own mount.
fn ancestors(root: &Root, parent: Option<&OwnedFd>) -> Result<Vec<InodeKey>, ScopeError> {
    let mut keys = vec![root.key()];
    let err = path_error(&root.path);
    let start = parent.map_or(root.fd.as_fd(), |p| p.as_fd());
    if sys::statx(start).map_err(&err)?.mnt_id != root.mnt_id() {
        return Ok(keys);
    }
    let mut dir = rustix::io::dup(start).map_err(&err)?;
    // Bounded: concurrent renames could otherwise keep `..` going forever.
    for _ in 0..4096 {
        let st = sys::statx(dir.as_fd()).map_err(&err)?;
        // On the root's mount (RESOLVE_NO_XDEV below), so on btrfs.
        let key = inode_key(&st);
        if keys.last() != Some(&key) {
            keys.push(key);
        }
        let parent = match sys::openat2(dir.as_fd(), "..", PIN, STRICT) {
            Err(Errno::XDEV) => return Ok(keys),
            parent => parent.map_err(&err)?,
        };
        if inode_key(&sys::statx(parent.as_fd()).map_err(&err)?) == key {
            return Ok(keys); // "/"
        }
        dir = parent;
    }
    Err(err(Errno::LOOP))
}

#[cfg(test)]
mod tests {
    use super::split_last;

    #[test]
    fn splits_the_final_component() {
        assert_eq!(split_last(b"a/b"), Some((&b"a"[..], &b"b"[..])));
        assert_eq!(split_last(b"/a"), Some((&b"/"[..], &b"a"[..])));
        assert_eq!(split_last(b"a"), Some((&b"."[..], &b"a"[..])));
        assert_eq!(split_last(b"/a/b/c"), Some((&b"/a/b"[..], &b"c"[..])));
        for dir_path in [&b"/"[..], b"a/", b".", b"..", b"a/.", b"a/..", b"a//", b""] {
            assert_eq!(split_last(dir_path), None, "{:?}", dir_path.escape_ascii());
        }
    }
}
