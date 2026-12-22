//! The PATH and `--exclude` arguments, resolved once (docs/design.md "Walk",
//! "Scope").

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;

use rustix::fs::{CWD, FileType, OFlags, ResolveFlags, StatVfsMountFlags};

use super::filesystem::{self, Listing};
use super::readonly::{self, ReadonlyMounts};
use super::{Code, Diagnostic, InodeKey, PIN, STRICT, open_dir, open_file};
use crate::mode::Mode;
use crate::sys::uapi::{BTRFS_FIRST_FREE_OBJECTID, BTRFS_FS_TREE_OBJECTID, BTRFS_SUPER_MAGIC};
use crate::sys::{self, BtrfsFid, Errno, FileHandle, FsInfo, Stat, Superblock};

/// Where the walk starts: a PATH argument, or in `--filesystem` scope the
/// top-level subvolume's root directory.
#[derive(Debug)]
pub struct Root {
    /// The resolved inode, opened for real (directory, or read-only file):
    /// the base for re-walking admission paths, the fd for ioctls, and the
    /// mount fd for opening by handle.
    pub(super) fd: OwnedFd,
    pub(super) stat: Stat,
    /// For display: the resolved PATH, or `fs:/`.
    path: Vec<u8>,
    readonly_mount: bool,
    /// It, or a directory above it on its mount, is the root of a
    /// read-only mount elsewhere ([`ReadonlyMounts`]).
    pub(super) readonly_elsewhere: bool,
}

impl Root {
    /// The resolved path, or `fs:/`, for display.
    pub fn path(&self) -> &[u8] {
        &self.path
    }

    pub fn is_dir(&self) -> bool {
        self.stat.file_type == FileType::Directory
    }

    /// The mount the walk stays on (unique mount id).
    pub fn mnt_id(&self) -> u64 {
        self.stat.mnt_id
    }

    pub fn readonly_mount(&self) -> bool {
        self.readonly_mount
    }

    pub(super) fn key(&self) -> InodeKey {
        inode_key(&self.stat)
    }
}

/// `--filesystem` scope. The walk's one root is the top-level subvolume's
/// root directory, opened by handle through a private copy of the PATH's
/// mount ([`sys::clone_mount`]). From there it is the path walk: nested
/// subvolumes are reached as directories, and `--exclude` is evaluated as
/// each entry is reached.
///
/// The copy shows the same filesystem, without the PATH mount's idmapping
/// and with nothing mounted inside it, in an anonymous mount namespace no
/// mount propagates into. Every pin is resolved with `RESOLVE_NO_XDEV` from
/// a directory on the copy (asserted), so no other mount is crossed and
/// nothing outside the filesystem is reachable. Directories that other
/// mounts hide are walked: they are part of the filesystem. Files at or
/// under the root of a read-only mount of the filesystem in this mount
/// namespace are source only all the same ([`ReadonlyMounts`]). The copy's
/// mount flags are the PATH mount's when the scope was resolved; a later
/// `remount,bind,ro` of that mount reaches neither the walk nor apply.
///
/// Subvolumes are listed from the root tree when the scope is resolved,
/// only to report those the walk doesn't reach (the walk does, at its end).
#[derive(Debug)]
pub struct Filesystem {
    path: Vec<u8>,
    /// Keeps the copy mounted (closing it unmounts it).
    _clone: OwnedFd,
    readonly_mount: bool,
    /// The subvolumes live when the scope was resolved.
    pub(super) live: BTreeSet<u64>,
}

impl Filesystem {
    /// The resolved PATH that named the filesystem.
    pub fn path(&self) -> &[u8] {
        &self.path
    }

    /// Whether the PATH's mount is read-only, so no file is a destination.
    pub fn readonly_mount(&self) -> bool {
        self.readonly_mount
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
    /// A PATH argument (or the top level, in `--filesystem` scope) is, or
    /// lies under, an excluded path.
    RootExcluded {
        root: Vec<u8>,
        exclude: Vec<u8>,
    },
    /// The PATHs are on several mounts, and the one `path` is on is
    /// ID-mapped.
    MixedIdMappings {
        path: Vec<u8>,
    },
    /// Probing the mode failed (not with `EPERM`, which means unprivileged).
    Probe(Errno),
    /// `--filesystem` needs root mode; the probe found less.
    FilesystemNeedsRoot,
    /// `--filesystem`: the PATH's mount could not be copied
    /// ([`sys::clone_mount`]).
    MountCopy {
        path: Vec<u8>,
        errno: Errno,
    },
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
    pub(super) superblock: Superblock,
    mode: Mode,
    /// `Some` in `--filesystem` scope.
    filesystem: Option<Filesystem>,
    /// What resolving left out (subvolumes deleted), for the walk to
    /// report.
    pub(super) skipped: Vec<Diagnostic>,
    pub(super) readonly_mounts: ReadonlyMounts,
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
        let excludes = excludes
            .iter()
            .map(|p| resolve_exclude(p.as_ref().as_bytes(), superblock))
            .collect::<Result<Vec<_>, _>>()?;
        let readonly_mounts = find_readonly_mounts(superblock)?;
        for (root, parent) in roots.iter_mut().zip(&parents) {
            let ancestors = ancestors(root, parent.as_ref())?;
            check_not_excluded(&root.path, &ancestors, &excludes)?;
            let via = root.mnt_id();
            root.readonly_elsewhere =
                (ancestors.iter()).any(|&key| readonly_mounts.root_elsewhere(key, via));
        }
        let first = roots[0].fd.as_fd();
        let fs = sys::fs_info(first).map_err(path_error(&roots[0].path))?;
        let mode = Mode::probe(first).map_err(ScopeError::Probe)?;
        Ok(Scope {
            roots,
            excludes,
            fs,
            superblock,
            mode,
            filesystem: None,
            skipped: Vec::new(),
            readonly_mounts,
        })
    }

    /// `--filesystem` scope: every subvolume of the filesystem `path` is
    /// on, mounted or not (see [`Filesystem`]). Root mode only
    /// ([`ScopeError::FilesystemNeedsRoot`]). Subvolumes deleted and
    /// waiting for the cleaner are reported by the walk. Holds two fds, plus
    /// one per exclude.
    pub fn resolve_filesystem(
        path: impl AsRef<OsStr>,
        excludes: &[impl AsRef<OsStr>],
    ) -> Result<Scope, ScopeError> {
        let path = path.as_ref().as_bytes();
        let (named, _, superblock) = resolve_root(path)?;
        let err = path_error(&named.path);
        let fs = sys::fs_info(named.fd.as_fd()).map_err(&err)?;
        let mode = Mode::probe(named.fd.as_fd()).map_err(ScopeError::Probe)?;
        if !mode.is_root() {
            return Err(ScopeError::FilesystemNeedsRoot);
        }
        let excludes = excludes
            .iter()
            .map(|p| resolve_exclude(p.as_ref().as_bytes(), superblock))
            .collect::<Result<Vec<_>, _>>()?;

        let clone = sys::clone_mount(named.fd.as_fd()).map_err(|errno| ScopeError::MountCopy {
            path: named.path.clone(),
            errno,
        })?;
        let top = open_top_level(clone.as_fd(), named.is_dir()).map_err(&err)?;
        let readonly_mount = mount_readonly(top.as_fd()).map_err(&err)?;
        let listing = Listing::read(top.as_fd()).map_err(&err)?;
        let skipped = (listing.deleted.iter())
            .map(|&id| Diagnostic {
                code: Code::DeletedSubvolume,
                path: filesystem::unlocated_path(id),
                errno: None,
                owner: None,
            })
            .collect();
        let live = listing.live.clone();
        drop(listing);
        let readonly_mounts = find_readonly_mounts(superblock)?;
        let stat = sys::statx(top.as_fd()).map_err(&err)?;
        // The walk sees everything below; nothing is above.
        check_not_excluded(
            &filesystem::top_level_path(),
            &[inode_key(&stat)],
            &excludes,
        )?;
        let root = Root {
            readonly_elsewhere: readonly_mounts.root_elsewhere(inode_key(&stat), stat.mnt_id),
            stat,
            fd: top,
            path: filesystem::top_level_path(),
            readonly_mount,
        };
        Ok(Scope {
            roots: vec![root],
            excludes,
            fs,
            superblock,
            mode,
            filesystem: Some(Filesystem {
                path: named.path.clone(),
                _clone: clone,
                readonly_mount,
                live,
            }),
            skipped,
            readonly_mounts,
        })
    }

    /// `Some` in `--filesystem` scope.
    pub fn filesystem(&self) -> Option<&Filesystem> {
        self.filesystem.as_ref()
    }

    /// The read-only mounts of this filesystem in this mount namespace,
    /// whose files are source only.
    pub fn readonly_mounts(&self) -> &ReadonlyMounts {
        &self.readonly_mounts
    }

    pub fn roots(&self) -> &[Root] {
        &self.roots
    }

    /// The resolved `--exclude` paths, for display.
    pub fn exclusions(&self) -> impl Iterator<Item = &[u8]> {
        self.excludes.iter().map(|e| e.path.as_slice())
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
        // --filesystem also holds its mount copy.
        let clone = usize::from(self.filesystem.is_some());
        self.roots.len() + clone + self.excludes.len()
    }

    pub(super) fn exclude_mut(&mut self, key: InodeKey) -> Option<&mut Exclude> {
        self.excludes.iter_mut().find(|e| e.key == Some(key))
    }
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

/// [`readonly::find`], its failures being [`ScopeError::Unsupported`]:
/// listing mounts reachable from one's root has no other way to fail.
fn find_readonly_mounts(superblock: Superblock) -> Result<ReadonlyMounts, ScopeError> {
    readonly::find(superblock)
        .map_err(|(syscall, errno)| ScopeError::Unsupported { syscall, errno })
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
    let stat = sys::statx(pin.as_fd()).map_err(&err)?;
    // Checked on the pin, before any open or ioctl; first with fstatfs,
    // which every kernel has, so that a missing statmount isn't reported
    // for a path that isn't on btrfs anyway.
    let magic = rustix::fs::fstatfs(&pin).map_err(&err)?.f_type;
    if magic as u64 != BTRFS_SUPER_MAGIC || stat.subvol.is_none() {
        return Err(ScopeError::NotBtrfs { path: path.into() });
    }
    let superblock = sys::superblock(stat.mnt_id).map_err(statmount_error(path))?;
    if superblock.magic != BTRFS_SUPER_MAGIC {
        return Err(ScopeError::NotBtrfs { path: path.into() });
    }
    let (fd, parent) = match stat.file_type {
        FileType::Directory => (open_dir(pin.as_fd()), None),
        FileType::RegularFile => match directory_of(path, &stat).map_err(&err)? {
            Some(parent) => (open_file(pin.as_fd()), Some(parent)),
            None => return Err(ScopeError::DirectoryUnknown { path: path.into() }),
        },
        _ => return Err(ScopeError::NotDirectoryOrFile { path: path.into() }),
    };
    let fd = fd.map_err(&err)?;
    let root = Root {
        path: sys::fd_path(fd.as_fd()).map_err(&err)?,
        readonly_mount: mount_readonly(fd.as_fd()).map_err(&err)?,
        readonly_elsewhere: false, // known once the mounts are listed
        fd,
        stat,
    };
    Ok((root, parent, superblock))
}

/// The top-level subvolume's root directory, opened by handle through
/// `clone` (an `O_PATH` fd on a mount copy, of a directory or a file).
fn open_top_level(clone: BorrowedFd<'_>, is_dir: bool) -> sys::Result<OwnedFd> {
    // open_by_handle_at needs a real fd on the mount.
    let mount = if is_dir {
        open_dir(clone)?
    } else {
        open_file(clone)?
    };
    let mnt_id = sys::statx(mount.as_fd())?.mnt_id;
    let fid = BtrfsFid {
        root: BTRFS_FS_TREE_OBJECTID,
        ino: BTRFS_FIRST_FREE_OBJECTID,
        // 0: unchecked (`btrfs_get_dentry`, fs/btrfs/export.c:79). The top
        // level can't be deleted, so this root is always the same one.
        generation: 0,
    };
    let handle = FileHandle::btrfs(fid, mnt_id);
    let flags = OFlags::PATH | OFlags::DIRECTORY;
    let pin = sys::open_by_handle(mount.as_fd(), &handle, flags)?;
    let stat = sys::statx(pin.as_fd())?;
    assert!(
        stat.file_type == FileType::Directory
            && (stat.subvol, stat.ino) == (Some(fid.root), fid.ino)
            && stat.mnt_id == mnt_id,
        "open_by_handle returned another inode than the top level's root"
    );
    open_dir(pin.as_fd())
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
        && sys::superblock(stat.mnt_id).map_err(statmount_error(path))? == superblock;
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
    if one_mount {
        return Ok(());
    }
    for root in roots {
        let mount = sys::mount_info(root.mnt_id()).map_err(statmount_error(&root.path))?;
        if mount.idmapped {
            return Err(ScopeError::MixedIdMappings {
                path: root.path.clone(),
            });
        }
    }
    Ok(())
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
