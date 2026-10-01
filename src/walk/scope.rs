//! The PATH and `--exclude` arguments, resolved once (docs/design.md "Walk",
//! "Scope").

use std::collections::HashSet;
use std::ffi::OsStr;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;

use rustix::fs::{CWD, FileType, OFlags, ResolveFlags, StatVfsMountFlags};

use super::filesystem::{self, State};
use super::{Code, Diagnostic, InodeKey, PIN, STRICT, open_dir, open_file};
use crate::mode::Mode;
use crate::sys::uapi::{BTRFS_FIRST_FREE_OBJECTID, BTRFS_SUPER_MAGIC};
use crate::sys::{self, BtrfsFid, Errno, FileHandle, FsInfo, Stat, Superblock};

/// Where the walk starts: a PATH argument, or in `--filesystem` scope one
/// subvolume's root directory.
#[derive(Debug)]
pub struct Root {
    pub(super) origin: Origin,
    /// For display: the resolved PATH, or the subvolume's `fs:/…` path.
    path: Vec<u8>,
    /// The mount the walk stays on (unique mount id).
    mnt_id: u64,
    readonly_mount: bool,
}

#[derive(Debug)]
pub(super) enum Origin {
    /// The resolved inode, opened for real (directory, or read-only file):
    /// the base for re-walking admission paths, the fd for ioctls, and the
    /// mount fd for opening by handle.
    Path { fd: OwnedFd, stat: Stat },
    /// The root directory of this subvolume, opened by handle through the
    /// scope's [`Filesystem`] mount when the walk gets to it.
    Subvolume(u64),
}

impl Root {
    /// The resolved path, or `fs:/…` path, for display.
    pub fn path(&self) -> &[u8] {
        &self.path
    }

    pub fn is_dir(&self) -> bool {
        match &self.origin {
            Origin::Path { stat, .. } => stat.file_type == FileType::Directory,
            Origin::Subvolume(_) => true,
        }
    }

    /// The mount the walk stays on (unique mount id).
    pub fn mnt_id(&self) -> u64 {
        self.mnt_id
    }

    pub fn readonly_mount(&self) -> bool {
        self.readonly_mount
    }

    pub(super) fn key(&self) -> InodeKey {
        match &self.origin {
            Origin::Path { stat, .. } => inode_key(stat),
            Origin::Subvolume(id) => (*id, BTRFS_FIRST_FREE_OBJECTID),
        }
    }
}

/// `--filesystem` scope: the private mount every subvolume is reached
/// through.
///
/// It is a copy of the PATH's mount ([`sys::clone_mount`]): the same
/// filesystem and mount flags, with nothing mounted inside it, in an
/// anonymous mount namespace no mount propagates into. Subvolume roots are
/// opened by handle through it and the walk proceeds from them as usual,
/// pinning each entry with `RESOLVE_NO_XDEV`, so every pin is on this mount
/// (asserted): no other mount is crossed, and nothing outside the
/// filesystem is reachable. Directories other mounts hide are walked:
/// they are part of the filesystem.
#[derive(Debug)]
pub struct Filesystem {
    path: Vec<u8>,
    /// Keeps the copy mounted (closing it unmounts it).
    _clone: OwnedFd,
    /// The copy's root, opened for real (`open_by_handle_at` and ioctls
    /// refuse `O_PATH` fds).
    pub(super) mount: OwnedFd,
    pub(super) mnt_id: u64,
    readonly_mount: bool,
    /// Every subvolume the root tree listed, walked or not: the walk never
    /// enters these through a parent directory.
    pub(super) listed: HashSet<u64>,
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

    /// Opens subvolume `id`'s root directory by handle, as an `O_PATH` pin
    /// on the scope's mount.
    pub(super) fn pin_subvolume(&self, id: u64) -> sys::Result<(Stat, OwnedFd)> {
        // Generation 0 asks btrfs not to check it (`btrfs_get_dentry`,
        // fs/btrfs/export.c:79). The subvolume id alone is unambiguous:
        // ids are never reused while the filesystem is mounted
        // (`btrfs_get_free_objectid` only counts up from the highest id
        // found at mount time), and the scope holds its mount.
        let fid = BtrfsFid {
            root: id,
            ino: BTRFS_FIRST_FREE_OBJECTID,
            generation: 0,
        };
        let handle = FileHandle::btrfs(fid, self.mnt_id);
        let flags = OFlags::PATH | OFlags::DIRECTORY;
        let pin = sys::open_by_handle(self.mount.as_fd(), &handle, flags)?;
        let stat = sys::statx(pin.as_fd())?;
        assert!(
            stat.file_type == FileType::Directory
                && (stat.subvol, stat.ino) == (Some(id), BTRFS_FIRST_FREE_OBJECTID)
                && stat.mnt_id == self.mnt_id,
            "open_by_handle returned another inode than subvolume {id}'s root"
        );
        Ok((stat, pin))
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
    /// What resolving left out (subvolumes deleted, excluded, or not
    /// located), for the walk to report.
    pub(super) skipped: Vec<Diagnostic>,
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
        let excludes = excludes
            .iter()
            .map(|p| resolve_exclude(p.as_ref().as_bytes(), superblock))
            .collect::<Result<Vec<_>, _>>()?;
        for (root, parent) in roots.iter().zip(&parents) {
            if let Some(exclude) = excluded_ancestor(root, parent.as_ref(), &excludes)? {
                return Err(ScopeError::RootExcluded {
                    root: root.path.clone(),
                    exclude: exclude.path.clone(),
                });
            }
        }
        let first = path_fd(&roots[0]);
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
        })
    }

    /// `--filesystem` scope: every subvolume of the filesystem `path` is
    /// on, mounted or not, each walked once from its root directory, which
    /// is opened by handle through a private copy of `path`'s mount (see
    /// [`Filesystem`]). Root mode only ([`ScopeError::FilesystemNeedsRoot`]).
    ///
    /// Subvolumes are listed now, from the root tree; one created later is
    /// walked only if the walk reaches it through a directory. Left out,
    /// each with a diagnostic the walk reports: subvolumes deleted and
    /// waiting for the cleaner; those at or under an `--exclude`d
    /// directory; and those whose location can't be established, since an
    /// exclude might cover them. Holds two fds, plus one per exclude.
    pub fn resolve_filesystem(
        path: impl AsRef<OsStr>,
        excludes: &[impl AsRef<OsStr>],
    ) -> Result<Scope, ScopeError> {
        let path = path.as_ref().as_bytes();
        let (named, _, superblock) = resolve_root(path)?;
        let err = path_error(&named.path);
        let named_fd = path_fd(&named);
        let fs = sys::fs_info(named_fd).map_err(&err)?;
        let mode = Mode::probe(named_fd).map_err(ScopeError::Probe)?;
        if !mode.is_root() {
            return Err(ScopeError::FilesystemNeedsRoot);
        }
        let mut excludes = excludes
            .iter()
            .map(|p| resolve_exclude(p.as_ref().as_bytes(), superblock))
            .collect::<Result<Vec<_>, _>>()?;

        let clone = sys::clone_mount(named_fd).map_err(|errno| ScopeError::MountCopy {
            path: named.path.clone(),
            errno,
        })?;
        let mount = if named.is_dir() {
            open_dir(clone.as_fd())
        } else {
            open_file(clone.as_fd())
        };
        let mount = mount.map_err(&err)?;
        let stat = sys::statx(mount.as_fd()).map_err(&err)?;
        assert_eq!(
            (stat.subvol, stat.ino),
            (Some(named.key().0), named.key().1),
            "the mount copy's root is not the PATH"
        );
        let readonly_mount = mount_readonly(mount.as_fd()).map_err(&err)?;
        let listed = filesystem::list(mount.as_fd()).map_err(&err)?;

        let mut roots = Vec::new();
        let mut skipped = Vec::new();
        let mut skip = |code, path, errno| skipped.push(Diagnostic { code, path, errno });
        for subvolume in &listed {
            let id = subvolume.id;
            let located = match &subvolume.state {
                State::Linked(located) => located,
                State::Deleted => {
                    skip(Code::DeletedSubvolume, filesystem::unlocated_path(id), None);
                    continue;
                }
                State::Unlinked => {
                    skip(
                        Code::UnlinkedSubvolume,
                        filesystem::unlocated_path(id),
                        None,
                    );
                    continue;
                }
                &State::Error(errno) => {
                    skip(Code::Error, filesystem::unlocated_path(id), Some(errno));
                    continue;
                }
            };
            let mut excluded = false;
            for exclude in &mut excludes {
                if exclude
                    .key
                    .is_some_and(|key| located.ancestors.contains(&key))
                {
                    exclude.reached = true;
                    excluded = true;
                }
            }
            if excluded {
                skip(Code::Excluded, located.path.clone(), None);
                continue;
            }
            roots.push(Root {
                origin: Origin::Subvolume(id),
                path: located.path.clone(),
                mnt_id: stat.mnt_id,
                readonly_mount,
            });
        }
        let filesystem = Filesystem {
            path: named.path.clone(),
            _clone: clone,
            mount,
            mnt_id: stat.mnt_id,
            readonly_mount,
            listed: listed.iter().map(|s| s.id).collect(),
        };
        Ok(Scope {
            roots,
            excludes,
            fs,
            superblock,
            mode,
            filesystem: Some(filesystem),
            skipped,
        })
    }

    /// `Some` in `--filesystem` scope.
    pub fn filesystem(&self) -> Option<&Filesystem> {
        self.filesystem.as_ref()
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
        match &self.filesystem {
            Some(filesystem) => filesystem.mount.as_fd(),
            None => path_fd(&self.roots[0]),
        }
    }

    /// An open fd on `root`'s mount, for opening files by handle.
    pub(super) fn mount_fd<'a>(&'a self, root: &'a Root) -> BorrowedFd<'a> {
        match (&root.origin, &self.filesystem) {
            (Origin::Path { fd, .. }, _) => fd.as_fd(),
            (Origin::Subvolume(_), Some(filesystem)) => filesystem.mount.as_fd(),
            (Origin::Subvolume(_), None) => unreachable!("subvolume roots are filesystem scope's"),
        }
    }

    /// The fds the scope holds open for the run.
    pub fn held_fds(&self) -> usize {
        let roots = match &self.filesystem {
            // The mount copy, as made and as opened; subvolume roots are
            // opened when walked.
            Some(_) => 2,
            None => self.roots.len(),
        };
        roots + self.excludes.len()
    }

    pub(super) fn exclude_mut(&mut self, key: InodeKey) -> Option<&mut Exclude> {
        self.excludes.iter_mut().find(|e| e.key == Some(key))
    }
}

/// `(subvol, ino)` of a file statx found on btrfs.
fn inode_key(stat: &Stat) -> InodeKey {
    (stat.subvol.expect("btrfs reports subvolume ids"), stat.ino)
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
    let (parent, pin) = pin_path(path).map_err(&err)?;
    let stat = sys::statx(pin.as_fd()).map_err(&err)?;
    // Checked on the pin, before any open or ioctl.
    let superblock = sys::superblock(stat.mnt_id).map_err(&err)?;
    if superblock.magic != BTRFS_SUPER_MAGIC || stat.subvol.is_none() {
        return Err(ScopeError::NotBtrfs { path: path.into() });
    }
    let (fd, parent) = match stat.file_type {
        FileType::Directory => (open_dir(pin.as_fd()), None),
        FileType::RegularFile => (open_file(pin.as_fd()), parent),
        _ => return Err(ScopeError::NotDirectoryOrFile { path: path.into() }),
    };
    let fd = fd.map_err(&err)?;
    let root = Root {
        path: sys::fd_path(fd.as_fd()).map_err(&err)?,
        mnt_id: stat.mnt_id,
        readonly_mount: mount_readonly(fd.as_fd()).map_err(&err)?,
        origin: Origin::Path { fd, stat },
    };
    Ok((root, parent, superblock))
}

/// The open fd of a PATH root.
fn path_fd(root: &Root) -> BorrowedFd<'_> {
    match &root.origin {
        Origin::Path { fd, .. } => fd.as_fd(),
        Origin::Subvolume(_) => unreachable!("not a PATH root"),
    }
}

fn mount_readonly(fd: BorrowedFd<'_>) -> sys::Result<bool> {
    let flags = rustix::fs::fstatvfs(fd)?.f_flag;
    Ok(flags.contains(StatVfsMountFlags::RDONLY))
}

/// Pins what `path` names, following symlinks, together with the directory
/// its final component was found in. Symlinks in the final component are
/// followed here, one at a time, so that the directory is the one holding
/// the actual file. `None` for the directory when the path ends in `/`,
/// `.` or `..` (it names a directory then).
fn pin_path(path: &[u8]) -> sys::Result<(Option<OwnedFd>, OwnedFd)> {
    let (mut base, mut path) = (None::<OwnedFd>, path.to_vec());
    // Linux's own limit on symlinks per resolution (MAXSYMLINKS).
    for _ in 0..40 {
        let base_fd = base.as_ref().map_or(CWD, |b| b.as_fd());
        let Some((dir, name)) = split_last(&path) else {
            let pin = sys::openat2(
                base_fd,
                path.as_slice(),
                OFlags::PATH,
                ResolveFlags::empty(),
            )?;
            return Ok((None, pin));
        };
        let dir_flags = OFlags::PATH | OFlags::DIRECTORY;
        let parent = sys::openat2(base_fd, dir, dir_flags, ResolveFlags::empty())?;
        let pin = sys::openat2(parent.as_fd(), name, PIN, ResolveFlags::empty())?;
        if sys::statx(pin.as_fd())?.file_type != FileType::Symlink {
            return Ok((Some(parent), pin));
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
    let same_fs =
        stat.subvol.is_some() && sys::superblock(stat.mnt_id).map_err(&err)? == superblock;
    Ok(Exclude {
        path: sys::fd_path(pin.as_fd()).map_err(&err)?,
        _pin: pin,
        key: same_fs.then(|| inode_key(&stat)),
        reached: false,
    })
}

/// The exclude that `root` is or lies under, looking up through `..` from
/// the root's directory (`parent` for a file root) until the root of its
/// mount: the walk can't reach above that either. A file root whose
/// directory is on another mount (the file is bind-mounted there) has no
/// ancestors on its own mount to check.
fn excluded_ancestor<'a>(
    root: &Root,
    parent: Option<&OwnedFd>,
    excludes: &'a [Exclude],
) -> Result<Option<&'a Exclude>, ScopeError> {
    let find = |key: InodeKey| excludes.iter().find(|e| e.key == Some(key));
    if let Some(exclude) = find(root.key()) {
        return Ok(Some(exclude));
    }
    let err = path_error(&root.path);
    let start = parent.map_or(path_fd(root), |p| p.as_fd());
    if sys::statx(start).map_err(&err)?.mnt_id != root.mnt_id() {
        return Ok(None);
    }
    let mut dir = rustix::io::dup(start).map_err(&err)?;
    // Bounded: concurrent renames could otherwise keep `..` going forever.
    for _ in 0..4096 {
        let st = sys::statx(dir.as_fd()).map_err(&err)?;
        // On the root's mount (RESOLVE_NO_XDEV below), so on btrfs.
        let subvol = st.subvol.expect("btrfs reports subvolume ids");
        if let Some(exclude) = find((subvol, st.ino)) {
            return Ok(Some(exclude));
        }
        let parent = match sys::openat2(dir.as_fd(), "..", PIN, STRICT) {
            Err(Errno::XDEV) => return Ok(None),
            parent => parent.map_err(&err)?,
        };
        let parent_st = sys::statx(parent.as_fd()).map_err(&err)?;
        if (parent_st.subvol, parent_st.ino) == (st.subvol, st.ino) {
            return Ok(None); // "/"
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
