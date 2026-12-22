//! What the walk admitted: one record per regular file identity, the paths
//! they were reached by, and reopening them later (docs/design.md "Apply",
//! step 1).

use std::collections::HashMap;
use std::os::fd::{AsFd, OwnedFd};

use rustix::fs::{FileType, OFlags};

use super::classify::{Policy, Reasons, Role};
use super::look::open_file;
use super::scope::{Root, Scope};
use super::{PIN, STRICT, with_noatime};
use crate::sys::{self, BtrfsFid, Errno, FileHandle, Pin, Stat, Timestamp};

/// A file's identity: stable across renames, never shared by two inodes
/// (the generation tells apart inodes that reuse a number).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Identity {
    pub subvol: u64,
    pub ino: u64,
    pub generation: u32,
}

/// A file's content as of a moment: equal markers taken before and after
/// reading mean nothing changed in between. Multigrain timestamps give a
/// write after an observed ctime a new ctime (docs/design.md "Kernel
/// facts").
///
/// Not sound against direct-IO overwrites: they stamp mtime and ctime when
/// they start (`btrfs_direct_write`, fs/btrfs/direct-io.c:874, via
/// `file_modified`), before the data lands, and hold the inode lock only
/// shared, as reads do. A marker taken after the stamp and a hash taken
/// before the data landed agree with a later marker. Only someone who can
/// write the file can do that, so at worst a file they control joins a
/// class it doesn't belong to, and the kernel's compare refuses the dedupe
/// (`EBADE`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ContentMarker {
    pub size: u64,
    pub mtime: Timestamp,
    pub ctime: Timestamp,
}

impl ContentMarker {
    pub(crate) fn of(stat: &Stat) -> ContentMarker {
        ContentMarker {
            size: stat.size,
            mtime: stat.mtime,
            ctime: stat.ctime,
        }
    }
}

/// Index of a [`FileRecord`] in its [`Inventory`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FileId(u32);

impl FileId {
    pub fn index(self) -> usize {
        self.0 as usize
    }

    /// The first `count` ids.
    #[cfg(test)]
    pub(crate) fn sequence(count: usize) -> Vec<FileId> {
        (0..count as u32).map(FileId).collect()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DirId(u32);

/// A name stored in the inventory's arena (one allocation for all names):
/// its start, shifted left 8 bits, and its length (a directory entry's
/// name has at most `NAME_MAX` = 255 bytes). One word, as there is one per
/// file.
#[derive(Clone, Copy, Debug)]
struct Name(u64);

impl Name {
    fn start(self) -> usize {
        (self.0 >> 8) as usize
    }

    fn len(self) -> usize {
        (self.0 & 0xff) as usize
    }
}

/// An admitted regular file. Hardlinks share one record, under the first
/// path the walk reached.
#[derive(Clone, Debug)]
pub struct FileRecord {
    pub identity: Identity,
    /// The owner, as statx reported it during the walk.
    pub uid: u32,
    pub role: Role,
    /// What limited the role, including reasons the policy waived (so `Nocow`
    /// is present whenever the file was NOCOW and opened). Checks that could
    /// not lower the role further are skipped, so a `Neither` file may lack
    /// reasons a fuller look would find.
    pub reasons: Reasons,
    dir: DirId,
    /// Empty for a PATH argument that is itself a file.
    name: Name,
    /// The [`ContentMarker`], packed: there can be tens of millions of
    /// records.
    size: u64,
    mtime_sec: i64,
    ctime_sec: i64,
    mtime_nsec: u32,
    ctime_nsec: u32,
}

impl FileRecord {
    /// The content marker, as of the walk.
    pub fn marker(&self) -> ContentMarker {
        ContentMarker {
            size: self.size,
            mtime: Timestamp {
                sec: self.mtime_sec,
                nsec: self.mtime_nsec,
            },
            ctime: Timestamp {
                sec: self.ctime_sec,
                nsec: self.ctime_nsec,
            },
        }
    }
}

/// What the walk found of a file it admits.
pub(super) struct NewFile {
    pub identity: Identity,
    pub uid: u32,
    pub marker: ContentMarker,
    pub reasons: Reasons,
    pub role: Role,
}

/// A directory on an admission path. Roots have no parent and no name.
struct DirNode {
    parent: Option<DirId>,
    root: usize,
    name: Name,
}

/// A subvolume the walk entered, as first reached.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subvolume {
    pub id: u64,
    /// Where the walk first entered it: its root directory, or the PATH
    /// argument inside it.
    pub path: Vec<u8>,
    /// Whether it is read-only (`None`: `GET_SUBVOL_INFO` failed, and the walk
    /// treated it as read-only).
    pub readonly: Option<bool>,
    /// It was entered through a read-only mount
    /// ([`super::Reason::ReadonlyMount`]).
    pub readonly_mount: bool,
}

/// Reopening an admitted file for apply.
#[derive(Debug)]
pub enum Reopen {
    /// The admitted inode, open read-only (`O_NONBLOCK`). `stat` is current.
    Opened { fd: OwnedFd, stat: Stat },
    /// The inode no longer exists or has no links left, or (unprivileged)
    /// is no longer reachable at its admission path by the walk's rules
    /// (renamed, or a directory on the way replaced by a symlink, a
    /// non-directory or a mount).
    Gone,
    /// Unprivileged: a different file now sits at the admission path.
    Replaced,
}

pub struct Inventory {
    scope: Scope,
    /// The role opt-ins the walk classified with.
    policy: Policy,
    dirs: Vec<DirNode>,
    files: Chunked<FileRecord>,
    names: Vec<u8>,
    subvolumes: Vec<Subvolume>,
    /// `(subvol, ino)` → record, for hardlink collapse and for looking up
    /// backrefs, which carry no generation.
    index: Index,
    /// The most files, and directories, there may be.
    limit: usize,
}

/// A vector grown a chunk at a time: one record per file, and doubling
/// a vector of millions would leave up to as many slots unused.
struct Chunked<T> {
    chunks: Vec<Vec<T>>,
}

impl<T> Chunked<T> {
    const CHUNK: usize = 1 << 14;

    fn len(&self) -> usize {
        self.chunks
            .last()
            .map_or(0, |last| (self.chunks.len() - 1) * Self::CHUNK + last.len())
    }

    fn is_empty(&self) -> bool {
        self.chunks.is_empty()
    }

    fn get(&self, i: usize) -> &T {
        &self.chunks[i / Self::CHUNK][i % Self::CHUNK]
    }

    fn push(&mut self, value: T) {
        match self.chunks.last_mut() {
            Some(last) if last.len() < Self::CHUNK => last.push(value),
            _ => {
                let mut chunk = Vec::with_capacity(Self::CHUNK);
                chunk.push(value);
                self.chunks.push(chunk);
            }
        }
    }

    fn iter(&self) -> impl Iterator<Item = &T> {
        self.chunks.iter().flatten()
    }
}

impl<T> Default for Chunked<T> {
    fn default() -> Self {
        Chunked { chunks: Vec::new() }
    }
}

/// [`Inventory::find`]'s index: a map while the walk adds files, then
/// (one word per file instead of four) the ids in `(subvol, ino)` order.
enum Index {
    Walking(HashMap<(u64, u64), FileId>),
    Sorted(Vec<FileId>),
}

impl Inventory {
    pub(super) fn new(scope: Scope, policy: Policy) -> Inventory {
        Inventory {
            scope,
            policy,
            dirs: Vec::new(),
            files: Chunked::default(),
            names: Vec::new(),
            subvolumes: Vec::new(),
            index: Index::Walking(HashMap::new()),
            limit: u32::MAX as usize,
        }
    }

    /// Lowers the limit from the most that ids can number.
    #[cfg(feature = "vm-tests")]
    pub(super) fn limit(&mut self, files: usize) {
        self.limit = self.limit.min(files);
    }

    /// No id is left for another file or directory.
    pub(super) fn is_full(&self) -> bool {
        self.files.len().max(self.dirs.len()) >= self.limit
    }

    /// The walk is done: no files are added from now on. Trims what was
    /// sized for growth.
    pub(super) fn seal(&mut self) {
        // The map goes first: it is larger than what replaces it.
        self.index = Index::Sorted(Vec::new());
        let mut sorted: Vec<FileId> = self.files().map(|(id, _)| id).collect();
        sorted.sort_unstable_by_key(|&id| {
            let identity = self.file(id).identity;
            (identity.subvol, identity.ino)
        });
        self.index = Index::Sorted(sorted);
        self.names.shrink_to_fit();
        self.dirs.shrink_to_fit();
    }

    /// The scope, including the [`crate::mode::Mode`] the walk ran in.
    pub fn scope(&self) -> &Scope {
        &self.scope
    }

    /// The role opt-ins the walk classified with, so later stages can
    /// classify again under the same policy.
    pub fn policy(&self) -> Policy {
        self.policy
    }

    pub(super) fn scope_mut(&mut self) -> &mut Scope {
        &mut self.scope
    }

    /// The subvolumes the walk entered, in the order it entered them.
    pub fn subvolumes(&self) -> &[Subvolume] {
        &self.subvolumes
    }

    pub(super) fn push_subvolume(&mut self, subvolume: Subvolume) {
        self.subvolumes.push(subvolume);
    }

    pub fn len(&self) -> usize {
        self.files.len()
    }

    /// Bytes held, once the walk is done.
    pub(crate) fn bytes(&self) -> usize {
        self.len() * (size_of::<FileRecord>() + size_of::<FileId>())
            + size_of_val(&self.dirs[..])
            + self.names.len()
    }

    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    pub fn file(&self, id: FileId) -> &FileRecord {
        self.files.get(id.index())
    }

    pub fn files(&self) -> impl Iterator<Item = (FileId, &FileRecord)> {
        (0..).map(FileId).zip(self.files.iter())
    }

    /// The record for inode `ino` of subvolume `subvol`, if admitted. Callers
    /// holding a generation compare it with the record's identity.
    pub fn find(&self, subvol: u64, ino: u64) -> Option<FileId> {
        match &self.index {
            Index::Walking(map) => map.get(&(subvol, ino)).copied(),
            Index::Sorted(ids) => {
                let key = |id: &FileId| {
                    let identity = self.file(*id).identity;
                    (identity.subvol, identity.ino)
                };
                let i = ids.binary_search_by_key(&(subvol, ino), key).ok()?;
                Some(ids[i])
            }
        }
    }

    /// The full display path the file was admitted under.
    pub fn path(&self, id: FileId) -> Vec<u8> {
        let record = self.file(id);
        let mut path = self.root_of(record).path().to_vec();
        for name in self.components(record) {
            if !path.ends_with(b"/") {
                path.push(b'/');
            }
            path.extend_from_slice(name);
        }
        path
    }

    /// The names from the file's root down to the file; none for a file
    /// root.
    fn components(&self, record: &FileRecord) -> Vec<&[u8]> {
        let mut names = vec![self.name(record.name)];
        let mut dir = Some(record.dir);
        while let Some(id) = dir {
            let node = &self.dirs[id.0 as usize];
            names.push(self.name(node.name));
            dir = node.parent;
        }
        names.retain(|n| !n.is_empty());
        names.reverse();
        names
    }

    fn name(&self, name: Name) -> &[u8] {
        &self.names[name.start()..name.start() + name.len()]
    }

    fn store_name(&mut self, name: &[u8]) -> Name {
        let len = u8::try_from(name.len()).expect("a file name has at most NAME_MAX bytes");
        let stored = Name((self.names.len() as u64) << 8 | u64::from(len));
        self.names.extend_from_slice(name);
        stored
    }

    fn root_of(&self, record: &FileRecord) -> &Root {
        &self.scope.roots()[self.dirs[record.dir.0 as usize].root]
    }

    pub(super) fn push_dir(&mut self, parent: Option<DirId>, root: usize, name: &[u8]) -> DirId {
        let id = DirId(u32::try_from(self.dirs.len()).expect("fewer than 2^32 directories"));
        let name = self.store_name(name);
        self.dirs.push(DirNode { parent, root, name });
        id
    }

    /// Whether `identity`'s `(subvol, ino)` has a record already.
    pub(super) fn contains(&self, identity: Identity) -> bool {
        self.find(identity.subvol, identity.ino).is_some()
    }

    pub(super) fn push_file(&mut self, file: NewFile, dir: DirId, name: &[u8]) -> FileId {
        let NewFile {
            identity,
            uid,
            marker,
            reasons,
            role,
        } = file;
        let id = FileId(u32::try_from(self.files.len()).expect("fewer than 2^32 files"));
        let Index::Walking(map) = &mut self.index else {
            panic!("a file added after the walk");
        };
        let previous = map.insert((identity.subvol, identity.ino), id);
        assert!(previous.is_none(), "{identity:?} recorded twice");
        let name = self.store_name(name);
        self.files.push(FileRecord {
            identity,
            uid,
            role,
            reasons,
            dir,
            name,
            size: marker.size,
            mtime_sec: marker.mtime.sec,
            ctime_sec: marker.ctime.sec,
            mtime_nsec: marker.mtime.nsec,
            ctime_nsec: marker.ctime.nsec,
        });
        id
    }

    /// Opens admitted file `id` again, read-only, for apply.
    ///
    /// - Root mode: by handle, through the root's mount. Admission
    ///   authorized the inode, so where it lives now doesn't matter.
    /// - Unprivileged: by looking up the admission path from the root under
    ///   the walk's rules (no symlinks, no mount crossing), then checking the
    ///   identity.
    ///
    /// Errors are failures other than the inode being gone or replaced, such
    /// as `EACCES` after a permission change or `EAGAIN` from a write lease.
    /// Credentials are the calling thread's.
    pub fn reopen(&self, id: FileId) -> sys::Result<Reopen> {
        let record = self.file(id);
        let root = self.root_of(record);
        if self.scope.mode().is_root() {
            reopen_by_handle(record, root)
        } else {
            self.reopen_by_path(record, root)
        }
    }

    fn reopen_by_path(&self, record: &FileRecord, root: &Root) -> sys::Result<Reopen> {
        let mut pin = rustix::io::dup(&root.fd)?;
        for path in lookups(&self.components(record)) {
            pin = match sys::openat2(pin.as_fd(), path, PIN, STRICT) {
                // Missing, or reachable only through a symlink or mount now.
                Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP | Errno::XDEV) => {
                    return Ok(Reopen::Gone);
                }
                next => next?,
            };
        }
        let pin = Pin::new(pin)?;
        let stat = *pin.stat();
        assert_eq!(stat.mnt_id, root.mnt_id(), "RESOLVE_NO_XDEV left the mount");
        let wanted = record.identity;
        if stat.file_type != FileType::RegularFile
            || stat.subvol != Some(wanted.subvol)
            || stat.ino != wanted.ino
            || btrfs_fid(&sys::name_to_handle(pin.as_fd())?).generation != wanted.generation
        {
            return Ok(Reopen::Replaced);
        }
        if stat.nlink == 0 {
            return Ok(Reopen::Gone); // deleted, still pinned (a file root)
        }
        let fd = open_file(&pin)?;
        Ok(Reopen::Opened { fd, stat })
    }
}

/// `components` joined into as few paths as `PATH_MAX` allows, each to be
/// looked up from where the last one led.
fn lookups(components: &[&[u8]]) -> Vec<Vec<u8>> {
    let mut paths: Vec<Vec<u8>> = Vec::new();
    for name in components {
        match paths.last_mut() {
            // One byte is for the terminating NUL.
            Some(path) if path.len() + 1 + name.len() < libc::PATH_MAX as usize => {
                path.push(b'/');
                path.extend_from_slice(name);
            }
            _ => paths.push(name.to_vec()),
        }
    }
    paths
}

fn reopen_by_handle(record: &FileRecord, root: &Root) -> sys::Result<Reopen> {
    let wanted = record.identity;
    let fid = BtrfsFid {
        root: wanted.subvol,
        ino: wanted.ino,
        generation: wanted.generation,
    };
    let handle = FileHandle::btrfs(fid, root.mnt_id());
    let opened = with_noatime(|noatime| {
        let flags = OFlags::RDONLY | OFlags::NONBLOCK | noatime;
        root.mount().open_by_handle(&handle, flags)
    });
    let fd = match opened {
        // btrfs_get_dentry: no such root, inode, or generation.
        Err(Errno::STALE | Errno::NOENT) => return Ok(Reopen::Gone),
        fd => fd?,
    };
    let stat = sys::statx(fd.as_fd())?;
    assert!(
        stat.file_type == FileType::RegularFile
            && (stat.subvol, stat.ino) == (Some(wanted.subvol), wanted.ino),
        "open_by_handle returned another inode than {wanted:?}"
    );
    if stat.nlink == 0 {
        return Ok(Reopen::Gone); // unlinked, but still open somewhere
    }
    Ok(Reopen::Opened { fd, stat })
}

/// The btrfs fid of a handle taken on the walk's filesystem.
pub(super) fn btrfs_fid(handle: &FileHandle) -> BtrfsFid {
    handle
        .btrfs_fid()
        .expect("files on btrfs have btrfs handles")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One per file: check what grows it.
    #[test]
    fn records_are_compact() {
        assert_eq!(size_of::<FileRecord>(), 80);
    }

    #[test]
    fn long_paths_are_looked_up_in_pieces() {
        let name = [b'n'; 255];
        for (names, pieces) in [(0, 0), (1, 1), (15, 1), (16, 1), (17, 2), (40, 3)] {
            let components = vec![&name[..]; names];
            let paths = lookups(&components);
            assert_eq!(paths.len(), pieces, "{names} names");
            assert!(paths.iter().all(|p| p.len() < libc::PATH_MAX as usize));
            assert_eq!(paths.join(&b'/'), components.join(&b'/'));
        }
    }
}
