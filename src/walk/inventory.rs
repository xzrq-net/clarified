//! The files that take part: one record per regular file identity, the places
//! they were reached by, and reopening them later (docs/design.md "Apply",
//! step 1).

use std::collections::HashMap;
use std::os::fd::{AsFd, OwnedFd};

use rustix::fs::FileType;

use super::classify::{Policy, Reasons, Role};
use super::look::open_file;
use super::scope::Scope;
use super::tree::{Place, Subvolume, Tree, identify};
use crate::sys::{self, InodeItem, Pin, Stat, Timestamp};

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

    /// Reading an item doesn't count as observing its ctime, so this is a
    /// marker only under the conditions of docs/design.md "Admission".
    pub(crate) fn of_item(inode: &InodeItem) -> ContentMarker {
        ContentMarker {
            size: inode.size,
            mtime: inode.mtime,
            ctime: inode.ctime,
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

/// A regular file as it was found, before it is known whether it takes part.
#[derive(Clone, Copy, Debug)]
pub struct Found {
    pub identity: Identity,
    /// The owner, as the mount it was reached through maps it.
    pub uid: u32,
    /// What limits its role.
    pub reasons: Reasons,
    /// Its marker is from its inode item: statx may know better
    /// (docs/design.md "Admission").
    pub(crate) by_item: bool,
    pub place: Place,
    marker: PackedMarker,
}

impl Found {
    pub(crate) fn new(
        identity: Identity,
        uid: u32,
        reasons: Reasons,
        marker: ContentMarker,
        place: Place,
    ) -> Found {
        Found {
            identity,
            uid,
            reasons,
            by_item: false,
            place,
            marker: marker.into(),
        }
    }

    pub fn marker(&self) -> ContentMarker {
        self.marker.into()
    }
}

/// A regular file that takes part. Hardlinks share one record, under the first
/// place the walk came by.
#[derive(Clone, Debug)]
pub struct FileRecord {
    pub identity: Identity,
    /// The owner, as the mount it was reached through maps it.
    pub uid: u32,
    pub role: Role,
    /// What limited the role, including reasons the policy waived. Checks that
    /// could not lower the role further are skipped, and one is made only when
    /// the file is opened: `Nocow` can be missing where the policy waives it.
    pub reasons: Reasons,
    /// [`Found::by_item`].
    pub(crate) by_item: bool,
    place: Place,
    marker: PackedMarker,
}

impl FileRecord {
    pub(crate) fn new(found: Found, role: Role) -> FileRecord {
        FileRecord {
            identity: found.identity,
            uid: found.uid,
            role,
            reasons: found.reasons,
            by_item: found.by_item,
            place: found.place,
            marker: found.marker,
        }
    }

    /// The content marker, as of its admission.
    pub fn marker(&self) -> ContentMarker {
        self.marker.into()
    }

    pub fn place(&self) -> Place {
        self.place
    }
}

/// A [`ContentMarker`] without padding: there can be tens of millions.
#[derive(Clone, Copy, Debug)]
struct PackedMarker {
    size: u64,
    mtime_sec: i64,
    ctime_sec: i64,
    mtime_nsec: u32,
    ctime_nsec: u32,
}

impl From<ContentMarker> for PackedMarker {
    fn from(marker: ContentMarker) -> PackedMarker {
        PackedMarker {
            size: marker.size,
            mtime_sec: marker.mtime.sec,
            ctime_sec: marker.ctime.sec,
            mtime_nsec: marker.mtime.nsec,
            ctime_nsec: marker.ctime.nsec,
        }
    }
}

impl From<PackedMarker> for ContentMarker {
    fn from(packed: PackedMarker) -> ContentMarker {
        ContentMarker {
            size: packed.size,
            mtime: Timestamp {
                sec: packed.mtime_sec,
                nsec: packed.mtime_nsec,
            },
            ctime: Timestamp {
                sec: packed.ctime_sec,
                nsec: packed.ctime_nsec,
            },
        }
    }
}

/// Reopening a file.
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

/// The files that take part, numbered in the order the walk came by them.
pub struct Inventory {
    tree: Tree,
    files: Vec<FileRecord>,
    /// By `(subvol, ino)`, to look up backrefs, which carry no generation.
    by_inode: Vec<FileId>,
    /// Files seen that aren't among `files`, of those that were asked for.
    observed: HashMap<Identity, Observed>,
}

/// What is noted of a file that doesn't take part.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Observed {
    marker: ContentMarker,
    /// [`Found::by_item`].
    by_item: bool,
    place: Place,
}

impl From<&Found> for Observed {
    fn from(found: &Found) -> Observed {
        Observed {
            marker: found.marker(),
            by_item: found.by_item,
            place: found.place,
        }
    }
}

impl From<&FileRecord> for Observed {
    fn from(file: &FileRecord) -> Observed {
        Observed {
            marker: file.marker(),
            by_item: file.by_item,
            place: file.place,
        }
    }
}

impl Inventory {
    /// `by_inode[i]` is the index in `files` of the one with the `i`th
    /// `(subvol, ino)`.
    pub(crate) fn new(
        tree: Tree,
        files: Vec<FileRecord>,
        by_inode: Vec<u32>,
        observed: HashMap<Identity, Observed>,
    ) -> Inventory {
        let inventory = Inventory {
            tree,
            files,
            by_inode: by_inode.into_iter().map(FileId).collect(),
            observed,
        };
        let key = |id: &FileId| inventory.inode_of(*id);
        assert!(
            inventory.by_inode.len() == inventory.files.len()
                && inventory.by_inode.is_sorted_by(|a, b| key(a) < key(b)),
            "each file is indexed, once"
        );
        inventory
    }

    /// What the walk went through.
    pub fn tree(&self) -> &Tree {
        &self.tree
    }

    /// [`Tree::scope`].
    pub fn scope(&self) -> &Scope {
        self.tree.scope()
    }

    /// [`Tree::policy`].
    pub fn policy(&self) -> Policy {
        self.tree.policy()
    }

    /// [`Tree::subvolumes`].
    pub fn subvolumes(&self) -> &[Subvolume] {
        self.tree.subvolumes()
    }

    pub fn len(&self) -> usize {
        self.files.len()
    }

    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    /// Bytes held.
    pub(crate) fn bytes(&self) -> usize {
        size_of_val(&self.files[..]) + size_of_val(&self.by_inode[..]) + self.tree.bytes()
    }

    pub fn file(&self, id: FileId) -> &FileRecord {
        &self.files[id.index()]
    }

    pub fn files(&self) -> impl Iterator<Item = (FileId, &FileRecord)> {
        (0..).map(FileId).zip(&self.files)
    }

    fn inode_of(&self, id: FileId) -> (u64, u64) {
        let identity = self.file(id).identity;
        (identity.subvol, identity.ino)
    }

    /// The record for inode `ino` of subvolume `subvol`, if it takes part.
    /// Callers holding a generation compare it with the record's identity.
    pub fn find(&self, subvol: u64, ino: u64) -> Option<FileId> {
        let key = |&id: &FileId| self.inode_of(id);
        let i = self.by_inode.binary_search_by_key(&(subvol, ino), key);
        Some(self.by_inode[i.ok()?])
    }

    /// Whether file `identity` was seen with `marker`, if it was seen: any file
    /// that takes part, and those left out that the scan was asked about (by
    /// the cache's entries).
    ///
    /// An inode item with another marker doesn't settle that, since it can be
    /// behind: an earlier run may have seen the inode itself. So this asks it.
    pub fn seen_with(&self, identity: Identity, marker: ContentMarker) -> Option<bool> {
        let id = self.find(identity.subvol, identity.ino);
        let seen = match id.map(|id| self.file(id)) {
            Some(record) if record.identity == identity => record.into(),
            _ => *self.observed.get(&identity)?,
        };
        if seen.marker == marker || !seen.by_item {
            return Some(seen.marker == marker);
        }
        let pin = self.pin(identity, seen.place).ok()?;
        Some(pin.is_ok_and(|pin| ContentMarker::of(pin.stat()) == marker))
    }

    /// Notes that file `id` turned out to have `marker`.
    pub(crate) fn amend(&mut self, id: FileId, marker: ContentMarker) {
        let file = &mut self.files[id.index()];
        file.marker = marker.into();
        file.by_item = false;
    }

    /// The full display path the file was admitted under.
    pub fn path(&self, id: FileId) -> Vec<u8> {
        self.tree.path(self.file(id).place)
    }

    /// Opens admitted file `id` again, read-only.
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
        let file = self.file(id);
        let pin = match self.pin(file.identity, file.place)? {
            Ok(pin) => pin,
            Err(lost) => return Ok(lost),
        };
        let fd = open_file(&pin)?;
        let stat = sys::statx(fd.as_fd())?;
        Ok(Reopen::Opened { fd, stat })
    }

    /// The marker that file `id` has now, without opening it; `None` if it is
    /// gone.
    pub(crate) fn current_marker(&self, id: FileId) -> sys::Result<Option<ContentMarker>> {
        let file = self.file(id);
        let pin = self.pin(file.identity, file.place)?;
        Ok(pin.ok().map(|pin| ContentMarker::of(pin.stat())))
    }

    /// Pins file `identity`, found at `place`, or says what became of it.
    fn pin(&self, identity: Identity, place: Place) -> sys::Result<Result<Pin, Reopen>> {
        let pin = if self.scope().mode().is_root() {
            let key = (identity.subvol, identity.ino);
            self.tree.pin_by_handle(place, key, identity.generation)?
        } else {
            self.tree.pin_by_path(place)?
        };
        let Some(pin) = pin else {
            return Ok(Err(Reopen::Gone));
        };
        if !is_file(&pin, identity)? {
            return Ok(Err(Reopen::Replaced));
        }
        if pin.stat().nlink == 0 {
            return Ok(Err(Reopen::Gone)); // deleted, still pinned (a file root)
        }
        Ok(Ok(pin))
    }
}

/// Whether `pin` is the regular file `identity`.
fn is_file(pin: &Pin, identity: Identity) -> sys::Result<bool> {
    let stat = pin.stat();
    Ok(stat.file_type == FileType::RegularFile
        && (stat.subvol, stat.ino) == (Some(identity.subvol), identity.ino)
        && identify(pin)? == identity)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One per file: check what grows it.
    #[test]
    fn records_are_compact() {
        assert_eq!(size_of::<FileRecord>(), 80);
        assert_eq!(size_of::<Found>(), 80);
    }
}
