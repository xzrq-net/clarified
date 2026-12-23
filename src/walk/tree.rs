//! What the walk went through: the scope, the directories it entered, the
//! subvolumes they are in, and the names of the files in them.

use std::os::fd::{AsFd, BorrowedFd};
use std::sync::Arc;

use rustix::fs::{FileType, OFlags};

use super::classify::{Policy, Rules};
use super::look::Dir;
use super::scope::{Root, Scope};
use super::{Identity, InodeKey, PIN, STRICT};
use crate::sys::{self, BtrfsFid, Errno, FileHandle, Pin};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct DirId(u32);

/// A name stored in the tree's arena (one allocation for all names):
/// its start, shifted left 8 bits, and its length (a directory entry's
/// name has at most `NAME_MAX` = 255 bytes). One word, as there is one per
/// file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Name(u64);

impl Name {
    fn start(self) -> usize {
        (self.0 >> 8) as usize
    }

    fn len(self) -> usize {
        (self.0 & 0xff) as usize
    }

    pub fn is_empty(self) -> bool {
        self.len() == 0
    }
}

/// Where the walk came by a file: a directory, and a name in it. Places are
/// ordered as the walk came by them, since it stores each name as it does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Place {
    /// Empty for a PATH argument that is itself a file. Those have a directory
    /// each, numbered in their order.
    pub(super) name: Name,
    pub(super) dir: DirId,
}

/// A directory on an admission path. Roots have no parent and no name.
struct DirNode {
    parent: Option<DirId>,
    root: u32,
    /// Index of its subvolume in [`Tree::subvolumes`].
    subvol: u32,
    name: Name,
    ino: u64,
}

/// A subvolume the walk entered, as first reached.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subvolume {
    pub id: u64,
    /// Where the walk first entered it: its root directory, or the PATH
    /// argument inside it.
    pub path: Vec<u8>,
    /// Whether it is read-only (`None`: `GET_SUBVOL_INFO` failed, and it is
    /// treated as read-only).
    pub readonly: Option<bool>,
    /// It was entered through a read-only mount
    /// ([`super::Reason::ReadonlyMount`]).
    pub readonly_mount: bool,
}

/// See the module docs.
pub struct Tree {
    scope: Scope,
    rules: Arc<Rules>,
    dirs: Vec<DirNode>,
    names: Vec<u8>,
    subvolumes: Vec<Subvolume>,
}

impl Tree {
    pub(super) fn new(scope: Scope, rules: Arc<Rules>) -> Tree {
        Tree {
            scope,
            rules,
            dirs: Vec::new(),
            names: Vec::new(),
            subvolumes: Vec::new(),
        }
    }

    /// The scope, including the [`crate::mode::Mode`] the walk ran in.
    pub fn scope(&self) -> &Scope {
        &self.scope
    }

    pub(super) fn scope_mut(&mut self) -> &mut Scope {
        &mut self.scope
    }

    /// What files are classified by, so that later stages can classify one
    /// again by the same.
    pub(crate) fn rules(&self) -> &Rules {
        &self.rules
    }

    /// The role opt-ins files are classified with.
    pub fn policy(&self) -> Policy {
        self.rules.policy
    }

    /// The subvolumes the walk entered, in the order it entered them.
    pub fn subvolumes(&self) -> &[Subvolume] {
        &self.subvolumes
    }

    /// Returns its index.
    pub(super) fn push_subvolume(&mut self, subvolume: Subvolume) -> u32 {
        self.subvolumes.push(subvolume);
        u32::try_from(self.subvolumes.len() - 1).expect("fewer subvolumes than directories")
    }

    pub(super) fn dir_count(&self) -> usize {
        self.dirs.len()
    }

    /// Adds the directory `(subvol, ino)`, or the stand-in for that of a file
    /// root; `subvol` is an index.
    pub(super) fn push_dir(
        &mut self,
        parent: Option<DirId>,
        root: usize,
        subvol: u32,
        ino: u64,
        name: &[u8],
    ) -> DirId {
        let id = DirId(u32::try_from(self.dirs.len()).expect("fewer than 2^32 directories"));
        let name = self.store_name(name);
        self.dirs.push(DirNode {
            parent,
            root: u32::try_from(root).expect("fewer PATHs than fds"),
            subvol,
            name,
            ino,
        });
        id
    }

    /// The place of `name` in `dir`, after all places so far.
    pub(super) fn push_place(&mut self, dir: DirId, name: &[u8]) -> Place {
        let name = self.store_name(name);
        Place { name, dir }
    }

    fn store_name(&mut self, name: &[u8]) -> Name {
        let len = u8::try_from(name.len()).expect("a file name has at most NAME_MAX bytes");
        let stored = Name((self.names.len() as u64) << 8 | u64::from(len));
        self.names.extend_from_slice(name);
        stored
    }

    /// The walk is done: trims what was sized for growth.
    pub(super) fn seal(&mut self) {
        self.names.shrink_to_fit();
        self.dirs.shrink_to_fit();
    }

    /// Bytes held.
    pub(super) fn bytes(&self) -> usize {
        size_of_val(&self.dirs[..]) + self.names.len()
    }

    /// The full display path of `place`.
    pub fn path(&self, place: Place) -> Vec<u8> {
        let mut path = self.root_of(place).path().to_vec();
        for name in self.components(place) {
            if !path.ends_with(b"/") {
                path.push(b'/');
            }
            path.extend_from_slice(name);
        }
        path
    }

    /// The names from the file's root down to the file; none for a file
    /// root.
    fn components(&self, place: Place) -> Vec<&[u8]> {
        let mut names = vec![self.name(place.name)];
        let mut dir = Some(place.dir);
        while let Some(id) = dir {
            let node = self.dir(id);
            names.push(self.name(node.name));
            dir = node.parent;
        }
        names.retain(|n| !n.is_empty());
        names.reverse();
        names
    }

    pub(super) fn name(&self, name: Name) -> &[u8] {
        &self.names[name.start()..name.start() + name.len()]
    }

    fn dir(&self, id: DirId) -> &DirNode {
        &self.dirs[id.0 as usize]
    }

    pub(super) fn root_of(&self, place: Place) -> &Root {
        &self.scope.roots()[self.dir(place.dir).root as usize]
    }

    /// Index of the subvolume that the files of `dir` are in.
    pub(super) fn subvol_of(&self, dir: DirId) -> u32 {
        self.dir(dir).subvol
    }

    /// What `place` says of the role of a file there: whether its subvolume
    /// and its mount are read-only. Fails closed: unknown counts as read-only.
    pub(super) fn readonly(&self, place: Place) -> (bool, bool) {
        let subvolume = &self.subvolumes[self.subvol_of(place.dir) as usize];
        let mount = self.root_of(place).readonly_mount();
        (subvolume.readonly.unwrap_or(true), mount)
    }

    /// Whether the subvolume of `place` was read-only when the walk entered it;
    /// `false` if that isn't known.
    pub(crate) fn known_readonly(&self, place: Place) -> bool {
        self.subvolumes[self.subvol_of(place.dir) as usize].readonly == Some(true)
    }

    /// Root mode: the directory that `place` is in, wherever it is now, for
    /// looking its names up again; `None` if it is gone.
    pub(super) fn reopen_dir(&self, place: Place) -> sys::Result<Option<Dir>> {
        let node = self.dir(place.dir);
        let key = (self.subvolumes[node.subvol as usize].id, node.ino);
        let root = self.root_of(place);
        let pin = pin_by_handle(root, key, ANY_GENERATION)?;
        let dir = pin.filter(|pin| pin.stat().file_type == FileType::Directory);
        Ok(dir.map(|pin| Dir {
            mnt_id: root.mnt_id(),
            fd: Arc::new(pin.into()),
        }))
    }

    /// Unprivileged: pins what is at `place` now, by the walk's rules; `None`
    /// if there is nothing they lead to.
    pub(super) fn pin_by_path(&self, place: Place) -> sys::Result<Option<Pin>> {
        let root = self.root_of(place);
        let mut pin = rustix::io::dup(&root.fd)?;
        for path in lookups(&self.components(place)) {
            pin = match sys::openat2(pin.as_fd(), path, PIN, STRICT) {
                // Missing, or reachable only through a symlink or mount now.
                Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP | Errno::XDEV) => return Ok(None),
                next => next?,
            };
        }
        let pin = Pin::new(pin)?;
        assert_eq!(
            pin.stat().mnt_id,
            root.mnt_id(),
            "RESOLVE_NO_XDEV left the mount"
        );
        Ok(Some(pin))
    }

    /// Root mode: pins the inode `key` through the mount it was reached by, if
    /// it exists, is of `generation` and has a link left.
    pub(super) fn pin_by_handle(
        &self,
        place: Place,
        key: InodeKey,
        generation: u32,
    ) -> sys::Result<Option<Pin>> {
        pin_by_handle(self.root_of(place), key, generation)
    }

    /// [`Scope::fs_fd`].
    pub fn fs_fd(&self) -> BorrowedFd<'_> {
        self.scope.fs_fd()
    }
}

/// The generation of a handle that fits whatever inode has the number now
/// (`btrfs_get_dentry`, fs/btrfs/export.c:79), also a FIFO or a device. (An
/// inode's own can be 0 as well, every 2^32 transactions.)
pub(super) const ANY_GENERATION: u32 = 0;

/// Opened as `O_PATH`, since a handle may lead to a file of any type.
fn pin_by_handle(root: &Root, key: InodeKey, generation: u32) -> sys::Result<Option<Pin>> {
    let fid = BtrfsFid {
        root: key.0,
        ino: key.1,
        generation,
    };
    let handle = FileHandle::btrfs(fid, root.mnt_id());
    let fd = match root.mount().open_by_handle(&handle, OFlags::PATH) {
        // btrfs_get_dentry: no such root, inode, or generation.
        Err(Errno::STALE | Errno::NOENT) => return Ok(None),
        fd => fd?,
    };
    let pin = Pin::new(fd)?;
    let stat = pin.stat();
    assert_eq!(
        (stat.subvol, stat.ino),
        (Some(key.0), key.1),
        "open_by_handle returned another inode"
    );
    // Without links: deleted, but still open somewhere.
    let linked = stat.nlink != 0;
    Ok(linked.then_some(pin))
}

/// The identity of a pinned file.
pub(super) fn identify(pin: &Pin) -> sys::Result<Identity> {
    let handle = sys::name_to_handle(pin.as_fd())?;
    let fid = (handle.btrfs_fid()).expect("btrfs handles without a parent have a btrfs_fid");
    let stat = pin.stat();
    assert_eq!(
        (Some(fid.root), fid.ino),
        (stat.subvol, stat.ino),
        "file handle and statx disagree"
    );
    Ok(Identity {
        subvol: fid.root,
        ino: fid.ino,
        generation: fid.generation,
    })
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

#[cfg(test)]
mod tests {
    use super::*;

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
