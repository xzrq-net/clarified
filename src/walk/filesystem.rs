//! `--filesystem` scope: every subvolume the root tree lists, where it is
//! linked, and how that is displayed (docs/design.md "Scope").
//!
//! Display paths start at the top-level subvolume's root directory and are
//! written `fs:/a/b` (`fs:/` is that directory itself). Paths a run prints
//! for other scopes are absolute, so the `fs:` prefix can't be mistaken for
//! one; the subvolumes needn't be mounted anywhere, so no absolute path
//! could name them. A subvolume whose location can't be established is
//! named `fs:subvolid=N` in its diagnostic.
//!
//! Where a subvolume is linked comes from metadata, read once when the scope
//! is resolved: its `ROOT_BACKREF` (parent subvolume, directory, name), and
//! the `INODE_REF` chain from that directory up to its subvolume's root. The
//! same chain lists the directories above it, which decide whether an
//! `--exclude` covers it.

use std::collections::{HashMap, HashSet};
use std::os::fd::BorrowedFd;

use super::InodeKey;
use crate::sys::uapi::{
    BTRFS_FIRST_FREE_OBJECTID, BTRFS_FS_TREE_OBJECTID, BTRFS_INODE_REF_KEY,
    BTRFS_LAST_FREE_OBJECTID, BTRFS_ORPHAN_ITEM_KEY, BTRFS_ORPHAN_OBJECTID, BTRFS_ROOT_BACKREF_KEY,
    BTRFS_ROOT_ITEM_KEY, BTRFS_ROOT_TREE_OBJECTID,
};
use crate::sys::{self, Errno, Key, RootItem, RootRef, Tree};

/// The display prefix of filesystem-scope paths.
const PREFIX: &[u8] = b"fs:";

/// Bounds the `INODE_REF` chain of one directory. Deeper than any path the
/// VFS could create in practice; reaching it means a loop in corrupt
/// metadata (or one formed by concurrent renames).
const MAX_DEPTH: usize = 1 << 16;

/// A subvolume the root tree lists, in id order.
#[derive(Debug)]
pub(super) struct Listed {
    pub(super) id: u64,
    pub(super) state: State,
}

#[derive(Debug)]
pub(super) enum State {
    /// Deleted and waiting for the cleaner: an orphan item, no references
    /// left, or marked dead. Its files are no one's any more.
    Deleted,
    Linked(Located),
    /// Live, but where it is linked could not be established: no single
    /// `ROOT_BACKREF`, a broken or looping `INODE_REF` chain, or the same
    /// for a subvolume above it. Missing links happen transiently while a
    /// subvolume is being created or a directory above it renamed.
    Unlinked,
    /// Reading its metadata failed.
    Error(Errno),
}

/// Where a subvolume is linked.
#[derive(Clone, Debug)]
pub(super) struct Located {
    /// Its root directory's display path (`fs:/…`).
    pub(super) path: Vec<u8>,
    /// Its root directory and every directory above it up to the top
    /// level's root: excluding any of them excludes this subvolume.
    pub(super) ancestors: Vec<InodeKey>,
}

/// The display path of a subvolume that is not located.
pub(super) fn unlocated_path(id: u64) -> Vec<u8> {
    let mut path = PREFIX.to_vec();
    path.extend_from_slice(format!("subvolid={id}").as_bytes());
    path
}

/// Lists every subvolume of the filesystem `fd` is on, and locates the live
/// ones. Needs `CAP_SYS_ADMIN` (tree search).
///
/// No snapshot of the metadata is promised (see [`sys::tree_search`]): a
/// subvolume created meanwhile may be missing or unlinked, one deleted
/// meanwhile may still look live (opening it fails later).
pub(super) fn list(fd: BorrowedFd<'_>) -> sys::Result<Vec<Listed>> {
    let mut items: Vec<(u64, Option<RootItem>)> = Vec::new();
    let mut backrefs: HashMap<u64, Vec<(u64, Option<RootRef>)>> = HashMap::new();
    let min = Key {
        objectid: BTRFS_FS_TREE_OBJECTID,
        item_type: 0,
        offset: 0,
    };
    let max = Key {
        objectid: BTRFS_LAST_FREE_OBJECTID,
        item_type: u8::MAX,
        offset: u64::MAX,
    };
    let mut search = sys::tree_search(fd, Tree::Id(BTRFS_ROOT_TREE_OBJECTID), min, max);
    while let Some(item) = search.next()? {
        let key = item.key;
        // Between the top level and the first subvolume id are the
        // filesystem's internal trees (csum, quota, uuid, ...).
        if key.objectid != BTRFS_FS_TREE_OBJECTID && key.objectid < BTRFS_FIRST_FREE_OBJECTID {
            continue;
        }
        match key.item_type {
            BTRFS_ROOT_ITEM_KEY => items.push((key.objectid, RootItem::parse(item.data))),
            BTRFS_ROOT_BACKREF_KEY => backrefs
                .entry(key.objectid)
                .or_default()
                .push((key.offset, RootRef::parse(item.data))),
            _ => {}
        }
    }
    // One ROOT_ITEM per subvolume; keys come in order, so ids do too.
    items.dedup_by_key(|(id, _)| *id);
    let orphans = orphans(fd)?;
    let deleted = |id: u64, item: &RootItem| item.deleted() || orphans.contains(&id);

    let live: HashSet<u64> = (items.iter())
        .filter(|(id, item)| item.is_some_and(|item| !deleted(*id, &item)))
        .map(|(id, _)| *id)
        .collect();
    let mut locator = Locator {
        fd,
        live,
        backrefs,
        located: HashMap::new(),
        dir_parents: HashMap::new(),
    };
    let listed = (items.into_iter())
        .map(|(id, item)| {
            let state = match item {
                None => State::Unlinked, // malformed root item
                Some(item) if deleted(id, &item) => State::Deleted,
                Some(_) => match locator.locate(id) {
                    Ok(located) => State::Linked(located),
                    Err(Unlocated::Unlinked) => State::Unlinked,
                    Err(Unlocated::Error(errno)) => State::Error(errno),
                },
            };
            Listed { id, state }
        })
        .collect();
    Ok(listed)
}

/// Subvolumes with an orphan item in the root tree: deleted, waiting for
/// the cleaner (`btrfs_delete_subvolume` inserts it at once; the root item
/// shows the deletion only from the next commit on).
fn orphans(fd: BorrowedFd<'_>) -> sys::Result<HashSet<u64>> {
    let key = |offset| Key {
        objectid: BTRFS_ORPHAN_OBJECTID,
        item_type: BTRFS_ORPHAN_ITEM_KEY,
        offset,
    };
    let mut ids = HashSet::new();
    let mut search = sys::tree_search(
        fd,
        Tree::Id(BTRFS_ROOT_TREE_OBJECTID),
        key(0),
        key(u64::MAX),
    );
    while let Some(item) = search.next()? {
        ids.insert(item.key.offset);
    }
    Ok(ids)
}

#[derive(Clone, Copy, Debug)]
enum Unlocated {
    Unlinked,
    Error(Errno),
}

impl From<Errno> for Unlocated {
    fn from(errno: Errno) -> Self {
        Unlocated::Error(errno)
    }
}

struct Locator<'fd> {
    fd: BorrowedFd<'fd>,
    /// Subvolumes that are neither deleted nor malformed.
    live: HashSet<u64>,
    /// Subvolume → its `ROOT_BACKREF`s: (parent subvolume, parsed ref).
    backrefs: HashMap<u64, Vec<(u64, Option<RootRef>)>>,
    located: HashMap<u64, Result<Located, Unlocated>>,
    /// `(subvolume, directory)` → its parent directory and its name there.
    dir_parents: HashMap<InodeKey, Option<(u64, Vec<u8>)>>,
}

impl Locator<'_> {
    /// Locates subvolume `id`: walks up its links to a subvolume already
    /// located (or the top level), then back down.
    fn locate(&mut self, id: u64) -> Result<Located, Unlocated> {
        let mut chain = Vec::new();
        let mut at = id;
        let base = loop {
            if let Some(found) = self.located.get(&at) {
                break found.clone();
            }
            if at == BTRFS_FS_TREE_OBJECTID {
                break Ok(Located {
                    path: [PREFIX, b"/"].concat(),
                    ancestors: vec![(at, BTRFS_FIRST_FREE_OBJECTID)],
                });
            }
            // Each step goes to another live subvolume, so a longer chain
            // has a loop.
            if chain.len() > self.live.len() {
                break Err(Unlocated::Unlinked);
            }
            match self.link(at) {
                Some((parent, link)) => {
                    chain.push((at, parent, link));
                    at = parent;
                }
                None => break Err(Unlocated::Unlinked),
            }
        };
        let mut found = base;
        for (sub, parent, link) in chain.into_iter().rev() {
            found = found.and_then(|above| self.below(above, sub, parent, &link));
            self.located.insert(sub, found.clone());
        }
        found
    }

    /// The parent and link of live subvolume `id`, if it has exactly one
    /// well-formed `ROOT_BACKREF`, from a live parent.
    fn link(&self, id: u64) -> Option<(u64, RootRef)> {
        let [(parent, Some(link))] = self.backrefs.get(&id).map_or(&[][..], |b| b) else {
            return None;
        };
        let valid = self.live.contains(parent) && valid_name(&link.name);
        valid.then(|| (*parent, link.clone()))
    }

    /// Subvolume `sub`, linked as `link` in subvolume `parent`, located at
    /// `above`.
    fn below(
        &mut self,
        above: Located,
        sub: u64,
        parent: u64,
        link: &RootRef,
    ) -> Result<Located, Unlocated> {
        // The directories from the parent's root down to the link.
        let mut dirs = Vec::new();
        let mut dir = link.dirid;
        while dir != BTRFS_FIRST_FREE_OBJECTID {
            if dirs.len() == MAX_DEPTH {
                return Err(Unlocated::Unlinked);
            }
            let (up, name) = self.dir_parent(parent, dir)?;
            dirs.push((dir, name));
            dir = up;
        }
        dirs.reverse();

        let mut path = above.path;
        for name in dirs.iter().map(|(_, name)| name).chain([&link.name]) {
            if !path.ends_with(b"/") {
                path.push(b'/');
            }
            path.extend_from_slice(name);
        }
        let ancestors = [(sub, BTRFS_FIRST_FREE_OBJECTID)]
            .into_iter()
            .chain(dirs.iter().rev().map(|&(dir, _)| (parent, dir)))
            .chain(above.ancestors)
            .collect();
        Ok(Located { path, ancestors })
    }

    /// The parent and name of directory `dir` of subvolume `tree`, from
    /// its only `INODE_REF` (directories have one link).
    fn dir_parent(&mut self, tree: u64, dir: u64) -> Result<(u64, Vec<u8>), Unlocated> {
        if let Some(found) = self.dir_parents.get(&(tree, dir)) {
            return found.clone().ok_or(Unlocated::Unlinked);
        }
        let key = |offset| Key {
            objectid: dir,
            item_type: BTRFS_INODE_REF_KEY,
            offset,
        };
        let mut search = sys::tree_search(self.fd, Tree::Id(tree), key(0), key(u64::MAX));
        let mut refs = Vec::new();
        while let Some(item) = search.next()? {
            refs.push((item.key.offset, sys::parse_inode_refs(item.data)));
        }
        let found = match refs.as_slice() {
            [(up, Some(names))] if *up != dir => match names.as_slice() {
                [name] if valid_name(name) => Some((*up, name.clone())),
                _ => None,
            },
            _ => None,
        };
        self.dir_parents.insert((tree, dir), found.clone());
        found.ok_or(Unlocated::Unlinked)
    }
}

/// A name the VFS could have created: displayable as a path component.
fn valid_name(name: &[u8]) -> bool {
    !name.is_empty() && name != b"." && name != b".." && !name.contains(&b'/') && !name.contains(&0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unlocated_paths_are_not_top_level_paths() {
        assert_eq!(unlocated_path(300), b"fs:subvolid=300");
        assert!(!unlocated_path(300).starts_with(b"fs:/"));
    }

    #[test]
    fn names_must_be_single_components() {
        assert!(valid_name(b"a b"));
        for bad in [&b""[..], b".", b"..", b"a/b", b"a\0"] {
            assert!(!valid_name(bad), "{bad:?}");
        }
    }
}
