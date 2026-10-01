//! `--filesystem` scope: the subvolumes the root tree lists, and where they
//! are linked, for reporting the ones the walk did not reach
//! (docs/design.md "Scope").
//!
//! Admission never depends on this: the walk reaches subvolumes by path
//! from the top level, evaluating `--exclude` as it goes, exactly as in
//! path scope. A location assembled here comes from link items read at
//! different times (`ROOT_BACKREF`, then each directory's `INODE_REF`), so
//! under concurrent renames it may be a path that never existed. It only
//! decides how an unreached subvolume is reported (`excluded` or a
//! coverage warning) and what it is called.
//!
//! Display paths start at the top-level subvolume's root directory and are
//! written `fs:/a/b` (`fs:/` is that directory itself). Paths a run prints
//! for other scopes are absolute, so the `fs:` prefix can't be mistaken for
//! one; the subvolumes needn't be mounted anywhere, so no absolute path
//! could name them. A subvolume whose location is unknown is named
//! `fs:subvolid=N`.

use std::collections::{BTreeSet, HashMap, HashSet};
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

/// The top level's root directory, as displayed.
pub(super) fn top_level_path() -> Vec<u8> {
    [PREFIX, b"/"].concat()
}

/// The display path of subvolume `id` when its location is unknown.
pub(super) fn unlocated_path(id: u64) -> Vec<u8> {
    let mut path = PREFIX.to_vec();
    path.extend_from_slice(format!("subvolid={id}").as_bytes());
    path
}

/// Where a subvolume is linked, as far as its link items said.
#[derive(Clone, Debug)]
pub(super) struct Located {
    /// Its root directory's display path (`fs:/…`).
    pub(super) path: Vec<u8>,
    /// Its root directory and every directory above it up to the top
    /// level's root.
    pub(super) ancestors: Vec<InodeKey>,
}

#[derive(Clone, Copy, Debug)]
pub(super) enum Unlocated {
    /// No single `ROOT_BACKREF`, a broken or looping `INODE_REF` chain, or
    /// the same for a subvolume above it (transiently, while a subvolume is
    /// created or a directory above it renamed).
    Unlinked,
    Error(Errno),
}

impl From<Errno> for Unlocated {
    fn from(errno: Errno) -> Self {
        Unlocated::Error(errno)
    }
}

/// The subvolumes the root tree lists, read once.
///
/// No snapshot of the metadata is promised (see [`sys::tree_search`]): a
/// subvolume created or deleted meanwhile may be missed, or seen either
/// way.
pub(super) struct Listing<'fd> {
    /// Live subvolumes, the top level included.
    pub(super) live: BTreeSet<u64>,
    /// Deleted and waiting for the cleaner: an orphan item, or no
    /// references left. (Not the `DEAD` flag: a failed delete can leave it
    /// on a live subvolume, `btrfs_delete_subvolume`.)
    pub(super) deleted: BTreeSet<u64>,
    locator: Locator<'fd>,
}

impl<'fd> Listing<'fd> {
    /// Lists the subvolumes of the filesystem `fd` is on. Needs
    /// `CAP_SYS_ADMIN` (tree search).
    pub(super) fn read(fd: BorrowedFd<'fd>) -> sys::Result<Listing<'fd>> {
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
        let orphans = orphans(fd)?;
        let (mut live, mut deleted) = (BTreeSet::new(), BTreeSet::new());
        for (id, item) in items {
            // A malformed root item counts as live: the walk decides.
            if orphans.contains(&id) || item.is_some_and(|item| item.refs == 0) {
                deleted.insert(id);
            } else {
                live.insert(id);
            }
        }
        let locator = Locator {
            fd,
            live: live.iter().copied().collect(),
            backrefs,
            located: HashMap::new(),
            dir_parents: HashMap::new(),
        };
        Ok(Listing {
            live,
            deleted,
            locator,
        })
    }

    /// Where live subvolume `id` is linked.
    pub(super) fn locate(&mut self, id: u64) -> Result<Located, Unlocated> {
        self.locator.locate(id)
    }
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
