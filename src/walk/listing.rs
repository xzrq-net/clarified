//! What a walk leaves: the regular files it came by. [`Listing::resolve`]
//! leaves each inode one name, the first that leads to it (docs/design.md
//! "Admission").

use std::collections::HashSet;
use std::ffi::CString;

use super::classify::{Attributes, Facts, Reasons};
use super::diag::{Code, Diagnostic};
use super::inventory::{ContentMarker, Found};
use super::notes::{Event, Notes};
use super::tree::{ANY_GENERATION, DirId, Name, Place, Tree, identify};
use super::{InodeKey, look::Dir};
use crate::sys::{self, Errno};

/// Root mode: a name of a regular file, as its directory lists it. Nothing has
/// looked at the file.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Link {
    pub(super) ino: u64,
    pub(super) name: Name,
    pub(super) dir: DirId,
    /// Index of its subvolume in [`Tree::subvolumes`]: its directory's, as only
    /// directories are subvolumes.
    pub(super) subvol: u32,
}

impl Link {
    pub fn place(&self) -> Place {
        Place {
            name: self.name,
            dir: self.dir,
        }
    }

    pub fn ino(&self) -> u64 {
        self.ino
    }

    /// The id of its subvolume.
    pub fn subvol(&self, tree: &Tree) -> u64 {
        tree.subvolumes()[self.subvol as usize].id
    }

    fn key(&self, tree: &Tree) -> InodeKey {
        (self.subvol(tree), self.ino)
    }
}

/// Who [`Listing::resolve`] works for.
pub(crate) trait Monitor {
    /// Polled now and then; `true` ends the work early.
    fn cancelled(&mut self) -> bool;
    fn report(&mut self, diagnostic: Diagnostic);
}

pub(crate) enum Files {
    /// Root mode.
    Links(Vec<Link>),
    /// Unprivileged: every name, like links.
    Found(Vec<Found>),
}

impl Files {
    pub(super) fn len(&self) -> usize {
        match self {
            Files::Links(links) => links.len(),
            Files::Found(found) => found.len(),
        }
    }

    pub(super) fn reserve_exact(&mut self, more: usize) {
        match self {
            Files::Links(links) => links.reserve_exact(more),
            Files::Found(found) => found.reserve_exact(more),
        }
    }

    /// Adds those of another thread of the same walk.
    pub(super) fn append(&mut self, other: Files) {
        match other {
            Files::Links(mut links) => self.links().append(&mut links),
            Files::Found(mut found) => self.found().append(&mut found),
        }
    }

    pub(super) fn links(&mut self) -> &mut Vec<Link> {
        match self {
            Files::Links(links) => links,
            Files::Found(_) => unreachable!("an unprivileged walk looks at files"),
        }
    }

    pub(super) fn found(&mut self) -> &mut Vec<Found> {
        match self {
            Files::Found(found) => found,
            Files::Links(_) => unreachable!("a root mode walk doesn't look at files"),
        }
    }
}

/// What a walk came by.
pub struct Listing {
    pub(super) tree: Tree,
    /// In no particular order.
    pub(super) files: Files,
    pub(super) notes: Notes,
    /// The walk went through all of the scope.
    pub(super) complete: bool,
}

impl Listing {
    /// How many names of files the walk came by.
    pub fn names(&self) -> u64 {
        self.files.len() as u64
    }

    /// Hands over, once, what there is to tell of the walk besides its files: in
    /// walk order, each subvolume before what is in it, until `tell` returns
    /// `true`.
    pub fn tell(&mut self, tell: impl FnMut(Event<'_>) -> bool) {
        std::mem::take(&mut self.notes).tell(&self.tree, tell);
    }

    /// Leaves out names that lead to something else than the file listed, then
    /// all but the first of each file's; files are in the order of their
    /// inodes from then on. Tells `monitor` what was left out, and, if the walk
    /// is `complete`, the excludes that it never came by.
    pub(crate) fn resolve(self, monitor: &mut impl Monitor) -> (Tree, Files) {
        let Listing {
            mut tree,
            mut files,
            complete,
            ..
        } = self;
        let mut keys: Vec<InodeKey> = (tree.scope().excludes.iter())
            .filter_map(|e| e.key)
            .collect();
        match &mut files {
            Files::Links(links) => {
                // Before a file is left with one name: of its names, one may be
                // mounted over and the next not.
                tree.uncover(links, monitor);
                if monitor.cancelled() {
                    return (tree, files);
                }
                links.sort_unstable_by_key(|link| (link.key(&tree), link.place()));
                links.dedup_by_key(|link| (link.subvol, link.ino));
                keys.retain(|key| links.binary_search_by_key(key, |l| l.key(&tree)).is_ok());
            }
            Files::Found(found) => {
                // Other names of the same file; or the first was deleted, and
                // its number reused, during the walk: the other one is a
                // missed opportunity.
                let key = |f: &Found| (f.identity.subvol, f.identity.ino);
                found.sort_unstable_by_key(|f| (key(f), f.place));
                found.dedup_by_key(|f| key(f));
                keys.retain(|k| found.binary_search_by_key(k, key).is_ok());
            }
        }
        for key in keys {
            tree.scope_mut().reached(key);
        }
        if complete {
            for exclude in tree.scope().excludes.iter().filter(|e| !e.reached) {
                monitor.report(Diagnostic {
                    code: Code::ExcludeUnreached,
                    path: exclude.path.clone(),
                    errno: None,
                    owner: None,
                });
            }
        }
        (tree, files)
    }
}

impl Tree {
    /// Leaves out those of `links` that something is mounted on: the name then
    /// leads to another file, and the one listed is hidden. An inode doesn't
    /// tell, so the names are looked up again, as the walk looks up
    /// directories. Few are: only a name that some mount point on the walk's
    /// mount has can be one ([`sys::mounted_on`]). All are if that can't be
    /// told.
    ///
    /// Something mounted during the walk counts as if it had been before.
    fn uncover(&self, links: &mut Vec<Link>, monitor: &mut impl Monitor) {
        /// Names checked between polls.
        const POLL: usize = 256;
        let mut mounts: Vec<(u64, Option<HashSet<Vec<u8>>>)> = Vec::new();
        for root in self.scope().roots() {
            if !mounts.iter().any(|m| m.0 == root.mnt_id()) {
                let names = sys::mounted_on(root.mnt_id()).unwrap_or(None);
                mounts.push((root.mnt_id(), names));
            }
        }
        let suspect = |link: &Link| {
            let mnt_id = self.root_of(link.place()).mnt_id();
            let mount = mounts.iter().find(|m| m.0 == mnt_id);
            let (_, names) = mount.expect("every root's mount");
            // A PATH that is itself a file has no name here: it was resolved to
            // what is on top.
            !link.name.is_empty()
                && (names.as_ref()).is_none_or(|names| names.contains(self.name(link.name)))
        };
        let mut suspects: Vec<usize> = (links.iter().enumerate())
            .filter(|(_, link)| suspect(link))
            .map(|(i, _)| i)
            .collect();
        suspects.sort_unstable_by_key(|&i| links[i].place());
        let mut hidden = Vec::new();
        for in_dir in suspects.chunk_by(|&a, &b| links[a].dir == links[b].dir) {
            let dir = self.reopen_dir(links[in_dir[0]].place());
            for (n, &i) in in_dir.iter().enumerate() {
                if n % POLL == 0 && monitor.cancelled() {
                    return;
                }
                let place = links[i].place();
                if let Err((code, errno)) = self.check(&dir, &links[i]) {
                    hidden.push(i);
                    monitor.report(Diagnostic {
                        code,
                        path: self.path(place),
                        errno,
                        owner: None,
                    });
                }
            }
        }
        hidden.sort_unstable();
        let (mut i, mut hidden) = (0, hidden.into_iter().peekable());
        links.retain(|_| {
            let hide = hidden.next_if_eq(&i).is_some();
            i += 1;
            !hide
        });
    }

    /// Whether the name of `link` still leads to it, by the walk's rules.
    fn check(
        &self,
        dir: &sys::Result<Option<Dir>>,
        link: &Link,
    ) -> Result<(), (Code, Option<Errno>)> {
        let gone = (Code::Vanished, None);
        let dir = match dir {
            Ok(Some(dir)) => dir,
            Ok(None) => return Err(gone),
            Err(errno) => return Err((Code::Error, Some(*errno))),
        };
        let name = CString::new(self.name(link.name)).expect("names have no NUL");
        let pin = (dir.pin(&name)).map_err(|(code, errno)| (code, Some(errno)))?;
        let found = (pin.stat().subvol, pin.stat().ino);
        if found != (Some(link.subvol(self)), link.ino) {
            return Err(gone);
        }
        Ok(())
    }

    /// What limits the role of the file `key`, found at `place`.
    pub(crate) fn reasons(
        &self,
        place: Place,
        key: InodeKey,
        uid: u32,
        attributes: Attributes,
    ) -> Reasons {
        let (readonly_subvolume, readonly_mount) = self.readonly(place);
        self.rules().reasons(&Facts {
            key,
            uid,
            attributes,
            readonly_subvolume,
            readonly_mount,
        })
    }

    /// Root mode: looks at the file itself, where its inode item won't do;
    /// `None` if it is gone, or no regular file any more. Without NOCOW, which
    /// takes opening it.
    pub(crate) fn look_up(&self, link: &Link) -> sys::Result<Option<Found>> {
        let key = link.key(self);
        let place = link.place();
        let Some(pin) = self.pin_by_handle(place, key, ANY_GENERATION)? else {
            return Ok(None);
        };
        let stat = pin.stat();
        if stat.file_type != rustix::fs::FileType::RegularFile {
            return Ok(None);
        }
        let attributes = Attributes::of_stat(stat, None);
        let reasons = self.reasons(place, key, stat.uid, attributes);
        let identity = identify(&pin)?;
        let marker = ContentMarker::of(stat);
        Ok(Some(Found::new(identity, stat.uid, reasons, marker, place)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One per name in the scope: check what grows it.
    #[test]
    fn links_are_compact() {
        assert_eq!(size_of::<Link>(), 24);
    }
}
