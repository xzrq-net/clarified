//! From the names a walk came by to the files worth a further look
//! (docs/design.md "Admission"): each is classified and surveyed, and most are
//! dropped again.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};

use super::layout::Outliner;
use super::table::Survey;
use super::{Cached, Code, Control, Diagnostic, Left, Pass, Phase, Problem, ScanError, pool};
use crate::layout::{self as shared, InodePart};
use crate::sys::{InodeItem, Timestamp};
use crate::walk::{
    self, Attributes, ContentMarker, FileRecord, Found, Identity, Inventory, Link, Listing,
    Observed, Tree,
};

/// Files whose items are read at a time.
const BATCH: usize = 256;

/// What an inode's items say of its data; `None` if they weren't to be relied
/// on, and it takes opening the file ([`super::survey`]).
pub(super) type Surveyed = Option<Result<Survey, Problem>>;

/// Which files are worth a further look.
#[derive(Clone, Copy, Debug)]
pub(super) struct Worth {
    /// Whatever its owner, a file may equal any other of its size.
    pub cross_owner: bool,
    /// Partial matching looks at files from this size.
    pub partial_from: Option<u64>,
    /// Test hook: all that may take part.
    pub all: bool,
}

/// What [`Control::admit`] leaves.
pub(super) struct Admitted {
    /// The files worth a further look.
    pub inventory: Inventory,
    /// By [`walk::FileId`].
    pub surveys: Vec<Surveyed>,
    /// Root mode: the filesystem was synced after the walk.
    pub synced: bool,
}

/// What came of a file.
enum Looked {
    Found(Found, Surveyed),
    Gone(Left),
}

/// Files that the cache knows something of, whose markers are to be kept.
struct Asked<'a> {
    cached: Option<&'a Cached<'a>>,
    rejected: HashSet<Identity>,
}

impl Asked<'_> {
    fn new<'a>(cached: Option<&'a Cached<'a>>) -> Asked<'a> {
        let rejections = cached.map_or(&[][..], |c| &c.rejections);
        Asked {
            cached,
            rejected: rejections.iter().flat_map(|r| [r.src, r.dst]).collect(),
        }
    }

    fn about(&self, identity: &Identity) -> bool {
        self.rejected.contains(identity)
            || (self.cached)
                .is_some_and(|c| c.files.contains_key(identity) || c.hashes.contains_key(identity))
    }
}

/// The files kept so far, and what is noted of the others.
struct Kept<'a> {
    asked: Asked<'a>,
    files: Vec<FileRecord>,
    surveys: Vec<Surveyed>,
    observed: HashMap<Identity, Observed>,
}

impl Control<'_> {
    /// Classifies and surveys the files of `listing`, and keeps those `worth`
    /// it. In root mode their items do for all but a few; the filesystem is
    /// synced for that first.
    pub(super) fn admit(
        &mut self,
        listing: Listing,
        worth: Worth,
        cached: Option<&Cached<'_>>,
        #[cfg(feature = "vm-tests")] hook: Option<super::Hook>,
    ) -> Result<Admitted, ScanError> {
        // So far it counted names.
        self.stats.considered = 0;
        let (tree, files) = listing.resolve(self);
        let mut kept = Kept {
            asked: Asked::new(cached),
            files: Vec::new(),
            surveys: Vec::new(),
            observed: HashMap::new(),
        };
        let mut synced = false;
        if !self.cancel_now() {
            match files {
                walk::Files::Links(links) => {
                    // Before the sync: see `trusted_before`.
                    let clock = coarse_clock();
                    synced = self.sync(&tree);
                    let trusted_before = clock.filter(|_| synced && tree.rules().owners_mapped());
                    #[cfg(feature = "vm-tests")]
                    if let Some(hook) = hook {
                        for link in &links {
                            hook(super::Stage::Survey, &tree, link.place());
                        }
                    }
                    kept.files.reserve_exact(links.len());
                    kept.surveys.reserve_exact(links.len());
                    self.by_items(&tree, &links, trusted_before, worth, &mut kept)?;
                }
                walk::Files::Found(found) => {
                    for found in found {
                        self.take(&tree, found, None, worth, &mut kept);
                    }
                    self.observer.progress(Phase::Survey, &self.stats);
                }
            }
        }
        let (inventory, surveys) = kept.select(tree, worth);
        Ok(Admitted {
            inventory,
            surveys,
            synced,
        })
    }

    /// Data written before now reaches the extent tree, so its allocations can
    /// be identified and their census taken (otherwise LOGICAL_INO_V2 sees
    /// delayed refs as nothing), and inodes changed before now reach their
    /// items. This writes back all of the filesystem's dirty data, like
    /// `sync`.
    fn sync(&mut self, tree: &Tree) -> bool {
        match rustix::fs::syncfs(tree.fs_fd()) {
            Ok(()) => true,
            Err(errno) => {
                self.diagnostics.push(Diagnostic::Sync { errno });
                false
            }
        }
    }

    /// Reads the items of `links`, in the order of their inodes, which is how
    /// the metadata is stored.
    fn by_items(
        &mut self,
        tree: &Tree,
        links: &[Link],
        trusted_before: Option<Timestamp>,
        worth: Worth,
        kept: &mut Kept<'_>,
    ) -> Result<(), ScanError> {
        self.stats.pass = Some(Pass {
            files_total: links.len() as u64,
            ..Pass::default()
        });
        let cancelled = AtomicBool::new(self.cancel_now());
        let batches = links
            .chunk_by(|a, b| a.subvol(tree) == b.subvol(tree))
            .flat_map(|subvolume| subvolume.chunks(BATCH))
            .take_while(|_| !cancelled.load(Ordering::Relaxed));
        // Threads may have batches that they haven't begun when it is cancelled.
        let work = |batch| match cancelled.load(Ordering::Relaxed) {
            true => Vec::new(),
            false => look(tree, batch, trusted_before),
        };
        pool::in_order(batches, work, |looked| {
            if self.cancelled {
                return;
            }
            for looked in looked.into_iter().flatten() {
                match looked {
                    Looked::Found(found, survey) => self.take(tree, found, survey, worth, kept),
                    Looked::Gone(left) => self.leave_out(tree, left),
                }
                self.stats.done(0);
            }
            self.observer.progress(Phase::Survey, &self.stats);
            cancelled.store(self.cancel_now(), Ordering::Relaxed);
        })
        .map_err(ScanError::Thread)
    }

    /// Keeps `found` if it may take part and has data that can be shared.
    fn take(
        &mut self,
        tree: &Tree,
        found: Found,
        survey: Surveyed,
        worth: Worth,
        kept: &mut Kept<'_>,
    ) {
        let Some(role) = found.reasons.role(tree.policy()) else {
            kept.observe(found.identity, (&found).into());
            let problem = Code::Ineligible(found.reasons).into();
            self.leave_out(tree, Left::of(&found, problem));
            return;
        };
        let size = found.marker().size;
        self.stats.considered += 1;
        self.stats.considered_bytes = self.stats.considered_bytes.saturating_add(size);
        // Of other problems, the file's use has to show whether they matter.
        let inline = (survey.as_ref())
            .and_then(|survey| survey.as_ref().err())
            .filter(|problem| problem.code == Code::Inline);
        if !worth.all && (size == 0 || inline.is_some()) {
            kept.observe(found.identity, (&found).into());
            if let Some(&problem) = inline {
                self.leave_out(tree, Left::of(&found, problem));
            }
            return;
        }
        kept.files.push(FileRecord::new(found, role));
        kept.surveys.push(survey);
    }
}

impl Kept<'_> {
    fn observe(&mut self, identity: Identity, seen: Observed) {
        if self.asked.about(&identity) {
            self.observed.insert(identity, seen);
        }
    }

    /// Drops the files that have nothing to be compared with: the only ones of
    /// their size (and owner), unless partial matching looks at them. Then
    /// numbers the others in the order the walk came by them.
    fn select(mut self, tree: Tree, worth: Worth) -> (Inventory, Vec<Surveyed>) {
        let mut by_size: Vec<(u64, u32, u32)> = (0..)
            .zip(&self.files)
            .map(|(i, file)| {
                let owner = if worth.cross_owner { 0 } else { file.uid };
                (file.marker().size, owner, i)
            })
            .collect();
        by_size.sort_unstable();
        let mut keep = vec![worth.all; self.files.len()];
        for set in by_size.chunk_by(|a, b| (a.0, a.1) == (b.0, b.1)) {
            if set.len() >= 2 || worth.partial_from.is_some_and(|from| set[0].0 >= from) {
                set.iter().for_each(|&(.., i)| keep[i as usize] = true);
            }
        }
        drop(by_size);
        for i in (0..keep.len()).filter(|&i| !keep[i]) {
            self.observe(self.files[i].identity, (&self.files[i]).into());
        }
        let Kept {
            mut files,
            mut surveys,
            observed,
            ..
        } = self;
        let mut kept = keep.iter();
        files.retain(|_| *kept.next().expect("one per file"));
        let mut kept = keep.iter();
        surveys.retain(|_| *kept.next().expect("one per file"));
        drop(keep);

        // Both came by inode.
        let mut order: Vec<u32> = (0..files.len() as u32).collect();
        order.sort_unstable_by_key(|&i| files[i as usize].place());
        let mut by_inode = vec![0; order.len()];
        for (rank, &i) in (0..).zip(&order) {
            by_inode[i as usize] = rank;
        }
        reorder(order, |a, b| {
            files.swap(a, b);
            surveys.swap(a, b);
        });
        files.shrink_to_fit();
        surveys.shrink_to_fit();
        (Inventory::new(tree, files, by_inode, observed), surveys)
    }
}

/// Puts item `from[i]` at `i`, for all `i`, by swaps: the items can take up
/// much of the memory there is.
fn reorder(mut from: Vec<u32>, mut swap: impl FnMut(usize, usize)) {
    for start in 0..from.len() {
        let mut at = start;
        loop {
            let next = std::mem::replace(&mut from[at], at as u32) as usize;
            if next == start {
                break;
            }
            swap(at, next);
            at = next;
        }
    }
}

/// The time that the kernel stamps a change with, at the least
/// (`inode_set_ctime_current`, fs/inode.c), if it can be told.
fn coarse_clock() -> Option<Timestamp> {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: now is the struct clock_gettime fills.
    let ret = unsafe { libc::clock_gettime(libc::CLOCK_REALTIME_COARSE, &mut now) };
    (ret == 0).then_some(Timestamp {
        sec: now.tv_sec,
        nsec: now.tv_nsec as u32,
    })
}

/// Looks at `batch`, files of one subvolume by inode number, with one search
/// for the items of all.
///
/// An inode item tells what statx would, if the inode changed last before the
/// clock showed `trusted_before`, which was before the sync: the sync then
/// wrote that change to the item, and any later change has a later ctime.
/// (`<`, as the clock is coarse: a change in the same tick may have come after
/// the sync. Reading an item doesn't make the kernel give the next change
/// another ctime, as statx does.) Of any other, the file itself is looked at,
/// and it is surveyed once opened.
fn look(tree: &Tree, batch: &[Link], trusted_before: Option<Timestamp>) -> Vec<Looked> {
    let mut looked: Vec<Option<Looked>> = (0..batch.len()).map(|_| None).collect();
    if let Some(before) = trusted_before {
        look_at_items(tree, batch, before, &mut looked);
    }
    (batch.iter().zip(looked))
        .map(|(link, looked)| {
            looked.unwrap_or_else(|| match tree.look_up(link) {
                Ok(Some(found)) => Looked::Found(found, None),
                Ok(None) => Looked::Gone(Left::at(link.place(), Code::Vanished.into())),
                Err(errno) => Looked::Gone(Left::at(link.place(), errno.into())),
            })
        })
        .collect()
}

fn look_at_items(
    tree: &Tree,
    batch: &[Link],
    trusted_before: Timestamp,
    looked: &mut [Option<Looked>],
) {
    struct Current {
        index: usize,
        found: Found,
        nodatasum: bool,
        outline: Result<Outliner, Problem>,
    }
    let block = u64::from(tree.scope().fs_info().sectorsize);
    let subvol = batch[0].subvol(tree);
    let inos: Vec<u64> = batch.iter().map(Link::ino).collect();
    let mut finish = |current: Option<Current>| {
        if let Some(c) = current {
            let outline = c.outline.and_then(Outliner::finish);
            let survey = outline.map(|(outline, csums)| Survey {
                nodatasum: c.nodatasum,
                csums,
                outline,
            });
            looked[c.index] = Some(Looked::Found(c.found, Some(survey)));
        }
    };
    let mut current: Option<Current> = None;
    let searched = shared::inodes(tree.fs_fd(), subvol, &inos, |index, part| match part {
        InodePart::Inode(inode) => {
            finish(current.take());
            if inode.ctime >= trusted_before || !is_live_file(&inode) {
                return false;
            }
            let found = by_item(tree, &batch[index], subvol, &inode);
            // Without a role or data, it is dropped whatever its extents.
            let wanted = inode.size != 0 && found.reasons.role(tree.policy()).is_some();
            current = Some(Current {
                index,
                found,
                nodatasum: inode.is_nodatasum(),
                outline: Ok(Outliner::new(inode.size, block)),
            });
            wanted
        }
        InodePart::Extent(item) => {
            let of_file = current.as_mut().filter(|c| c.index == index);
            let Some(Current { outline, .. }) = of_file else {
                return false;
            };
            if let Ok(outliner) = outline
                && let Err(problem) = outliner.item(&item)
            {
                *outline = Err(problem);
            }
            outline.is_ok()
        }
    });
    // Cut short by an error, the last one may lack items.
    finish(current.filter(|_| searched.is_ok()));
}

/// Neither deleted, nor something else that got the number since the walk. (If
/// it is, the file itself is asked, which makes sure.)
fn is_live_file(inode: &InodeItem) -> bool {
    inode.nlink != 0 && inode.file_type() == rustix::fs::FileType::RegularFile
}

fn by_item(tree: &Tree, link: &Link, subvol: u64, inode: &InodeItem) -> Found {
    let identity = Identity {
        subvol,
        ino: link.ino(),
        // As file handles have it.
        generation: inode.generation as u32,
    };
    let key = (subvol, link.ino());
    let attributes = Attributes::of_item(inode);
    let reasons = tree.reasons(link.place(), key, inode.uid, attributes);
    let marker = ContentMarker::of_item(inode);
    let mut found = Found::new(identity, inode.uid, reasons, marker, link.place());
    found.by_item = true;
    found
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::reorder;

    proptest! {
        #[test]
        fn reordering_puts_each_item_where_it_belongs(
            order in (0..50u32).prop_flat_map(|n| {
                Just((0..n).collect::<Vec<u32>>()).prop_shuffle()
            })
        ) {
            let mut items: Vec<u32> = (0..order.len() as u32).map(|i| i * 3).collect();
            reorder(order.clone(), |a, b| items.swap(a, b));
            let expected: Vec<u32> = order.iter().map(|i| i * 3).collect();
            prop_assert_eq!(items, expected);
        }
    }
}
