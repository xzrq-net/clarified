//! Root mode: which allocations the layouts' extents reference.
//!
//! An allocation is identified, for as long as it exists, by its extent item:
//! the key `(disk_bytenr, EXTENT_ITEM, disk_num_bytes)` and the generation, the
//! transaction that allocated it. A file extent item has the key only, and by
//! the time the extent tree is asked, that address may have been freed and
//! allocated again. Generations tell (docs/design.md "Allocation identity"):
//! freed space is pinned until the transaction that freed it has committed, so
//! what is allocated there next has a later generation. Hence an extent item
//! no newer than the filesystem was *before* the first layout was read is that
//! of the allocation that every layout with its address saw. Any other says
//! nothing about them, and they are left unidentified.

use std::ops::Range;
use std::os::fd::BorrowedFd;
use std::sync::atomic::{AtomicBool, Ordering};

use super::census::CensusGap;
use super::layout::{Layout, Place};
use super::model::ModelFile;
use super::{Phase, ScanError, Scanner, Tally, pool};
use crate::layout::{self as shared, AllocAddr, ExtentLookup};
use crate::sys;
use crate::walk;

/// Allocations looked up at a time, in one search.
const BATCH: usize = 64;

/// The generation of the filesystem before any layout was read: extents were
/// seen in it, or later.
#[derive(Clone, Copy)]
pub(super) struct SeenSince(u64);

impl SeenSince {
    /// `earlier` is a generation from before, in case there is no other: too
    /// early only identifies less.
    pub fn now(fd: BorrowedFd<'_>, earlier: u64) -> SeenSince {
        SeenSince(sys::fs_info(fd).map_or(earlier, |fs| fs.generation))
    }
}

/// An address that extents reference, and the generation of the allocation
/// that they saw there, or why it isn't known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Allocation {
    pub addr: AllocAddr,
    pub generation: Result<u64, CensusGap>,
}

/// The allocations that the layouts reference, in address order.
#[derive(Default)]
pub(super) struct Allocations(Vec<Allocation>);

impl Allocations {
    #[cfg(test)]
    pub fn new(allocations: Vec<Allocation>) -> Allocations {
        assert!(allocations.is_sorted_by(|a, b| a.addr < b.addr));
        Allocations(allocations)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn get(&self, row: u32) -> Allocation {
        self.0[row as usize]
    }

    fn row(&self, addr: AllocAddr) -> u32 {
        let row = self.0.binary_search_by_key(&addr, |a| a.addr);
        row.expect("every address has a row") as u32
    }
}

/// The addresses that `layout`'s extents reference.
fn addresses(layout: &Layout) -> impl Iterator<Item = AllocAddr> + '_ {
    layout.extents.iter().map(|e| match e.place {
        Place::Item { alloc, .. } => alloc,
        Place::Unidentified { .. } => unreachable!("root mode layouts are extent items"),
    })
}

/// What `found` says of the allocation that extents seen `since` then
/// reference.
fn identify(found: ExtentLookup, since: SeenSince) -> Result<u64, CensusGap> {
    match found {
        ExtentLookup::Item(extent) if extent.is_data() => (extent.generation <= since.0)
            .then_some(extent.generation)
            .ok_or(CensusGap::Reallocated),
        // Freed, or its first references are delayed refs still. Anything else
        // at the key, parsed or not, is no data allocation.
        ExtentLookup::Item(_) | ExtentLookup::Unparseable | ExtentLookup::Missing => {
            Err(CensusGap::Delayed)
        }
    }
}

fn look_up(
    fd: BorrowedFd<'_>,
    addrs: &[AllocAddr],
    since: SeenSince,
) -> Vec<Result<u64, CensusGap>> {
    match shared::extent_items(fd, addrs) {
        Ok(found) => found.into_iter().map(|f| identify(f, since)).collect(),
        // An unreadable leaf concerns those in it only.
        Err(_) => (addrs.iter())
            .map(|&addr| {
                let found = shared::extent_item(fd, addr).map_err(CensusGap::Error)?;
                identify(found, since)
            })
            .collect(),
    }
}

impl Scanner<'_> {
    /// Identifies the allocations of `members`' layouts, all read `since`, and
    /// sets [`ModelFile::rows`]. Incomplete if the scan was cancelled.
    pub(super) fn identify(
        &mut self,
        members: &mut [(walk::FileId, ModelFile)],
        since: SeenSince,
    ) -> Result<Allocations, ScanError> {
        let mut addrs: Vec<AllocAddr> = Vec::new();
        for (_, member) in members.iter() {
            addrs.extend(addresses(&member.layout));
        }
        addrs.sort_unstable();
        addrs.dedup();
        let unknown = |addr| Allocation {
            addr,
            generation: Err(CensusGap::Delayed),
        };
        let mut allocations = Allocations(addrs.iter().map(|&addr| unknown(addr)).collect());
        assert!(
            u32::try_from(addrs.len()).is_ok(),
            "2^32 of them would take hundreds of GB of layouts"
        );
        for (_, member) in members {
            member.rows = (addresses(&member.layout))
                .map(|addr| allocations.row(addr))
                .collect();
        }

        self.stats.pass = None;
        self.stats.allocations = Some(Tally::of(addrs.len()));
        let cancelled = AtomicBool::new(self.cancel_now());
        let fd = self.files.inventory.scope().fs_fd();
        let batches = (addrs.chunks(BATCH)).take_while(|_| !cancelled.load(Ordering::Relaxed));
        let work = |batch: &[AllocAddr]| look_up(fd, batch, since);
        pool::unordered(batches, work, |found| {
            if let Some((batch, found)) = found {
                let rows: Range<usize> = batch * BATCH..batch * BATCH + found.len();
                self.stats.looked_up(found.len());
                for (allocation, generation) in allocations.0[rows].iter_mut().zip(found) {
                    allocation.generation = generation;
                }
            }
            self.observer.progress(Phase::Identify, &self.stats);
            cancelled.store(self.cancel_now(), Ordering::Relaxed);
        })
        .map_err(ScanError::Thread)?;
        Ok(allocations)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::ExtentItem;
    use crate::sys::uapi::BTRFS_EXTENT_FLAG_DATA;

    #[test]
    fn only_what_was_there_before_is_identified() {
        let item = |generation, flags| {
            let refs = 1;
            ExtentLookup::Item(ExtentItem {
                refs,
                generation,
                flags,
            })
        };
        let since = SeenSince(7);
        let data = |generation| identify(item(generation, BTRFS_EXTENT_FLAG_DATA), since);
        assert_eq!((data(3), data(7)), (Ok(3), Ok(7)));
        assert_eq!(data(8), Err(CensusGap::Reallocated));
        for other in [
            // A tree block's.
            item(3, 0),
            ExtentLookup::Unparseable,
            ExtentLookup::Missing,
        ] {
            assert_eq!(identify(other, since), Err(CensusGap::Delayed));
        }
    }
}
