//! Root mode: who references an allocation (docs/design.md "Census input").

use std::os::fd::BorrowedFd;
use std::sync::atomic::{AtomicBool, Ordering};

use super::allocations::{Allocation, Allocations};
use super::layout::{self, Place};
use super::model::{ModelFile, model_id};
use super::{Phase, ScanError, Scanner, Tally, pool};
use crate::layout::{self as shared, Census, ExtentLookup};
use crate::plan::{self, CensusRef};
use crate::sys::{Errno, ExtentRef};
use crate::walk::{self, Inventory};

/// Why an allocation that could otherwise be retired has no usable census
/// ([`crate::plan::Census::Unknown`]): it is not retired this run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CensusGap {
    /// More references than `LOGICAL_INO_V2` returns (16 MiB of output).
    Truncated,
    /// The extent tree doesn't have the allocation (any more, or yet: its
    /// references may be delayed refs, written since the scan's commit).
    Delayed,
    /// What is at its address was allocated since the scan began to read
    /// layouts: after the allocation that a layout has there was freed, unless
    /// it is that one, which can't be told.
    Reallocated,
    /// A listed reference no longer matches the extent the model has for it.
    Stale,
    Error(Errno),
}

impl CensusGap {
    /// Someone wrote or freed the data during the scan, as on any filesystem
    /// in use.
    pub fn is_concurrent(self) -> bool {
        matches!(
            self,
            CensusGap::Delayed | CensusGap::Reallocated | CensusGap::Stale
        )
    }
}

/// Allocations whose census is taken at a time.
const BATCH: usize = 8;

/// The references to `allocation`, or why they aren't known.
pub(super) type References = Result<Vec<CensusRef>, CensusGap>;

impl Scanner<'_> {
    /// The census of each of the `wanted` rows of `allocations`, in their
    /// order; incomplete if the scan was cancelled. (Raw lists take up to 16 MiB
    /// each, and stay with the thread that takes them. What is kept of them is
    /// about as much as the model has extents.)
    pub(super) fn census(
        &mut self,
        allocations: &Allocations,
        files: &[(walk::FileId, ModelFile)],
        wanted: &[u32],
    ) -> Result<Vec<References>, ScanError> {
        if wanted.is_empty() {
            return Ok(Vec::new());
        }
        self.stats.pass = None;
        self.stats.allocations = Some(Tally::of(wanted.len()));
        let inventory = self.files.inventory;
        let cancelled = AtomicBool::new(self.cancel_now());
        let batches = (wanted.chunks(BATCH)).take_while(|_| !cancelled.load(Ordering::Relaxed));
        let work = |batch: &[u32]| -> Vec<References> {
            (batch.iter())
                .take_while(|_| !cancelled.load(Ordering::Relaxed))
                .map(|&row| census(inventory, allocations, files, row, &cancelled))
                .collect()
        };
        let mut taken: Vec<References> = Vec::new();
        taken.resize_with(wanted.len(), || Err(CensusGap::Delayed));
        pool::unordered(batches, work, |listed| {
            if let Some((batch, listed)) = listed {
                self.stats.looked_up(listed.len());
                for (slot, references) in taken[batch * BATCH..].iter_mut().zip(listed) {
                    *slot = references;
                }
            }
            self.observer.progress(Phase::Census, &self.stats);
            cancelled.store(self.cancel_now(), Ordering::Relaxed);
        })
        .map_err(ScanError::Thread)?;
        Ok(taken)
    }
}

/// Who references the allocation of `row`, in order; but if that includes files
/// that the model lacks, just [`CensusRef::Outside`], as the others don't matter
/// then. A reference matching a model extent by file and offset is read again,
/// so that a listed file means that extent is still current: same allocation,
/// offset and length. (Whether the file's other extents and content are current
/// is apply's preflight to check.) No more than a gap once `cancelled`, as there
/// can be hundreds of thousands to read again.
fn census(
    inventory: &Inventory,
    allocations: &Allocations,
    files: &[(walk::FileId, ModelFile)],
    row: u32,
    cancelled: &AtomicBool,
) -> References {
    let fd = inventory.scope().fs_fd();
    let allocation = allocations.get(row);
    let model_file = |r: &ExtentRef| model_id(files, inventory.find(r.root, r.inode)?);
    let listed: Option<Vec<(plan::FileId, u64, ExtentRef)>> = (references(fd, allocation)?.iter())
        .map(|r| Some((model_file(r)?, r.offset, *r)))
        .collect();
    let Some(mut listed) = listed else {
        return Ok(vec![CensusRef::Outside]);
    };
    listed.sort_unstable();
    for (file, offset, r) in &listed {
        let ModelFile { layout, rows, .. } = &files[file.0].1;
        if let Ok(at) = layout.extents.binary_search_by_key(offset, |e| e.offset)
            && rows[at] == row
        {
            if cancelled.load(Ordering::Relaxed) {
                return Err(CensusGap::Delayed);
            }
            let found = layout::regular_item_at(fd, r.root, r.inode, *offset);
            let current = found.map_err(CensusGap::Error)?.is_some_and(|ptr| {
                let alloc = shared::AllocAddr {
                    disk_bytenr: ptr.disk_bytenr,
                    disk_num_bytes: ptr.disk_num_bytes,
                };
                let offset = ptr.offset;
                (Place::Item { alloc, offset }, ptr.num_bytes)
                    == (layout.extents[at].place, layout.extents[at].len)
            });
            if !current {
                return Err(CensusGap::Stale);
            }
        }
    }
    Ok((listed.into_iter())
        .map(|(file, offset, _)| CensusRef::File { file, offset })
        .collect())
}

/// The references to `allocation` (`LOGICAL_INO_V2` with `IGNORE_OFFSET`), as
/// long as the extent tree holds it before and after the call.
fn references(fd: BorrowedFd<'_>, allocation: Allocation) -> Result<Vec<ExtentRef>, CensusGap> {
    let data = |lookup| {
        Ok(match lookup {
            ExtentLookup::Item(extent) if extent.is_data() => Some(extent.generation),
            ExtentLookup::Item(_) | ExtentLookup::Unparseable | ExtentLookup::Missing => None,
        })
    };
    match shared::census(fd, allocation.addr, allocation.generation?, data) {
        Ok(Census::Complete(refs)) => Ok(refs),
        Ok(Census::Truncated) => Err(CensusGap::Truncated),
        Ok(Census::ChangedBefore(Some(_)) | Census::ChangedAfter(Some(_))) => {
            Err(CensusGap::Reallocated)
        }
        Ok(Census::ChangedBefore(None) | Census::ChangedAfter(None) | Census::NotFound) => {
            Err(CensusGap::Delayed)
        }
        Err(errno) => Err(CensusGap::Error(errno)),
    }
}
