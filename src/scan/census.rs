//! Root mode: who references an allocation (docs/design.md "Census input").

use std::os::fd::BorrowedFd;
use std::sync::atomic::{AtomicBool, Ordering};

use super::allocations::{Allocation, Allocations};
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
    Error(Errno),
}

impl CensusGap {
    /// Someone wrote or freed the data during the scan, as on any filesystem
    /// in use.
    pub fn is_concurrent(self) -> bool {
        matches!(self, CensusGap::Delayed | CensusGap::Reallocated)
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
                .map(|&row| census(inventory, allocations, files, row))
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
/// then. (Whether the model still has the extents that the files have now is
/// apply's preflight to check.)
fn census(
    inventory: &Inventory,
    allocations: &Allocations,
    files: &[(walk::FileId, ModelFile)],
    row: u32,
) -> References {
    let fd = inventory.scope().fs_fd();
    let model_file = |r: &ExtentRef| model_id(files, inventory.find(r.root, r.inode)?);
    let listed: Option<Vec<(plan::FileId, u64)>> = (references(fd, allocations.get(row))?.iter())
        .map(|r| Some((model_file(r)?, r.offset)))
        .collect();
    let Some(mut listed) = listed else {
        return Ok(vec![CensusRef::Outside]);
    };
    listed.sort_unstable();
    Ok((listed.into_iter())
        .map(|(file, offset)| CensusRef::File { file, offset })
        .collect())
}

/// The references to `allocation`, or why they aren't known.
fn references(fd: BorrowedFd<'_>, allocation: Allocation) -> Result<Vec<ExtentRef>, CensusGap> {
    match shared::census(fd, allocation.addr, allocation.generation?) {
        Ok(Census::Complete(refs)) => Ok(refs),
        Ok(Census::Truncated) => Err(CensusGap::Truncated),
        Ok(Census::Changed(ExtentLookup::Item(extent))) if extent.is_data() => {
            Err(CensusGap::Reallocated)
        }
        Ok(Census::Changed(_) | Census::NotFound) => Err(CensusGap::Delayed),
        Err(errno) => Err(CensusGap::Error(errno)),
    }
}
