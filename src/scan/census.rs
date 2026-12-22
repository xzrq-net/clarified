//! Root mode: who references an allocation (docs/design.md "Census input").

use std::os::fd::BorrowedFd;

use super::layout::{AllocKey, data_generation};
use crate::layout::{self as shared, AllocAddr, Census};
use crate::sys::{Errno, ExtentRef};

/// Why an allocation that could otherwise be retired has no usable census
/// ([`crate::plan::Census::Unknown`]): it is not retired this run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CensusGap {
    /// More references than `LOGICAL_INO_V2` returns (16 MiB of output).
    Truncated,
    /// The extent tree doesn't have the allocation yet: its references are
    /// still delayed refs (written since the scan's commit).
    Delayed,
    /// The allocation was freed and its address reused since the layout was
    /// read.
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

/// The references to `alloc` (`LOGICAL_INO_V2` with `IGNORE_OFFSET`), as
/// long as the extent tree holds the data allocation `alloc` identifies
/// before and after the call.
pub(super) fn references(fd: BorrowedFd<'_>, alloc: AllocKey) -> Result<Vec<ExtentRef>, CensusGap> {
    let Some(generation) = alloc.generation else {
        return Err(CensusGap::Delayed);
    };
    let addr = AllocAddr {
        disk_bytenr: alloc.disk_bytenr,
        disk_num_bytes: alloc.disk_num_bytes,
    };
    let data = |lookup| Ok(data_generation(lookup));
    match shared::census(fd, addr, generation, data) {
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
