//! Root mode: who references an allocation (docs/design.md "Census input").

use std::os::fd::BorrowedFd;

use super::layout::{AllocKey, alloc_generation};
use crate::sys::{self, Errno, ExtentRef, LogicalIno};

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

/// The references to `alloc` (`LOGICAL_INO_V2` with `IGNORE_OFFSET`), as
/// long as the extent tree holds the allocation `alloc` identifies before
/// and after the call.
pub(super) fn references(fd: BorrowedFd<'_>, alloc: AllocKey) -> Result<Vec<ExtentRef>, CensusGap> {
    let Some(generation) = alloc.generation else {
        return Err(CensusGap::Delayed);
    };
    let still_there = || match alloc_generation(fd, alloc.disk_bytenr, alloc.disk_num_bytes) {
        Ok(Some(g)) if g == generation => Ok(()),
        Ok(Some(_)) => Err(CensusGap::Reallocated),
        Ok(None) => Err(CensusGap::Delayed),
        Err(errno) => Err(CensusGap::Error(errno)),
    };
    still_there()?;
    let refs = match sys::logical_ino_v2(fd, alloc.disk_bytenr, true) {
        Ok(LogicalIno::Complete(refs)) => refs,
        Ok(LogicalIno::Truncated { .. }) => return Err(CensusGap::Truncated),
        Err(Errno::NOENT) => return Err(CensusGap::Delayed),
        Err(errno) => return Err(CensusGap::Error(errno)),
    };
    still_there()?;
    Ok(refs)
}
