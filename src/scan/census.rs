//! Root mode: who references an allocation (docs/design.md "Census input").

use std::os::fd::BorrowedFd;

use crate::plan::{Census, CensusRef};
use crate::sys::uapi::{BTRFS_EXTENT_ITEM_KEY, BTRFS_EXTENT_TREE_OBJECTID};
use crate::sys::{self, Errno, ExtentItem, ExtentRef, Key, LogicalIno, Tree};

/// The generation of the data allocation `(disk_bytenr, disk_num_bytes)` in
/// the extent tree, or `None` if there is none (freed, or still a delayed
/// ref).
pub(super) fn generation(
    fd: BorrowedFd<'_>,
    disk_bytenr: u64,
    disk_num_bytes: u64,
) -> sys::Result<Option<u64>> {
    let key = Key {
        objectid: disk_bytenr,
        item_type: BTRFS_EXTENT_ITEM_KEY,
        offset: disk_num_bytes,
    };
    let mut search = sys::tree_search(fd, Tree::Id(BTRFS_EXTENT_TREE_OBJECTID), key, key);
    let Some(item) = search.next()? else {
        return Ok(None);
    };
    Ok(ExtentItem::parse(item.data)
        .filter(ExtentItem::is_data)
        .map(|e| e.generation))
}

/// The census of the allocation, which has generation `generation` (from
/// [`generation`], taken before): `LOGICAL_INO_V2` with `IGNORE_OFFSET`,
/// each reference resolved by `resolve`. Unknown if the call is truncated or
/// finds nothing (a delayed ref), or if the extent item isn't the same one
/// afterwards (freed, and the address reused).
pub(super) fn take(
    fd: BorrowedFd<'_>,
    disk_bytenr: u64,
    disk_num_bytes: u64,
    generation_before: Option<u64>,
    resolve: impl Fn(ExtentRef) -> CensusRef,
) -> sys::Result<Census> {
    if generation_before.is_none() {
        return Ok(Census::Unknown);
    }
    let refs = match sys::logical_ino_v2(fd, disk_bytenr, true) {
        Ok(LogicalIno::Complete(refs)) => refs,
        Ok(LogicalIno::Truncated { .. }) | Err(Errno::NOENT) => return Ok(Census::Unknown),
        Err(errno) => return Err(errno),
    };
    if generation(fd, disk_bytenr, disk_num_bytes)? != generation_before {
        return Ok(Census::Unknown);
    }
    Ok(Census::Listed(refs.into_iter().map(resolve).collect()))
}
