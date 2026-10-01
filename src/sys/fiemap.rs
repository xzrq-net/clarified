//! `FS_IOC_FIEMAP`: a file's logical-to-physical extent map.

use std::fmt;
use std::os::fd::BorrowedFd;

use super::uapi::{self, Fiemap};
use super::{Errno, HeaderBuf, Result, ioctl};

/// `fe_flags` of one extent (`include/uapi/linux/fiemap.h`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct FiemapFlags(pub u32);

impl FiemapFlags {
    pub const LAST: u32 = 0x1;
    pub const UNKNOWN: u32 = 0x2;
    pub const DELALLOC: u32 = 0x4;
    pub const ENCODED: u32 = 0x8;
    pub const DATA_ENCRYPTED: u32 = 0x80;
    pub const NOT_ALIGNED: u32 = 0x100;
    pub const DATA_INLINE: u32 = 0x200;
    pub const DATA_TAIL: u32 = 0x400;
    pub const UNWRITTEN: u32 = 0x800;
    pub const MERGED: u32 = 0x1000;
    pub const SHARED: u32 = 0x2000;

    pub fn contains(self, flag: u32) -> bool {
        self.0 & flag == flag
    }
}

impl fmt::Debug for FiemapFlags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FiemapFlags({:#x})", self.0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FiemapExtent {
    pub logical: u64,
    /// For `ENCODED` (compressed) extents, the start of the allocation; the
    /// lengths are logical either way.
    pub physical: u64,
    pub length: u64,
    pub flags: FiemapFlags,
}

/// The extents overlapping `[start, start + len)`, in file order; holes are
/// absent. Use `len = u64::MAX` for "to the end".
///
/// Always passes `FIEMAP_FLAG_SYNC`, which writes back dirty data first:
/// delalloc ranges carry no sharing information.
///
/// The result comes from a single ioctl call, never stitched from several:
/// btrfs walks the file holding the inode lock shared (`btrfs_fiemap`,
/// fs/btrfs/fiemap.c:908-925), which keeps out buffered writes, reflinks and
/// dedupes into this file for the whole walk. Direct-IO overwrites inside EOF
/// take the lock shared too and mmap writeback takes none, so neither is kept
/// out; callers bracket to know whether the file changed. To get there without a
/// fixed cap, the extents are first counted, then fetched with room to spare;
/// if the file gained extents in between, the fetch is retried with more room.
///
/// btrfs reports extents with properties that are easy to misread:
/// - entries contiguous both logically and physically and with the same
///   flags are merged, regardless of extent boundaries (fiemap.c:221-236);
/// - the first extent may start before `start` (it is not clipped);
/// - `SHARED` is computed per allocation (`btrfs_is_data_extent_shared`).
pub fn fiemap(fd: BorrowedFd<'_>, start: u64, len: u64) -> Result<Vec<FiemapExtent>> {
    // Counting mode (fm_extent_count == 0) skips the SHARED check, so it is
    // cheap, but entries merge differently without SHARED: the count is a
    // starting point, not a bound.
    let (counted, _) = fiemap_call(fd, start, len, 0)?;
    let mut capacity = counted.saturating_add(counted / 4).saturating_add(16);
    loop {
        capacity = capacity.min(uapi::FIEMAP_MAX_EXTENTS);
        let (mapped, extents) = fiemap_call(fd, start, len, capacity)?;
        // The kernel only stops before the end of the range when the buffer
        // is full (fiemap_fill_next_extent, fs/ioctl.c:111-152), or after the
        // extent flagged LAST.
        let ends_at_last = extents
            .last()
            .is_some_and(|e| e.flags.contains(FiemapFlags::LAST));
        if mapped < capacity || ends_at_last {
            return Ok(extents);
        }
        if capacity == uapi::FIEMAP_MAX_EXTENTS {
            // ~76M extents: more than one call can return.
            return Err(Errno::OVERFLOW);
        }
        capacity = capacity.saturating_mul(2);
    }
}

/// Writes back the whole file's dirty data and waits for its ordered extents
/// to complete, so its file extent items cover everything written before the
/// call: FIEMAP with `FIEMAP_FLAG_SYNC` in counting mode, which skips the
/// `SHARED` checks (`btrfs_fiemap`, fs/btrfs/fiemap.c:889-919; the second wait
/// also catches async compression). The writeback and the waits cover the
/// whole file whatever range is asked (`fiemap_prep`, fs/ioctl.c:193), so
/// only the first byte is counted: the cost doesn't grow with the file's
/// extent count.
pub fn sync_extents(fd: BorrowedFd<'_>) -> Result<()> {
    fiemap_call(fd, 0, 1, 0).map(drop)
}

/// One FIEMAP call with room for `capacity` extents. Returns the kernel's
/// `fm_mapped_extents` and the extents written (none in counting mode).
fn fiemap_call(
    fd: BorrowedFd<'_>,
    start: u64,
    len: u64,
    capacity: u32,
) -> Result<(u32, Vec<FiemapExtent>)> {
    let header = Fiemap {
        fm_start: start,
        fm_length: len,
        fm_flags: uapi::FIEMAP_FLAG_SYNC,
        fm_extent_count: capacity,
        ..Default::default()
    };
    let slots = capacity as usize;
    let mut buf = HeaderBuf::new(header, slots * size_of::<uapi::FiemapExtent>());
    // SAFETY: buf holds a struct fiemap followed by fm_extent_count extents.
    unsafe { ioctl(fd, uapi::FS_IOC_FIEMAP, buf.as_mut_ptr())? };

    let mapped = buf.header().fm_mapped_extents;
    if capacity == 0 {
        return Ok((mapped, Vec::new()));
    }
    assert!(
        mapped <= capacity,
        "FIEMAP: mapped {mapped} extents into {capacity} slots"
    );
    let extents = buf.payload_items::<uapi::FiemapExtent>(mapped as usize);
    let extents = extents.iter().map(|e| FiemapExtent {
        logical: e.fe_logical,
        physical: e.fe_physical,
        length: e.fe_length,
        flags: FiemapFlags(e.fe_flags),
    });
    Ok((mapped, extents.collect()))
}
