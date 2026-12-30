//! `BTRFS_IOC_SPACE_INFO` and `BTRFS_IOC_DEV_INFO`: how space is allocated.

use std::os::fd::BorrowedFd;

use super::uapi::{self, BtrfsIoctlDevInfoArgs, BtrfsIoctlSpaceArgs, BtrfsIoctlSpaceInfo, Pod};
use super::{Errno, HeaderBuf, Result, ioctl};

/// The block groups of one type and profile, summed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Space {
    /// `BTRFS_BLOCK_GROUP_*`, or `BTRFS_SPACE_INFO_GLOBAL_RSV` for the global
    /// reserve, which is part of the metadata.
    pub flags: u64,
    pub total: u64,
    pub used: u64,
}

/// More than there are types and profiles: 3 (or 1, mixed) by 9, and the reserve.
const SPACES: usize = 64;

/// Unprivileged. In bytes of data or metadata, however often each is stored.
pub fn spaces(fd: BorrowedFd<'_>) -> Result<Vec<Space>> {
    let args = BtrfsIoctlSpaceArgs {
        space_slots: SPACES as u64,
        total_spaces: 0,
    };
    let mut buf = HeaderBuf::new(args, SPACES * size_of::<BtrfsIoctlSpaceInfo>());
    // SAFETY: the header is followed by the space_slots items that it announces.
    unsafe { ioctl(fd, uapi::BTRFS_IOC_SPACE_INFO, buf.as_mut_ptr())? };
    let count = usize::try_from(buf.header().total_spaces).expect("at most space_slots");
    let items = buf.payload_items::<BtrfsIoctlSpaceInfo>(count).iter();
    Ok(items
        .map(|i| Space {
            flags: i.flags,
            total: i.total_bytes,
            used: i.used_bytes,
        })
        .collect())
}

/// The bytes that no block group has, for each present device of filesystem `fsid`
/// (its seed devices, which are read-only, have another). `max_id` as in
/// [`super::FsInfo::max_device_id`]. Unprivileged.
pub fn unallocated(fd: BorrowedFd<'_>, fsid: [u8; 16], max_id: u64) -> Result<Vec<u64>> {
    let mut free = Vec::new();
    for devid in 1..=max_id {
        let mut args = BtrfsIoctlDevInfoArgs::zeroed();
        args.devid = devid;
        // SAFETY: args is the struct BTRFS_IOC_DEV_INFO reads and writes.
        match unsafe { ioctl(fd, uapi::BTRFS_IOC_DEV_INFO, (&raw mut args).cast()) } {
            Err(Errno::NODEV) => continue,
            other => other?,
        }
        // Kernels before 6.3 leave the fsid as it was. A missing device has no path.
        if (args.fsid == fsid || args.fsid == [0; 16]) && args.path[0] != 0 {
            free.push(args.total_bytes.saturating_sub(args.bytes_used));
        }
    }
    Ok(free)
}
