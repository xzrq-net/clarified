//! `BTRFS_IOC_SPACE_INFO` and `BTRFS_IOC_DEV_INFO`: how space is allocated.

use std::os::fd::BorrowedFd;

use super::uapi::{self, BtrfsIoctlDevInfoArgs, BtrfsIoctlSpaceArgs, BtrfsIoctlSpaceInfo, Pod};
use super::{Errno, FsInfo, HeaderBuf, Result, ioctl};

/// More than there are types and profiles: 3 (or 1, mixed) by 9, and the reserve.
const SPACES: usize = 64;

/// The flags (`BTRFS_BLOCK_GROUP_*`) of every type and profile that there are
/// block groups of, also empty ones. Unprivileged.
pub fn block_groups(fd: BorrowedFd<'_>) -> Result<Vec<u64>> {
    let args = BtrfsIoctlSpaceArgs {
        space_slots: SPACES as u64,
        total_spaces: 0,
    };
    let mut buf = HeaderBuf::new(args, SPACES * size_of::<BtrfsIoctlSpaceInfo>());
    // SAFETY: the header is followed by the space_slots items that it announces.
    unsafe { ioctl(fd, uapi::BTRFS_IOC_SPACE_INFO, buf.as_mut_ptr())? };
    let count = usize::try_from(buf.header().total_spaces).expect("at most space_slots");
    let flags = buf
        .payload_items::<BtrfsIoctlSpaceInfo>(count)
        .iter()
        .map(|i| i.flags);
    // (The global reserve is listed as well, but isn't one of block groups.)
    Ok(flags
        .filter(|f| f & uapi::BTRFS_SPACE_INFO_GLOBAL_RSV == 0)
        .collect())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Device {
    /// The bytes that no block group has.
    pub unallocated: u64,
    /// The filesystem that it belongs to. Zero before Linux 6.3.
    pub fsid: [u8; 16],
}

impl Device {
    /// Whether it is one of `fs`'s seed devices, which are read-only.
    pub fn is_seed_of(&self, fs: &FsInfo) -> bool {
        self.fsid != fs.fsid && self.fsid != [0; 16]
    }
}

/// The devices that are present. `max_id` as in [`FsInfo::max_device_id`].
/// Unprivileged.
pub fn devices(fd: BorrowedFd<'_>, max_id: u64) -> Result<Vec<Device>> {
    let mut devices = Vec::new();
    for devid in 1..=max_id {
        let mut args = BtrfsIoctlDevInfoArgs::zeroed();
        args.devid = devid;
        // SAFETY: args is the struct BTRFS_IOC_DEV_INFO reads and writes.
        match unsafe { ioctl(fd, uapi::BTRFS_IOC_DEV_INFO, (&raw mut args).cast()) } {
            Err(Errno::NODEV) => continue,
            other => other?,
        }
        // A missing one has no path.
        if args.path[0] != 0 {
            devices.push(Device {
                unallocated: args.total_bytes.saturating_sub(args.bytes_used),
                fsid: args.fsid,
            });
        }
    }
    Ok(devices)
}
