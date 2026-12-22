//! `BTRFS_IOC_GET_SUBVOL_INFO`: subvolume facts.

use std::os::fd::BorrowedFd;

use super::uapi::{self, BtrfsIoctlGetSubvolInfoArgs, Pod};
use super::{Result, ioctl};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubvolInfo {
    pub tree_id: u64,
    /// The subvolume's name in its parent directory; empty for the top level.
    pub name: Vec<u8>,
    /// Subvolume containing this one; 0 for the top level.
    pub parent_id: u64,
    /// Inode number of the directory containing this subvolume in its parent.
    pub dirid: u64,
    pub generation: u64,
    /// Root item flags (`BTRFS_ROOT_SUBVOL_*`); see [`SubvolInfo::readonly`].
    pub flags: u64,
    pub uuid: [u8; 16],
    /// All zeros unless this is a snapshot.
    pub parent_uuid: [u8; 16],
    /// All zeros unless this was received.
    pub received_uuid: [u8; 16],
    pub ctransid: u64,
    pub otransid: u64,
    pub stransid: u64,
    pub rtransid: u64,
}

impl SubvolInfo {
    /// A read-only subvolume, e.g. a `-r` snapshot. Note that FIDEDUPERANGE
    /// doesn't refuse destinations in one (fs/btrfs/reflink.c:848).
    pub fn readonly(&self) -> bool {
        self.flags & uapi::BTRFS_ROOT_SUBVOL_RDONLY != 0
    }
}

/// Describes the subvolume containing `fd`. Unprivileged.
pub fn subvol_info(fd: BorrowedFd<'_>) -> Result<SubvolInfo> {
    let mut args = BtrfsIoctlGetSubvolInfoArgs::zeroed();
    // SAFETY: args is the struct GET_SUBVOL_INFO writes.
    unsafe { ioctl(fd, uapi::BTRFS_IOC_GET_SUBVOL_INFO, (&raw mut args).cast())? };
    Ok(SubvolInfo {
        tree_id: args.treeid,
        name: until_nul(&args.name, "GET_SUBVOL_INFO name").to_vec(),
        parent_id: args.parent_id,
        dirid: args.dirid,
        generation: args.generation,
        flags: args.flags,
        uuid: args.uuid,
        parent_uuid: args.parent_uuid,
        received_uuid: args.received_uuid,
        ctransid: args.ctransid,
        otransid: args.otransid,
        stransid: args.stransid,
        rtransid: args.rtransid,
    })
}

/// The bytes before the first NUL, which the kernel always writes.
fn until_nul<'a>(bytes: &'a [u8], what: &str) -> &'a [u8] {
    let len = bytes.iter().position(|&b| b == 0);
    &bytes[..len.unwrap_or_else(|| panic!("{what} is not NUL-terminated"))]
}
