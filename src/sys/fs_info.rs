//! `BTRFS_IOC_FS_INFO`: filesystem geometry and checksum algorithm.

use std::os::fd::BorrowedFd;

use super::uapi::{self, BtrfsIoctlFsInfoArgs, Pod};
use super::{Errno, Result, ioctl};

/// The data checksum algorithm (`btrfs_csums`, fs/btrfs/fs.c:12-17, lists the kernel's).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CsumType {
    Crc32c,
    XxHash64,
    Sha256,
    Blake2b,
    /// A type this code doesn't know. Treat its csums as opaque.
    Other(u16),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FsInfo {
    pub fsid: [u8; 16],
    pub metadata_uuid: [u8; 16],
    pub num_devices: u64,
    pub max_device_id: u64,
    pub nodesize: u32,
    pub sectorsize: u32,
    pub csum_type: CsumType,
    /// Bytes per data csum: one csum covers one sector.
    pub csum_size: u16,
    /// `fs_info->generation` at the call: the id of the running transaction,
    /// or of the last committed one when none is running. It advances when a
    /// transaction *starts* (fs/btrfs/transaction.c:393), so it is not a
    /// committed state.
    pub generation: u64,
}

impl FsInfo {
    /// The filesystem uuid (`fsid`) as `blkid` and `btrfs filesystem show`
    /// print it: lowercase hex, `8-4-4-4-12`.
    pub fn uuid(&self) -> String {
        let hex: String = self.fsid.iter().map(|b| format!("{b:02x}")).collect();
        let (a, rest) = hex.split_at(8);
        let (b, rest) = rest.split_at(4);
        let (c, rest) = rest.split_at(4);
        let (d, e) = rest.split_at(4);
        format!("{a}-{b}-{c}-{d}-{e}")
    }
}

/// Queries the filesystem `fd` lives on. Unprivileged.
///
/// Kernels too old to report the csum algorithm (before 5.5; they also lack
/// every newer ioctl this crate needs) yield `Errno::NOTTY`, as if FS_INFO
/// itself were missing.
pub fn fs_info(fd: BorrowedFd<'_>) -> Result<FsInfo> {
    let wanted = uapi::BTRFS_FS_INFO_FLAG_CSUM_INFO
        | uapi::BTRFS_FS_INFO_FLAG_GENERATION
        | uapi::BTRFS_FS_INFO_FLAG_METADATA_UUID;
    let mut args = BtrfsIoctlFsInfoArgs::zeroed();
    args.flags = wanted;
    // SAFETY: args is the struct BTRFS_IOC_FS_INFO reads and writes.
    unsafe { ioctl(fd, uapi::BTRFS_IOC_FS_INFO, (&raw mut args).cast())? };

    // The kernel echoes back the flags it understood (ioctl.c:2724-2738).
    if args.flags & wanted != wanted {
        return Err(Errno::NOTTY);
    }
    let csum_type = match args.csum_type {
        uapi::BTRFS_CSUM_TYPE_CRC32 => CsumType::Crc32c,
        uapi::BTRFS_CSUM_TYPE_XXHASH => CsumType::XxHash64,
        uapi::BTRFS_CSUM_TYPE_SHA256 => CsumType::Sha256,
        uapi::BTRFS_CSUM_TYPE_BLAKE2 => CsumType::Blake2b,
        other => CsumType::Other(other),
    };
    assert!(
        args.sectorsize.is_power_of_two() && args.csum_size > 0,
        "BTRFS_IOC_FS_INFO: implausible sectorsize {} / csum_size {}",
        args.sectorsize,
        args.csum_size
    );
    Ok(FsInfo {
        fsid: args.fsid,
        metadata_uuid: args.metadata_uuid,
        num_devices: args.num_devices,
        max_device_id: args.max_id,
        nodesize: args.nodesize,
        sectorsize: args.sectorsize,
        csum_type,
        csum_size: args.csum_size,
        generation: args.generation,
    })
}
