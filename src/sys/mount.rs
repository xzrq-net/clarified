//! `statmount(2)`: which filesystem instance a mount shows.

use super::uapi::{self, MntIdReq, StatmountHead};
use super::{Errno, Result, last_errno};

/// A mounted filesystem instance (`struct super_block`). Two mounts show the
/// same filesystem exactly when their superblocks are equal: the device
/// number is unique among live superblocks (btrfs takes an anonymous one,
/// `set_anon_super_fc`), so compare superblocks of mounts that are held
/// (by an open fd on them) while comparing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Superblock {
    pub dev: u64,
    /// `f_type` / `..._SUPER_MAGIC`.
    pub magic: u64,
}

/// A mount, as `statmount` describes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MountInfo {
    pub superblock: Superblock,
    /// It has an ID mapping (`MOUNT_ATTR_IDMAP`): owners seen through it
    /// are not the filesystem's own.
    pub idmapped: bool,
}

/// Describes mount `mnt_id` (a unique mount id, as from statx).
/// Unprivileged for mounts in the caller's mount namespace that are
/// reachable from its root (`EPERM` otherwise, fs/namespace.c:5766);
/// `ENOENT` if no such mount.
pub fn mount_info(mnt_id: u64) -> Result<MountInfo> {
    let wanted = uapi::STATMOUNT_SB_BASIC | uapi::STATMOUNT_MNT_BASIC;
    let req = MntIdReq {
        size: uapi::MNT_ID_REQ_SIZE_VER0,
        mnt_fd: 0,
        mnt_id,
        param: wanted,
    };
    // 8-aligned, the size of the fixed part; no strings are requested.
    let mut buf = [0u64; uapi::STATMOUNT_SIZE / 8];
    // SAFETY: req is a complete mnt_id_req of the size it states; buf has
    // room for the fixed part of struct statmount, all the kernel writes
    // when no string fields are requested. Integers are widened to long.
    let ret = unsafe {
        libc::syscall(
            uapi::SYS_STATMOUNT,
            &raw const req,
            buf.as_mut_ptr(),
            uapi::STATMOUNT_SIZE as libc::c_long,
            0 as libc::c_long,
        )
    };
    if ret < 0 {
        return Err(last_errno());
    }
    // SAFETY: buf is 8-aligned and larger than StatmountHead, which is Pod
    // (any bytes are a valid value).
    let head = unsafe { buf.as_ptr().cast::<StatmountHead>().read() };
    if head.mask & wanted != wanted {
        return Err(Errno::OPNOTSUPP);
    }
    Ok(MountInfo {
        superblock: Superblock {
            dev: rustix::fs::makedev(head.sb_dev_major, head.sb_dev_minor),
            magic: head.sb_magic,
        },
        idmapped: head.mnt_attr & uapi::MOUNT_ATTR_IDMAP != 0,
    })
}
