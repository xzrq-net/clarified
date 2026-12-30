//! Whether the filesystem is in a state to copy in (docs/design.md "Copying").

use std::path::Path;

use super::Copying;
use crate::sys::uapi::{
    BTRFS_BLOCK_GROUP_DATA, BTRFS_BLOCK_GROUP_METADATA, BTRFS_BLOCK_GROUP_RAID1,
    BTRFS_BLOCK_GROUP_RAID1C3, BTRFS_BLOCK_GROUP_RAID1C4, BTRFS_BLOCK_GROUP_RAID5,
    BTRFS_BLOCK_GROUP_RAID6, BTRFS_BLOCK_GROUP_RAID10, BTRFS_SPACE_INFO_GLOBAL_RSV,
};
use crate::sys::{self, FsInfo, Space};

/// What about the filesystem forbids copying for now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unready {
    /// It takes this much more free space.
    Space { missing: u64 },
    /// Metadata has little room, and there is no space to give it more.
    Metadata,
    /// The data is stored in several profiles, so a copy may take more space on the
    /// devices than what it frees, though it is smaller.
    Profiles,
    /// An operation is moving extents, or may resume (as sysfs calls it): one that
    /// was moved looks as if it had been freed.
    Relocating(String),
    /// sysfs doesn't tell whether one is.
    Unknown,
}

impl Copying<'_> {
    /// What forbids copying in filesystem `fs` now, if anything.
    pub fn unready(&self, fs: &FsInfo) -> sys::Result<Option<Unready>> {
        let state = Path::new("/sys/fs/btrfs").join(fs.uuid());
        match std::fs::read_to_string(state.join("exclusive_operation")) {
            Ok(operation) if operation.trim() == "none" => {}
            Ok(operation) => return Ok(Some(Unready::Relocating(operation.trim().into()))),
            Err(_) => return Ok(Some(Unready::Unknown)),
        }
        let spaces = sys::spaces(self.dir)?;
        if several_profiles(&spaces) {
            return Ok(Some(Unready::Profiles));
        }
        let stat = rustix::fs::fstatvfs(self.dir)?;
        let free = stat.f_bavail.saturating_mul(stat.f_frsize);
        let missing = (self.reserve + self.unconfirmed).saturating_sub(free);
        if missing > 0 {
            return Ok(Some(Unready::Space { missing }));
        }
        // By the cost sum, a group makes less metadata than the size of the
        // allocation that it retires, which is at most 128 MiB.
        if metadata_free(&spaces) < self.unconfirmed {
            let devices = sys::unallocated(self.dir, fs.fsid, fs.max_device_id)?;
            if !can_grow(&spaces, &devices, self.reserve) {
                return Ok(Some(Unready::Metadata));
            }
        }
        Ok(None)
    }
}

fn several_profiles(spaces: &[Space]) -> bool {
    // (Empty block groups are left over from mkfs or a conversion.)
    let data = |s: &&Space| s.flags & BTRFS_BLOCK_GROUP_DATA != 0 && s.used > 0;
    spaces.iter().filter(data).count() > 1
}

/// What is free in the metadata block groups, without the global reserve, which
/// btrfs keeps for getting out of trouble.
fn metadata_free(spaces: &[Space]) -> u64 {
    let of = |flag: u64| spaces.iter().filter(move |s| s.flags & flag != 0);
    let free: u64 = (of(BTRFS_BLOCK_GROUP_METADATA))
        .map(|s| s.total.saturating_sub(s.used))
        .sum();
    let reserve: u64 = of(BTRFS_SPACE_INFO_GLOBAL_RSV).map(|s| s.total).sum();
    free.saturating_sub(reserve)
}

/// Whether there is space for both a data and a metadata chunk, on as many devices
/// as the latter takes. A chunk takes at most `stripe` of a device, or twice that
/// if both copies are on it.
fn can_grow(spaces: &[Space], unallocated: &[u64], stripe: u64) -> bool {
    let devices = |s: &Space| match s.flags {
        f if f & BTRFS_BLOCK_GROUP_RAID1C4 != 0 => 4,
        f if f & (BTRFS_BLOCK_GROUP_RAID1C3 | BTRFS_BLOCK_GROUP_RAID6) != 0 => 3,
        f if f & (BTRFS_BLOCK_GROUP_RAID1 | BTRFS_BLOCK_GROUP_RAID10) != 0 => 2,
        f if f & BTRFS_BLOCK_GROUP_RAID5 != 0 => 2,
        _ => 1,
    };
    let metadata = |s: &&Space| s.flags & BTRFS_BLOCK_GROUP_METADATA != 0;
    let needed = spaces.iter().filter(metadata).map(devices).max();
    let with_space = unallocated.iter().filter(|&&free| free >= 4 * stripe);
    with_space.count() >= needed.unwrap_or(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1 << 30;

    fn space(flags: u64, total: u64, used: u64) -> Space {
        Space { flags, total, used }
    }

    #[test]
    fn metadata_needs_room_on_enough_devices() {
        let mirrored = BTRFS_BLOCK_GROUP_METADATA | BTRFS_BLOCK_GROUP_RAID1;
        let spaces = [
            space(BTRFS_BLOCK_GROUP_DATA, 9 * GIB, 5 * GIB),
            space(mirrored, GIB, GIB / 2),
            space(BTRFS_SPACE_INFO_GLOBAL_RSV, GIB / 4, 0),
        ];
        assert_eq!(metadata_free(&spaces), GIB / 4);
        assert!(can_grow(&spaces, &[4 * GIB, GIB, 4 * GIB], GIB));
        assert!(!can_grow(&spaces, &[900 * GIB, 4 * GIB - 1], GIB));
        assert!(can_grow(&spaces[..1], &[4 * GIB], GIB));
    }

    #[test]
    fn only_profiles_in_use_count() {
        let spaces = |used| {
            [
                space(BTRFS_BLOCK_GROUP_DATA, GIB, used),
                space(BTRFS_BLOCK_GROUP_DATA | BTRFS_BLOCK_GROUP_RAID1, GIB, 7),
                space(BTRFS_BLOCK_GROUP_METADATA, GIB, 7),
            ]
        };
        assert!(!several_profiles(&spaces(0)));
        assert!(several_profiles(&spaces(1)));
    }
}
