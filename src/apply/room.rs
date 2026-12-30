//! Whether the filesystem is in a state to copy in (docs/design.md "Copying").

use std::io;
use std::path::Path;

use super::Copying;
use crate::sys::uapi::{
    BTRFS_BLOCK_GROUP_DATA, BTRFS_BLOCK_GROUP_METADATA, BTRFS_BLOCK_GROUP_RAID5,
    BTRFS_BLOCK_GROUP_RAID6,
};
use crate::sys::{self, FsInfo, Spaces};

/// What about the filesystem forbids copying for now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unready {
    /// It takes this much more free space.
    Space { missing: u64 },
    /// Metadata has little room left in its block groups.
    Metadata,
    /// A copy could take more space on the devices than what it frees, though it is
    /// smaller.
    Layout(Layout),
    /// An operation is moving extents, or may resume (as sysfs calls it): one that
    /// was moved looks as if it had been freed.
    Relocating(String),
    /// Simple quotas charge an extent to the subvolume it was written in for as long as it
    /// exists.
    SimpleQuotas,
    /// sysfs doesn't tell.
    Unknown,
}

/// Why the same data can take different amounts of space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layout {
    /// Data is stored in several ways, or will be.
    Profiles,
    /// RAID5 or RAID6: parity takes a larger part of a chunk on fewer devices.
    Parity,
    /// What is on a seed device stays there.
    Seed,
}

impl Copying<'_> {
    /// What forbids copying in filesystem `fs` now, if anything.
    pub fn unready(&self, fs: &FsInfo) -> sys::Result<Option<Unready>> {
        let state = Path::new("/sys/fs/btrfs").join(fs.uuid());
        let forbidden = from_sysfs(|name| std::fs::read_to_string(state.join(name)));
        if let Some(unready) = forbidden.unwrap_or(Some(Unready::Unknown)) {
            return Ok(Some(unready));
        }
        let spaces = sys::spaces(self.dir)?;
        let devices = sys::devices(self.dir, fs.max_device_id)?;
        if let Some(layout) = uneven(&spaces, devices.iter().any(|d| d.is_seed_of(fs))) {
            return Ok(Some(Unready::Layout(layout)));
        }
        let stat = rustix::fs::fstatvfs(self.dir)?;
        let free = stat.f_bavail.saturating_mul(stat.f_frsize);
        let missing = (self.reserve + self.unconfirmed).saturating_sub(free);
        if missing > 0 {
            return Ok(Some(Unready::Space { missing }));
        }
        // By the cost sum, a group makes less metadata than the size of the
        // allocation that it retires, which is at most 128 MiB. btrfs could make another
        // block group for it, but whether it will isn't known until it has tried.
        if free_metadata(&spaces) < self.unconfirmed {
            return Ok(Some(Unready::Metadata));
        }
        Ok(None)
    }
}

/// What the directory of a filesystem in sysfs says that forbids copying, if anything. An
/// error if it doesn't tell.
fn from_sysfs(read: impl Fn(&str) -> io::Result<String>) -> io::Result<Option<Unready>> {
    let operation = read("exclusive_operation")?;
    if operation.trim() != "none" {
        return Ok(Some(Unready::Relocating(operation.trim().into())));
    }
    // There only with quotas; and before Linux 6.7, of one kind, without a mode.
    match read("qgroups/mode") {
        Ok(mode) if mode.trim() == "squota" => Ok(Some(Unready::SimpleQuotas)),
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(None),
    }
}

/// What metadata has unused in its block groups, besides what btrfs keeps for itself.
/// (Some of that may be reserved, or given back only by the next commit.)
fn free_metadata(spaces: &Spaces) -> u64 {
    (spaces.groups.iter())
        .filter(|s| s.flags & BTRFS_BLOCK_GROUP_METADATA != 0)
        .map(|s| s.total.saturating_sub(s.used))
        .sum::<u64>()
        .saturating_sub(spaces.reserve)
}

/// Why the same data could take different amounts of space, if so.
fn uneven(spaces: &Spaces, seeds: bool) -> Option<Layout> {
    // Empty ones count: a conversion that has just begun has one, for new data.
    let parity = BTRFS_BLOCK_GROUP_RAID5 | BTRFS_BLOCK_GROUP_RAID6;
    let flags = spaces.groups.iter().map(|s| s.flags);
    let mut data = flags.filter(|flags| flags & BTRFS_BLOCK_GROUP_DATA != 0);
    let first = data.next();
    if data.next().is_some() {
        Some(Layout::Profiles)
    } else if first.is_some_and(|flags| flags & parity != 0) {
        Some(Layout::Parity)
    } else {
        seeds.then_some(Layout::Seed)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::sys::Space;
    use crate::sys::uapi::BTRFS_BLOCK_GROUP_RAID1;

    fn spaces(groups: &[(u64, u64, u64)], reserve: u64) -> Spaces {
        let space = |&(flags, total, used)| Space { flags, total, used };
        Spaces {
            groups: groups.iter().map(space).collect(),
            reserve,
        }
    }

    #[test]
    fn metadata_has_what_is_neither_used_nor_reserved() {
        let mixed = BTRFS_BLOCK_GROUP_DATA | BTRFS_BLOCK_GROUP_METADATA;
        let metadata = BTRFS_BLOCK_GROUP_METADATA | BTRFS_BLOCK_GROUP_RAID1;
        let free = |groups: &[_], reserve| free_metadata(&spaces(groups, reserve));
        let data = (BTRFS_BLOCK_GROUP_DATA, 1000, 0);
        assert_eq!(free(&[data, (metadata, 100, 60)], 10), 30);
        assert_eq!(free(&[data, (metadata, 100, 60)], 50), 0);
        assert_eq!(free(&[(mixed, 100, 60)], 10), 30);
    }

    #[test]
    fn data_has_to_be_stored_in_one_way() {
        let groups = [
            (BTRFS_BLOCK_GROUP_DATA | BTRFS_BLOCK_GROUP_RAID1, 1, 0),
            (BTRFS_BLOCK_GROUP_METADATA | BTRFS_BLOCK_GROUP_RAID5, 1, 0),
            (BTRFS_BLOCK_GROUP_DATA, 0, 0),
        ];
        let uneven = |groups: &[_], seeds| uneven(&spaces(groups, 0), seeds);
        assert_eq!(uneven(&groups, false), Some(Layout::Profiles));
        assert_eq!(uneven(&groups[..2], false), None);
        assert_eq!(uneven(&groups[1..], true), Some(Layout::Seed));
        let parity = [(BTRFS_BLOCK_GROUP_DATA | BTRFS_BLOCK_GROUP_RAID6, 1, 0)];
        assert_eq!(uneven(&parity, false), Some(Layout::Parity));
    }

    #[test]
    fn sysfs_has_to_tell_of_operations_and_quotas() {
        let files = std::cell::RefCell::new(BTreeMap::new());
        let write = |name: &str, text: &str| {
            files.borrow_mut().insert(name.to_owned(), text.to_owned());
        };
        let read = |name: &str| {
            let text = files.borrow().get(name).cloned();
            text.ok_or(io::Error::from(io::ErrorKind::NotFound))
        };
        let told = || from_sysfs(read);
        assert!(told().is_err());
        write("exclusive_operation", "balance paused\n");
        let paused = Unready::Relocating("balance paused".into());
        assert_eq!(told().unwrap(), Some(paused));
        write("exclusive_operation", "none\n");
        assert_eq!(told().unwrap(), None);
        write("qgroups/mode", "qgroup\n");
        assert_eq!(told().unwrap(), None);
        write("qgroups/mode", "squota\n");
        assert_eq!(told().unwrap(), Some(Unready::SimpleQuotas));
    }
}
