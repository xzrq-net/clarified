//! Whether the filesystem is in a state to copy in (docs/design.md "Copying").

use std::io;
use std::path::Path;

use super::Copying;
use crate::sys::uapi::{
    BTRFS_BLOCK_GROUP_DATA, BTRFS_BLOCK_GROUP_METADATA, BTRFS_BLOCK_GROUP_RAID1,
    BTRFS_BLOCK_GROUP_RAID1C3, BTRFS_BLOCK_GROUP_RAID1C4, BTRFS_BLOCK_GROUP_RAID5,
    BTRFS_BLOCK_GROUP_RAID6, BTRFS_BLOCK_GROUP_RAID10,
};
use crate::sys::{self, FsInfo};

/// What about the filesystem forbids copying for now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unready {
    /// It takes this much more free space.
    Space { missing: u64 },
    /// Metadata has little room, and may not get more.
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
        let known = from_sysfs(|name| std::fs::read_to_string(state.join(name)))
            .unwrap_or(Err(Unready::Unknown));
        let metadata = match known {
            Ok(free) => free,
            Err(unready) => return Ok(Some(unready)),
        };
        let spaces = sys::block_groups(self.dir)?;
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
        // allocation that it retires, which is at most 128 MiB.
        let unallocated: Vec<u64> = devices.iter().map(|d| d.unallocated).collect();
        if metadata < self.unconfirmed && !can_grow(&spaces, &unallocated, self.reserve) {
            return Ok(Some(Unready::Metadata));
        }
        Ok(None)
    }
}

/// What the directory of a filesystem in sysfs tells: how much metadata is free, or
/// what forbids copying. An error if it doesn't.
fn from_sysfs(read: impl Fn(&str) -> io::Result<String>) -> io::Result<Result<u64, Unready>> {
    let operation = read("exclusive_operation")?;
    if operation.trim() != "none" {
        return Ok(Err(Unready::Relocating(operation.trim().into())));
    }
    // There only with quotas; and before Linux 6.7, of one kind, without a mode.
    match read("qgroups/mode") {
        Ok(mode) if mode.trim() == "squota" => return Ok(Err(Unready::SimpleQuotas)),
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    // One of the two, by whether data has block groups of its own.
    let kind = match read("allocation/metadata/total_bytes") {
        Err(error) if error.kind() == io::ErrorKind::NotFound => "mixed",
        _ => "metadata",
    };
    let bytes = |name: &str| {
        let text = read(&format!("allocation/{kind}/{name}"))?;
        text.trim().parse::<u64>().map_err(io::Error::other)
    };
    // As btrfs counts (`btrfs_space_info_used`, fs/btrfs/space-info.h). What may be
    // used includes the global reserve.
    let mut free = bytes("total_bytes")?;
    for taken in [
        "bytes_used",
        "bytes_reserved",
        "bytes_pinned",
        "bytes_readonly",
        "bytes_zone_unusable",
        "bytes_may_use",
    ] {
        free = free.saturating_sub(bytes(taken)?);
    }
    Ok(Ok(free))
}

/// `groups`: the flags of every type and profile that there are block groups of.
fn uneven(groups: &[u64], seeds: bool) -> Option<Layout> {
    // Empty ones count: a conversion that has just begun has one, for new data.
    let data = |flags: &&u64| **flags & BTRFS_BLOCK_GROUP_DATA != 0;
    let parity = BTRFS_BLOCK_GROUP_RAID5 | BTRFS_BLOCK_GROUP_RAID6;
    let mut data = groups.iter().filter(data);
    let first = data.next();
    if data.next().is_some() {
        Some(Layout::Profiles)
    } else if first.is_some_and(|flags| flags & parity != 0) {
        Some(Layout::Parity)
    } else {
        seeds.then_some(Layout::Seed)
    }
}

/// Whether there is space for both a data and a metadata chunk, on as many devices
/// as the latter takes. A chunk takes at most `stripe` of a device, or twice that
/// if both copies are on it.
fn can_grow(groups: &[u64], unallocated: &[u64], stripe: u64) -> bool {
    let devices = |flags: &u64| match *flags {
        f if f & BTRFS_BLOCK_GROUP_RAID1C4 != 0 => 4,
        f if f & (BTRFS_BLOCK_GROUP_RAID1C3 | BTRFS_BLOCK_GROUP_RAID6) != 0 => 3,
        f if f & (BTRFS_BLOCK_GROUP_RAID1 | BTRFS_BLOCK_GROUP_RAID10) != 0 => 2,
        f if f & BTRFS_BLOCK_GROUP_RAID5 != 0 => 2,
        _ => 1,
    };
    let metadata = |flags: &&u64| **flags & BTRFS_BLOCK_GROUP_METADATA != 0;
    let needed = groups.iter().filter(metadata).map(devices).max();
    let with_space = unallocated.iter().filter(|&&free| free >= 4 * stripe);
    with_space.count() >= needed.unwrap_or(1)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    const GIB: u64 = 1 << 30;

    #[test]
    fn metadata_grows_on_enough_devices() {
        let spaces = [
            BTRFS_BLOCK_GROUP_DATA,
            BTRFS_BLOCK_GROUP_METADATA | BTRFS_BLOCK_GROUP_RAID1,
        ];
        assert!(can_grow(&spaces, &[4 * GIB, GIB, 4 * GIB], GIB));
        assert!(!can_grow(&spaces, &[900 * GIB, 4 * GIB - 1], GIB));
        assert!(can_grow(&spaces[..1], &[4 * GIB], GIB));
    }

    #[test]
    fn data_has_to_be_stored_in_one_way() {
        let spaces = [
            BTRFS_BLOCK_GROUP_DATA | BTRFS_BLOCK_GROUP_RAID1,
            BTRFS_BLOCK_GROUP_METADATA | BTRFS_BLOCK_GROUP_RAID5,
            BTRFS_BLOCK_GROUP_DATA,
        ];
        assert_eq!(uneven(&spaces, false), Some(Layout::Profiles));
        assert_eq!(uneven(&spaces[..2], false), None);
        assert_eq!(uneven(&spaces[1..], true), Some(Layout::Seed));
        let parity = [BTRFS_BLOCK_GROUP_DATA | BTRFS_BLOCK_GROUP_RAID6];
        assert_eq!(uneven(&parity, false), Some(Layout::Parity));
    }

    #[test]
    fn sysfs_has_to_tell_everything() {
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
        assert_eq!(
            told().unwrap(),
            Err(Unready::Relocating("balance paused".into()))
        );
        write("exclusive_operation", "none\n");
        for (i, name) in [
            "bytes_used",
            "bytes_reserved",
            "bytes_pinned",
            "bytes_readonly",
            "bytes_zone_unusable",
        ]
        .iter()
        .enumerate()
        {
            write(
                &format!("allocation/metadata/{name}"),
                &format!("{}\n", 1 << i),
            );
        }
        write("allocation/metadata/total_bytes", "100\n");
        assert!(told().is_err());
        write("allocation/metadata/bytes_may_use", "32\n");
        assert_eq!(told().unwrap(), Ok(100 - 63));
        write("allocation/metadata/bytes_may_use", "1600\n");
        assert_eq!(told().unwrap(), Ok(0));
        write("qgroups/mode", "qgroup\n");
        assert_eq!(told().unwrap(), Ok(0));
        write("qgroups/mode", "squota\n");
        assert_eq!(told().unwrap(), Err(Unready::SimpleQuotas));
    }
}
