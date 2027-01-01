//! `statmount(2)` and `listmount(2)`: which filesystem instance a mount shows,
//! and what is mounted on it.

use std::collections::HashSet;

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
    // No strings are requested: the fixed part is all there is.
    let mut buf = [0u64; uapi::STATMOUNT_SIZE / 8];
    let head = statmount(mnt_id, wanted, &mut buf)?;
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

/// The names of the directory entries of mount `mnt_id` that something is
/// mounted on now, wherever in it they are; `None` if one of them can't be
/// told: the kernel gives a mount point as a path from the caller's root, and
/// has none for one outside of it (in a chroot, say).
///
/// Names rather than paths, because a path says where a mount point is only
/// until a directory above it is renamed, and leads elsewhere if that is
/// mounted over.
pub fn mounted_on(mnt_id: u64) -> Result<Option<HashSet<Vec<u8>>>> {
    let mut names = HashSet::new();
    for id in mounts_below(mnt_id)? {
        match mount_point(id) {
            Ok((parent, _)) if parent != mnt_id => {}
            // "/" is the caller's root itself, whose name isn't told.
            Ok((_, path)) => match path.as_deref().and_then(last_name) {
                Some(name) => {
                    names.insert(name.to_vec());
                }
                None => return Ok(None),
            },
            // Unmounted since.
            Err(Errno::NOENT) => {}
            Err(errno) => return Err(errno),
        }
    }
    Ok(Some(names))
}

/// The mounts of the same filesystem as mount `mnt_id` that are below it, at any
/// depth and also below other filesystems: their ids, and their mount points as
/// paths from the caller's root. Without those outside of that root.
pub fn same_filesystem_below(mnt_id: u64) -> Result<Vec<(u64, Vec<u8>)>> {
    let superblock = mount_info(mnt_id)?.superblock;
    let mut found = Vec::new();
    for id in mounts_below(mnt_id)? {
        let path = match mount_info(id) {
            Ok(info) if info.superblock != superblock => continue,
            Ok(_) => mount_point(id).map(|(_, path)| path),
            Err(errno) => Err(errno),
        };
        match path {
            Ok(Some(path)) => found.push((id, path)),
            // Unmounted since.
            Ok(None) | Err(Errno::NOENT) => {}
            Err(errno) => return Err(errno),
        }
    }
    Ok(found)
}

/// The ids of the mounts below mount `mnt_id`, at any depth.
fn mounts_below(mnt_id: u64) -> Result<Vec<u64>> {
    let mut all = Vec::new();
    loop {
        let mut below = [0; 512];
        let found = listmount(mnt_id, all.last().copied().unwrap_or(0), &mut below)?;
        all.extend(&below[..found]);
        if found < below.len() {
            return Ok(all);
        }
    }
}

/// The last component of a path, if it has one.
fn last_name(path: &[u8]) -> Option<&[u8]> {
    path.rsplit(|&b| b == b'/')
        .next()
        .filter(|name| !name.is_empty())
}

/// The mount that `mnt_id` is mounted on, and the path of its mount point, if
/// the caller can be told.
fn mount_point(mnt_id: u64) -> Result<(u64, Option<Vec<u8>>)> {
    let wanted = uapi::STATMOUNT_MNT_BASIC | uapi::STATMOUNT_MNT_POINT;
    let (head, buf) = statmount_with_strings(mnt_id, wanted)?;
    if head.mask & uapi::STATMOUNT_MNT_BASIC == 0 {
        return Err(Errno::OPNOTSUPP);
    }
    // Raw bytes: the kernel escapes none (`statmount_mnt_point`).
    let path = (head.mask & uapi::STATMOUNT_MNT_POINT != 0).then(|| string(&buf, head.mnt_point));
    Ok((head.mnt_parent_id, path))
}

/// Whether the btrfs filesystem of mount `mnt_id` is mounted so that new files get no
/// checksums (`nodatasum`, or `nodatacow`, which implies it). It holds for all mounts
/// of the filesystem.
pub fn without_datasum(mnt_id: u64) -> Result<bool> {
    let (head, buf) = statmount_with_strings(mnt_id, uapi::STATMOUNT_MNT_OPTS)?;
    // Not set either if there are no options to show; btrfs always shows some.
    if head.mask & uapi::STATMOUNT_MNT_OPTS == 0 {
        return Err(Errno::OPNOTSUPP);
    }
    Ok(shows_nodatasum(&string(&buf, head.mnt_opts)))
}

/// The options come as in /proc/self/mounts, `subvol=` last (`btrfs_show_options`,
/// fs/btrfs/super.c). That is a path, in which commas aren't escaped.
fn shows_nodatasum(options: &[u8]) -> bool {
    (options.split(|&b| b == b','))
        .take_while(|option| !option.starts_with(b"subvol="))
        .any(|option| matches!(option, b"nodatasum" | b"nodatacow"))
}

/// The string at `offset` of those that follow the fixed part.
fn string(buf: &[u64], offset: u32) -> Vec<u8> {
    let bytes = buf.iter().flat_map(|word| word.to_ne_bytes());
    let string = bytes.skip(uapi::STATMOUNT_SIZE + offset as usize);
    string.take_while(|&b| b != 0).collect()
}

/// `statmount(mnt_id, wanted)`, with a buffer large enough for the strings wanted.
fn statmount_with_strings(mnt_id: u64, wanted: u64) -> Result<(StatmountHead, Vec<u64>)> {
    let mut buf = vec![0u64; (uapi::STATMOUNT_SIZE + 512) / 8];
    loop {
        match statmount(mnt_id, wanted, &mut buf) {
            // A path can be longer than PATH_MAX.
            Err(Errno::OVERFLOW) if buf.len() < 1 << 20 => buf = vec![0; buf.len() * 2],
            head => return Ok((head?, buf)),
        }
    }
}

/// `statmount(mnt_id, wanted)` into `buf`, which must have room for the fixed
/// part. `EOVERFLOW` if the strings wanted don't fit after it.
fn statmount(mnt_id: u64, wanted: u64, buf: &mut [u64]) -> Result<StatmountHead> {
    assert!(size_of_val(buf) >= uapi::STATMOUNT_SIZE);
    let req = MntIdReq {
        size: uapi::MNT_ID_REQ_SIZE_VER0,
        mnt_fd: 0,
        mnt_id,
        param: wanted,
    };
    // SAFETY: req is a complete mnt_id_req of the size it states; the kernel
    // writes at most the bytes of buf it is told of. Integers are widened to
    // long.
    let ret = unsafe {
        libc::syscall(
            uapi::SYS_STATMOUNT,
            &raw const req,
            buf.as_mut_ptr(),
            size_of_val(buf) as libc::c_long,
            0 as libc::c_long,
        )
    };
    if ret < 0 {
        return Err(last_errno());
    }
    // SAFETY: buf is 8-aligned and larger than StatmountHead, which is Pod
    // (any bytes are a valid value).
    Ok(unsafe { buf.as_ptr().cast::<StatmountHead>().read() })
}

/// The ids above `last` of the mounts below mount `mnt_id`, in ascending order,
/// as many as fit `ids`; returns how many.
fn listmount(mnt_id: u64, last: u64, ids: &mut [u64]) -> Result<usize> {
    let req = MntIdReq {
        size: uapi::MNT_ID_REQ_SIZE_VER0,
        mnt_fd: 0,
        mnt_id,
        param: last,
    };
    // SAFETY: req is a complete mnt_id_req of the size it states; the kernel
    // writes at most ids.len() ids. Integers are widened to long.
    let ret = unsafe {
        libc::syscall(
            uapi::SYS_LISTMOUNT,
            &raw const req,
            ids.as_mut_ptr(),
            ids.len(),
            0 as libc::c_long,
        )
    };
    usize::try_from(ret).map_err(|_| last_errno())
}

#[cfg(test)]
mod tests {
    use super::shows_nodatasum;

    #[test]
    fn nodatasum_is_an_option_and_not_part_of_a_path() {
        for shown in [&b"nodatasum,ssd,subvolid=5,subvol=/"[..], b"ssd,nodatacow"] {
            assert!(shows_nodatasum(shown), "{}", shown.escape_ascii());
        }
        for other in [&b""[..], b"ssd,subvolid=256,subvol=/a,nodatasum,b"] {
            assert!(!shows_nodatasum(other), "{}", other.escape_ascii());
        }
    }
}
