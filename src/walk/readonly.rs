//! Read-only mounts of the scope's filesystem elsewhere in this mount
//! namespace ([`Reason::ReadonlyMountElsewhere`](super::Reason)).
//!
//! FIDEDUPERANGE only refuses a destination opened through a read-only
//! mount; the same file reached through a writable one is changed. A
//! read-only mount is an administrator's statement that its files should
//! not change, so the walk makes every file at or under the root of one
//! source only, whichever mount the walk itself goes through (unless
//! `--modify-readonly`).
//!
//! Limits, which the docs state:
//!
//! - Only mounts in this process's mount namespace, reachable from its
//!   root, are seen (`listmount`); other namespaces' (containers') are not.
//! - Mounts are listed once, when the scope is resolved. One made or
//!   remounted read-only later is not seen by the walk nor by apply's
//!   preflight, which are not atomic with the dedupe call anyway.
//! - In path scope, a PATH's ancestors are only examined up to the root of
//!   its own mount: a writable mount of a subtree of a read-only one is
//!   taken at its word for that subtree.
//! - A read-only mount whose root can't be identified (its mount point is
//!   unreachable, or another mount hides it) makes every file source only:
//!   which files it shows is unknown, and the safe answer is all of them.

use std::collections::HashMap;
use std::os::fd::AsFd;

use rustix::fs::{CWD, OFlags, ResolveFlags, StatxAttributes};

use super::InodeKey;
use crate::sys::{self, Errno, Superblock};

/// The read-only mounts of one filesystem.
#[derive(Debug, Default)]
pub struct ReadonlyMounts {
    /// Their root inodes, `(subvol, ino)`, and the mounts each is the root
    /// of.
    roots: HashMap<InodeKey, Vec<u64>>,
    located: Vec<Vec<u8>>,
    unlocated: Vec<Vec<u8>>,
}

impl ReadonlyMounts {
    /// Mount points of those whose roots are known.
    pub fn located(&self) -> &[Vec<u8>] {
        &self.located
    }

    /// Mount points (or `mount ID` when unreachable) of those whose roots
    /// are not: every file is then source only.
    pub fn unlocated(&self) -> &[Vec<u8>] {
        &self.unlocated
    }

    /// Whether `key` is the root of one of them other than mount `via`, or
    /// one couldn't be located, so that anything may be. Files reached
    /// through a read-only mount `via` are source only already, by
    /// [`Reason::ReadonlyMount`](super::Reason).
    pub(super) fn root_elsewhere(&self, key: InodeKey, via: u64) -> bool {
        !self.unlocated.is_empty()
            || (self.roots.get(&key)).is_some_and(|ids| ids.iter().any(|&id| id != via))
    }
}

/// What failed while finding them: the syscall and its errno.
pub(super) type Failure = (&'static str, Errno);

/// Finds the read-only mounts of `superblock` in this mount namespace.
pub(super) fn find(superblock: Superblock) -> Result<ReadonlyMounts, Failure> {
    let mut found = ReadonlyMounts::default();
    for id in sys::list_mounts().map_err(|errno| ("listmount", errno))? {
        let info = match sys::mount_info(id) {
            Ok(info) => info,
            Err(Errno::NOENT) => continue, // unmounted meanwhile
            Err(errno) => return Err(("statmount", errno)),
        };
        if info.superblock != superblock || !info.readonly {
            continue;
        }
        let Some(point) = info.mount_point else {
            found.unlocated.push(format!("mount {id}").into_bytes());
            continue;
        };
        match root_of(id, &point) {
            Some(key) => {
                found.roots.entry(key).or_default().push(id);
                found.located.push(point);
            }
            // Gone since it was listed: nothing to protect.
            None if sys::mount_info(id) == Err(Errno::NOENT) => {}
            None => found.unlocated.push(point),
        }
    }
    Ok(found)
}

/// The root inode of mount `id`, through its mount point `point`, if that
/// path still leads to exactly that mount's root: the statx mount id and
/// `STATX_ATTR_MOUNT_ROOT` say so. Overmounted, moved or replaced (a
/// symlink on the way) means unknown.
fn root_of(id: u64, point: &[u8]) -> Option<InodeKey> {
    let resolve = ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;
    let pin = sys::openat2(CWD, point, OFlags::PATH, resolve).ok()?;
    let stat = sys::statx(pin.as_fd()).ok()?;
    let at_root = stat.attributes.contains(StatxAttributes::MOUNT_ROOT);
    (stat.mnt_id == id && at_root).then_some((stat.subvol?, stat.ino))
}
