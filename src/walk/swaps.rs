//! Active swapfiles, from /proc/swaps.
//!
//! Nothing on the inode tells a swapfile apart (`S_SWAPFILE` is internal), so
//! the walk compares against the list the kernel publishes. A swapfile whose
//! path doesn't resolve from here (another mount namespace, a chroot) is
//! missed; FIDEDUPERANGE then refuses it with `ETXTBSY`, and since btrfs
//! swapfiles must be NOCOW (`btrfs_swap_activate`), only `--include-nocow`
//! runs get that far.
//!
//! Resolving the listed paths follows no symlinks (the kernel prints
//! canonical paths) but does cross mounts, so a path through an automount
//! point would trigger it: openat2 can refuse mount crossings
//! (`RESOLVE_NO_XDEV`) but not automounts alone. Swap paths are configured by
//! root and live on local filesystems in practice.

use std::collections::HashSet;
use std::os::fd::AsFd;

use rustix::fs::{CWD, OFlags, ResolveFlags};

use super::InodeKey;
use crate::sys::{self, Errno, Superblock};

pub struct Swapfiles {
    /// `(subvol, ino)` of every active swapfile on the filesystem.
    pub keys: HashSet<InodeKey>,
    /// Listed paths that could not be examined, and why.
    pub unexamined: Vec<(Vec<u8>, Errno)>,
}

/// The active swapfiles on the filesystem `superblock`.
pub fn active_swapfiles(superblock: Superblock) -> sys::Result<Swapfiles> {
    let text = sys::read_procfs("/proc/swaps")?;
    let mut found = Swapfiles {
        keys: HashSet::new(),
        unexamined: Vec::new(),
    };
    for path in swapfile_paths(&text) {
        match swapfile_key(&path, superblock) {
            Ok(Some(key)) => {
                found.keys.insert(key);
            }
            Ok(None) => {} // on another filesystem
            Err(errno) => found.unexamined.push((path, errno)),
        }
    }
    Ok(found)
}

fn swapfile_key(path: &[u8], superblock: Superblock) -> sys::Result<Option<InodeKey>> {
    let resolve = ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;
    let pin = sys::openat2(CWD, path, OFlags::PATH | OFlags::NOFOLLOW, resolve)?;
    let st = sys::statx(pin.as_fd())?;
    let same_fs = sys::superblock(st.mnt_id)? == superblock;
    Ok(st.subvol.filter(|_| same_fs).map(|subvol| (subvol, st.ino)))
}

/// The paths of `file`-type entries in /proc/swaps content. Paths are printed
/// with space, tab, newline and backslash escaped as `\ooo`
/// (`swap_show`, mm/swapfile.c, via `seq_file_path`).
fn swapfile_paths(text: &[u8]) -> Vec<Vec<u8>> {
    let is_blank = |b: &u8| *b == b' ' || *b == b'\t';
    let mut paths = Vec::new();
    for line in text.split(|&b| b == b'\n').skip(1) {
        let mut fields = line.split(is_blank).filter(|f| !f.is_empty());
        let (Some(path), Some(b"file")) = (fields.next(), fields.next()) else {
            continue;
        };
        paths.push(unescape_octal(path));
    }
    paths
}

fn unescape_octal(escaped: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(escaped.len());
    let mut i = 0;
    while i < escaped.len() {
        // `\ooo` up to `\377`: one byte.
        let octal = escaped.get(i + 1..i + 4).filter(|d| {
            escaped[i] == b'\\'
                && (b'0'..=b'3').contains(&d[0])
                && d[1..].iter().all(|c| (b'0'..=b'7').contains(c))
        });
        match octal {
            Some(d) => {
                let value = d.iter().fold(0u32, |v, c| v * 8 + u32::from(c - b'0'));
                out.push(value as u8);
                i += 4;
            }
            None => {
                out.push(escaped[i]);
                i += 1;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_file_entries_only() {
        let text = b"Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n\
/swap\\040file                         \tfile\t\t1020\t\t0\t\t-1\n\
/dev/vda2                               partition\t1020\t\t0\t\t-2\n\
/a\\134b\\011c\\377                     \tfile\t\t1020\t\t0\t\t-3\n";
        assert_eq!(
            swapfile_paths(text),
            [b"/swap file".to_vec(), b"/a\\b\tc\xff".to_vec()]
        );
        assert!(swapfile_paths(b"Filename\tType\tSize\tUsed\tPriority\n").is_empty());
    }

    #[test]
    fn leaves_non_escapes_alone() {
        assert_eq!(unescape_octal(b"a\\9b\\12\\400"), b"a\\9b\\12\\400");
    }
}
