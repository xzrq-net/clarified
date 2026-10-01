//! Root or unprivileged mode (docs/design.md "Modes").

use std::os::fd::BorrowedFd;

use rustix::fs::OFlags;

use crate::sys::{self, Errno, Key, Tree};

/// What the tool may do on this filesystem. Only [`Mode::probe`] makes one,
/// so a caller can't claim privileges the kernel didn't grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mode {
    root: bool,
}

impl Mode {
    /// Tree search, backref census, opening by handle, dedupe into any file.
    pub fn is_root(self) -> bool {
        self.root
    }

    /// `"root"` or `"unprivileged"`, for display.
    pub fn name(self) -> &'static str {
        if self.root { "root" } else { "unprivileged" }
    }

    /// Probes on `fd`, any non-`O_PATH` fd on the filesystem. Root mode needs
    /// both:
    ///
    /// - `CAP_SYS_ADMIN`, for tree search and the backref census: a trivial
    ///   `TREE_SEARCH_V2` (`btrfs_ioctl_tree_search_v2`, fs/btrfs/ioctl.c).
    ///   The same check lets FIDEDUPERANGE modify files the caller doesn't
    ///   own (`may_dedupe_file`, fs/remap_range.c:421).
    /// - `CAP_DAC_READ_SEARCH`, for reopening files by handle: decoding a
    ///   handle of `fd` without `O_DIRECTORY`, the permission path regular
    ///   files take. With `O_DIRECTORY`, namespaced `CAP_SYS_ADMIN` would
    ///   also pass (`may_decode_fh`, fs/fhandle.c:301-346).
    ///
    /// `EPERM` from either means unprivileged mode. Probing rather than
    /// inspecting capabilities, because capabilities lie inside user
    /// namespaces.
    pub fn probe(fd: BorrowedFd<'_>) -> sys::Result<Mode> {
        let nothing = Key {
            objectid: 0,
            item_type: 0,
            offset: 0,
        };
        let unprivileged = Mode { root: false };
        match sys::tree_search(fd, Tree::OfFd, nothing, nothing).next() {
            Ok(_) => {}
            Err(Errno::PERM) => return Ok(unprivileged),
            Err(e) => return Err(e),
        }
        let handle = sys::name_to_handle(fd)?;
        match sys::open_by_handle(fd, &handle, OFlags::PATH) {
            Ok(_) => Ok(Mode { root: true }),
            Err(Errno::PERM) => Ok(unprivileged),
            Err(e) => Err(e),
        }
    }
}
