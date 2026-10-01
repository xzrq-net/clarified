//! Root or unprivileged mode (docs/design.md "Modes").

use std::os::fd::BorrowedFd;

use rustix::fs::OFlags;

use crate::sys::{self, Errno, Key, Tree};

/// What the tool may do on this filesystem. Only [`Mode::probe`] makes one,
/// so a caller can't claim privileges the kernel didn't grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mode {
    capabilities: Capabilities,
}

/// Which privileged calls the kernel allowed when probed. Each is a probe
/// result, not inferred from the uid or capability sets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Capabilities {
    /// `TREE_SEARCH_V2` (needs `CAP_SYS_ADMIN`).
    pub tree_search: bool,
    /// `LOGICAL_INO_V2` (needs `CAP_SYS_ADMIN`).
    pub logical_ino: bool,
    /// `open_by_handle_at` of a regular file (needs `CAP_DAC_READ_SEARCH`).
    pub open_by_handle: bool,
}

impl Mode {
    /// Tree search, backref census, opening by handle, dedupe into any file.
    pub fn is_root(self) -> bool {
        let c = self.capabilities;
        c.tree_search && c.logical_ino && c.open_by_handle
    }

    /// `"root"` or `"unprivileged"`, for display.
    pub fn name(self) -> &'static str {
        if self.is_root() {
            "root"
        } else {
            "unprivileged"
        }
    }

    pub fn capabilities(self) -> Capabilities {
        self.capabilities
    }

    /// Probes on `fd`, any non-`O_PATH` fd on the filesystem. Root mode needs
    /// all of:
    ///
    /// - `CAP_SYS_ADMIN`, for tree search and the backref census: a trivial
    ///   `TREE_SEARCH_V2` (`btrfs_ioctl_tree_search_v2`, fs/btrfs/ioctl.c)
    ///   and a `LOGICAL_INO_V2` of address 0. The same check lets
    ///   FIDEDUPERANGE modify files the caller doesn't own
    ///   (`may_dedupe_file`, fs/remap_range.c:421).
    /// - `CAP_DAC_READ_SEARCH`, for reopening files by handle: decoding a
    ///   handle of `fd` without `O_DIRECTORY`, the permission path regular
    ///   files take. With `O_DIRECTORY`, namespaced `CAP_SYS_ADMIN` would
    ///   also pass (`may_decode_fh`, fs/fhandle.c:301-346).
    ///
    /// `EPERM` from a probe means that call is unavailable, and anything
    /// unavailable means unprivileged mode. Probing rather than inspecting
    /// capabilities, because capabilities lie inside user namespaces.
    pub fn probe(fd: BorrowedFd<'_>) -> sys::Result<Mode> {
        let nothing = Key {
            objectid: 0,
            item_type: 0,
            offset: 0,
        };
        let tree_search = permitted(
            sys::tree_search(fd, Tree::OfFd, nothing, nothing)
                .next()
                .map(drop),
        )?;
        // Address 0 holds no data extent: ENOENT once past the permission
        // check (ioctl.c:3284), which comes first.
        let logical_ino = match sys::logical_ino_v2(fd, 0, true) {
            Err(Errno::NOENT) => true,
            result => permitted(result.map(drop))?,
        };
        let handle = sys::name_to_handle(fd)?;
        let open_by_handle = permitted(sys::open_by_handle(fd, &handle, OFlags::PATH).map(drop))?;
        Ok(Mode {
            capabilities: Capabilities {
                tree_search,
                logical_ino,
                open_by_handle,
            },
        })
    }
}

/// `Ok(false)` for `EPERM`; other errors are probe failures.
fn permitted(result: sys::Result<()>) -> sys::Result<bool> {
    match result {
        Ok(()) => Ok(true),
        Err(Errno::PERM) => Ok(false),
        Err(e) => Err(e),
    }
}
