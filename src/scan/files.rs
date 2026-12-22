//! Admitted files as every scanning thread sees them: opening them again, and
//! what the run knows about them.

use std::os::fd::OwnedFd;

use super::layout::Layout;
use super::{Cached, Code, ContentMarker, Options, Problem, Stage};
use crate::cache::FileFingerprint;
use crate::sys::{FsInfo, Stat};
use crate::walk::{self, Inventory, Reopen};

/// A file's data may cost this many times its disk bytes to read, plus
/// [`AMPLIFICATION_SLACK`]. Compression alone stays under it (at most 128
/// KiB of data per 4 KiB block), and so do bookends.
const AMPLIFICATION_LIMIT: u64 = 64;
const AMPLIFICATION_SLACK: u64 = 64 << 20;

/// Whether reading the data of a file of `size` bytes laid out as `layout`
/// would cost out of proportion to its disk footprint ([`Code::Amplified`]).
pub(super) fn amplified(layout: &Layout, size: u64, block: u64) -> bool {
    let end = size.next_multiple_of(block);
    let data = layout.data_bytes(end);
    let disk = layout.data_disk_bytes(end);
    data > disk
        .saturating_mul(AMPLIFICATION_LIMIT)
        .saturating_add(AMPLIFICATION_SLACK)
}

/// What the scan of one file needs, shared by the threads.
pub(super) struct Files<'a> {
    pub inventory: &'a Inventory,
    pub fs: FsInfo,
    pub root: bool,
    pub options: Options,
    pub cached: &'a Cached<'a>,
    /// Root mode: the filesystem was synced after the walk (see
    /// [`Files::waits_for_writes`]).
    pub synced: bool,
}

/// A file to leave out of the run.
pub(super) struct LeftOut {
    pub file: walk::FileId,
    pub problem: Problem,
    /// If it changed: its marker just after (`None` if it couldn't be
    /// reopened).
    pub then: Option<ContentMarker>,
}

impl Files<'_> {
    pub fn block(&self) -> u64 {
        u64::from(self.fs.sectorsize)
    }

    #[cfg_attr(not(feature = "vm-tests"), allow(unused_variables))]
    pub fn hook(&self, stage: Stage, id: walk::FileId) {
        #[cfg(feature = "vm-tests")]
        if let Some(hook) = self.options.hook {
            hook(stage, self.inventory, id);
        }
    }

    /// Whether reading file `id`'s extent items should first wait for its
    /// writes to reach them. Not for a file of a read-only subvolume (as
    /// the walk found it) once the filesystem was synced after the walk:
    /// the sync waited for every write made before it, and a write after it
    /// changes the file's marker, which every use of its layout checks.
    /// btrfs stamps mtime and ctime as a write starts (`btrfs_write_check`,
    /// fs/btrfs/file.c:1062), even through a descriptor opened before the
    /// subvolume became read-only, and refuses mmap writes while it is
    /// (`btrfs_update_time`). Snapshots make most files such files.
    pub fn waits_for_writes(&self, id: walk::FileId) -> bool {
        let readonly = (self.inventory.file(id).reasons).contains(walk::Reason::ReadonlySubvolume);
        !(self.synced && readonly)
    }

    /// The cached fingerprint of admitted file `id`, if any.
    pub fn cached(&self, id: walk::FileId) -> Option<&FileFingerprint> {
        self.cached
            .files
            .get(&self.inventory.file(id).identity)
            .copied()
    }

    /// Leaves out `file` for `problem`.
    pub fn left_out(&self, file: walk::FileId, problem: Problem) -> LeftOut {
        let then = match problem.code {
            Code::Changed => self.reopen(file).ok(),
            _ => None,
        };
        LeftOut {
            file,
            problem,
            then: then.map(|(_, stat)| ContentMarker::of(&stat)),
        }
    }

    /// Opens admitted file `id` again, if its content marker is still
    /// `marker`.
    pub fn reopen_unchanged(
        &self,
        id: walk::FileId,
        marker: ContentMarker,
    ) -> Result<OwnedFd, Problem> {
        let (fd, stat) = self.reopen(id)?;
        if ContentMarker::of(&stat) != marker {
            return Err(Code::Changed.into());
        }
        Ok(fd)
    }

    /// Opens admitted file `id` again, with its current stat.
    pub fn reopen(&self, id: walk::FileId) -> Result<(OwnedFd, Stat), Problem> {
        match self.inventory.reopen(id)? {
            Reopen::Opened { fd, stat } => Ok((fd, stat)),
            Reopen::Gone | Reopen::Replaced => Err(Code::Vanished.into()),
        }
    }
}
