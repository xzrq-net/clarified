//! Admitted files as every scanning thread sees them: opening them again, and
//! what the run knows about them.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::atomic::{AtomicUsize, Ordering};

use super::layout::{CsumLeaf, Outline, Outliner};
use super::{BlockHashes, Cached, Code, ContentMarker, Digest, Options, Problem, Stage};
use crate::layout as shared;
use crate::plan::{Compat, Role};
use crate::sys::{self, Errno, FsInfo, Stat};
use crate::walk::{self, Inventory, Reason, Reasons, Reopen};

/// What the scan of one file needs, shared by the threads.
pub(super) struct Files<'a> {
    pub inventory: &'a Inventory,
    pub fs: FsInfo,
    pub root: bool,
    pub options: Options,
    /// Partial matching looks at files from this size, if at any.
    pub partial_from: Option<u64>,
    /// `None` if there is no cache: nothing is kept for one either.
    pub cached: Option<&'a Cached<'a>>,
    pub hash_room: HashRoom,
}

/// Memory left for the block hashes that a run keeps after reading a file,
/// for partial matching and the cache. Files that don't fit are read again
/// when needed.
pub(super) struct HashRoom(AtomicUsize);

/// What the hashes of one file take of a [`HashRoom`]: given back when dropped,
/// unless [kept](Share::keep).
pub(super) struct Share<'a> {
    room: &'a HashRoom,
    most: usize,
    taken: usize,
}

impl Share<'_> {
    /// Takes `bytes` in all, if there is room for them.
    pub fn grow_to(&mut self, bytes: usize) -> bool {
        let more = bytes.saturating_sub(self.taken);
        let grown = more == 0 || (bytes <= self.most && self.room.take(more));
        if grown {
            self.taken += more;
        }
        grown
    }

    /// The hashes stay for the rest of the run.
    pub fn keep(mut self) {
        self.taken = 0;
    }
}

impl Drop for Share<'_> {
    fn drop(&mut self) {
        self.room.0.fetch_add(self.taken, Ordering::Relaxed);
    }
}

impl HashRoom {
    /// 64M crc32c csums, of 256 GiB of compressed data.
    pub fn new() -> HashRoom {
        HashRoom(AtomicUsize::new(256 << 20))
    }

    /// For the hashes of one file: a quarter of what is left at most, so that
    /// none takes it all.
    pub fn share(&self) -> Share<'_> {
        Share {
            room: self,
            most: self.0.load(Ordering::Relaxed) / 4,
            taken: 0,
        }
    }

    fn take(&self, bytes: usize) -> bool {
        let take = |left: usize| left.checked_sub(bytes);
        (self.0)
            .try_update(Ordering::Relaxed, Ordering::Relaxed, take)
            .is_ok()
    }
}

impl<'a> Files<'a> {
    pub fn block(&self) -> u64 {
        u64::from(self.fs.sectorsize)
    }

    #[cfg_attr(not(feature = "vm-tests"), allow(unused_variables))]
    pub fn hook(&self, stage: Stage, id: walk::FileId) {
        #[cfg(feature = "vm-tests")]
        if let Some(hook) = self.options.hook {
            hook(
                stage,
                self.inventory.tree(),
                self.inventory.file(id).place(),
            );
        }
    }

    /// What file `id` may do in a dedupe.
    pub fn ino(&self, id: walk::FileId) -> u64 {
        self.inventory.file(id).identity.ino
    }

    pub fn role(&self, id: walk::FileId) -> Role {
        match self.inventory.file(id).role {
            walk::Role::SourceAndDestination => Role::Both,
            walk::Role::SourceOnly => Role::SourceOnly,
        }
    }

    pub fn compat(&self, id: walk::FileId, nodatasum: bool) -> Compat {
        let uid = self.inventory.file(id).uid;
        Compat {
            owner: (!self.options.cross_owner).then_some(uid),
            nodatasum,
        }
    }

    /// The marker that what is found of file `id` holds for.
    pub fn marker(&self, id: walk::FileId) -> ContentMarker {
        self.inventory.file(id).marker()
    }

    /// The cached digest of file `id`, if it is of the content that was
    /// admitted.
    pub fn cached_digest(&self, id: walk::FileId, nodatasum: bool) -> Option<Digest> {
        let record = self.inventory.file(id);
        let hint = self.cached?.files.get(&record.identity)?.fingerprint;
        ((hint.marker, hint.nodatasum) == (self.marker(id), nodatasum)).then_some(hint.digest)
    }

    /// The cached block hashes of file `id`, likewise.
    pub fn cached_hashes(&self, id: walk::FileId, nodatasum: bool) -> Option<&'a BlockHashes> {
        let record = self.inventory.file(id);
        let cached: &'a Cached<'a> = self.cached?;
        let hint = *cached.hashes.get(&record.identity)?;
        ((hint.marker, hint.nodatasum) == (self.marker(id), nodatasum)).then_some(&hint.hashes)
    }

    /// Whether partial matching looks at files of `size` bytes.
    pub fn matches_partially(&self, size: u64) -> bool {
        (self.partial_from).is_some_and(|from| size >= from)
    }

    /// Opens admitted file `id` again, if its content marker is still the same.
    pub fn reopen_unchanged(&self, id: walk::FileId) -> Result<OwnedFd, Problem> {
        let (fd, stat) = self.reopen(id)?;
        if ContentMarker::of(&stat) != self.marker(id) {
            return Err(Code::Changed.into());
        }
        Ok(fd)
    }

    /// [`Files::reopen_unchanged`], to read its data or layout: once writes
    /// under way are done, and in its extent items. The marker doesn't tell of
    /// those, as btrfs stamps mtime and ctime when a write starts
    /// (`btrfs_write_check`, fs/btrfs/file.c:1062).
    ///
    /// The wait takes the inode lock shared and uninterruptibly
    /// (`btrfs_fiemap`), like FIEMAP in unprivileged mode: a writer holding it
    /// exclusively while blocked (say, copying from a buffer backed by a
    /// stalled FUSE mount) stalls the scan with it. Not reproduced.
    pub fn open_settled(&self, id: walk::FileId) -> Result<OwnedFd, Problem> {
        let fd = self.reopen_unchanged(id)?;
        if self.root {
            sys::sync_extents(fd.as_fd())?;
        }
        Ok(fd)
    }

    /// Root mode: the outline of file `id`, open as `fd`, as its extent items
    /// are now ([`Outliner::finish`]).
    pub fn outline_of_items(
        &self,
        fd: BorrowedFd<'_>,
        id: walk::FileId,
    ) -> Result<(Outline, CsumLeaf), Problem> {
        let mut outliner = Outliner::new(self.marker(id).size, self.block());
        let identity = self.inventory.file(id).identity;
        let mut items = shared::file_items(fd, identity.subvol, identity.ino, 0, u64::MAX);
        while let Some(item) = items.next()? {
            outliner.item(&item)?;
        }
        outliner.finish()
    }

    /// Checks that the marker of `fd`, file `id`, is still the same: what
    /// was read since it was opened holds then.
    pub fn still_unchanged(&self, fd: BorrowedFd<'_>, id: walk::FileId) -> Result<(), Problem> {
        if ContentMarker::of(&sys::statx(fd)?) != self.marker(id) {
            return Err(Code::Changed.into());
        }
        Ok(())
    }

    /// Opens admitted file `id` again, with its current stat.
    pub fn reopen(&self, id: walk::FileId) -> Result<(OwnedFd, Stat), Problem> {
        match self.inventory.reopen(id) {
            Ok(Reopen::Opened { fd, stat }) => Ok((fd, stat)),
            Ok(Reopen::Gone | Reopen::Replaced) => Err(Code::Vanished.into()),
            // Changed since the walk asked, or refused by more than the mode
            // and ACL.
            Err(errno @ (Errno::ACCESS | Errno::PERM)) => Err(Problem {
                code: Code::Ineligible(Reasons::from_iter([Reason::Unreadable])),
                errno: Some(errno),
            }),
            Err(errno) => Err(errno.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_take_no_more_room_than_there_is() {
        let room = HashRoom(AtomicUsize::new(1000));
        let left = || room.0.load(Ordering::Relaxed);
        let (mut a, mut b) = (room.share(), room.share());
        assert!(a.grow_to(100) && a.grow_to(50) && a.grow_to(250) && b.grow_to(200));
        assert!(!a.grow_to(251), "more than its share");
        assert_eq!(left(), 550);
        a.keep();
        drop(b);
        assert_eq!(left(), 750);
        // Shares can come to more than the room.
        let mut shares: Vec<Share<'_>> = (0..5).map(|_| room.share()).collect();
        let grown = shares
            .iter_mut()
            .filter_map(|s| s.grow_to(187).then_some(()));
        assert_eq!(grown.count(), 4);
        drop(shares);
        assert_eq!(left(), 750);
    }
}
