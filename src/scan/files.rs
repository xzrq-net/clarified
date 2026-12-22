//! Admitted files as every scanning thread sees them: opening them again, and
//! what the run knows about them.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::atomic::{AtomicUsize, Ordering};

use super::layout::{Outline, Outliner};
use super::{BlockHashes, Cached, Code, ContentMarker, Digest, Options, Problem, Stage};
use crate::layout as shared;
use crate::plan::{Compat, Role};
use crate::sys::{self, FsInfo, Stat};
use crate::walk::{self, Inventory, Reopen};

/// What the scan of one file needs, shared by the threads.
pub(super) struct Files<'a> {
    pub inventory: &'a Inventory,
    pub fs: FsInfo,
    pub root: bool,
    pub options: Options,
    /// `None` if there is no cache: nothing is kept for one either.
    pub cached: Option<&'a Cached<'a>>,
    /// Root mode: the filesystem was synced after the walk. Then the extent
    /// items of a file whose marker is still the walk's have all of its
    /// writes: the sync waited for those before it, and one after it changes
    /// the marker. btrfs stamps mtime and ctime as a write starts
    /// (`btrfs_write_check`, fs/btrfs/file.c:1062), and an mmap write as it
    /// makes a clean page writable (`btrfs_page_mkwrite`), which the sync's
    /// writeback had made read-only.
    ///
    /// That leaves a single write(2) that started before the walk looked and
    /// goes on after the sync, which the survey may miss. So whatever is read
    /// of a file waits for its writes ([`Files::open_settled`]), and what is
    /// concluded from its survey, that it equals another, is checked again
    /// then ([`Files::open_as_surveyed`]).
    pub synced: bool,
    pub hash_room: HashRoom,
}

/// Memory left for the block hashes that a run keeps after reading a file,
/// for partial matching and the cache. Files that don't fit are read again
/// when needed.
pub(super) struct HashRoom(AtomicUsize);

impl HashRoom {
    /// 64M crc32c csums, of 256 GiB of compressed data.
    pub fn new() -> HashRoom {
        HashRoom(AtomicUsize::new(256 << 20))
    }

    pub fn left(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }

    /// `hashes`, if they fit.
    pub fn keep(&self, hashes: BlockHashes) -> Option<BlockHashes> {
        let take = |left: usize| left.checked_sub(hashes.bytes());
        let taken = (self.0).try_update(Ordering::Relaxed, Ordering::Relaxed, take);
        taken.is_ok().then_some(hashes)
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
            hook(stage, self.inventory, id);
        }
    }

    /// What file `id` may do in a dedupe.
    pub fn role(&self, id: walk::FileId) -> Role {
        match self.inventory.file(id).role {
            walk::Role::SourceAndDestination => Role::Both,
            walk::Role::SourceOnly | walk::Role::Neither => Role::SourceOnly,
        }
    }

    pub fn compat(&self, id: walk::FileId, nodatasum: bool) -> Compat {
        let uid = self.inventory.file(id).uid;
        Compat {
            owner: (!self.options.cross_owner).then_some(uid),
            nodatasum,
        }
    }

    pub fn marker(&self, id: walk::FileId) -> ContentMarker {
        self.inventory.file(id).marker()
    }

    /// The cached digest of file `id`, if it is of the content that the
    /// walk's marker and `nodatasum` say it has.
    pub fn cached_digest(&self, id: walk::FileId, nodatasum: bool) -> Option<Digest> {
        let record = self.inventory.file(id);
        let hint = self.cached?.files.get(&record.identity)?.fingerprint;
        ((hint.marker, hint.nodatasum) == (record.marker(), nodatasum)).then_some(hint.digest)
    }

    /// The cached block hashes of file `id`, likewise.
    pub fn cached_hashes(&self, id: walk::FileId, nodatasum: bool) -> Option<&'a BlockHashes> {
        let record = self.inventory.file(id);
        let cached: &'a Cached<'a> = self.cached?;
        let hint = *cached.hashes.get(&record.identity)?;
        ((hint.marker, hint.nodatasum) == (record.marker(), nodatasum)).then_some(&hint.hashes)
    }

    /// Whether partial matching looks at files of `size` bytes.
    pub fn matches_partially(&self, size: u64) -> bool {
        self.root && (self.options.extent).is_some_and(|x| size >= x.min_size)
    }

    /// Opens admitted file `id` again, if its content marker is still the
    /// walk's.
    pub fn reopen_unchanged(&self, id: walk::FileId) -> Result<OwnedFd, Problem> {
        let (fd, stat) = self.reopen(id)?;
        if ContentMarker::of(&stat) != self.marker(id) {
            return Err(Code::Changed.into());
        }
        Ok(fd)
    }

    /// [`Files::reopen_unchanged`], once writes that started before the walk
    /// looked at the file are done, and in its extent items. (One that started
    /// later changes the marker.)
    ///
    /// The wait takes the inode lock shared and uninterruptibly
    /// (`btrfs_fiemap`), like FIEMAP in unprivileged mode: a writer holding it
    /// exclusively while blocked (say, copying from a buffer backed by a
    /// stalled FUSE mount) stalls the scan with it. Not reproduced. In a
    /// read-only subvolume there is nothing to wait for after the sync: the
    /// kernel lets no write start there, and finished those under way before
    /// it became read-only. Snapshots make most files such files.
    pub fn open_settled(&self, id: walk::FileId) -> Result<OwnedFd, Problem> {
        let fd = self.reopen_unchanged(id)?;
        if self.root && !self.settled_by_sync(id) {
            sys::sync_extents(fd.as_fd())?;
        }
        Ok(fd)
    }

    fn settled_by_sync(&self, id: walk::FileId) -> bool {
        let reasons = self.inventory.file(id).reasons;
        self.synced && reasons.contains(walk::Reason::ReadonlySubvolume)
    }

    /// [`Files::open_settled`], for a file that is taken to equal others
    /// because the survey found them to have the same extents, of this
    /// [`Outline::key`], or for one that nothing was concluded of (`None`). If
    /// its extents turn out to be others, it was being written.
    pub fn open_as_surveyed(
        &self,
        id: walk::FileId,
        shared_key: Option<[u64; 2]>,
    ) -> Result<OwnedFd, Problem> {
        let fd = self.open_settled(id)?;
        if let Some(key) = shared_key
            && !self.settled_by_sync(id)
            && self.outline_of_items(fd.as_fd(), id)?.key != key
        {
            return Err(Code::Changed.into());
        }
        Ok(fd)
    }

    /// Root mode: the outline of file `id`, open as `fd`, as its extent items
    /// are now.
    pub fn outline_of_items(
        &self,
        fd: BorrowedFd<'_>,
        id: walk::FileId,
    ) -> Result<Outline, Problem> {
        let mut outliner = Outliner::new(self.marker(id).size, self.block());
        let identity = self.inventory.file(id).identity;
        let mut items = shared::file_items(fd, identity.subvol, identity.ino, 0, u64::MAX);
        while let Some(item) = items.next()? {
            outliner.item(&item)?;
        }
        outliner.finish()
    }

    /// Checks that the marker of `fd`, file `id`, is still the walk's: what
    /// was read since it was opened holds then.
    pub fn still_unchanged(&self, fd: BorrowedFd<'_>, id: walk::FileId) -> Result<(), Problem> {
        if ContentMarker::of(&sys::statx(fd)?) != self.marker(id) {
            return Err(Code::Changed.into());
        }
        Ok(())
    }

    /// Opens admitted file `id` again, with its current stat.
    pub fn reopen(&self, id: walk::FileId) -> Result<(OwnedFd, Stat), Problem> {
        match self.inventory.reopen(id)? {
            Reopen::Opened { fd, stat } => Ok((fd, stat)),
            Reopen::Gone | Reopen::Replaced => Err(Code::Vanished.into()),
        }
    }
}
