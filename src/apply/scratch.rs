//! Copying what a group has no source for (docs/design.md "Apply").
//!
//! The copy goes to an unnamed file, from which the group's references are then
//! deduped like from any other. Until the first of them is, closing the file
//! undoes everything, so all that can be checked is checked before: that there
//! is room, and that btrfs stored the copy as planned.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::fs::{IFlags, Mode, OFlags};

use super::{Context, Files, Retirement, Unready, verify};
use crate::layout::FileItem;
use crate::plan::{AllocId, CopyRange, FileId, Group, Source};
use crate::sys::uapi::{BTRFS_EXTENT_DATA_KEY, BTRFS_INODE_ITEM_KEY};
use crate::sys::{self, Errno, FileExtentItem, FileExtentKind, InodeItem, Key, Tree};

/// How much may be written before every copy so far has to be seen to have freed what
/// it was for: the size of btrfs's largest data extent, of which a copy is at most half.
pub const UNCONFIRMED: u64 = 128 << 20;

/// The free space to leave alone: the most that a chunk takes of one device
/// (`max_stripe_size`, fs/btrfs/volumes.c), if it doesn't store data twice there.
pub const RESERVE: u64 = 1 << 30;

/// Where to copy to.
#[derive(Clone, Copy)]
pub struct Copying<'a> {
    /// A directory of the scanned filesystem, on a writable mount.
    pub dir: BorrowedFd<'a>,
    /// [`RESERVE`] and [`UNCONFIRMED`], but for tests on small filesystems.
    pub reserve: u64,
    pub unconfirmed: u64,
}

impl<'a> Copying<'a> {
    pub fn new(dir: BorrowedFd<'a>) -> Copying<'a> {
        Copying {
            dir,
            reserve: RESERVE,
            unconfirmed: UNCONFIRMED,
        }
    }

    /// Whether files can be created in the directory, and could share data with
    /// those that have checksums.
    pub fn check(&self) -> Result<(), NotCopied> {
        create(self).map(drop)
    }
}

/// Why a group's copy wasn't used. No reference was redirected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotCopied {
    /// Too little space is left, for data or metadata. No later group copies.
    NoRoom,
    /// The filesystem is no longer in a state to copy in ([`Unready`]), other than
    /// for its space. No later group copies.
    Unsettled,
    /// Not all of what was written before is known to have freed something. No later group
    /// copies.
    Unconfirmed,
    /// btrfs stored it in more extents than were planned for, or compressed.
    Stored,
    /// The directory's files have no checksums, so nothing can be shared with
    /// those that do.
    NoChecksums,
    /// A file ended before what was to be read from it.
    Changed(FileId),
    Read(FileId, Errno),
    Write(Errno),
}

/// Copies for one group after the other.
pub(super) struct Copier<'a> {
    copying: Copying<'a>,
    /// Bytes written since the last time that all copies were seen to have freed
    /// something, and what those in use since then are to free: `None` if a group ended
    /// before it could.
    unconfirmed: u64,
    awaited: Option<Vec<AllocId>>,
    /// No more copies, and why.
    ended: Option<NotCopied>,
}

impl<'a> Copier<'a> {
    pub fn new(copying: Copying<'a>) -> Copier<'a> {
        Copier {
            copying,
            unconfirmed: 0,
            awaited: Some(Vec::new()),
            ended: None,
        }
    }

    /// Writes the copy that `group` needs, from its open files: a file that is on
    /// disk as planned.
    pub fn stage(
        &mut self,
        ctx: &Context<'_>,
        group: &Group<Source>,
        files: &Files,
    ) -> Result<OwnedFd, NotCopied> {
        if let Some(why) = self.ended {
            return Err(why);
        }
        let staged =
            (self.charge(ctx, group)).and_then(|()| write(ctx, &self.copying, group, files));
        use NotCopied::{NoChecksums, NoRoom, Unconfirmed, Unsettled};
        if let Err(why @ (NoRoom | Unsettled | Unconfirmed | NoChecksums)) = staged {
            self.ended = Some(why);
        }
        staged
    }

    /// Files reference the copy last made, which is to free `alloc`, unless its group
    /// wasn't `completed`: should `alloc` go then, that is someone else's doing. (If none
    /// reference it, closing it gives everything back.)
    pub fn used(&mut self, alloc: AllocId, completed: bool) {
        match &mut self.awaited {
            Some(awaited) if completed => awaited.push(alloc),
            awaited => *awaited = None,
        }
    }

    fn charge(&mut self, ctx: &Context<'_>, group: &Group<Source>) -> Result<(), NotCopied> {
        let fs = ctx.scan.inventory.scope().fs_info();
        match self.copying.unready(fs).map_err(NotCopied::Write)? {
            None => {}
            Some(Unready::Space { .. } | Unready::Metadata) => return Err(NotCopied::NoRoom),
            Some(_) => return Err(NotCopied::Unsettled),
        }
        if ctx.moves.any() {
            return Err(NotCopied::Unsettled);
        }
        if self.unconfirmed + group.written_bytes > self.copying.unconfirmed {
            // Space is given back when the transaction commits.
            ctx.commit().map_err(NotCopied::Write)?;
            let gone = |&alloc: &AllocId| {
                matches!(verify::observe(ctx, alloc), Ok(Retirement::Retired { .. }))
            };
            let freed = self.awaited.as_ref().is_some_and(|a| a.iter().all(gone));
            // What is gone may only have been moved.
            if !freed || ctx.moves.any() {
                return Err(NotCopied::Unconfirmed);
            }
            self.awaited = Some(Vec::new());
            self.unconfirmed = 0;
        }
        self.unconfirmed += group.written_bytes;
        match self.unconfirmed <= self.copying.unconfirmed {
            true => Ok(()),
            false => Err(NotCopied::Unconfirmed),
        }
    }
}

fn failed(errno: Errno) -> NotCopied {
    match errno {
        Errno::NOSPC | Errno::DQUOT => NotCopied::NoRoom,
        errno => NotCopied::Write(errno),
    }
}

/// An empty scratch file, with its inode number.
fn create(copying: &Copying<'_>) -> Result<(OwnedFd, u64), NotCopied> {
    // O_EXCL: it can't be given a name later.
    let flags = OFlags::TMPFILE | OFlags::EXCL | OFlags::RDWR | OFlags::CLOEXEC;
    let mode = Mode::RUSR | Mode::WUSR;
    let file = rustix::fs::openat(copying.dir, c".", flags, mode).map_err(failed)?;
    let inode = sys::inode_flags(file.as_fd()).map_err(failed)?;
    if inode.contains(IFlags::NOCOW) {
        return Err(NotCopied::NoChecksums);
    }
    // Compressed, it would be in extents of 128 KiB. (`compress-force` does it
    // all the same.)
    let plain = (inode - IFlags::COMPRESSED) | IFlags::from_bits_retain(FS_NOCOMP_FL);
    rustix::fs::ioctl_setflags(&file, plain).map_err(failed)?;
    let ino = sys::statx(file.as_fd()).map_err(failed)?.ino;
    if !checksummed(file.as_fd(), ino).map_err(failed)? {
        return Err(NotCopied::NoChecksums);
    }
    Ok((file, ino))
}

fn write(
    ctx: &Context<'_>,
    copying: &Copying<'_>,
    group: &Group<Source>,
    files: &Files,
) -> Result<OwnedFd, NotCopied> {
    let (file, ino) = create(copying)?;
    let copies = group.copies();
    let mut buffer = vec![0; 1 << 20];
    for c in &copies {
        let from = &files[&c.from.file];
        let mut done = 0;
        while done < c.len {
            let want = usize::try_from(c.len - done).map_or(buffer.len(), |n| n.min(buffer.len()));
            let read = rustix::io::pread(from, &mut buffer[..want], c.from.offset + done)
                .map_err(|errno| NotCopied::Read(c.from.file, errno))?;
            if read == 0 {
                return Err(NotCopied::Changed(c.from.file));
            }
            let mut rest = &buffer[..read];
            while !rest.is_empty() {
                let wrote =
                    rustix::io::pwrite(&file, rest, c.scratch_offset + done).map_err(failed)?;
                if wrote == 0 {
                    return Err(NotCopied::Write(Errno::IO));
                }
                rest = &rest[wrote..];
                done += wrote as u64;
            }
        }
    }
    rustix::fs::fsync(&file).map_err(failed)?;
    let items = items(file.as_fd(), ino).map_err(failed)?;
    if !as_planned(&items, &copies, ctx.block) {
        return Err(NotCopied::Stored);
    }
    Ok(file)
}

/// `FS_NOCOMP_FL` (include/uapi/linux/fs.h).
const FS_NOCOMP_FL: u32 = 0x400;

/// Whether the inode has checksums, which is settled when it is created.
fn checksummed(file: BorrowedFd<'_>, ino: u64) -> sys::Result<bool> {
    let key = Key {
        objectid: ino,
        item_type: BTRFS_INODE_ITEM_KEY,
        offset: 0,
    };
    let mut search = sys::tree_search(file, Tree::OfFd, key, key);
    let item = search.next()?.and_then(|item| InodeItem::parse(item.data));
    Ok(item.is_some_and(|inode| !inode.is_nodatasum()))
}

/// All file extent items of scratch.
fn items(file: BorrowedFd<'_>, ino: u64) -> sys::Result<Vec<FileItem>> {
    let key = |offset| Key {
        objectid: ino,
        item_type: BTRFS_EXTENT_DATA_KEY,
        offset,
    };
    let mut search = sys::tree_search(file, Tree::OfFd, key(0), key(u64::MAX));
    let mut items = Vec::new();
    while let Some(item) = search.next()? {
        items.push(FileItem {
            offset: item.key.offset,
            parsed: FileExtentItem::parse(item.data),
        });
    }
    Ok(items)
}

/// Whether `items` are exactly the allocations that `copies` (in scratch order)
/// were to make: each whole, uncompressed and in one item.
fn as_planned(items: &[FileItem], copies: &[CopyRange], block: u64) -> bool {
    let mut stored =
        (items.iter()).filter(|i| !matches!(i.plain(), Some(FileExtentKind::Hole { .. })));
    let mut planned = copies.chunk_by(|a, b| a.alloc == b.alloc).map(|parts| {
        let (first, last) = (parts[0], parts[parts.len() - 1]);
        let end = last.scratch_offset + last.len.next_multiple_of(block);
        let len = end - first.scratch_offset;
        (first.scratch_offset, len)
    });
    let whole = |item: &FileItem, (offset, len): (u64, u64)| {
        let Some(FileExtentKind::Regular(ptr)) = item.plain() else {
            return false;
        };
        item.offset == offset
            && (ptr.offset, ptr.num_bytes, ptr.disk_num_bytes) == (0, len, len)
            && item.parsed.is_some_and(|parsed| parsed.compression == 0)
    };
    planned.all(|p| stored.next().is_some_and(|item| whole(item, p))) && stored.next().is_none()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::FilePos;
    use crate::sys::ExtentPtr;

    const B: u64 = 4096;

    fn copy(alloc: usize, at: u64, len: u64) -> CopyRange {
        let from = FilePos {
            file: FileId(0),
            offset: 0,
        };
        CopyRange {
            from,
            scratch_offset: at,
            len,
            alloc: AllocId(alloc),
            alloc_offset: 0,
        }
    }

    fn item(offset: u64, len: u64, disk: u64, compression: u8) -> FileItem {
        let kind = FileExtentKind::Regular(ExtentPtr {
            disk_bytenr: 1 << 20 | offset,
            disk_num_bytes: disk,
            offset: 0,
            num_bytes: len,
        });
        let parsed = Some(FileExtentItem {
            generation: 7,
            ram_bytes: len,
            compression,
            encryption: 0,
            other_encoding: 0,
            kind,
        });
        FileItem { offset, parsed }
    }

    #[test]
    fn only_the_planned_layout_will_do() {
        // Two reads make the first allocation; the second ends within a block.
        let copies = [copy(5, B, B), copy(5, 2 * B, B), copy(6, 9 * B, B - 7)];
        let good = [item(B, 2 * B, 2 * B, 0), item(9 * B, B, B, 0)];
        assert!(as_planned(&good, &copies, B));
        let split = [item(B, B, B, 0), item(2 * B, B, B, 0), good[1]];
        let bad: [&[FileItem]; 5] = [
            &split,
            &good[..1],
            &[item(B, 2 * B, B, 3), good[1]],
            &[item(B, 2 * B, 3 * B, 0), good[1]],
            &[good[0], good[1], item(20 * B, B, B, 0)],
        ];
        for items in bad {
            assert!(!as_planned(items, &copies, B), "{items:?}");
        }
    }
}
