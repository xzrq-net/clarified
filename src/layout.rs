//! Root mode: the btrfs metadata that says what a file is and where its data
//! lives (docs/design.md "Code shape"): inode items, a file's extent items, the
//! extent item of an allocation, and the census of who references it.
//!
//! These read and parse, and nothing more. What an item a caller can't use
//! means is the caller's to say: the scan rejects a file with an inline or
//! unparseable item (`scan::layout`), while apply's preflight and verify
//! find no expected mapping in it (`apply::layout`). Likewise for an
//! extent item: the scan identifies data allocations only, apply compares
//! the generation of whatever is at the key.

use std::os::fd::BorrowedFd;

use crate::sys::uapi::{
    BTRFS_EXTENT_DATA_KEY, BTRFS_EXTENT_ITEM_KEY, BTRFS_EXTENT_TREE_OBJECTID, BTRFS_INODE_ITEM_KEY,
};
use crate::sys::{
    self, ExtentItem, ExtentRef, FileExtentItem, FileExtentKind, InodeItem, Key, LogicalIno, Tree,
    TreeSearch,
};

/// An allocation's key in the extent tree: `(disk_bytenr, EXTENT_ITEM,
/// disk_num_bytes)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AllocAddr {
    pub disk_bytenr: u64,
    pub disk_num_bytes: u64,
}

/// A file extent item: its key offset (the file offset), and its contents
/// if they parse.
#[derive(Clone, Copy, Debug)]
pub struct FileItem {
    pub offset: u64,
    pub parsed: Option<FileExtentItem>,
}

impl FileItem {
    /// What the item maps, if it parses and isn't encrypted or otherwise
    /// encoded in a way this tool doesn't read (compression is fine).
    pub fn plain(&self) -> Option<FileExtentKind> {
        let parsed = self.parsed?;
        (parsed.encryption == 0 && parsed.other_encoding == 0).then_some(parsed.kind)
    }
}

/// The `EXTENT_DATA` items of inode `ino` of subvolume `subvol` keyed in
/// `[low, high]`, in file order, read as they are now (callers that need
/// written data to have reached them wait first: [`sys::sync_extents`]).
pub fn file_items(fd: BorrowedFd<'_>, subvol: u64, ino: u64, low: u64, high: u64) -> FileItems<'_> {
    let key = |offset| Key {
        objectid: ino,
        item_type: BTRFS_EXTENT_DATA_KEY,
        offset,
    };
    FileItems {
        search: sys::tree_search(fd, Tree::Id(subvol), key(low), key(high)),
    }
}

/// Iterates over [`file_items`]; stop early and the rest isn't read.
pub struct FileItems<'fd> {
    search: TreeSearch<'fd>,
}

impl FileItems<'_> {
    #[allow(clippy::should_implement_trait)] // fallible, like TreeSearch
    pub fn next(&mut self) -> sys::Result<Option<FileItem>> {
        Ok(self.search.next()?.map(|item| FileItem {
            offset: item.key.offset,
            parsed: FileExtentItem::parse(item.data),
        }))
    }
}

/// What [`inodes`] finds of an inode.
#[derive(Clone, Copy, Debug)]
pub enum InodePart {
    /// Its inode item: first, if the tree has one that parses.
    Inode(InodeItem),
    /// One of its `EXTENT_DATA` items, in file order.
    Extent(FileItem),
}

/// Reads the inode and `EXTENT_DATA` items of the inodes `inos` (ascending)
/// of subvolume `subvol` in one pass over its tree, whose leaves hold
/// neighbouring inodes together: `each` gets the index of the inode in `inos`
/// with each item, and returns whether it wants the (further) `EXTENT_DATA` items
/// of that inode. Nothing is opened, so nothing is waited for either: the
/// items are those in the tree now, which writes reach when they are written
/// back and inode changes at the latest with a commit.
pub fn inodes(
    fd: BorrowedFd<'_>,
    subvol: u64,
    inos: &[u64],
    mut each: impl FnMut(usize, InodePart) -> bool,
) -> sys::Result<()> {
    assert!(inos.windows(2).all(|w| w[0] < w[1]), "ascending inodes");
    let (Some(&first), Some(&last)) = (inos.first(), inos.last()) else {
        return Ok(());
    };
    let key = |objectid, item_type, offset| Key {
        objectid,
        item_type,
        offset,
    };
    let (min, max) = (
        key(first, BTRFS_INODE_ITEM_KEY, 0),
        key(last, BTRFS_EXTENT_DATA_KEY, u64::MAX),
    );
    let mut search = sys::tree_search(fd, Tree::Id(subvol), min, max);
    let mut at = 0;
    while let Some(item) = search.next()? {
        let found = item.key;
        while inos[at] < found.objectid {
            // In range, since the last of `inos` is the end of the search.
            at += 1;
        }
        if inos[at] > found.objectid {
            search.skip_to(key(inos[at], BTRFS_INODE_ITEM_KEY, 0));
            continue;
        }
        let wants_extents = match found.item_type {
            BTRFS_INODE_ITEM_KEY => {
                let inode = InodeItem::parse(item.data);
                let wanted = inode.is_some_and(|inode| each(at, InodePart::Inode(inode)));
                if wanted {
                    // Over its names, xattrs and verity's hashes.
                    search.skip_to(key(found.objectid, BTRFS_EXTENT_DATA_KEY, 0));
                }
                wanted
            }
            BTRFS_EXTENT_DATA_KEY => {
                let extent = FileItem {
                    offset: found.offset,
                    parsed: FileExtentItem::parse(item.data),
                };
                each(at, InodePart::Extent(extent))
            }
            _ => true,
        };
        if !wants_extents {
            match inos.get(at + 1) {
                Some(&next) => search.skip_to(key(next, BTRFS_INODE_ITEM_KEY, 0)),
                None => return Ok(()),
            }
        }
    }
    Ok(())
}

/// What the extent tree has at an allocation's key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtentLookup {
    /// No item: freed, or its references still delayed refs.
    Missing,
    /// An item too short to parse.
    Unparseable,
    /// A data allocation, or (address reuse) a tree block.
    Item(ExtentItem),
}

impl ExtentLookup {
    fn of(data: &[u8]) -> ExtentLookup {
        match ExtentItem::parse(data) {
            Some(extent) => ExtentLookup::Item(extent),
            None => ExtentLookup::Unparseable,
        }
    }
}

impl AllocAddr {
    fn key(self) -> Key {
        Key {
            objectid: self.disk_bytenr,
            item_type: BTRFS_EXTENT_ITEM_KEY,
            offset: self.disk_num_bytes,
        }
    }
}

pub fn extent_item(fd: BorrowedFd<'_>, alloc: AllocAddr) -> sys::Result<ExtentLookup> {
    let key = alloc.key();
    let mut search = sys::tree_search(fd, Tree::Id(BTRFS_EXTENT_TREE_OBJECTID), key, key);
    let item = search.next()?;
    Ok(item.map_or(ExtentLookup::Missing, |item| ExtentLookup::of(item.data)))
}

/// What a search of the extent tree reads at a time: about a leaf, as there can
/// be many allocations between two that are looked up.
const EXTENT_ITEMS_STEP: usize = 16 << 10;

/// [`extent_item`] of each of `allocs` (ascending), in one pass over the part of
/// the extent tree that they are in.
pub fn extent_items(fd: BorrowedFd<'_>, allocs: &[AllocAddr]) -> sys::Result<Vec<ExtentLookup>> {
    assert!(
        allocs.windows(2).all(|w| w[0] < w[1]),
        "ascending addresses"
    );
    let mut found = Vec::with_capacity(allocs.len());
    let (Some(first), Some(last)) = (allocs.first(), allocs.last()) else {
        return Ok(found);
    };
    let tree = Tree::Id(BTRFS_EXTENT_TREE_OBJECTID);
    let mut search =
        sys::tree_search(fd, tree, first.key(), last.key()).in_steps_of(EXTENT_ITEMS_STEP);
    while let Some(item) = search.next()? {
        while allocs[found.len()].key() < item.key {
            // In range, since the last of `allocs` is the end of the search.
            found.push(ExtentLookup::Missing);
        }
        if allocs[found.len()].key() == item.key {
            found.push(ExtentLookup::of(item.data));
        }
        match allocs.get(found.len()) {
            Some(next) => search.skip_to(next.key()),
            None => break,
        }
    }
    found.resize(allocs.len(), ExtentLookup::Missing);
    Ok(found)
}

/// A [`census`]: who references the allocation, or why that isn't known.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Census {
    /// Every reference (`LOGICAL_INO_V2` with `IGNORE_OFFSET`; unsorted,
    /// possibly repeated), the allocation the same one before and after.
    Complete(Vec<ExtentRef>),
    /// More references than `LOGICAL_INO_V2` returns (16 MiB of output).
    Truncated,
    /// `LOGICAL_INO_V2` found no extent item at the address.
    NotFound,
    /// Not the allocation of the generation asked for before the census
    /// (which wasn't taken): the generation found then, as the caller reads
    /// it.
    ChangedBefore(Option<u64>),
    /// Not that allocation any more after the census: the generation found.
    ChangedAfter(Option<u64>),
}

/// The census of allocation `alloc`, of generation `generation`, bracketed
/// by its generation as `generation_of` reads the extent tree's item at its
/// key (a reused address comes with a newer generation, so the same one
/// before and after means the same allocation throughout).
pub fn census(
    fd: BorrowedFd<'_>,
    alloc: AllocAddr,
    generation: u64,
    generation_of: impl Fn(ExtentLookup) -> sys::Result<Option<u64>>,
) -> sys::Result<Census> {
    let found = generation_of(extent_item(fd, alloc)?)?;
    if found != Some(generation) {
        return Ok(Census::ChangedBefore(found));
    }
    let refs = match sys::logical_ino_v2(fd, alloc.disk_bytenr, true) {
        Ok(LogicalIno::Complete(refs)) => refs,
        Ok(LogicalIno::Truncated { .. }) => return Ok(Census::Truncated),
        Err(sys::Errno::NOENT) => return Ok(Census::NotFound),
        Err(errno) => return Err(errno),
    };
    let found = generation_of(extent_item(fd, alloc)?)?;
    if found != Some(generation) {
        return Ok(Census::ChangedAfter(found));
    }
    Ok(Census::Complete(refs))
}
