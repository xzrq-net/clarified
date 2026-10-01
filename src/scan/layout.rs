//! A file's extent layout (docs/design.md "Modes": extent layout): its file
//! extent items in root mode, FIEMAP in unprivileged mode.

use std::collections::HashMap;
use std::os::fd::BorrowedFd;

use super::Problem;
use crate::sys::uapi::{BTRFS_EXTENT_DATA_KEY, BTRFS_EXTENT_ITEM_KEY, BTRFS_EXTENT_TREE_OBJECTID};
use crate::sys::{self, ExtentItem, FiemapFlags, FileExtentItem, FileExtentKind, Key, Tree};

/// An allocation, identified for as long as it exists: the extent item
/// `(disk_bytenr, EXTENT_ITEM, disk_num_bytes)` of the extent tree and its
/// generation, the transaction that allocated it. Freed space is reused only
/// in a later transaction, and relocation moves data into new allocations,
/// so a reused address comes with a new generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(super) struct AllocKey {
    pub disk_bytenr: u64,
    pub disk_num_bytes: u64,
    /// `None` if the extent tree had no such data allocation when the
    /// layout was read (freed since, or still a delayed ref): unidentified.
    pub generation: Option<u64>,
}

/// Where an extent's bytes live, as precisely as the mode can tell.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum Place {
    /// Root mode: a file extent item referencing `alloc` from `offset` of
    /// its decoded data.
    Item { alloc: AllocKey, offset: u64 },
    /// Unprivileged mode: FIEMAP's physical address carries no generation,
    /// so it can't tell an allocation from a later one at the same address
    /// (nor, for a compressed extent, which part of it is referenced).
    /// `physical` only estimates the disk space the data occupies.
    Unidentified {
        physical: u64,
        /// FIEMAP `ENCODED` (compressed): `physical` is the start of the
        /// whole allocation, whichever part of it the extent references.
        encoded: bool,
    },
}

/// One extent of the file: written data, or preallocated (reads as zeros).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) struct Extent {
    pub offset: u64,
    pub len: u64,
    pub prealloc: bool,
    pub place: Place,
}

impl Extent {
    pub fn end(&self) -> u64 {
        self.offset + self.len
    }
}

/// Written data `[start, end)` made of `pieces` consecutive extents.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Span {
    pub start: u64,
    pub end: u64,
    pub pieces: usize,
}

pub(super) struct Layout {
    /// Sorted, disjoint, block aligned, nonempty; holes are absent. Extents
    /// may extend past EOF (prealloc past EOF).
    pub extents: Vec<Extent>,
    /// Unprivileged mode: FIEMAP flagged some extent `SHARED`. (Always false
    /// in root mode, where the census says who shares.)
    pub shared: bool,
}

impl Layout {
    /// Root mode: the file extent items of inode `ino` of subvolume
    /// `subvol`, open as `fd`, after waiting for its writes to reach them
    /// (if `wait`), with the identity of each allocation they reference.
    ///
    /// The wait takes the inode lock shared and uninterruptibly
    /// (`btrfs_fiemap`), like FIEMAP in unprivileged mode: a writer holding
    /// it exclusively while blocked (say, copying from a buffer backed by a
    /// stalled FUSE mount) stalls the scan with it. Not reproduced.
    pub fn from_items(
        fd: BorrowedFd<'_>,
        subvol: u64,
        ino: u64,
        block: u64,
        wait: bool,
    ) -> Result<Layout, Problem> {
        Layout::read_items(fd, subvol, ino, block, wait, true)
    }

    /// [`Layout::from_items`] without looking up allocation generations:
    /// every allocation is unidentified (`generation: None`), so the layout
    /// has no [`Layout::reuse_key`]. One tree search instead of one more per
    /// allocation, for a first look at many files.
    pub fn from_items_unidentified(
        fd: BorrowedFd<'_>,
        subvol: u64,
        ino: u64,
        block: u64,
        wait: bool,
    ) -> Result<Layout, Problem> {
        Layout::read_items(fd, subvol, ino, block, wait, false)
    }

    fn read_items(
        fd: BorrowedFd<'_>,
        subvol: u64,
        ino: u64,
        block: u64,
        wait: bool,
        identify: bool,
    ) -> Result<Layout, Problem> {
        if wait {
            sys::sync_extents(fd)?;
        }
        let min = Key {
            objectid: ino,
            item_type: BTRFS_EXTENT_DATA_KEY,
            offset: 0,
        };
        let max = Key {
            offset: u64::MAX,
            ..min
        };
        let mut search = sys::tree_search(fd, Tree::Id(subvol), min, max);
        let mut generations: HashMap<(u64, u64), Option<u64>> = HashMap::new();
        let mut extents = Vec::new();
        while let Some(item) = search.next()? {
            let offset = item.key.offset;
            let (ptr, prealloc) = match parse_item(item.data)? {
                FileExtentKind::Inline { .. } => return Err(super::Code::Inline.into()),
                FileExtentKind::Hole { .. } => continue,
                FileExtentKind::Regular(ptr) => (ptr, false),
                FileExtentKind::Prealloc(ptr) => (ptr, true),
            };
            extents.push((offset, ptr, prealloc));
            let key = (ptr.disk_bytenr, ptr.disk_num_bytes);
            generations.entry(key).or_insert(None);
        }
        if identify {
            for (&(disk_bytenr, disk_num_bytes), generation) in &mut generations {
                *generation = alloc_generation(fd, disk_bytenr, disk_num_bytes)?;
            }
        }
        let extents = (extents.into_iter())
            .map(|(offset, ptr, prealloc)| Extent {
                offset,
                len: ptr.num_bytes,
                prealloc,
                place: Place::Item {
                    alloc: AllocKey {
                        disk_bytenr: ptr.disk_bytenr,
                        disk_num_bytes: ptr.disk_num_bytes,
                        generation: generations[&(ptr.disk_bytenr, ptr.disk_num_bytes)],
                    },
                    offset: ptr.offset,
                },
            })
            .collect();
        checked(extents, false, block)
    }

    /// Unprivileged mode: FIEMAP of the whole file, past EOF included. The
    /// `SYNC` flag writes back and waits first, so delalloc left over means
    /// a write raced the call. See [`Layout::from_items`] on the lock.
    pub fn from_fiemap(fd: BorrowedFd<'_>, block: u64) -> Result<Layout, Problem> {
        use super::Code::{Changed, Inline, Unsupported};
        let mut extents = Vec::new();
        let mut shared = false;
        for e in sys::fiemap(fd, 0, u64::MAX)? {
            let has = |flag| e.flags.contains(flag);
            if has(FiemapFlags::DATA_INLINE) {
                return Err(Inline.into());
            }
            if has(FiemapFlags::DELALLOC) || has(FiemapFlags::UNKNOWN) {
                return Err(Changed.into());
            }
            if has(FiemapFlags::DATA_ENCRYPTED) {
                return Err(Unsupported.into());
            }
            shared |= has(FiemapFlags::SHARED);
            extents.push(Extent {
                offset: e.logical,
                len: e.length,
                prealloc: has(FiemapFlags::UNWRITTEN),
                place: Place::Unidentified {
                    physical: e.physical,
                    encoded: has(FiemapFlags::ENCODED),
                },
            });
        }
        checked(extents, shared, block)
    }

    /// The one rule for the identical-layout shortcut: files with equal keys
    /// have the same content, so a digest or confirmation of one holds for
    /// the other. `None` where that can't be told:
    ///
    /// - Unprivileged layouts don't identify allocations.
    /// - Every extent must name an identified allocation. Equal keys then
    ///   mean the same allocations, referenced from the same offsets, with
    ///   the same extents preallocated.
    /// - The file must have data csums (not `NODATASUM`). btrfs never
    ///   overwrites data that has csums in place (`can_nocow_file_extent`,
    ///   fs/btrfs/inode.c:1878-1897), so an allocation's bytes are fixed
    ///   while it exists; only `NODATASUM` (NOCOW) data is. A preallocated
    ///   range is written in place too, but that turns its item into a
    ///   regular one (a different key), and shared prealloc is copied
    ///   instead (the same function's cross-reference check).
    pub fn reuse_key(&self, nodatasum: bool) -> Option<&[Extent]> {
        let identified = |e: &Extent| {
            matches!(
                e.place,
                Place::Item {
                    alloc: AllocKey {
                        generation: Some(_),
                        ..
                    },
                    ..
                }
            )
        };
        (!nodatasum && self.extents.iter().all(identified)).then_some(&self.extents)
    }

    /// Like [`Layout::reuse_key`], but for telling, in the report only, that
    /// files share all their data right now. Unprivileged layouts qualify
    /// when FIEMAP shows them shared and nothing is compressed (a compressed
    /// extent's address doesn't say which part of it is referenced): equal
    /// physical addresses observed in one scan are then the same blocks.
    /// (Address reuse in between could only mislabel files that are no
    /// destinations anyway.)
    pub fn sharing_key(&self, nodatasum: bool) -> Option<&[Extent]> {
        let encoded = |e: &Extent| matches!(e.place, Place::Unidentified { encoded: true, .. });
        match self.extents.first()?.place {
            Place::Unidentified { .. } => {
                (self.shared && !self.extents.iter().any(encoded)).then_some(&self.extents)
            }
            Place::Item { .. } => self.reuse_key(nodatasum),
        }
    }

    pub fn has_prealloc(&self) -> bool {
        self.extents.iter().any(|e| e.prealloc)
    }

    /// The written data below `end`, as sorted, maximal spans, whatever
    /// extents they are made of; everything else below `end` is a hole or
    /// prealloc.
    pub fn data_spans(&self, end: u64) -> Vec<Span> {
        let mut spans: Vec<Span> = Vec::new();
        for e in self.extents.iter().filter(|e| !e.prealloc) {
            let (start, stop) = (e.offset, e.end().min(end));
            if start >= stop {
                break;
            }
            match spans.last_mut() {
                Some(last) if last.end == start => {
                    last.end = stop;
                    last.pieces += 1;
                }
                _ => spans.push(Span {
                    start,
                    end: stop,
                    pieces: 1,
                }),
            }
        }
        spans
    }

    /// Bytes of written data below `end`.
    pub fn data_bytes(&self, end: u64) -> u64 {
        self.data_spans(end).iter().map(|s| s.end - s.start).sum()
    }

    /// An upper bound on the disk bytes the data below `end` occupies: the
    /// distinct allocations it references (root mode), or the union of its
    /// physical ranges (unprivileged, counting compressed extents at their
    /// logical length).
    pub fn data_disk_bytes(&self, end: u64) -> u64 {
        let data = || (self.extents.iter()).filter(move |e| !e.prealloc && e.offset < end);
        let mut allocs: Vec<(u64, u64)> = Vec::new();
        let mut ranges: Vec<(u64, u64)> = Vec::new();
        for e in data() {
            match e.place {
                Place::Item { alloc, .. } => allocs.push((alloc.disk_bytenr, alloc.disk_num_bytes)),
                Place::Unidentified { physical, .. } => {
                    ranges.push((physical, physical.saturating_add(e.len)))
                }
            }
        }
        allocs.sort();
        allocs.dedup();
        ranges.sort();
        let mut covered = 0u64;
        let mut reach = 0;
        for (start, stop) in ranges {
            let start = start.max(reach);
            if stop > start {
                covered += stop - start;
                reach = stop;
            }
        }
        allocs.iter().map(|a| a.1).sum::<u64>() + covered
    }
}

/// Parses a file extent item; encodings this tool doesn't handle
/// (encryption) are unsupported.
fn parse_item(data: &[u8]) -> Result<FileExtentKind, Problem> {
    let unsupported = || Problem::from(super::Code::Unsupported);
    let parsed = FileExtentItem::parse(data).ok_or_else(unsupported)?;
    if parsed.encryption != 0 || parsed.other_encoding != 0 {
        return Err(unsupported());
    }
    Ok(parsed.kind)
}

/// The generation of the data allocation `(disk_bytenr, disk_num_bytes)` in
/// the extent tree, or `None` if there is none (freed, or still a delayed
/// ref).
pub(super) fn alloc_generation(
    fd: BorrowedFd<'_>,
    disk_bytenr: u64,
    disk_num_bytes: u64,
) -> sys::Result<Option<u64>> {
    let key = Key {
        objectid: disk_bytenr,
        item_type: BTRFS_EXTENT_ITEM_KEY,
        offset: disk_num_bytes,
    };
    let mut search = sys::tree_search(fd, Tree::Id(BTRFS_EXTENT_TREE_OBJECTID), key, key);
    let Some(item) = search.next()? else {
        return Ok(None);
    };
    Ok(ExtentItem::parse(item.data)
        .filter(ExtentItem::is_data)
        .map(|e| e.generation))
}

/// The regular extent item of inode `ino` in subvolume `subvol` at file
/// offset `offset`; `None` if there is no regular item there.
pub(super) fn regular_item_at(
    fd: BorrowedFd<'_>,
    subvol: u64,
    ino: u64,
    offset: u64,
) -> sys::Result<Option<sys::ExtentPtr>> {
    let key = Key {
        objectid: ino,
        item_type: BTRFS_EXTENT_DATA_KEY,
        offset,
    };
    let mut search = sys::tree_search(fd, Tree::Id(subvol), key, key);
    let Some(item) = search.next()? else {
        return Ok(None);
    };
    Ok(match parse_item(item.data) {
        Ok(FileExtentKind::Regular(ptr)) => Some(ptr),
        _ => None,
    })
}

/// The layout, if its extents are sorted, disjoint, nonempty and block
/// aligned, as both sources should deliver them.
fn checked(extents: Vec<Extent>, shared: bool, block: u64) -> Result<Layout, Problem> {
    let well_formed = |e: &Extent| {
        e.len > 0
            && (e.offset | e.len).is_multiple_of(block)
            && e.offset.checked_add(e.len).is_some()
    };
    let ordered = extents.windows(2).all(|w| w[0].end() <= w[1].offset);
    if !ordered || !extents.iter().all(well_formed) {
        return Err(super::Code::Unsupported.into());
    }
    Ok(Layout { extents, shared })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn extent(offset: u64, len: u64, prealloc: bool) -> Extent {
        Extent {
            offset,
            len,
            prealloc,
            place: Place::Unidentified {
                physical: offset,
                encoded: false,
            },
        }
    }

    fn item(offset: u64, len: u64, generation: Option<u64>) -> Extent {
        let alloc = AllocKey {
            disk_bytenr: 1 << 20,
            disk_num_bytes: 64,
            generation,
        };
        Extent {
            place: Place::Item { alloc, offset },
            ..extent(offset, len, false)
        }
    }

    #[test]
    fn data_spans_merge_skip_prealloc_and_stop_at_end() {
        let extents = vec![
            extent(0, 8, false),
            extent(8, 4, true),
            extent(12, 4, false),
            extent(16, 8, false),
            extent(32, 4, false),
        ];
        let layout = checked(extents, false, 4).ok().unwrap();
        let span = |start, end, pieces| Span { start, end, pieces };
        assert_eq!(layout.data_spans(20), [span(0, 8, 1), span(12, 20, 2)]);
        assert_eq!(layout.data_bytes(20), 16);
    }

    #[test]
    fn malformed_layouts_are_unsupported() {
        for extents in [
            vec![extent(0, 8, false), extent(4, 8, false)],
            vec![extent(8, 4, false), extent(0, 4, false)],
            vec![extent(0, 6, false)],
            vec![extent(0, 0, false)],
        ] {
            let problem = checked(extents, false, 4).err().unwrap();
            assert_eq!(problem.code, super::super::Code::Unsupported);
        }
    }

    #[test]
    fn reuse_needs_identified_allocations_and_csums() {
        let layout = checked(vec![item(0, 4, Some(7))], false, 4).ok().unwrap();
        assert!(layout.reuse_key(false).is_some());
        assert!(layout.reuse_key(true).is_none());
        let layout = checked(vec![item(0, 4, None)], false, 4).ok().unwrap();
        assert!(layout.reuse_key(false).is_none());
        let layout = checked(vec![extent(0, 4, false)], false, 4).ok().unwrap();
        assert!(layout.reuse_key(false).is_none());
    }

    #[test]
    fn disk_bytes_count_each_allocation_or_physical_byte_once() {
        // One allocation referenced three times: its size, once.
        let items = vec![
            item(0, 4, Some(1)),
            item(4, 4, Some(1)),
            item(8, 4, Some(1)),
        ];
        let layout = checked(items, false, 4).ok().unwrap();
        assert_eq!(layout.data_disk_bytes(12), 64);
        // Physical ranges [100, 108) and [104, 112) overlap.
        let mut a = extent(0, 8, false);
        a.place = Place::Unidentified {
            physical: 100,
            encoded: false,
        };
        let mut b = extent(8, 8, false);
        b.place = Place::Unidentified {
            physical: 104,
            encoded: false,
        };
        let layout = checked(vec![a, b], false, 4).ok().unwrap();
        assert_eq!(layout.data_disk_bytes(16), 12);
    }
}
