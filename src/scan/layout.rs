//! A file's extent layout (docs/design.md "Modes": extent layout): its file
//! extent items in root mode, FIEMAP in unprivileged mode.

use std::os::fd::BorrowedFd;

use super::Problem;
use crate::sys::uapi::BTRFS_EXTENT_DATA_KEY;
use crate::sys::{self, FiemapFlags, FileExtentItem, FileExtentKind, Key, Tree};

/// Where an extent's bytes live, as precisely as the mode can tell.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum Place {
    /// Root mode: a file extent item. `(disk_bytenr, disk_num_bytes)` names
    /// the allocation, `offset` is where the item starts in its decoded
    /// data, and `generation` is the item's. A cloned or snapshotted item
    /// keeps its generation, and every item referencing an allocation is
    /// newer than any item that referenced an earlier allocation at the
    /// same address (freed space is reused only in a later transaction).
    Item {
        disk_bytenr: u64,
        disk_num_bytes: u64,
        offset: u64,
        generation: u64,
    },
    /// Unprivileged mode: FIEMAP's physical address carries no generation,
    /// so it can't tell an allocation from a later one at the same address
    /// (nor, for a compressed extent, which part of it is referenced).
    Unidentified,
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
    /// `subvol`, open as `fd`, after waiting for its writes to reach them.
    pub fn from_items(
        fd: BorrowedFd<'_>,
        subvol: u64,
        ino: u64,
        block: u64,
    ) -> Result<Layout, Problem> {
        sys::sync_extents(fd)?;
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
        let mut extents = Vec::new();
        while let Some(item) = search.next()? {
            let parsed = FileExtentItem::parse(item.data).ok_or(Problem::Unsupported)?;
            if parsed.encryption != 0 || parsed.other_encoding != 0 {
                return Err(Problem::Unsupported);
            }
            let (ptr, prealloc) = match parsed.kind {
                FileExtentKind::Inline { .. } => return Err(Problem::Inline),
                FileExtentKind::Hole { .. } => continue,
                FileExtentKind::Regular(ptr) => (ptr, false),
                FileExtentKind::Prealloc(ptr) => (ptr, true),
            };
            extents.push(Extent {
                offset: item.key.offset,
                len: ptr.num_bytes,
                prealloc,
                place: Place::Item {
                    disk_bytenr: ptr.disk_bytenr,
                    disk_num_bytes: ptr.disk_num_bytes,
                    offset: ptr.offset,
                    generation: parsed.generation,
                },
            });
        }
        checked(extents, false, block)
    }

    /// Unprivileged mode: FIEMAP of the whole file, past EOF included. The
    /// `SYNC` flag writes back and waits first, so delalloc left over means
    /// a write raced the call.
    pub fn from_fiemap(fd: BorrowedFd<'_>, block: u64) -> Result<Layout, Problem> {
        let mut extents = Vec::new();
        let mut shared = false;
        for e in sys::fiemap(fd, 0, u64::MAX)? {
            let has = |flag| e.flags.contains(flag);
            if has(FiemapFlags::DATA_INLINE) {
                return Err(Problem::Inline);
            }
            if has(FiemapFlags::DELALLOC) || has(FiemapFlags::UNKNOWN) {
                return Err(Problem::Changed);
            }
            if has(FiemapFlags::DATA_ENCRYPTED) {
                return Err(Problem::Unsupported);
            }
            shared |= has(FiemapFlags::SHARED);
            extents.push(Extent {
                offset: e.logical,
                len: e.length,
                prealloc: has(FiemapFlags::UNWRITTEN),
                place: Place::Unidentified,
            });
        }
        checked(extents, shared, block)
    }

    /// The layout as a key for the identical-layout shortcut (root mode
    /// only): files with equal keys reference the same extent items. For
    /// files with data csums that means the same bytes, since data with
    /// csums is never overwritten in place (`can_nocow_file_extent`,
    /// fs/btrfs/inode.c:1878-1897): its bytes are fixed while any item
    /// references it.
    pub fn shortcut_key(&self) -> Option<&[Extent]> {
        let identified = |e: &Extent| matches!(e.place, Place::Item { .. });
        self.extents.iter().all(identified).then_some(&self.extents)
    }

    pub fn has_prealloc(&self) -> bool {
        self.extents.iter().any(|e| e.prealloc)
    }

    /// The written data below `end`, as sorted, maximal `(start, end)` byte
    /// ranges, whatever extents they are made of; everything else below
    /// `end` is a hole or prealloc.
    pub fn data_spans(&self, end: u64) -> Vec<(u64, u64)> {
        let mut spans: Vec<(u64, u64)> = Vec::new();
        for e in self.extents.iter().filter(|e| !e.prealloc) {
            let (start, stop) = (e.offset, e.end().min(end));
            if start >= stop {
                break;
            }
            match spans.last_mut() {
                Some(last) if last.1 == start => last.1 = stop,
                _ => spans.push((start, stop)),
            }
        }
        spans
    }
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
        return Err(Problem::Unsupported);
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
            place: Place::Unidentified,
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
        assert_eq!(layout.data_spans(20), [(0, 8), (12, 20)]);
    }

    #[test]
    fn malformed_layouts_are_unsupported() {
        for extents in [
            vec![extent(0, 8, false), extent(4, 8, false)],
            vec![extent(8, 4, false), extent(0, 4, false)],
            vec![extent(0, 6, false)],
            vec![extent(0, 0, false)],
        ] {
            assert!(matches!(
                checked(extents, false, 4),
                Err(Problem::Unsupported)
            ));
        }
    }

    #[test]
    fn only_extent_items_identify_bytes() {
        let item = Extent {
            place: Place::Item {
                disk_bytenr: 1 << 20,
                disk_num_bytes: 4,
                offset: 0,
                generation: 7,
            },
            ..extent(0, 4, false)
        };
        let layout = checked(vec![item], false, 4).ok().unwrap();
        assert!(layout.shortcut_key().is_some());
        let layout = checked(vec![extent(0, 4, false)], false, 4).ok().unwrap();
        assert!(layout.shortcut_key().is_none());
    }
}
