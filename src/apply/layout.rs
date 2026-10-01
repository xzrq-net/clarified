//! Reading mappings for preflight and verify: file extent items, extent
//! items and the census in root mode; FIEMAP in unprivileged mode.
//!
//! The scan reads the same things (`scan::layout`, `scan::census`); these
//! are the apply-side views, which compare against expectations instead of
//! building a model.

use std::os::fd::BorrowedFd;

use crate::sys::uapi::{
    BTRFS_EXTENT_DATA_KEY, BTRFS_EXTENT_ITEM_KEY, BTRFS_EXTENT_TREE_OBJECTID,
    BTRFS_ORPHAN_ITEM_KEY, BTRFS_ORPHAN_OBJECTID, BTRFS_ROOT_TREE_OBJECTID,
};
use crate::sys::{
    self, ExtentItem, ExtentRef, FiemapExtent, FiemapFlags, FileExtentItem, FileExtentKind, Key,
    LogicalIno, Tree,
};

/// An allocation as the extent tree keys it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct AllocKey {
    pub disk_bytenr: u64,
    pub disk_num_bytes: u64,
}

/// A file extent item that references an allocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Item {
    /// File offset (the item's key offset).
    pub offset: u64,
    pub len: u64,
    pub alloc: AllocKey,
    /// Where the item starts in the allocation's decoded data.
    pub alloc_offset: u64,
    pub prealloc: bool,
}

impl Item {
    pub fn end(&self) -> u64 {
        self.offset + self.len
    }
}

/// Root mode: the file extent items of inode `ino` in subvolume `subvol`
/// that overlap file bytes `[start, end)` and reference allocations, in
/// file order, after writing back the file (open as `fd`) so they are
/// current. Holes, inline items and items this code can't parse are left
/// out: they map no allocation, so no expected mapping can match them.
///
/// The cost follows the items in and just before the range, not the
/// file's: the item covering `start` is found by searching back from
/// `start` in doubling steps until some item starts at or before it (items
/// don't overlap, so none starting further back reaches `start`).
pub(super) fn items_in(
    fd: BorrowedFd<'_>,
    subvol: u64,
    ino: u64,
    start: u64,
    end: u64,
) -> sys::Result<Vec<Item>> {
    assert!(start < end, "empty range {start}..{end}");
    sys::sync_extents(fd)?;
    let mut back = 0;
    loop {
        let low = start.saturating_sub(back);
        let found = search(fd, subvol, ino, low, end - 1)?;
        if low == 0 || found.iter().any(|(offset, _)| *offset <= start) {
            let items = found.into_iter().filter_map(|(_, item)| item);
            return Ok(items.filter(|i| i.end() > start).collect());
        }
        back = back.saturating_mul(2).max(128 << 10);
    }
}

/// Root mode: the file extent item of inode `ino` at file offset `offset`
/// exactly, if there is one and it references an allocation.
pub(super) fn item_at(
    fd: BorrowedFd<'_>,
    subvol: u64,
    ino: u64,
    offset: u64,
) -> sys::Result<Option<Item>> {
    let found = search(fd, subvol, ino, offset, offset)?;
    Ok(found.into_iter().find_map(|(_, item)| item))
}

/// The `EXTENT_DATA` items of `ino` keyed in `[low, high]`: each key offset,
/// with the item if it references an allocation.
fn search(
    fd: BorrowedFd<'_>,
    subvol: u64,
    ino: u64,
    low: u64,
    high: u64,
) -> sys::Result<Vec<(u64, Option<Item>)>> {
    let key = |offset| Key {
        objectid: ino,
        item_type: BTRFS_EXTENT_DATA_KEY,
        offset,
    };
    let mut search = sys::tree_search(fd, Tree::Id(subvol), key(low), key(high));
    let mut found = Vec::new();
    while let Some(item) = search.next()? {
        found.push((item.key.offset, parse_item(item.key.offset, item.data)));
    }
    Ok(found)
}

fn parse_item(offset: u64, data: &[u8]) -> Option<Item> {
    let parsed = FileExtentItem::parse(data)?;
    let (ptr, prealloc) = match parsed.kind {
        FileExtentKind::Regular(ptr) => (ptr, false),
        FileExtentKind::Prealloc(ptr) => (ptr, true),
        FileExtentKind::Inline { .. } | FileExtentKind::Hole { .. } => return None,
    };
    if parsed.encryption != 0 || parsed.other_encoding != 0 {
        return None;
    }
    Some(Item {
        offset,
        len: ptr.num_bytes,
        alloc: AllocKey {
            disk_bytenr: ptr.disk_bytenr,
            disk_num_bytes: ptr.disk_num_bytes,
        },
        alloc_offset: ptr.offset,
        prealloc,
    })
}

/// Whether file bytes `[start, end)` are written data referencing `alloc`
/// contiguously from `alloc_offset`, by `items` (sorted).
pub(super) fn maps(
    items: &[Item],
    start: u64,
    end: u64,
    alloc: AllocKey,
    alloc_offset: u64,
) -> bool {
    let mut pos = start;
    let first = items.partition_point(|i| i.end() <= start);
    for item in &items[first..] {
        if pos >= end {
            break;
        }
        let continues = item.offset <= pos
            && !item.prealloc
            && item.alloc == alloc
            && item.alloc_offset + (pos - item.offset) == alloc_offset + (pos - start);
        if !continues {
            return false;
        }
        pos = item.end();
    }
    pos >= end
}

/// The generation of the extent item keyed `alloc`, or `None` if there is
/// none (freed, or still a delayed ref). An item at that key that isn't a
/// data allocation (a tree block reusing the address) has a newer
/// generation like any reuse. `EUCLEAN` if the item can't be parsed, so
/// that it never reads as gone.
pub(super) fn generation(fd: BorrowedFd<'_>, alloc: AllocKey) -> sys::Result<Option<u64>> {
    let key = Key {
        objectid: alloc.disk_bytenr,
        item_type: BTRFS_EXTENT_ITEM_KEY,
        offset: alloc.disk_num_bytes,
    };
    let mut search = sys::tree_search(fd, Tree::Id(BTRFS_EXTENT_TREE_OBJECTID), key, key);
    let Some(item) = search.next()? else {
        return Ok(None);
    };
    match ExtentItem::parse(item.data) {
        Some(extent) => Ok(Some(extent.generation)),
        None => Err(sys::Errno::UCLEAN),
    }
}

/// The references to `alloc`, which has generation `generation`, sorted and
/// deduplicated:
/// `None` if the census is truncated or finds nothing, or the allocation is
/// no longer the same one afterwards.
pub(super) fn census(
    fd: BorrowedFd<'_>,
    alloc: AllocKey,
    generation: u64,
) -> sys::Result<Option<Vec<ExtentRef>>> {
    let mut refs = match sys::logical_ino_v2(fd, alloc.disk_bytenr, true) {
        Ok(LogicalIno::Complete(refs)) => refs,
        Ok(LogicalIno::Truncated { .. }) | Err(sys::Errno::NOENT) => return Ok(None),
        Err(errno) => return Err(errno),
    };
    if self::generation(fd, alloc)? != Some(generation) {
        return Ok(None);
    }
    refs.sort();
    refs.dedup();
    Ok(Some(refs))
}

/// Whether subvolume `root` is deleted and waiting for the cleaner: its
/// orphan item is in the root tree (`btrfs_delete_subvolume`).
pub(super) fn pending_deletion(fd: BorrowedFd<'_>, root: u64) -> sys::Result<bool> {
    let key = Key {
        objectid: BTRFS_ORPHAN_OBJECTID,
        item_type: BTRFS_ORPHAN_ITEM_KEY,
        offset: root,
    };
    let mut search = sys::tree_search(fd, Tree::Id(BTRFS_ROOT_TREE_OBJECTID), key, key);
    Ok(search.next()?.is_some())
}

/// Unprivileged mode: FIEMAP extents with flags that make a mapping
/// unusable for dedupe: not written data, or not yet on disk.
pub(super) fn unusable(e: &FiemapExtent) -> bool {
    let bad = FiemapFlags::UNWRITTEN
        | FiemapFlags::DELALLOC
        | FiemapFlags::UNKNOWN
        | FiemapFlags::DATA_INLINE
        | FiemapFlags::DATA_ENCRYPTED
        | FiemapFlags::NOT_ALIGNED;
    e.flags.0 & bad != 0
}

/// Unprivileged mode: whether `[start, end)` is covered by usable extents
/// (sorted, as FIEMAP returns them).
pub(super) fn covered(extents: &[FiemapExtent], start: u64, end: u64) -> bool {
    let mut pos = start;
    for e in extents {
        if pos >= end {
            break;
        }
        let e_end = e.logical.saturating_add(e.length);
        if e_end <= pos {
            continue;
        }
        if e.logical > pos || unusable(e) {
            return false;
        }
        pos = e_end;
    }
    pos >= end
}

/// Merges `ranges` (any order) into sorted, disjoint, maximal ranges.
pub(super) fn union(mut ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    ranges.retain(|r| r.0 < r.1);
    ranges.sort();
    let mut out: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        match out.last_mut() {
            Some(last) if last.1 >= start => last.1 = last.1.max(end),
            _ => out.push((start, end)),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: AllocKey = AllocKey {
        disk_bytenr: 1 << 20,
        disk_num_bytes: 64,
    };
    const B: AllocKey = AllocKey {
        disk_bytenr: 2 << 20,
        disk_num_bytes: 64,
    };

    fn item(offset: u64, len: u64, alloc: AllocKey, alloc_offset: u64) -> Item {
        Item {
            offset,
            len,
            alloc,
            alloc_offset,
            prealloc: false,
        }
    }

    #[test]
    fn maps_needs_contiguous_written_data_of_one_allocation() {
        // A[0..16) at 0, A[16..32) at 16 (split item), B at 32.
        let items = [item(0, 16, A, 0), item(16, 16, A, 16), item(32, 16, B, 0)];
        assert!(maps(&items, 0, 32, A, 0));
        assert!(maps(&items, 8, 24, A, 8));
        assert!(!maps(&items, 8, 24, A, 0), "wrong allocation offset");
        assert!(!maps(&items, 0, 40, A, 0), "runs into B");
        assert!(maps(&items, 32, 48, B, 0));
        assert!(!maps(&items, 40, 56, B, 8), "past the last item");

        // A hole between items, and a gap in allocation offsets.
        let holed = [item(0, 16, A, 0), item(24, 8, A, 24)];
        assert!(!maps(&holed, 0, 32, A, 0));
        let skipped = [item(0, 16, A, 0), item(16, 16, A, 24)];
        assert!(!maps(&skipped, 0, 32, A, 0));

        let prealloc = [Item {
            prealloc: true,
            ..item(0, 16, A, 0)
        }];
        assert!(!maps(&prealloc, 0, 16, A, 0));
    }

    #[test]
    fn fiemap_coverage() {
        let extent = |logical, length, flags| FiemapExtent {
            logical,
            physical: 0,
            length,
            flags: FiemapFlags(flags),
        };
        let extents = [
            extent(0, 16, 0),
            extent(16, 16, FiemapFlags::SHARED),
            extent(48, 16, FiemapFlags::UNWRITTEN),
        ];
        assert!(covered(&extents, 0, 32));
        assert!(covered(&extents, 8, 24));
        assert!(!covered(&extents, 24, 40), "hole at 32");
        assert!(!covered(&extents, 48, 64), "prealloc");
    }

    #[test]
    fn union_merges_touching_and_overlapping() {
        let merged = union(vec![(8, 12), (0, 4), (4, 6), (10, 16), (20, 20)]);
        assert_eq!(merged, [(0, 6), (8, 16)]);
    }
}
