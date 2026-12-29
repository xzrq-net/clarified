//! A file's extent layout (docs/design.md "Modes": extent layout): its file
//! extent items in root mode (read by [`crate::layout`]), FIEMAP in
//! unprivileged mode. The scan's view: a file with an item it can't model
//! (inline, unparseable, encrypted) takes no part.

use std::collections::HashSet;
use std::ops::Range;
use std::os::fd::BorrowedFd;
use std::sync::LazyLock;

use super::Problem;
use crate::layout::{self as shared, AllocAddr, FileItem};
use crate::sys::{self, FiemapFlags, FileExtentKind};

/// Where an extent's bytes live, as precisely as the mode can tell.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum Place {
    /// Root mode: a file extent item referencing the allocation at `alloc`
    /// from `offset` of its decoded data. Which allocation that was, the address
    /// alone doesn't say for long (`allocations.rs`).
    Item { alloc: AllocAddr, offset: u64 },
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
    /// Root mode: the file extent items of inode `ino` of subvolume `subvol`.
    pub fn from_items(
        fd: BorrowedFd<'_>,
        subvol: u64,
        ino: u64,
        block: u64,
    ) -> Result<Layout, Problem> {
        let mut items = shared::file_items(fd, subvol, ino, 0, u64::MAX);
        let mut extents = Vec::new();
        while let Some(item) = items.next()? {
            extents.extend(extent(&item)?.map(|(extent, _)| extent));
        }
        checked(extents, false, block)
    }

    /// The layout as FIEMAP tells it: of the whole file, past EOF included, in
    /// unprivileged mode, or of the extents in `range`. The
    /// `SYNC` flag writes back and waits first, so delalloc left over means
    /// a write raced the call.
    ///
    /// The wait takes the inode lock shared and uninterruptibly
    /// (`btrfs_fiemap`): a writer holding it exclusively while blocked (say,
    /// copying from a buffer backed by a stalled FUSE mount) stalls the scan
    /// with it. Not reproduced.
    pub fn from_fiemap(
        fd: BorrowedFd<'_>,
        range: Range<u64>,
        block: u64,
    ) -> Result<Layout, Problem> {
        use super::Code::{Changed, Inline, Unsupported};
        let mut extents = Vec::new();
        let mut shared = false;
        for e in sys::fiemap(fd, range.start, range.end - range.start)? {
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

    /// Unprivileged mode: the outline of a file of `size` bytes.
    pub fn outline(&self, size: u64, block: u64) -> Result<Outline, Problem> {
        let mut outliner = Outliner::new(size, block);
        outliner.footprint.disk = self.physical_bytes(outliner.end);
        for e in &self.extents {
            outliner.extent(e, 0)?;
        }
        let (outline, _) = outliner.finish()?;
        let shared = self.shared;
        Ok(Outline { shared, ..outline })
    }

    /// Unprivileged mode: an upper bound on the disk bytes the data below
    /// `end` occupies, the union of its physical ranges (counting compressed
    /// extents at their logical length).
    fn physical_bytes(&self, end: u64) -> u64 {
        let mut ranges: Vec<(u64, u64)> = Vec::new();
        for e in (self.extents.iter()).filter(|e| !e.prealloc && e.offset < end) {
            if let Place::Unidentified { physical, .. } = e.place {
                ranges.push((physical, physical.saturating_add(e.len)));
            }
        }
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
        covered
    }
}

/// What a file extent item maps, and the item's generation; `None` for a
/// hole. Encodings this tool doesn't handle (encryption), and items that don't
/// parse, are unsupported.
fn extent(item: &FileItem) -> Result<Option<(Extent, u64)>, Problem> {
    let (Some(kind), Some(parsed)) = (item.plain(), &item.parsed) else {
        return Err(super::Code::Unsupported.into());
    };
    let (ptr, prealloc) = match kind {
        FileExtentKind::Inline { .. } => return Err(super::Code::Inline.into()),
        FileExtentKind::Hole { .. } => return Ok(None),
        FileExtentKind::Regular(ptr) => (ptr, false),
        FileExtentKind::Prealloc(ptr) => (ptr, true),
    };
    let extent = Extent {
        offset: item.offset,
        len: ptr.num_bytes,
        prealloc,
        place: Place::Item {
            alloc: AllocAddr {
                disk_bytenr: ptr.disk_bytenr,
                disk_num_bytes: ptr.disk_num_bytes,
            },
            offset: ptr.offset,
        },
    };
    Ok(Some((extent, parsed.generation)))
}

/// What the scan keeps of a layout for each file it might compare. (Whole
/// layouts are read again for the files that end up in a class.)
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Outline {
    /// A digest of the file's size and extents: where in the file, where on
    /// disk, preallocated or not. In root mode, also the generation of each
    /// file extent item: the transaction that wrote the data, which clones and
    /// snapshots keep.
    ///
    /// Root mode files with data csums and equal keys have the same content,
    /// as they reference the same bytes: btrfs never overwrites data that has
    /// csums in place (`can_nocow_file_extent`, fs/btrfs/inode.c:1878-1897).
    /// A preallocated range is written in place, but that turns its item into
    /// a regular one, and shared prealloc is copied instead (the same
    /// function's cross-reference check). Data written to a freed address
    /// later comes with a later generation. (Only a balance can move data of
    /// the same generation to where other data was a moment ago; the kernel's
    /// compare refuses what would come of that.)
    pub key: [u64; 2],
    /// Bytes of written data within EOF.
    pub data: u64,
    pub extents: u32,
    pub prealloc: bool,
    /// Unprivileged mode: [`Layout::shared`].
    pub shared: bool,
    /// Unprivileged mode: some extent is compressed, so that its address
    /// doesn't say which part of the allocation it references.
    pub encoded: bool,
}

/// Root mode: which leaf of the csum tree, about, has the csums of a file's
/// first written data, for reading files in that order. Leaves are as large as
/// they are by default, and csums are crc32c: it only has to be near.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct CsumLeaf(u32);

impl CsumLeaf {
    /// Bytes of data whose csums fill a leaf: 4 bytes per 4 KiB, in 16 KiB.
    pub const DATA: u64 = 16 << 20;

    fn of(address: u64) -> CsumLeaf {
        // Up to 64 PiB.
        CsumLeaf(u32::try_from(address / CsumLeaf::DATA).unwrap_or(u32::MAX))
    }
}

/// Builds an [`Outline`] extent by extent, checking them on the way.
pub(super) struct Outliner {
    block: u64,
    /// EOF, rounded up to a block.
    end: u64,
    /// Where the last extent ended.
    reach: u64,
    hasher: blake3::Hasher,
    footprint: Footprint,
    outline: Outline,
    csums: Option<CsumLeaf>,
}

impl Outliner {
    pub fn new(size: u64, block: u64) -> Outliner {
        static KEY: LazyLock<blake3::Hasher> =
            LazyLock::new(|| blake3::Hasher::new_derive_key("clarified 2026-12-22 layout key"));
        let mut hasher = KEY.clone();
        hasher.update(&size.to_le_bytes());
        let end = size.next_multiple_of(block);
        Outliner {
            block,
            end,
            reach: 0,
            hasher,
            footprint: Footprint::new(end),
            outline: Outline::default(),
            csums: None,
        }
    }

    /// Root mode: the file's next item.
    pub fn item(&mut self, item: &FileItem) -> Result<(), Problem> {
        match extent(item)? {
            Some((extent, generation)) => self.extent(&extent, generation),
            None => Ok(()),
        }
    }

    fn extent(&mut self, e: &Extent, item_generation: u64) -> Result<(), Problem> {
        if !well_formed(e, self.reach, self.block) {
            return Err(super::Code::Unsupported.into());
        }
        self.reach = e.end();
        let (address, allocated, offset) = match e.place {
            Place::Item { alloc, offset } => (alloc.disk_bytenr, alloc.disk_num_bytes, offset),
            Place::Unidentified { physical, encoded } => {
                self.outline.encoded |= encoded;
                (physical, 0, 0)
            }
        };
        let fields = [e.offset, e.len, address, allocated, offset, item_generation];
        let mut record = [0; 49];
        for (to, field) in record.as_chunks_mut().0.iter_mut().zip(fields) {
            *to = field.to_le_bytes();
        }
        record[48] = u8::from(e.prealloc);
        self.hasher.update(&record);
        self.outline.extents = self.outline.extents.saturating_add(1);
        self.outline.prealloc |= e.prealloc;
        if !e.prealloc && e.offset < self.end {
            self.outline.data += e.end().min(self.end) - e.offset;
            self.footprint.add(address, allocated);
            // (Of a compressed extent, `offset` is into its decoded data, at
            // most 128 KiB.)
            (self.csums).get_or_insert_with(|| CsumLeaf::of(address.saturating_add(offset)));
        }
        Ok(())
    }

    /// The outline, unless the data is [`super::Code::Amplified`]; and in root
    /// mode where its csums are, which is no part of what tells files apart.
    pub fn finish(self) -> Result<(Outline, CsumLeaf), Problem> {
        if self.footprint.is_exceeded_by(self.outline.data) {
            return Err(super::Code::Amplified.into());
        }
        let digest = self.hasher.finalize();
        let key = [0, 8].map(|at| {
            let half = digest.as_bytes()[at..at + 8].try_into();
            u64::from_le_bytes(half.expect("8 bytes"))
        });
        let outline = Outline {
            key,
            ..self.outline
        };
        Ok((outline, self.csums.unwrap_or_default()))
    }
}

/// A file's data may cost this many times its disk bytes to read, plus
/// [`AMPLIFICATION_SLACK`]. Compression alone stays under it (at most 128
/// KiB of data per 4 KiB block), and so do bookends.
const AMPLIFICATION_LIMIT: u64 = 64;
const AMPLIFICATION_SLACK: u64 = 64 << 20;

/// How much data a disk footprint of `disk` bytes may stand for.
fn proportionate(disk: u64) -> u64 {
    disk.saturating_mul(AMPLIFICATION_LIMIT)
        .saturating_add(AMPLIFICATION_SLACK)
}

/// The distinct allocations of a file's data, as far as it takes to tell that
/// they are in proportion to it.
struct Footprint {
    /// The most data there can be.
    most: u64,
    /// Bytes in `seen`.
    disk: u64,
    seen: HashSet<u64>,
}

impl Footprint {
    fn new(most: u64) -> Footprint {
        Footprint {
            most,
            disk: 0,
            seen: HashSet::new(),
        }
    }

    fn add(&mut self, address: u64, bytes: u64) {
        if self.is_exceeded_by(self.most) && self.seen.insert(address) {
            self.disk = self.disk.saturating_add(bytes);
        }
    }

    fn is_exceeded_by(&self, data: u64) -> bool {
        data > proportionate(self.disk)
    }
}

/// The regular extent item of inode `ino` in subvolume `subvol` at file
/// offset `offset`; `None` if there is no plain regular item there.
pub(super) fn regular_item_at(
    fd: BorrowedFd<'_>,
    subvol: u64,
    ino: u64,
    offset: u64,
) -> sys::Result<Option<sys::ExtentPtr>> {
    let mut items = shared::file_items(fd, subvol, ino, offset, offset);
    Ok(match items.next()?.and_then(|item| item.plain()) {
        Some(FileExtentKind::Regular(ptr)) => Some(ptr),
        _ => None,
    })
}

/// Whether `e` follows extents that end at `reach` as both sources should
/// deliver them: sorted, disjoint, nonempty and block aligned.
fn well_formed(e: &Extent, reach: u64, block: u64) -> bool {
    e.offset >= reach
        && e.len > 0
        && (e.offset | e.len).is_multiple_of(block)
        && e.offset.checked_add(e.len).is_some()
}

/// The layout, if its extents are all [`well_formed`].
fn checked(extents: Vec<Extent>, shared: bool, block: u64) -> Result<Layout, Problem> {
    let mut reach = 0;
    for e in &extents {
        if !well_formed(e, reach, block) {
            return Err(super::Code::Unsupported.into());
        }
        reach = e.end();
    }
    Ok(Layout { extents, shared })
}

#[cfg(test)]
mod tests {
    use super::super::Code;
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

    fn item(offset: u64, len: u64) -> Extent {
        let alloc = AllocAddr {
            disk_bytenr: 1 << 20,
            disk_num_bytes: 64,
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
        assert_eq!(layout.outline(17, 4).ok().unwrap().data, 16);
    }

    #[test]
    fn malformed_layouts_are_unsupported() {
        for extents in [
            vec![extent(0, 8, false), extent(4, 8, false)],
            vec![extent(8, 4, false), extent(0, 4, false)],
            vec![extent(0, 6, false)],
            vec![extent(0, 0, false)],
        ] {
            let mut outliner = Outliner::new(16, 4);
            let outlined = extents.iter().try_for_each(|e| outliner.extent(e, 1));
            assert_eq!(outlined.unwrap_err().code, Code::Unsupported);
            let problem = checked(extents, false, 4).err().unwrap();
            assert_eq!(problem.code, Code::Unsupported);
        }
    }

    fn outline(size: u64, extents: &[(Extent, u64)]) -> Result<Outline, Problem> {
        let mut outliner = Outliner::new(size, 4);
        for (e, generation) in extents {
            outliner.extent(e, *generation)?;
        }
        outliner.finish().map(|(outline, _)| outline)
    }

    /// Of the first written data, wherever its extent starts; and it bears on
    /// nothing else.
    #[test]
    fn csum_leaves_are_those_of_the_first_data() {
        let at = |offset, disk_bytenr, from, prealloc| Extent {
            place: Place::Item {
                alloc: AllocAddr {
                    disk_bytenr,
                    disk_num_bytes: 64,
                },
                offset: from,
            },
            ..extent(offset, 4, prealloc)
        };
        let leaf = |extents: &[Extent]| {
            let mut outliner = Outliner::new(16, 4);
            let outlined = extents.iter().try_for_each(|e| outliner.extent(e, 1));
            outlined.and_then(|()| outliner.finish()).ok().unwrap().1
        };
        let data = CsumLeaf::DATA;
        assert_eq!(leaf(&[]), CsumLeaf(0));
        let (hole, first) = (at(0, 9 * data, 0, true), at(4, 3 * data - 4, 4, false));
        assert_eq!(leaf(&[hole, first, at(8, data, 0, false)]), CsumLeaf(3));
        assert_eq!(leaf(&[at(0, u64::MAX - 63, 0, false)]), CsumLeaf(u32::MAX));
    }

    /// Whatever bears on which bytes a file holds makes another key.
    #[test]
    fn keys_tell_layouts_apart() {
        let base = item(4, 8);
        let with = |change: fn(&mut Extent, &mut AllocAddr, &mut u64)| {
            let mut e = base;
            let Place::Item {
                mut alloc,
                mut offset,
            } = e.place
            else {
                unreachable!()
            };
            change(&mut e, &mut alloc, &mut offset);
            e.place = Place::Item { alloc, offset };
            outline(16, &[(e, 7)]).ok().unwrap().key
        };
        let same = with(|_, _, _| {});
        assert_eq!(same, outline(16, &[(base, 7)]).ok().unwrap().key);
        let keys = [
            same,
            with(|e, _, _| e.offset = 0),
            with(|e, _, _| e.len = 4),
            with(|e, _, _| e.prealloc = true),
            with(|_, alloc, _| alloc.disk_bytenr += 4),
            with(|_, alloc, _| alloc.disk_num_bytes += 4),
            with(|_, _, offset| *offset += 4),
            outline(16, &[(base, 8)]).ok().unwrap().key,
            outline(15, &[(base, 7)]).ok().unwrap().key,
            outline(16, &[]).ok().unwrap().key,
        ];
        assert_eq!(keys.iter().collect::<HashSet<_>>().len(), keys.len());
    }

    #[test]
    fn data_out_of_proportion_to_its_footprint_is_amplified() {
        const MIB: u64 = 1 << 20;
        // `n` references to `allocs` allocations of 1 MiB in turn.
        let file = |n: u64, allocs: u64| {
            let extents: Vec<_> = (0..n)
                .map(|i| {
                    let mut e = item(i * MIB, MIB);
                    e.place = Place::Item {
                        alloc: AllocAddr {
                            disk_bytenr: (1 + i % allocs) * MIB,
                            disk_num_bytes: MIB,
                        },
                        offset: 0,
                    };
                    (e, 1)
                })
                .collect();
            outline(n * MIB, &extents)
                .map_err(|p| p.code)
                .map(|o| o.data)
        };
        assert_eq!(file(128, 1), Ok(128 * MIB));
        assert_eq!(file(129, 1), Err(Code::Amplified));
        assert_eq!(file(192, 2), Ok(192 * MIB));
        assert_eq!(file(193, 2), Err(Code::Amplified));
        assert_eq!(file(1000, 1000), Ok(1000 * MIB));
    }

    #[test]
    fn physical_bytes_count_once() {
        // Physical ranges [100, 108) and [104, 112) overlap.
        let at = |offset, physical| Extent {
            place: Place::Unidentified {
                physical,
                encoded: false,
            },
            ..extent(offset, 8, false)
        };
        let layout = checked(vec![at(0, 100), at(8, 104)], false, 4)
            .ok()
            .unwrap();
        assert_eq!(layout.physical_bytes(16), 12);
    }
}
