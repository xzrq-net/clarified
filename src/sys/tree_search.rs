//! `BTRFS_IOC_TREE_SEARCH_V2`: raw reads of btrfs metadata items (root only).

use std::os::fd::BorrowedFd;

use super::uapi::{self, BtrfsIoctlSearchArgsV2, BtrfsIoctlSearchHeader, BtrfsIoctlSearchKey};
use super::{Errno, HeaderBuf, Result, Tree, ioctl};

/// A btrfs key. Keys order by `(objectid, item_type, offset)`, which is the
/// derived `Ord`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Key {
    pub objectid: u64,
    pub item_type: u8,
    pub offset: u64,
}

impl Key {
    pub const MIN: Key = Key {
        objectid: 0,
        item_type: 0,
        offset: 0,
    };
    pub const MAX: Key = Key {
        objectid: u64::MAX,
        item_type: u8::MAX,
        offset: u64::MAX,
    };

    /// The smallest key greater than `self`, if any.
    pub fn successor(self) -> Option<Key> {
        if let Some(offset) = self.offset.checked_add(1) {
            Some(Key { offset, ..self })
        } else if let Some(item_type) = self.item_type.checked_add(1) {
            Some(Key {
                item_type,
                offset: 0,
                ..self
            })
        } else {
            let objectid = self.objectid.checked_add(1)?;
            Some(Key {
                objectid,
                item_type: 0,
                offset: 0,
            })
        }
    }
}

/// One item: its key, the generation of the leaf it was read from (not of
/// the item, btrfs.h:536-541), and its raw on-disk bytes (little endian).
#[derive(Clone, Copy, Debug)]
pub struct SearchItem<'a> {
    pub key: Key,
    pub leaf_transid: u64,
    pub data: &'a [u8],
}

/// Room for any item: items live in a leaf of at most 64 KiB
/// (BTRFS_MAX_METADATA_BLOCKSIZE), so the kernel's per-item `EOVERFLOW`
/// (ioctl.c:1450-1462) can't happen with this buffer.
const BUFFER_LEN: usize = 256 << 10;
/// What a search starts with: most searches are a file's few items, and a
/// buffer is allocated (and zeroed) per search. A first item larger than
/// this (`EOVERFLOW`, with nothing copied) grows it to [`BUFFER_LEN`].
const INITIAL_LEN: usize = 16 << 10;

/// Iterates over every item of `tree` whose key lies in `[min, max]`, in key
/// order.
///
/// The range is an interval of whole keys, *not* a filter per field
/// (`key_in_sk`, ioctl.c:1389): `min = (256, 108, 0)`, `max = (257, 108, 0)`
/// yields every item of object 256 from type 108 on, at any offset, and the
/// items of object 257 below type 108.
///
/// Needs `CAP_SYS_ADMIN` (`EPERM` otherwise; ioctl.c:1642). No snapshot is
/// promised: the kernel releases the tree path between leaves within one call
/// (`search_ioctl`, ioctl.c:1573-1593), and a long range takes several calls.
/// Keys still come out strictly increasing. Callers bracket the iteration
/// (e.g. with the generation) to know whether the tree changed.
pub fn tree_search(fd: BorrowedFd<'_>, tree: Tree, min: Key, max: Key) -> TreeSearch<'_> {
    assert!(min <= max, "tree_search: empty key range {min:?}..={max:?}");
    TreeSearch {
        fd,
        tree_id: tree.raw(),
        next_min: Some(min),
        max,
        buf: HeaderBuf::new(BtrfsIoctlSearchArgsV2::default(), INITIAL_LEN),
        batch_pos: 0,
        batch_left: 0,
    }
}

/// A resumable iterator over search results. Call [`TreeSearch::next`] until
/// it returns `Ok(None)`. After an `Err`, calling `next` again retries.
pub struct TreeSearch<'fd> {
    fd: BorrowedFd<'fd>,
    tree_id: u64,
    /// Start of the next call's key range; `None` once the range is done.
    next_min: Option<Key>,
    max: Key,
    buf: HeaderBuf<BtrfsIoctlSearchArgsV2>,
    /// Parse position and items left in the current call's output.
    batch_pos: usize,
    batch_left: u32,
}

impl TreeSearch<'_> {
    #[allow(clippy::should_implement_trait)] // lending: items borrow the buffer
    pub fn next(&mut self) -> Result<Option<SearchItem<'_>>> {
        while self.batch_left == 0 {
            let Some(min) = self.next_min else {
                return Ok(None);
            };
            self.call(min)?;
        }
        Ok(Some(self.parse_item()))
    }

    fn call(&mut self, min: Key) -> Result<()> {
        let max = self.max;
        let payload_len = self.buf.payload().len() as u64;
        *self.buf.header_mut() = BtrfsIoctlSearchArgsV2 {
            key: BtrfsIoctlSearchKey {
                tree_id: self.tree_id,
                min_objectid: min.objectid,
                max_objectid: max.objectid,
                min_offset: min.offset,
                max_offset: max.offset,
                min_transid: 0,
                max_transid: u64::MAX,
                min_type: min.item_type.into(),
                max_type: max.item_type.into(),
                // As many as fit; the kernel stops when the buffer is full.
                nr_items: u32::MAX,
                ..Default::default()
            },
            buf_size: payload_len,
        };
        // SAFETY: buf holds the v2 args followed by buf_size bytes.
        let called = unsafe {
            ioctl(
                self.fd,
                uapi::BTRFS_IOC_TREE_SEARCH_V2,
                self.buf.as_mut_ptr(),
            )
        };
        match called {
            // The first item didn't fit, and nothing was copied: again with
            // room for any item.
            Err(Errno::OVERFLOW) if self.buf.payload().len() < BUFFER_LEN => {
                self.buf = HeaderBuf::new(BtrfsIoctlSearchArgsV2::default(), BUFFER_LEN);
                return self.call(min);
            }
            called => called?,
        };

        // nr_items is the number of items written. Zero means none are left
        // in the range. Otherwise the call may have stopped only because the
        // buffer filled (ioctl.c:1464-1465), so the next call resumes after
        // the last item: next_min stays at this call's start, and parse_item
        // raises it past each item it returns.
        let found = self.buf.header().key.nr_items;
        self.batch_pos = 0;
        self.batch_left = found;
        if found == 0 {
            self.next_min = None;
        }
        Ok(())
    }

    fn parse_item(&mut self) -> SearchItem<'_> {
        let payload = self.buf.payload();
        let header = BtrfsIoctlSearchHeader::parse(&payload[self.batch_pos..])
            .expect("TREE_SEARCH: truncated item header");
        let data_start = self.batch_pos + BtrfsIoctlSearchHeader::SIZE;
        let data = payload
            .get(data_start..data_start + header.len as usize)
            .expect("TREE_SEARCH: item data past the end of the buffer");
        let key = Key {
            objectid: header.objectid,
            item_type: u8::try_from(header.type_).expect("TREE_SEARCH: item type above 255"),
            offset: header.offset,
        };
        let floor = self.next_min.expect("parsing items of a finished search");
        assert!(
            floor <= key && key <= self.max,
            "TREE_SEARCH: key {key:?} outside {floor:?}..={:?}",
            self.max
        );

        self.batch_pos = data_start + data.len();
        self.batch_left -= 1;
        // Keys arrive in increasing order, so the floor rises past each one;
        // after the last item of the batch it is where the next call starts.
        self.next_min = if key == self.max {
            None
        } else {
            key.successor()
        };
        if self.next_min.is_none() && self.batch_left > 0 {
            panic!("TREE_SEARCH: items after the end of the range");
        }
        SearchItem {
            key,
            leaf_transid: header.transid,
            data,
        }
    }
}

/// A file extent item (`struct btrfs_file_extent_item`,
/// include/uapi/linux/btrfs_tree.h:1078-1128): an `EXTENT_DATA` item keyed
/// `(inode, EXTENT_DATA, file offset)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileExtentItem {
    /// Transaction that created the extent.
    pub generation: u64,
    /// Decoded size of the extent; an upper bound after splits.
    pub ram_bytes: u64,
    /// 0 none, 1 zlib, 2 lzo, 3 zstd.
    pub compression: u8,
    pub encryption: u8,
    pub other_encoding: u16,
    pub kind: FileExtentKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileExtentKind {
    /// Data stored in the item itself, `len` bytes (compressed if
    /// `compression != 0`).
    Inline { len: usize },
    /// An explicit hole of `num_bytes` (a regular item with `disk_bytenr`
    /// 0; filesystems with `NO_HOLES` leave most holes implicit instead).
    Hole { num_bytes: u64 },
    /// Data in an allocation.
    Regular(ExtentPtr),
    /// Allocated but unwritten: reads as zeros.
    Prealloc(ExtentPtr),
}

/// The part of a file extent item that points at an allocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtentPtr {
    /// Start of the allocation (the extent item's key); never 0.
    pub disk_bytenr: u64,
    /// Size of the allocation on disk.
    pub disk_num_bytes: u64,
    /// Offset into the decoded allocation where this reference starts.
    pub offset: u64,
    /// Bytes of file this reference covers.
    pub num_bytes: u64,
}

impl FileExtentItem {
    /// Parses the data of an `EXTENT_DATA` item. `None` if it is malformed
    /// (including a prealloc item without an allocation) or of an unknown
    /// extent type.
    pub fn parse(data: &[u8]) -> Option<FileExtentItem> {
        let u64_at = |at: usize| Some(u64::from_le_bytes(data.get(at..at + 8)?.try_into().ok()?));
        let inline_start = uapi::BTRFS_FILE_EXTENT_INLINE_DATA_START;
        let header = data.get(..inline_start)?;
        let extent_type = header[20];
        let kind = match extent_type {
            uapi::BTRFS_FILE_EXTENT_INLINE => FileExtentKind::Inline {
                len: data.len() - inline_start,
            },
            uapi::BTRFS_FILE_EXTENT_REG | uapi::BTRFS_FILE_EXTENT_PREALLOC => {
                if data.len() != uapi::BTRFS_FILE_EXTENT_ITEM_SIZE {
                    return None;
                }
                let ptr = ExtentPtr {
                    disk_bytenr: u64_at(21)?,
                    disk_num_bytes: u64_at(29)?,
                    offset: u64_at(37)?,
                    num_bytes: u64_at(45)?,
                };
                match (extent_type, ptr.disk_bytenr) {
                    (uapi::BTRFS_FILE_EXTENT_REG, 0) => FileExtentKind::Hole {
                        num_bytes: ptr.num_bytes,
                    },
                    (uapi::BTRFS_FILE_EXTENT_REG, _) => FileExtentKind::Regular(ptr),
                    // A prealloc extent always has an allocation.
                    (_, 0) => return None,
                    (_, _) => FileExtentKind::Prealloc(ptr),
                }
            }
            _ => return None,
        };
        Some(FileExtentItem {
            generation: u64_at(0)?,
            ram_bytes: u64_at(8)?,
            compression: header[16],
            encryption: header[17],
            other_encoding: u16::from_le_bytes([header[18], header[19]]),
            kind,
        })
    }
}

/// An `EXTENT_ITEM` of the extent tree (`struct btrfs_extent_item`,
/// btrfs_tree.h:792-796), keyed `(bytenr, EXTENT_ITEM, num_bytes)`; inline
/// backrefs follow it and are not parsed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtentItem {
    /// References counted by the extent's backrefs (a shared tree block
    /// counts once for all the subvolumes sharing it).
    pub refs: u64,
    /// The transaction that allocated the extent: with the key, it tells
    /// apart allocations that reuse an address.
    pub generation: u64,
    /// `BTRFS_EXTENT_FLAG_DATA` for data allocations.
    pub flags: u64,
}

impl ExtentItem {
    /// Parses the data of an `EXTENT_ITEM` item; `None` if it is too short.
    pub fn parse(data: &[u8]) -> Option<ExtentItem> {
        let u64_at = |at: usize| Some(u64::from_le_bytes(data.get(at..at + 8)?.try_into().ok()?));
        Some(ExtentItem {
            refs: u64_at(0)?,
            generation: u64_at(8)?,
            flags: u64_at(16)?,
        })
    }

    pub fn is_data(&self) -> bool {
        self.flags & uapi::BTRFS_EXTENT_FLAG_DATA != 0
    }
}

/// The parts of a `ROOT_ITEM` (`struct btrfs_root_item`,
/// btrfs_tree.h:930-973) that say whether a subvolume is live.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RootItem {
    /// `BTRFS_ROOT_SUBVOL_*`.
    pub flags: u64,
    /// Directory entries linking the subvolume: 0 once it is deleted
    /// (`btrfs_root_refs`).
    pub refs: u32,
}

impl RootItem {
    /// Parses the data of a `ROOT_ITEM`, legacy (shorter) format included;
    /// `None` if it is shorter still.
    pub fn parse(data: &[u8]) -> Option<RootItem> {
        // Both fields precede the legacy end (generation_v2 at 239).
        Some(RootItem {
            flags: u64::from_le_bytes(data.get(208..216)?.try_into().ok()?),
            refs: u32::from_le_bytes(data.get(216..220)?.try_into().ok()?),
        })
    }
}

/// A `ROOT_BACKREF` item (`struct btrfs_root_ref` + name,
/// btrfs_tree.h:987-991): the directory a subvolume is linked in, in the
/// parent subvolume the key's offset names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RootRef {
    pub dirid: u64,
    pub name: Vec<u8>,
}

impl RootRef {
    /// `None` if malformed (the name must fill the rest of the item).
    pub fn parse(data: &[u8]) -> Option<RootRef> {
        let dirid = u64::from_le_bytes(data.get(0..8)?.try_into().ok()?);
        let name_len = u16::from_le_bytes(data.get(16..18)?.try_into().ok()?);
        let name = data.get(18..)?;
        (name.len() == usize::from(name_len) && !name.is_empty()).then(|| RootRef {
            dirid,
            name: name.to_vec(),
        })
    }
}

/// The names in one `INODE_REF` item (`struct btrfs_inode_ref` + name,
/// repeated; btrfs_tree.h:862-866): the inode's names in the directory the
/// key's offset names. `None` if malformed.
pub fn parse_inode_refs(mut data: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut names = Vec::new();
    while !data.is_empty() {
        let name_len = u16::from_le_bytes(data.get(8..10)?.try_into().ok()?);
        let end = 10 + usize::from(name_len);
        let name = data.get(10..end)?;
        if name.is_empty() {
            return None;
        }
        names.push(name.to_vec());
        data = &data[end..];
    }
    (!names.is_empty()).then_some(names)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_root_items_and_refs() {
        let mut root = vec![0u8; 239]; // legacy size
        root[208..216].copy_from_slice(&uapi::BTRFS_ROOT_SUBVOL_RDONLY.to_le_bytes());
        root[216..220].copy_from_slice(&1u32.to_le_bytes());
        let parsed = RootItem::parse(&root).unwrap();
        assert_eq!((parsed.flags, parsed.refs), (1, 1));
        assert_eq!(RootItem::parse(&root[..219]), None);

        let mut backref = Vec::new();
        backref.extend(300u64.to_le_bytes()); // dirid
        backref.extend(7u64.to_le_bytes()); // sequence
        backref.extend(3u16.to_le_bytes());
        backref.extend(b"vol");
        let parsed = RootRef::parse(&backref).unwrap();
        assert_eq!((parsed.dirid, parsed.name.as_slice()), (300, &b"vol"[..]));
        assert_eq!(RootRef::parse(&backref[..20]), None);

        let inode_ref = |name: &[u8]| {
            let mut item = 2u64.to_le_bytes().to_vec(); // index
            item.extend((name.len() as u16).to_le_bytes());
            item.extend(name);
            item
        };
        let two = [inode_ref(b"a"), inode_ref(b"bc")].concat();
        assert_eq!(
            parse_inode_refs(&two),
            Some(vec![b"a".to_vec(), b"bc".to_vec()])
        );
        assert_eq!(parse_inode_refs(&two[..two.len() - 1]), None);
        assert_eq!(parse_inode_refs(&[]), None);
    }

    #[test]
    fn parse_extent_item() {
        let extent: Vec<u8> = [2u64, 9, uapi::BTRFS_EXTENT_FLAG_DATA]
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .collect();
        let parsed = ExtentItem::parse(&extent).unwrap();
        assert_eq!((parsed.refs, parsed.generation), (2, 9));
        assert!(parsed.is_data());
        assert_eq!(ExtentItem::parse(&extent[..23]), None);
    }

    #[test]
    fn key_successor_carries() {
        let k = |objectid, item_type, offset| Key {
            objectid,
            item_type,
            offset,
        };
        assert_eq!(k(1, 2, 3).successor(), Some(k(1, 2, 4)));
        assert_eq!(k(1, 2, u64::MAX).successor(), Some(k(1, 3, 0)));
        assert_eq!(k(1, u8::MAX, u64::MAX).successor(), Some(k(2, 0, 0)));
        assert_eq!(Key::MAX.successor(), None);
        assert!(k(1, 0, 9) < k(1, 1, 0) && k(1, 255, 9) < k(2, 0, 0));
    }

    #[test]
    fn parse_regular_extent() {
        let mut item = Vec::new();
        item.extend(7u64.to_le_bytes()); // generation
        item.extend(8192u64.to_le_bytes()); // ram_bytes
        item.extend([3, 0, 0, 0]); // zstd, no encryption, other_encoding
        item.push(uapi::BTRFS_FILE_EXTENT_REG);
        for v in [1u64 << 20, 4096, 0, 8192] {
            item.extend(v.to_le_bytes());
        }
        let parsed = FileExtentItem::parse(&item).unwrap();
        assert_eq!(parsed.generation, 7);
        assert_eq!(parsed.compression, 3);
        let ptr = ExtentPtr {
            disk_bytenr: 1 << 20,
            disk_num_bytes: 4096,
            offset: 0,
            num_bytes: 8192,
        };
        assert_eq!(parsed.kind, FileExtentKind::Regular(ptr));
        assert_eq!(FileExtentItem::parse(&item[..52]), None);
    }

    #[test]
    fn parse_holes() {
        let item = |extent_type: u8, disk_bytenr: u64| {
            let mut item = vec![0u8; 20];
            item.push(extent_type);
            for v in [disk_bytenr, 0, 0, 8192] {
                item.extend(v.to_le_bytes());
            }
            FileExtentItem::parse(&item).map(|parsed| parsed.kind)
        };
        let hole = FileExtentKind::Hole { num_bytes: 8192 };
        assert_eq!(item(uapi::BTRFS_FILE_EXTENT_REG, 0), Some(hole));
        assert_eq!(item(uapi::BTRFS_FILE_EXTENT_PREALLOC, 0), None);
        assert!(matches!(
            item(uapi::BTRFS_FILE_EXTENT_PREALLOC, 1 << 20),
            Some(FileExtentKind::Prealloc(_))
        ));
    }

    #[test]
    fn parse_inline_extent() {
        let mut item = vec![0u8; 21];
        item[20] = uapi::BTRFS_FILE_EXTENT_INLINE;
        item.extend(b"hello");
        let parsed = FileExtentItem::parse(&item).unwrap();
        assert_eq!(parsed.kind, FileExtentKind::Inline { len: 5 });
    }
}
