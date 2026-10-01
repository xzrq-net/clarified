//! `BTRFS_IOC_LOGICAL_INO_V2`: which files reference an allocation (root only).

use std::os::fd::BorrowedFd;

use super::uapi::{self, BtrfsDataContainer, BtrfsIoctlLogicalInoArgs};
use super::{HeaderBuf, Result, ioctl};

/// One file range referencing the allocation. There is no length: get it
/// from the file extent item at `(inode, EXTENT_DATA, offset)` in `root`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExtentRef {
    pub root: u64,
    pub inode: u64,
    /// File offset of the referencing file extent item. With
    /// `ignore_offset == false` it is instead the file offset of the queried
    /// byte, except for compressed (or encoded) allocations, which keep the
    /// item's offset (`check_extent_in_eb`, fs/btrfs/backref.c:41-60).
    pub offset: u64,
}

/// The references found. Truncation can't be ignored by accident: the
/// partial list is only reachable through the `Truncated` variant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LogicalIno {
    Complete(Vec<ExtentRef>),
    /// The kernel's 16 MiB output cap (ioctl.c:3304) was hit: `missed` more
    /// references exist (at the time of the call) than are listed.
    Truncated {
        partial: Vec<ExtentRef>,
        missed: u64,
    },
}

/// First output buffer size. Most allocations have a handful of references;
/// for more, the kernel reports the exact shortfall and the call is repeated
/// once with room for all of them, up to the kernel's cap.
const INITIAL_SIZE: u64 = 4096;

/// Lists the references to the allocation containing the logical address
/// `logical`.
///
/// - `ignore_offset == true` (`BTRFS_LOGICAL_INO_ARGS_IGNORE_OFFSET`): every
///   reference to the whole allocation, wherever `logical` falls in it.
/// - `ignore_offset == false`: only references whose range covers the byte
///   at `logical`. References to compressed allocations always match.
///
/// Errors worth distinguishing:
/// - `ENOENT`: no data extent item covers `logical` (also returned for
///   metadata addresses, ioctl.c:3312). Recent writes whose extent items are
///   still queued as delayed refs read as this too, so it means *unknown*, not
///   *unreferenced*.
/// - `EPERM`: needs `CAP_SYS_ADMIN` (ioctl.c:3284).
///
/// References from subvolumes pending deletion are not listed
/// (backref.c:620).
pub fn logical_ino_v2(fd: BorrowedFd<'_>, logical: u64, ignore_offset: bool) -> Result<LogicalIno> {
    let mut size = INITIAL_SIZE;
    loop {
        let reply = logical_ino_call(fd, logical, ignore_offset, size)?;
        if reply.missed == 0 {
            return Ok(LogicalIno::Complete(reply.refs));
        }
        if size == uapi::LOGICAL_INO_V2_SIZE_MAX {
            return Ok(LogicalIno::Truncated {
                partial: reply.refs,
                missed: reply.missed,
            });
        }
        // References can be added between calls; then this repeats, with the
        // size growing every time until the cap.
        let needed = size + u64::from(reply.bytes_missing);
        size = needed
            .next_multiple_of(4096)
            .min(uapi::LOGICAL_INO_V2_SIZE_MAX);
    }
}

struct Reply {
    refs: Vec<ExtentRef>,
    /// References that didn't fit.
    missed: u64,
    bytes_missing: u32,
}

fn logical_ino_call(
    fd: BorrowedFd<'_>,
    logical: u64,
    ignore_offset: bool,
    size: u64,
) -> Result<Reply> {
    let container_len = size_of::<BtrfsDataContainer>();
    let mut out = HeaderBuf::new(BtrfsDataContainer::default(), size as usize - container_len);
    let mut args = BtrfsIoctlLogicalInoArgs {
        logical,
        size,
        flags: if ignore_offset {
            uapi::BTRFS_LOGICAL_INO_ARGS_IGNORE_OFFSET
        } else {
            0
        },
        inodes: out.as_mut_ptr() as u64,
        ..Default::default()
    };
    // SAFETY: args is the struct LOGICAL_INO_V2 expects; args.inodes points
    // to `size` writable bytes (out), which outlive the call.
    unsafe { ioctl(fd, uapi::BTRFS_IOC_LOGICAL_INO_V2, (&raw mut args).cast())? };

    let container = *out.header();
    Ok(parse_container(&container, out.payload()))
}

/// Reads the (inode, offset, root) triples the kernel appends per reference
/// (`build_ino_list`, backref.c:2531-2549).
fn parse_container(container: &BtrfsDataContainer, values: &[u8]) -> Reply {
    assert!(
        container.elem_cnt.is_multiple_of(3) && container.elem_missed.is_multiple_of(3),
        "LOGICAL_INO: element counts {container:?} are not whole references"
    );
    let values_len = container.elem_cnt as usize * 8;
    let values = values
        .get(..values_len)
        .expect("LOGICAL_INO: more elements than fit the buffer");
    let words: Vec<u64> = values
        .as_chunks::<8>()
        .0
        .iter()
        .map(|w| u64::from_ne_bytes(*w))
        .collect();
    let refs = words
        .as_chunks::<3>()
        .0
        .iter()
        .map(|&[inode, offset, root]| ExtentRef {
            inode,
            offset,
            root,
        })
        .collect();
    Reply {
        refs,
        missed: u64::from(container.elem_missed / 3),
        bytes_missing: container.bytes_missing,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_triples_and_shortfall() {
        let container = BtrfsDataContainer {
            bytes_left: 0,
            bytes_missing: 48,
            elem_cnt: 6,
            elem_missed: 6,
        };
        let values: Vec<u8> = [257u64, 0, 5, 258, 4096, 256]
            .iter()
            .flat_map(|v| v.to_ne_bytes())
            .collect();
        let reply = parse_container(&container, &values);
        assert_eq!(
            reply.refs,
            [
                ExtentRef {
                    inode: 257,
                    offset: 0,
                    root: 5
                },
                ExtentRef {
                    inode: 258,
                    offset: 4096,
                    root: 256
                },
            ]
        );
        assert_eq!((reply.missed, reply.bytes_missing), (2, 48));
    }

    #[test]
    #[should_panic(expected = "more elements than fit")]
    fn rejects_overlong_count() {
        let container = BtrfsDataContainer {
            bytes_left: 0,
            bytes_missing: 0,
            elem_cnt: 6,
            elem_missed: 0,
        };
        parse_container(&container, &[0; 24]);
    }
}
