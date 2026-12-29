//! `FIDEDUPERANGE`: kernel-verified remap of identical ranges.

use std::os::fd::{AsRawFd, BorrowedFd};

use super::uapi::{self, FileDedupeRange, FileDedupeRangeInfo};
use super::{Errno, Result, ioctl};

/// Longest `len` accepted. The kernel silently caps longer requests at 1 GiB
/// and still reports success for the whole destination (`fs/remap_range.c:530`),
/// so a longer request is refused here instead.
pub const MAX_DEDUPE_LEN: u64 = 1 << 30;

/// The kernel's verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DedupeStatus {
    /// The contents compared equal and the range was remapped, possibly
    /// *shortened*: see [`dedupe_range`].
    Same,
    /// The contents differ; nothing was remapped (`-EBADE` internally).
    Differs,
    /// It failed with an errno. btrfs remaps in 16 MiB pieces, so earlier pieces
    /// may already be remapped (fs/btrfs/reflink.c:735-742).
    Failed(Errno),
}

/// Asks the kernel to remap `[src_offset, src_offset + len)` of `src` to
/// `dst_offset` in `dst`, if it compares equal. An `Err` means that the
/// destination wasn't tried (e.g. `EINVAL` when the source range is past its EOF,
/// remap_range.c:526).
///
/// The ioctl takes several destinations, but handles them one after the other
/// (remap_range.c:538), so that would only save system calls.
///
/// What `Same` does *not* promise: when `len` is not block aligned and the
/// range doesn't end at the destination's EOF, the kernel silently rounds the
/// remap down to a block boundary, possibly to nothing
/// (`generic_remap_checks`, remap_range.c:75-82; `generic_remap_check_len`,
/// :133-152), and still reports `Same`. The kernel's `bytes_deduped` field
/// would echo `len` regardless (remap_range.c:559), so it carries no
/// information and is not returned.
///
/// `dst` needn't be open for writing: the kernel accepts the owner, a
/// writable inode or `CAP_SYS_ADMIN` (`may_dedupe_file`, remap_range.c:416).
/// `src` must be open for reading.
///
/// # Panics
///
/// If `len` is 0 or above `MAX_DEDUPE_LEN`. A zero-length request compares and
/// remaps nothing, yet reports `Same` for a destination that passes the
/// permission checks (remap_range.c:533-536, :478-481).
pub fn dedupe_range(
    src: BorrowedFd<'_>,
    src_offset: u64,
    len: u64,
    dst: BorrowedFd<'_>,
    dst_offset: u64,
) -> Result<DedupeStatus> {
    assert!(len > 0, "zero-length dedupe always reports Same");
    assert!(len <= MAX_DEDUPE_LEN, "dedupe length {len} exceeds 1 GiB");
    #[repr(C)]
    struct Arg {
        range: FileDedupeRange,
        info: FileDedupeRangeInfo,
    }
    const {
        assert!(std::mem::offset_of!(Arg, info) == size_of::<FileDedupeRange>());
    }
    let mut arg = Arg {
        range: FileDedupeRange {
            src_offset,
            src_length: len,
            dest_count: 1,
            ..Default::default()
        },
        info: FileDedupeRangeInfo {
            dest_fd: dst.as_raw_fd().into(),
            dest_offset: dst_offset,
            ..Default::default()
        },
    };
    // SAFETY: arg is a FileDedupeRange followed by dest_count infos, as
    // FIDEDUPERANGE expects. The fds stay open: both are borrowed.
    unsafe { ioctl(src, uapi::FIDEDUPERANGE, (&raw mut arg).cast())? };
    Ok(match arg.info.status {
        uapi::FILE_DEDUPE_RANGE_SAME => DedupeStatus::Same,
        uapi::FILE_DEDUPE_RANGE_DIFFERS => DedupeStatus::Differs,
        status if status < 0 => DedupeStatus::Failed(Errno::from_raw_os_error(-status)),
        status => panic!("FIDEDUPERANGE: unknown status {status}"),
    })
}
