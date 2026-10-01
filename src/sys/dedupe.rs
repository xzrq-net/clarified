//! `FIDEDUPERANGE`: kernel-verified remap of identical ranges.

use std::os::fd::{AsRawFd, BorrowedFd};

use super::uapi::{self, FileDedupeRange, FileDedupeRangeInfo};
use super::{Errno, HeaderBuf, Result, ioctl};

/// Longest `len` accepted. The kernel silently caps longer requests at 1 GiB
/// and still reports success for the whole destination (`fs/remap_range.c:530`),
/// so a longer request is refused here instead.
pub const MAX_DEDUPE_LEN: u64 = 1 << 30;

/// Most destinations per call. The kernel copies the argument into one page
/// and fails larger ones with `ENOMEM` (`fs/ioctl.c:428`); 4 KiB is the
/// smallest page size, so this bound holds everywhere.
pub const MAX_DEDUPE_DESTS: usize =
    (4096 - size_of::<FileDedupeRange>()) / size_of::<FileDedupeRangeInfo>();

#[derive(Clone, Copy, Debug)]
pub struct DedupeDest<'fd> {
    pub fd: BorrowedFd<'fd>,
    pub offset: u64,
}

/// The kernel's verdict for one destination.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DedupeStatus {
    /// The contents compared equal and the range was remapped, possibly
    /// *shortened*: see [`dedupe_range`].
    Same,
    /// The contents differ; nothing was remapped (`-EBADE` internally).
    Differs,
    /// This destination failed with an errno; others may have succeeded.
    /// btrfs remaps in 16 MiB pieces, so earlier pieces of *this*
    /// destination may already be remapped (fs/btrfs/reflink.c:735-742).
    Failed(Errno),
}

/// Asks the kernel to remap `[src_offset, src_offset + len)` of `src` into
/// each destination, where it compares equal. Returns one status per
/// destination, in order. A top-level `Err` means no destination was tried
/// (e.g. `EINVAL` when the source range is past its EOF, remap_range.c:526).
///
/// What `Same` does *not* promise: when `len` is not block aligned and the
/// range doesn't end at the destination's EOF, the kernel silently rounds the
/// remap down to a block boundary, possibly to nothing
/// (`generic_remap_checks`, remap_range.c:75-82; `generic_remap_check_len`,
/// :133-152), and still reports `Same`. The kernel's `bytes_deduped` field
/// would echo `len` regardless (remap_range.c:559), so it carries no
/// information and is not returned.
///
/// Destinations needn't be open for writing: the kernel accepts the owner, a
/// writable inode or `CAP_SYS_ADMIN` (`may_dedupe_file`, remap_range.c:416).
/// `src` must be open for reading.
///
/// # Panics
///
/// If `len` is 0 or above `MAX_DEDUPE_LEN`, or there are more than
/// `MAX_DEDUPE_DESTS` destinations. A zero-length request compares and
/// remaps nothing, yet reports `Same` for every destination that passes the
/// permission checks (remap_range.c:533-536, :478-481).
pub fn dedupe_range(
    src: BorrowedFd<'_>,
    src_offset: u64,
    len: u64,
    dests: &[DedupeDest<'_>],
) -> Result<Vec<DedupeStatus>> {
    assert!(len > 0, "zero-length dedupe always reports Same");
    assert!(len <= MAX_DEDUPE_LEN, "dedupe length {len} exceeds 1 GiB");
    assert!(
        dests.len() <= MAX_DEDUPE_DESTS,
        "{} dedupe destinations exceed {MAX_DEDUPE_DESTS}",
        dests.len()
    );
    let count = dests.len();
    let header = FileDedupeRange {
        src_offset,
        src_length: len,
        dest_count: count as u16,
        ..Default::default()
    };
    let mut buf = HeaderBuf::new(header, count * size_of::<FileDedupeRangeInfo>());
    for (info, dest) in buf
        .payload_items_mut::<FileDedupeRangeInfo>(count)
        .iter_mut()
        .zip(dests)
    {
        info.dest_fd = dest.fd.as_raw_fd().into();
        info.dest_offset = dest.offset;
    }

    // SAFETY: buf holds a FileDedupeRange followed by dest_count infos, as
    // FIDEDUPERANGE expects. The fds stay open: `dests` borrows them.
    unsafe { ioctl(src, uapi::FIDEDUPERANGE, buf.as_mut_ptr())? };

    let statuses = buf
        .payload_items::<FileDedupeRangeInfo>(count)
        .iter()
        .map(|info| match info.status {
            uapi::FILE_DEDUPE_RANGE_SAME => DedupeStatus::Same,
            uapi::FILE_DEDUPE_RANGE_DIFFERS => DedupeStatus::Differs,
            status if status < 0 => DedupeStatus::Failed(Errno::from_raw_os_error(-status)),
            status => panic!("FIDEDUPERANGE: unknown per-destination status {status}"),
        });
    // A fatal signal stops the kernel's loop early, leaving later entries at
    // their preset `Same` (remap_range.c:533-563). The process dies on return
    // from the syscall, so no caller observes that.
    Ok(statuses.collect())
}
