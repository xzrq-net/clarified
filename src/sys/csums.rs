//! `BTRFS_IOC_GET_CSUMS`: per-range data layout and native data csums.

use std::os::fd::BorrowedFd;

use super::uapi::{self, BtrfsIoctlGetCsumsArgs, BtrfsIoctlGetCsumsEntry};
use super::{Errno, FsInfo, HeaderBuf, Result, fs_info, ioctl};

/// What GET_CSUMS says about one range (`fs/btrfs/ioctl.c:5363-5423`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CsumRangeKind {
    /// An uncompressed, unencrypted regular extent; one native csum per
    /// sector is attached.
    Csums,
    /// Reads as zeros without data on disk: an implicit or explicit hole, or
    /// a preallocated (unwritten) extent. Also covers the request beyond EOF
    /// (except for `NoDataSum` files).
    Zeroed,
    /// The inode is `NODATASUM` (e.g. NOCOW, or mounted `nodatasum` at
    /// creation). The kernel reports one such range for the whole of each
    /// call, holes and EOF included (ioctl.c:5275-5290), so the iterator
    /// yields one per call.
    NoDataSum,
    /// An inline extent: data stored in the metadata leaf.
    Inline { compressed: bool, encrypted: bool },
    /// A regular extent that is compressed and/or encrypted; no csums of the
    /// plaintext exist.
    Encoded { compressed: bool, encrypted: bool },
    /// A type bit this code doesn't know, without csums attached.
    Unknown(u32),
}

/// One range of the file, `[offset, offset + length)`, sector aligned.
#[derive(Clone, Copy, Debug)]
pub struct CsumRange<'a> {
    pub offset: u64,
    pub length: u64,
    pub kind: CsumRangeKind,
    csum_bytes: &'a [u8],
    csum_size: usize,
}

impl<'a> CsumRange<'a> {
    /// The native csums of each sector, in order; empty unless
    /// `kind == Csums`. A csum the kernel couldn't find in the csum tree comes
    /// back as zero bytes, indistinguishable from a real all-zero csum
    /// (`copy_csums_to_user` fills a buffer that was cleared at ioctl.c:5252).
    pub fn csums(&self) -> std::slice::ChunksExact<'a, u8> {
        self.csum_bytes.chunks_exact(self.csum_size)
    }
}

/// Whether the kernel implements `BTRFS_IOC_GET_CSUMS`, probed on `fd`,
/// any fd open for reading on the filesystem (a directory will do). The
/// probe asks for zero bytes, which the kernel refuses with `EINVAL` before
/// touching anything (ioctl.c:5228-5241); a kernel without the ioctl says
/// `ENOTTY`.
pub fn get_csums_supported(fd: BorrowedFd<'_>) -> Result<bool> {
    let mut args = BtrfsIoctlGetCsumsArgs::default();
    // SAFETY: args is the header GET_CSUMS reads; with buf_size 0 the kernel
    // fails before writing past it.
    match unsafe { ioctl(fd, uapi::BTRFS_IOC_GET_CSUMS, (&raw mut args).cast()) } {
        Err(Errno::NOTTY | Errno::OPNOTSUPP) => Ok(false),
        Ok(()) | Err(Errno::INVAL) => Ok(true),
        Err(errno) => Err(errno),
    }
}

/// Default bytes of output buffer per call.
const DEFAULT_BUFFER_LEN: usize = 256 << 10;

/// Iterates over the ranges of `[offset, offset + length)` of the regular
/// file `fd` (opened for reading). The ranges tile the request in order, with
/// no gaps; past EOF the file reads as `Zeroed` (unless `NoDataSum`), and the
/// sector holding EOF carries the csum of the whole sector, including bytes
/// beyond EOF. Fresh writes zero-pad that tail; truncating a persisted extent
/// can leave old nonzero bytes there (see `tests/vm/csum.rs`).
///
/// Each call forces writeback of the range first (ioctl.c:5262-5272), so
/// fresh writes are reported as extents, not missed. No snapshot is promised:
/// a call holds the inode lock only shared (ioctl.c:5266), which direct-IO
/// overwrites and mmap writeback don't exclude, and a long request is served
/// by several calls. Callers bracket the iteration (e.g. with statx) to know
/// whether the file changed.
///
/// # Panics
///
/// If `offset` or `length` is not a multiple of the sector size, or the range
/// overflows.
pub fn get_csums(fd: BorrowedFd<'_>, offset: u64, length: u64) -> Result<GetCsums<'_>> {
    get_csums_with_buffer(fd, &fs_info(fd)?, offset, length, DEFAULT_BUFFER_LEN)
}

/// [`get_csums`] on filesystem `info`, with a chosen output buffer size. Any
/// size works: it is
/// raised to the minimum that makes progress, and each call's range is
/// shortened so that one entry always fits. Smaller buffers mean more calls.
pub fn get_csums_with_buffer<'fd>(
    fd: BorrowedFd<'fd>,
    info: &FsInfo,
    offset: u64,
    length: u64,
    buffer_len: usize,
) -> Result<GetCsums<'fd>> {
    let sectorsize = u64::from(info.sectorsize);
    let csum_size = usize::from(info.csum_size);
    assert!(
        offset.is_multiple_of(sectorsize) && length.is_multiple_of(sectorsize),
        "GET_CSUMS range {offset}+{length} is not aligned to sector size {sectorsize}"
    );
    let end = offset
        .checked_add(length)
        .expect("GET_CSUMS range overflows");

    // The kernel fails a call with EOVERFLOW when its first entry doesn't fit
    // (ioctl.c:5426-5430); an entry and its csums never exceed this much.
    let min_buffer = BtrfsIoctlGetCsumsEntry::SIZE + csum_size;
    let buffer_len = buffer_len.clamp(min_buffer, uapi::GET_CSUMS_BUF_MAX as usize);
    let sectors_per_call = (buffer_len - BtrfsIoctlGetCsumsEntry::SIZE) / csum_size;
    let max_call_len = sectors_per_call as u64 * sectorsize;

    Ok(GetCsums {
        fd,
        sectorsize,
        csum_size,
        max_call_len,
        next_request: offset,
        end,
        buf: HeaderBuf::new(BtrfsIoctlGetCsumsArgs::default(), buffer_len),
        batch_pos: 0,
        batch_len: 0,
        batch_cursor: offset,
    })
}

/// A resumable iterator over GET_CSUMS ranges. Call [`GetCsums::next`] until
/// it returns `Ok(None)`. After an `Err`, calling `next` again retries from where
/// it stopped.
pub struct GetCsums<'fd> {
    fd: BorrowedFd<'fd>,
    sectorsize: u64,
    csum_size: usize,
    max_call_len: u64,
    /// File offset where the next ioctl call starts.
    next_request: u64,
    end: u64,
    buf: HeaderBuf<BtrfsIoctlGetCsumsArgs>,
    /// Parse position and filled length of the current call's output.
    batch_pos: usize,
    batch_len: usize,
    /// File offset the next parsed entry must start at.
    batch_cursor: u64,
}

impl GetCsums<'_> {
    #[allow(clippy::should_implement_trait)] // lending: items borrow the buffer
    pub fn next(&mut self) -> Result<Option<CsumRange<'_>>> {
        if self.batch_pos == self.batch_len {
            assert_eq!(
                self.batch_cursor, self.next_request,
                "GET_CSUMS: entries don't reach the reported resume offset"
            );
            if self.next_request == self.end {
                return Ok(None);
            }
            self.call()?;
        }
        Ok(Some(self.parse_entry()))
    }

    /// Issues one ioctl for the next piece of the range, which the kernel
    /// may serve only partially when the buffer fills (ioctl.c:5481-5484).
    fn call(&mut self) -> Result<()> {
        let start = self.next_request;
        let call_len = (self.end - start).min(self.max_call_len);
        let call_end = start + call_len;
        *self.buf.header_mut() = BtrfsIoctlGetCsumsArgs {
            offset: start,
            length: call_len,
            buf_size: self.buf.payload().len() as u64,
            flags: 0,
        };
        // SAFETY: buf holds the args header followed by buf_size bytes.
        let call = || unsafe { ioctl(self.fd, uapi::BTRFS_IOC_GET_CSUMS, self.buf.as_mut_ptr()) };
        // A signal ends the wait for a writer (btrfs_ioctl_get_csums), and
        // SA_RESTART doesn't apply.
        rustix::io::retry_on_intr(call)?;

        let out = *self.buf.header();
        let resume = out.offset;
        assert!(
            resume > start
                && resume <= call_end
                && out.length == call_end - resume
                && out.buf_size <= self.buf.payload().len() as u64,
            "GET_CSUMS: implausible reply {out:?} to request {start}+{call_len}"
        );
        self.next_request = resume;
        self.batch_pos = 0;
        self.batch_len = out.buf_size as usize;
        self.batch_cursor = start;
        Ok(())
    }

    fn parse_entry(&mut self) -> CsumRange<'_> {
        let batch = &self.buf.payload()[..self.batch_len];
        let entry = BtrfsIoctlGetCsumsEntry::parse(&batch[self.batch_pos..])
            .expect("GET_CSUMS: truncated entry");
        let entry_end = entry.offset.checked_add(entry.length);
        assert!(
            entry.offset == self.batch_cursor
                && entry.length > 0
                && entry.length.is_multiple_of(self.sectorsize)
                && entry_end.is_some_and(|end| end <= self.next_request),
            "GET_CSUMS: entry {entry:?} doesn't continue at {}",
            self.batch_cursor
        );

        let kind = decode_kind(entry.type_);
        let csums_start = self.batch_pos + BtrfsIoctlGetCsumsEntry::SIZE;
        let csums_len = match kind {
            CsumRangeKind::Csums => (entry.length / self.sectorsize) as usize * self.csum_size,
            _ => 0,
        };
        let csum_bytes = batch
            .get(csums_start..csums_start + csums_len)
            .expect("GET_CSUMS: csums past the end of the output");

        self.batch_pos = csums_start + csums_len;
        self.batch_cursor = entry.offset + entry.length;
        CsumRange {
            offset: entry.offset,
            length: entry.length,
            kind,
            csum_bytes,
            csum_size: self.csum_size,
        }
    }
}

fn decode_kind(type_: u32) -> CsumRangeKind {
    use uapi::{
        BTRFS_GET_CSUMS_COMPRESSED as COMPRESSED, BTRFS_GET_CSUMS_ENCRYPTED as ENCRYPTED,
        BTRFS_GET_CSUMS_HAS_CSUMS as HAS_CSUMS, BTRFS_GET_CSUMS_INLINE as INLINE,
        BTRFS_GET_CSUMS_NODATASUM as NODATASUM, BTRFS_GET_CSUMS_ZEROED as ZEROED,
    };
    let compressed = type_ & COMPRESSED != 0;
    let encrypted = type_ & ENCRYPTED != 0;
    let encoding_only = type_ & !(COMPRESSED | ENCRYPTED) == 0;
    match type_ {
        HAS_CSUMS => CsumRangeKind::Csums,
        ZEROED => CsumRangeKind::Zeroed,
        NODATASUM => CsumRangeKind::NoDataSum,
        t if t & INLINE != 0 && t & !(INLINE | COMPRESSED | ENCRYPTED) == 0 => {
            CsumRangeKind::Inline {
                compressed,
                encrypted,
            }
        }
        t if t != 0 && encoding_only => CsumRangeKind::Encoded {
            compressed,
            encrypted,
        },
        // The kernel attaches csums exactly when the type is HAS_CSUMS
        // (ioctl.c:5440). Any other combination with that bit would leave us
        // unable to tell whether csum bytes follow.
        t if t & HAS_CSUMS != 0 => panic!("GET_CSUMS: unknown entry type {t:#x} with csums"),
        t => CsumRangeKind::Unknown(t),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds() {
        use CsumRangeKind::*;
        assert_eq!(decode_kind(1), Csums);
        assert_eq!(decode_kind(2), Zeroed);
        assert_eq!(decode_kind(4), NoDataSum);
        assert_eq!(
            decode_kind(8),
            Encoded {
                compressed: true,
                encrypted: false
            }
        );
        assert_eq!(
            decode_kind(0x10),
            Encoded {
                compressed: false,
                encrypted: true
            }
        );
        assert_eq!(
            decode_kind(0x18),
            Encoded {
                compressed: true,
                encrypted: true
            }
        );
        assert_eq!(
            decode_kind(0x20),
            Inline {
                compressed: false,
                encrypted: false
            }
        );
        assert_eq!(
            decode_kind(0x28),
            Inline {
                compressed: true,
                encrypted: false
            }
        );
        assert_eq!(decode_kind(0), Unknown(0));
        assert_eq!(decode_kind(0x40), Unknown(0x40));
        assert_eq!(decode_kind(0x22), Unknown(0x22));
    }

    #[test]
    #[should_panic(expected = "with csums")]
    fn csums_bit_with_unknown_bits() {
        decode_kind(0x41);
    }
}
