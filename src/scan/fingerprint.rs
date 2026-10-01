//! Block hashes (docs/design.md "Fingerprint") and the digest of a file's
//! block hash sequence, which whole-file nomination groups by.

use std::os::fd::BorrowedFd;

use super::Problem;
use super::layout::Layout;
use crate::csum::{self, Checksum};
use crate::sys::{self, CsumRangeKind, CsumType, Errno};

/// Bytes read per call when hashing by reading, and when confirming.
pub(super) const READ_CHUNK: usize = 1 << 20;

/// What a file's blocks hold, in the one block hash domain: the native
/// btrfs data csum of each block's bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum BlockHash {
    /// This many consecutive holes or preallocated blocks: they read as
    /// zeros but have no data to share, so they never match data (written
    /// zeros are `Data`). Counted, not listed, so a huge sparse file costs
    /// no more than its data.
    Zeroed(u64),
    /// The csum of one block's bytes. For a partial EOF block, of exactly
    /// the bytes before EOF, so it only compares with partial blocks of the
    /// same length.
    Data(Checksum),
}

/// The digest of a file's block hash sequence. Files with equal digests
/// have equal block hashes, which for weak csums (crc32c, xxhash64) is not
/// yet equal content: see `confirm`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Digest(pub [u8; 32]);

/// Folds [`BlockHash`]es into a [`Digest`]. The derive-key context pins the
/// encoding, so a cache can tell digests of another encoding apart.
pub(super) struct SequenceHasher {
    hasher: blake3::Hasher,
    /// Zeroed blocks not yet hashed: runs are merged first, so the digest
    /// doesn't depend on how they were split.
    zeroed: u64,
}

impl SequenceHasher {
    pub fn new() -> Self {
        let context = "clarified 2026-10-01 block hash sequence v1";
        SequenceHasher {
            hasher: blake3::Hasher::new_derive_key(context),
            zeroed: 0,
        }
    }

    /// Tag 0 and a block count for a maximal zeroed run, tag 1 and a csum
    /// for a data block: csums of one filesystem all have one length, so
    /// this encodes the sequence unambiguously.
    pub fn push(&mut self, hash: &BlockHash) {
        match hash {
            BlockHash::Zeroed(blocks) => self.zeroed += blocks,
            BlockHash::Data(sum) => {
                self.flush_zeroed();
                self.hasher.update(&[1]).update(sum.as_bytes());
            }
        }
    }

    pub fn finish(mut self) -> Digest {
        self.flush_zeroed();
        Digest(*self.hasher.finalize().as_bytes())
    }

    fn flush_zeroed(&mut self) {
        if self.zeroed > 0 {
            self.hasher.update(&[0]).update(&self.zeroed.to_le_bytes());
            self.zeroed = 0;
        }
    }
}

/// Calls `each` with the hashes of the blocks of `[0, size)`, in order, and
/// returns whether the file is `NODATASUM`.
///
/// `layout` says which blocks are data. For those, stored csums come from
/// GET_CSUMS; blocks are read and hashed instead when it has none
/// (compressed or `NODATASUM` data), when a csum came back as zero bytes
/// (also what a missing csum looks like), and for a partial EOF block, whose
/// stored csum covers the whole sector. GET_CSUMS calling layout data a hole
/// means a concurrent change. `size` must be nonzero, `block` the sector
/// size and `csum_type` supported.
pub(super) fn block_hashes(
    fd: BorrowedFd<'_>,
    size: u64,
    layout: &Layout,
    block: u64,
    csum_type: CsumType,
    bytes_read: &mut u64,
    mut each: impl FnMut(BlockHash),
) -> Result<bool, Problem> {
    let end = size.next_multiple_of(block);
    let mut reader = Reader::new(fd, size, bytes_read);
    let mut nodatasum = None;
    let mut hashed_to = 0;
    for (start, stop) in layout.data_spans(end) {
        each(BlockHash::Zeroed((start - hashed_to) / block));
        let mut ranges = sys::get_csums(fd, start, stop - start)?;
        while let Some(range) = ranges.next()? {
            use CsumRangeKind::{Csums, Encoded, Inline, NoDataSum, Unknown, Zeroed};
            match range.kind {
                Csums
                | Encoded {
                    encrypted: false, ..
                } => {}
                NoDataSum => {}
                Zeroed => return Err(Problem::Changed),
                Inline { .. } => return Err(Problem::Inline),
                Encoded {
                    encrypted: true, ..
                }
                | Unknown(_) => return Err(Problem::Unsupported),
            }
            // NODATASUM is per inode: GET_CSUMS says so for every range or
            // none (it only changes while a file has no data).
            let this = range.kind == NoDataSum;
            if *nodatasum.get_or_insert(this) != this {
                return Err(Problem::Changed);
            }
            let range_end = range.offset + range.length;
            let mut stored = range.csums();
            let mut offset = range.offset;
            while offset < range_end {
                let whole = offset + block <= size;
                let hash = match stored.next() {
                    Some(sum) if whole && sum.iter().any(|&b| b != 0) => Checksum::from_stored(sum),
                    _ => {
                        let bytes = reader.block(offset, block, range_end)?;
                        csum::compute(csum_type, bytes).expect("scan checks the csum type first")
                    }
                };
                each(BlockHash::Data(hash));
                offset += block;
            }
        }
        hashed_to = stop;
    }
    each(BlockHash::Zeroed((end - hashed_to) / block));
    match nodatasum {
        Some(nodatasum) => Ok(nodatasum),
        None => is_nodatasum(fd, block),
    }
}

/// Whether the file is `NODATASUM`: GET_CSUMS reports any range of such a
/// file as `NoDataSum`.
pub(super) fn is_nodatasum(fd: BorrowedFd<'_>, block: u64) -> Result<bool, Problem> {
    let mut ranges = sys::get_csums(fd, 0, block)?;
    let first = ranges.next()?.expect("a nonempty request yields a range");
    Ok(first.kind == CsumRangeKind::NoDataSum)
}

/// Reads blocks, a chunk at a time, for hashing.
struct Reader<'fd, 'a> {
    fd: BorrowedFd<'fd>,
    size: u64,
    buf: Vec<u8>,
    /// File offset of `buf[0]`; `buf` holds valid data throughout.
    start: u64,
    bytes_read: &'a mut u64,
}

impl<'fd, 'a> Reader<'fd, 'a> {
    fn new(fd: BorrowedFd<'fd>, size: u64, bytes_read: &'a mut u64) -> Self {
        Reader {
            fd,
            size,
            buf: Vec::new(),
            start: 0,
            bytes_read,
        }
    }

    /// The bytes of the block at `offset`, short at EOF. On a miss, reads
    /// ahead up to `ahead` (where blocks may stop needing reads).
    fn block(&mut self, offset: u64, block: u64, ahead: u64) -> Result<&[u8], Problem> {
        let end = (offset + block).min(self.size);
        let buffered = self.start <= offset && end <= self.start + self.buf.len() as u64;
        if !buffered {
            let read_end = ahead
                .min(self.size)
                .min(offset + READ_CHUNK as u64)
                .max(end);
            self.buf.resize((read_end - offset) as usize, 0);
            read_exact_at(self.fd, &mut self.buf, offset)?;
            *self.bytes_read += self.buf.len() as u64;
            self.start = offset;
        }
        let at = (offset - self.start) as usize;
        Ok(&self.buf[at..at + (end - offset) as usize])
    }
}

/// Fills `buf` from file offset `offset`. EOF before the end means the file
/// shrank meanwhile.
pub(super) fn read_exact_at(
    fd: BorrowedFd<'_>,
    buf: &mut [u8],
    offset: u64,
) -> Result<(), Problem> {
    let mut done = 0;
    while done < buf.len() {
        match rustix::io::pread(fd, &mut buf[done..], offset + done as u64) {
            Ok(0) => return Err(Problem::Changed),
            Ok(n) => done += n,
            Err(Errno::INTR) => {}
            Err(errno) => return Err(Problem::Io(errno)),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(hashes: &[BlockHash]) -> Digest {
        let mut sequence = SequenceHasher::new();
        for hash in hashes {
            sequence.push(hash);
        }
        sequence.finish()
    }

    #[test]
    fn zeroed_runs_are_merged_before_hashing() {
        let data = BlockHash::Data(Checksum::from_stored(&[1, 2, 3, 4]));
        let split = [
            BlockHash::Zeroed(2),
            BlockHash::Zeroed(0),
            BlockHash::Zeroed(3),
            data,
        ];
        let whole = [BlockHash::Zeroed(5), data, BlockHash::Zeroed(0)];
        assert_eq!(digest(&split), digest(&whole));
        assert_ne!(digest(&whole), digest(&[BlockHash::Zeroed(4), data]));
        assert_ne!(digest(&[data, BlockHash::Zeroed(1)]), digest(&[data]));
    }
}
