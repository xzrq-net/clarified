//! Block hashes (docs/design.md "Fingerprint") and the digest of a file's
//! block hash sequence, which whole-file nomination groups by.

use std::os::fd::BorrowedFd;
use std::sync::LazyLock;

use rustix::fs::Advice;

use super::files::Share;
use super::layout::Span;
use super::{BlockHashes, Code, Problem};
use crate::csum::{self, Checksum};
use crate::sys::uapi::BtrfsIoctlGetCsumsEntry;
use crate::sys::{self, CsumRangeKind, Errno, FsInfo};

/// Bytes read per call when hashing by reading.
const READ_CHUNK: usize = 1 << 20;
/// Blocks hashed between looks at whether the run was cancelled.
const HASH_CHUNK: u64 = 1 << 14;

/// What a file's blocks hold, in the one block hash domain: the native
/// btrfs data csum of each block's bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum BlockHash {
    /// This many consecutive holes or preallocated blocks: they read as
    /// zeros but have no data to share, so they never match data (written
    /// zeros are `Data`). Counted, not listed, so a huge sparse file costs
    /// no more than its data.
    Unwritten(u64),
    /// The csum of one block's bytes. A partial EOF block counts as padded
    /// with zeros, as btrfs writes it; it only compares with partial blocks
    /// of the same length.
    Data(Checksum),
}

/// The digest of a file's block hash sequence. Files with equal digests
/// have equal block hashes, which is taken for equal content: the kernel
/// compares the bytes before it dedupes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Digest(pub [u8; 32]);

/// Folds [`BlockHash`]es into a [`Digest`]. The derive-key context pins the
/// encoding, so a cache can tell digests of another encoding apart.
pub(super) struct SequenceHasher {
    hasher: blake3::Hasher,
    /// What to hash next: the hasher takes a few KiB much faster than a
    /// block's few bytes at a time.
    buffer: Vec<u8>,
    /// Unwritten blocks not yet hashed: runs are merged first, so the digest
    /// doesn't depend on how they were split.
    unwritten: u64,
}

impl SequenceHasher {
    const BUFFER: usize = 8 << 10;

    pub fn new() -> Self {
        static KEY: LazyLock<blake3::Hasher> = LazyLock::new(|| {
            blake3::Hasher::new_derive_key("clarified 2026-12-21 block hash sequence v1")
        });
        SequenceHasher {
            hasher: KEY.clone(),
            buffer: Vec::new(),
            unwritten: 0,
        }
    }

    /// Tag 0 and a block count for a maximal unwritten run, tag 1 and a csum
    /// for a data block: csums of one filesystem all have one length, so
    /// this encodes the sequence unambiguously.
    pub fn push(&mut self, hash: &BlockHash) {
        match hash {
            BlockHash::Unwritten(blocks) => self.unwritten += blocks,
            BlockHash::Data(sum) => {
                self.flush_unwritten();
                self.buffer.push(1);
                self.buffer.extend(sum.as_bytes());
                if self.buffer.len() >= Self::BUFFER {
                    self.hasher.update(&self.buffer);
                    self.buffer.clear();
                }
            }
        }
    }

    pub fn finish(mut self) -> Digest {
        self.flush_unwritten();
        self.hasher.update(&self.buffer);
        Digest(*self.hasher.finalize().as_bytes())
    }

    fn flush_unwritten(&mut self) {
        if self.unwritten > 0 {
            self.buffer.push(0);
            self.buffer.extend(self.unwritten.to_le_bytes());
            self.unwritten = 0;
        }
    }
}

/// Why a file's hashing stopped.
pub(super) enum Stop {
    File(Problem),
    Cancelled,
}

impl<P: Into<Problem>> From<P> for Stop {
    fn from(problem: P) -> Stop {
        Stop::File(problem.into())
    }
}

/// One open file's blocks, for hashing. The caller checks the file's content
/// marker before and after.
///
/// Stored csums come from GET_CSUMS. Blocks without one (compressed or
/// `NODATASUM` data) and those whose csum came back as zero bytes (also what
/// a missing csum looks like) are read and hashed, unless `known`.
///
/// The stored csum of a partial EOF block covers the whole sector. If the
/// file was shrunk, that can include old bytes past EOF, and the block then
/// doesn't match equal ones that were not: a missed saving, accepted because
/// ruling it out takes a read of every file.
pub(super) struct Blocks<'a> {
    /// Nonzero.
    size: u64,
    nodatasum: bool,
    /// Its csum type is supported.
    fs: &'a FsInfo,
    /// Hashes of blocks that need reading, from an earlier look at the same
    /// content.
    known: Option<&'a BlockHashes>,
    /// All hashes of blocks that need reading, while there is room for them.
    learned: Option<(BlockHashes, Share<'a>)>,
    reader: Reader<'a>,
    /// Whether some needed block was known, and whether some was not.
    pub used_known: bool,
    pub used_read: bool,
}

impl<'a> Blocks<'a> {
    pub fn new(fd: BorrowedFd<'a>, size: u64, nodatasum: bool, fs: &'a FsInfo) -> Self {
        Blocks {
            size,
            nodatasum,
            fs,
            known: None,
            learned: None,
            reader: Reader::new(fd, size),
            used_known: false,
            used_read: false,
        }
    }

    pub fn knowing(self, known: Option<&'a BlockHashes>) -> Self {
        Blocks { known, ..self }
    }

    /// Keeps the hashes that needed reading, for [`Blocks::learned`].
    pub fn learning(self, room: Share<'a>) -> Self {
        Blocks {
            learned: Some((BlockHashes::default(), room)),
            ..self
        }
    }

    pub fn bytes_read(&self) -> u64 {
        self.reader.bytes_read
    }

    /// The hashes of all blocks that need reading, if they fit and some
    /// weren't known, to be kept for the rest of the run.
    pub fn learned(self) -> Option<BlockHashes> {
        let (hashes, room) = self.learned.filter(|_| self.used_read)?;
        room.keep();
        Some(hashes)
    }

    /// Calls `each` with the hashes of all blocks, in order. `data` are the
    /// spans of written data within EOF, so a huge sparse file costs its data
    /// and extents, not its size.
    pub fn sequence(
        &mut self,
        data: &[Span],
        mut cancelled: impl FnMut() -> bool,
        mut each: impl FnMut(BlockHash),
    ) -> Result<(), Stop> {
        let block = u64::from(self.fs.sectorsize);
        let end = self.size.next_multiple_of(block);
        let mut at = 0;
        for span in data {
            each(BlockHash::Unwritten((span.start - at) / block));
            at = span.start;
            while at < span.end {
                if cancelled() {
                    return Err(Stop::Cancelled);
                }
                let stop = span.end.min(at + HASH_CHUNK * block);
                let chunk = Span {
                    start: at,
                    end: stop,
                    pieces: span.pieces,
                };
                self.span(chunk, &mut each)?;
                at = stop;
            }
        }
        each(BlockHash::Unwritten((end - at) / block));
        Ok(())
    }

    /// Calls `each` with the hashes of the blocks of `span`, in order.
    /// GET_CSUMS can't tell a hole in a `NODATASUM` file from data: `span`
    /// must be data there.
    pub fn span(&mut self, span: Span, each: &mut impl FnMut(BlockHash)) -> Result<(), Problem> {
        use CsumRangeKind::{Csums, Encoded, Inline, NoDataSum, Unknown, Zeroed};
        let block = u64::from(self.fs.sectorsize);
        let len = span.end - span.start;
        let buffer = buffer_len(&span, self.fs);
        let mut ranges =
            sys::get_csums_with_buffer(self.reader.fd, self.fs, span.start, len, buffer)?;
        while let Some(range) = ranges.next()? {
            // NODATASUM is per inode, and only changes while it has no data.
            if (range.kind == NoDataSum) != self.nodatasum {
                return Err(Code::Changed.into());
            }
            match range.kind {
                Csums
                | NoDataSum
                | Encoded {
                    encrypted: false, ..
                } => {}
                Zeroed => {
                    each(BlockHash::Unwritten(range.length / block));
                    continue;
                }
                Inline { .. } => return Err(Code::Inline.into()),
                Encoded {
                    encrypted: true, ..
                }
                | Unknown(_) => return Err(Code::Unsupported.into()),
            }
            let range_end = range.offset + range.length;
            let mut stored = range.csums();
            let mut offset = range.offset;
            while offset < range_end {
                let sum = match stored.next() {
                    Some(sum) if sum.iter().any(|&b| b != 0) => Checksum::from_stored(sum),
                    // Read ahead only where no block has a csum.
                    Some(_) => self.unstored(offset, offset + block)?,
                    None => self.unstored(offset, range_end)?,
                };
                each(BlockHash::Data(sum));
                offset += block;
            }
        }
        Ok(())
    }

    /// The csum of the block at `offset`, which has none stored: known, or
    /// read (ahead up to `ahead`) and computed.
    fn unstored(&mut self, offset: u64, ahead: u64) -> Result<Checksum, Problem> {
        let block = u64::from(self.fs.sectorsize);
        let index = offset / block;
        let sum = match self.known.and_then(|known| known.get(index)) {
            Some(sum) => {
                self.used_known = true;
                sum
            }
            None => {
                self.used_read = true;
                // With hashes known, the next blocks' likely are too.
                let ahead = match self.known {
                    Some(_) => offset + block,
                    None => ahead,
                };
                let bytes = self.reader.block(offset, block, ahead)?;
                let sum = csum::compute(self.fs.csum_type, bytes);
                sum.expect("scan checks the csum type first")
            }
        };
        if let Some((learned, room)) = &mut self.learned {
            learned.push(index, sum);
            if !room.grow_to(learned.bytes()) {
                self.learned = None;
            }
        }
        Ok(sum)
    }
}

/// Room for GET_CSUMS to describe `span` in one call: an entry per extent
/// and a csum per block, at most the default buffer. (Any size works; a
/// short one only takes more calls.)
fn buffer_len(span: &Span, fs: &FsInfo) -> usize {
    let blocks = (span.end - span.start) / u64::from(fs.sectorsize);
    let csums = blocks.saturating_mul(u64::from(fs.csum_size));
    let entries = (span.pieces as u64).saturating_mul(BtrfsIoctlGetCsumsEntry::SIZE as u64);
    let wanted = csums.saturating_add(entries);
    usize::try_from(wanted).map_or(MAX_CSUMS_BUFFER, |len| len.min(MAX_CSUMS_BUFFER))
}

/// The largest GET_CSUMS buffer a span gets.
const MAX_CSUMS_BUFFER: usize = 256 << 10;

/// Whether the file is `NODATASUM`: GET_CSUMS reports any range of such a
/// file as `NoDataSum`.
pub(super) fn is_nodatasum(fd: BorrowedFd<'_>, fs: &FsInfo) -> Result<bool, Problem> {
    let mut ranges = sys::get_csums_with_buffer(fd, fs, 0, u64::from(fs.sectorsize), 0)?;
    let first = ranges.next()?.expect("a nonempty request yields a range");
    Ok(first.kind == CsumRangeKind::NoDataSum)
}

/// Reads blocks, a chunk at a time, for hashing.
struct Reader<'fd> {
    fd: BorrowedFd<'fd>,
    size: u64,
    buf: Vec<u8>,
    /// File offset of `buf[0]`; `buf` holds valid data throughout.
    start: u64,
    bytes_read: u64,
}

impl<'fd> Reader<'fd> {
    fn new(fd: BorrowedFd<'fd>, size: u64) -> Self {
        Reader {
            fd,
            size,
            buf: Vec::new(),
            start: 0,
            bytes_read: 0,
        }
    }

    /// The bytes of the block at `offset`, zeros past EOF. On a miss, reads
    /// ahead up to `ahead` (where blocks may stop needing reads).
    fn block(&mut self, offset: u64, block: u64, ahead: u64) -> Result<&[u8], Problem> {
        let end = (offset + block).min(self.size);
        let buffered = self.start <= offset && end <= self.start + self.buf.len() as u64;
        if !buffered {
            let read_end = ahead
                .min(self.size)
                .min(offset + READ_CHUNK as u64)
                .max(end);
            if self.bytes_read == 0 {
                // Discovery reads shouldn't push useful pages out of the cache.
                rustix::fs::fadvise(self.fd, 0, None, Advice::NoReuse)?;
            }
            self.buf.resize((read_end - offset) as usize, 0);
            read_exact_at(self.fd, &mut self.buf, offset)?;
            self.bytes_read += self.buf.len() as u64;
            self.buf
                .resize(self.buf.len().next_multiple_of(block as usize), 0);
            self.start = offset;
        }
        let at = (offset - self.start) as usize;
        Ok(&self.buf[at..at + block as usize])
    }
}

/// Fills `buf` from file offset `offset`. EOF before the end means the file
/// shrank meanwhile.
fn read_exact_at(fd: BorrowedFd<'_>, buf: &mut [u8], offset: u64) -> Result<(), Problem> {
    let mut done = 0;
    while done < buf.len() {
        match rustix::io::pread(fd, &mut buf[done..], offset + done as u64) {
            Ok(0) => return Err(Code::Changed.into()),
            Ok(n) => done += n,
            Err(Errno::INTR) => {}
            Err(errno) => return Err(errno.into()),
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

    /// Cached digests rest on it.
    #[test]
    fn the_encoding_is_fixed() {
        let mut plain =
            blake3::Hasher::new_derive_key("clarified 2026-12-21 block hash sequence v1");
        let mut hashes = Vec::new();
        for i in 0..5000u32 {
            hashes.push(BlockHash::Data(Checksum::from_stored(&i.to_le_bytes())));
            plain.update(&[1]).update(&i.to_le_bytes());
            if i % 7 == 0 {
                hashes.push(BlockHash::Unwritten(3));
                plain.update(&[0]).update(&3u64.to_le_bytes());
            }
        }
        assert_eq!(digest(&hashes), Digest(*plain.finalize().as_bytes()));
    }

    #[test]
    fn unwritten_runs_are_merged_before_hashing() {
        let data = BlockHash::Data(Checksum::from_stored(&[1, 2, 3, 4]));
        let split = [
            BlockHash::Unwritten(2),
            BlockHash::Unwritten(0),
            BlockHash::Unwritten(3),
            data,
        ];
        let whole = [BlockHash::Unwritten(5), data, BlockHash::Unwritten(0)];
        assert_eq!(digest(&split), digest(&whole));
        assert_ne!(digest(&whole), digest(&[BlockHash::Unwritten(4), data]));
        assert_ne!(digest(&[data, BlockHash::Unwritten(1)]), digest(&[data]));
    }
}
