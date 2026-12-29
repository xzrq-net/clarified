//! Finds equal ranges across files from their block hashes: an index nominates
//! pairs of files at an offset, and comparing them block by block settles which
//! ranges are equal. (As far as the hashes go: the kernel compares content.)
//!
//! 1. **Index** ([`Sampler`], [`Matcher`], [`Index`]). Of every stretch of
//!    written blocks, wherever it starts, one is picked by content alone
//!    (`pick`): the first of the two neighbours whose hashes mix to the lowest
//!    *key*. Ranges that have an equal stretch have the same block of it in the
//!    index.
//!    A stretch is as long as the shortest match, or longer to fit memory
//!    ([`stretch`]). Files are sampled on their own, in any order or thread, and
//!    collected in any order: if not all fits, the files with the lowest ids get
//!    the room. Blocks of equal key in files that may be paired form a bucket.
//!    At most [`PER_FILE_CAP`] blocks of a file and [`BUCKET_CAP`] in all are
//!    kept per bucket. Each is linked to the bucket's first block and to the
//!    one before it. A link nominates a *diagonal*: two files at one offset from
//!    each other.
//! 2. **Walk** ([`Index::find`]). From each link, the two files are compared
//!    block by block in both directions for as long as they are equal. What
//!    comes to `min_size` is a [`Match`].
//!
//! What is missed:
//!
//! - Matches shorter than a stretch, where that is longer than `min_size`:
//!   they are found if one of their blocks is picked anyway.
//! - Matches of one repeated block, such as zeros, and nothing else (but a
//!   file's partial last block).
//! - Copies in a large bucket that differ from both blocks they are linked to
//!   while equal to a third, in every bucket that they share.
//! - Offsets that aren't whole blocks.
//! - Content repeating within a file at a shorter distance than `min_size`.
//!   At a longer one, each repeat is matched with the one before it and with the
//!   first, and at most [`PER_FILE_CAP`] of them are indexed.
//! - Data shorter than `min_size` between holes, though the holes are equal.
//! - What the caps and the bounds on work and memory drop ([`Coverage`]).
//!
//! The third (large buckets) depends on which copies share a bucket, which deduping changes,
//! so a later run may find more in such a set.
//!
//! Work: at most [`STEPS_PER_BLOCK`] comparisons per written block of a file,
//! charged to the later file of a pair, whose other pairs may go without.
//! Memory: `max_entries` bounds the indexed blocks, and twice the matches.

mod index;
mod pick;
mod walk;

pub use index::{Index, Matcher, Sample, Sampler};
pub use pick::stretch;

use crate::csum::Checksum;
use crate::plan::{Compat, FileId, FilePos};
use std::fmt;

/// Blocks linked per bucket.
pub const BUCKET_CAP: usize = 4096;
/// Blocks of one key indexed per file.
pub const PER_FILE_CAP: usize = 8;
/// Comparisons allowed per written block of the later file of each pair: as
/// many whole candidates to compare it with.
pub const STEPS_PER_BLOCK: u64 = 32;
/// Memory per entry (`max_entries` is enforced): an indexed block, at 32
/// bytes, and its two links, at 24 each. ([`Sampler`] takes up to 100 per block
/// it samples, for one file, and 16 per block of a stretch if the content was made
/// up for that.)
pub const BYTES_PER_ENTRY: usize = 80;
/// Entries that a match counts as: its 40 bytes come beside the links.
const ENTRIES_PER_MATCH: usize = 2;

/// How many bytes of a file of `size` bytes block `block` holds.
fn visible(size: u64, block: u64, block_size: u64) -> u64 {
    (size - block * block_size).min(block_size)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockHash {
    Data(Checksum),
    /// Holes or preallocation: never matched.
    Unwritten,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HashSpan {
    pub hash: BlockHash,
    /// May compress repeated data or markers, and may be zero.
    pub blocks: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileInfo {
    /// Stable planner id. Hardlinks have already been collapsed.
    pub id: FileId,
    pub size: u64,
    pub compat: Compat,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileIssue {
    Changed,
    Unavailable,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadError<E> {
    File(FileIssue),
    Fatal(E),
}

/// Blocks per window: hashes are looked up a window at a time.
pub const WINDOW: u64 = 256;

/// Looks up the hashes that the files were sampled from: one stable sequence
/// per file, in one native checksum domain. Report a File error when that file
/// cannot supply it.
pub trait BlockSource {
    type Error;
    /// Puts the hashes of the file's blocks from `window * WINDOW`, below EOF,
    /// into `into` (which is empty): [`WINDOW`] of them, or up to EOF.
    fn window(
        &mut self,
        file: FileId,
        window: u64,
        into: &mut Vec<BlockHash>,
    ) -> Result<(), ReadError<Self::Error>>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options {
    pub block_size: u64,
    /// The least bytes in a match: a positive multiple of the block size.
    pub min_size: u64,
    /// Of every this many written blocks in a row, one is indexed
    /// ([`stretch`]).
    pub stretch: u64,
    /// Bounds the indexed blocks, and twice the matches.
    pub max_entries: usize,
}

/// Two ranges with equal block hashes: `len` bytes from `a` and from `b`, which
/// is in a file of higher id, or further on in the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Match {
    pub a: FilePos,
    pub b: FilePos,
    pub len: u64,
}

/// What [`Index::find`] did, and what its bounds made it leave out.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Coverage {
    pub written_blocks: u64,
    pub indexed_blocks: u64,
    /// Picked blocks not indexed or linked because their content is too
    /// common ([`PER_FILE_CAP`], [`BUCKET_CAP`]), or made up to have far more
    /// picked than its share.
    pub common_blocks_dropped: u64,
    /// Picked blocks not indexed because the index was full.
    pub memory_blocks_dropped: u64,
    /// Block comparisons made.
    pub steps: u64,
    /// Diagonals not walked, or not to their end, because their file's
    /// allowance was spent.
    pub diagonals_cut_short: u64,
    /// Diagonals not walked, or not to their end, because no more matches fit
    /// in memory.
    pub matches_dropped: u64,
    pub matches: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidInput(pub &'static str);
impl fmt::Display for InvalidInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for InvalidInput {}

#[derive(Debug, PartialEq, Eq)]
pub enum Error<E> {
    Input(InvalidInput),
    Source(E),
}
impl<E: fmt::Display> fmt::Display for Error<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Input(e) => e.fmt(f),
            Self::Source(e) => e.fmt(f),
        }
    }
}
impl<E: std::error::Error + 'static> std::error::Error for Error<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(match self {
            Self::Input(e) => e,
            Self::Source(e) => e,
        })
    }
}
impl<E> From<InvalidInput> for Error<E> {
    fn from(value: InvalidInput) -> Self {
        Self::Input(value)
    }
}

#[cfg(test)]
mod tests;
