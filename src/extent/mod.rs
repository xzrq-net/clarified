//! Finds equal ranges across files from their block hashes: a sampled index
//! nominates pairs of files at an offset, and comparing them block by block
//! settles which ranges are equal. (As far as the hashes go: confirmation
//! compares content.)
//!
//! 1. **Index** (`index`). Of the blocks holding data, a pinned 1-in-M sample
//!    of the *hashes* is indexed, so two copies of a block are both in the
//!    sample or both not. Blocks of equal hash and length in files that may
//!    be paired form a bucket. At most [`PER_FILE_CAP`] blocks of a file and
//!    [`BUCKET_CAP`] in all are kept per bucket. Each is linked to the
//!    bucket's first block and to the one before it. A link nominates a
//!    *diagonal*: two files at one offset from each other.
//! 2. **Walk** (`walk`). Each diagonal is compared block by block in both
//!    directions from its links. A walk goes on across blocks that differ
//!    (rewritten, or holes) until more of them in a row than fill
//!    [`MAX_GAP`], and than the diagonal has equal blocks so far. The equal
//!    ranges are kept, however short, if they add up to `min_size`.
//! 3. **Close** (`classes`). Equality is transitive, but the planner pairs
//!    ranges only within a class: ranges connected by matches become one, as
//!    long as each file has one position in it. Its largest matches decide
//!    which; a match at any other offset is a class of two.
//!
//! What is missed, beyond ranges none of whose blocks are in the sample:
//!
//! - Copies in a large bucket that differ from both blocks they are linked to
//!   while equal to a third, everywhere they are sampled.
//! - Equal ranges behind a longer gap, with no sampled block of their own.
//! - Shorter totals than `min_size`, and offsets that aren't whole blocks.
//! - Content repeating within a file at a shorter distance than `min_size`.
//!   At a longer one, each repeat is matched with the next only, which
//!   retires no allocation that holds several.
//! - Pairs connected only through a match that is a class of two.
//! - What the caps and the bounds on work and memory drop ([`Coverage`]).
//!
//! The first depends on which copies share a bucket, which deduping changes,
//! so a later run may find more in such a set.
//!
//! Work: at most [`STEPS_PER_BLOCK`] comparisons per written block of a file,
//! charged to the later file of a pair, whose other pairs may go without.
//! Memory: `max_entries` bounds the indexed blocks, the ranges kept and the
//! members of all classes, each.

mod classes;
mod confirmation;
mod index;
mod policy;
mod walk;

pub use confirmation::{Confirmed, confirm};
pub use policy::{BYTES_PER_ENTRY, IndexBudget, SamplingPolicy};

use crate::csum::Checksum;
use crate::plan::{Compat, EqualRun, FileId, FilePos};
use std::fmt;

/// Blocks linked per bucket.
pub const BUCKET_CAP: usize = 4096;
/// Blocks of one hash indexed per file.
pub const PER_FILE_CAP: usize = 8;
/// A walk always goes on across this many bytes in a row that aren't equal.
pub const MAX_GAP: u64 = 128 << 10;
/// Comparisons allowed per written block of the later file of each pair: as
/// many whole candidates to compare it with.
pub const STEPS_PER_BLOCK: u64 = 32;

/// How many bytes of a file of `size` bytes block `block` holds.
fn visible(size: u64, block: u64, block_size: u64) -> u64 {
    (size - block * block_size).min(block_size)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockHash {
    Data(Checksum),
    /// Written zeros, normalized consistently by the producer, including EOF.
    Zero,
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

/// Streams and lookups describe one stable sequence per file, in one native
/// checksum domain. Report a File error when that file cannot supply it.
pub trait BlockSource {
    type Error;
    fn visit(
        &mut self,
        file: FileInfo,
        each: &mut dyn FnMut(HashSpan),
    ) -> Result<(), ReadError<Self::Error>>;
    /// Block index, always below EOF. A bounded GET_CSUMS/read cache can serve it.
    fn block(&mut self, file: FileId, index: u64) -> Result<BlockHash, ReadError<Self::Error>>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options {
    pub block_size: u64,
    /// Two files are matched at an offset if the equal ranges there add up to
    /// this many bytes; each may be shorter. Nonzero, not necessarily block
    /// aligned.
    pub min_size: u64,
    pub policy: SamplingPolicy,
    /// Bounds the indexed blocks, the ranges kept and the members of all
    /// classes, each.
    pub max_entries: usize,
}

/// Unconfirmed equality class. Only [`confirm`] constructs a [`Confirmed`].
/// There is no `From<Candidate>` conversion to the planner's type.
///
/// ```compile_fail
/// fn bypass(candidate: clarified::extent::Candidate) -> clarified::plan::EqualRun {
///     candidate.into()
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Candidate {
    members: Vec<FilePos>,
    len: u64,
}

impl Candidate {
    pub fn members(&self) -> impl Iterator<Item = FilePos> + '_ {
        self.members.iter().copied()
    }
    pub fn len_bytes(&self) -> u64 {
        self.len
    }

    /// The same class without the members `keep` rejects; `None` if fewer
    /// than two remain.
    pub fn retain(&self, mut keep: impl FnMut(FilePos) -> bool) -> Option<Candidate> {
        let members: Vec<FilePos> = self.members().filter(|&m| keep(m)).collect();
        (members.len() >= 2).then_some(Candidate {
            members,
            len: self.len,
        })
    }

    /// The class over bytes `[start, start + len)` of every member's range.
    /// The shape stays one the planner accepts (`EqualRun`): `start` must be
    /// a multiple of `block_size`, and `len` too unless the slice ends where
    /// the class does. `None` if the slice is empty, out of range or
    /// misaligned.
    pub fn slice(&self, start: u64, len: u64, block_size: u64) -> Option<Candidate> {
        let end = start.checked_add(len)?;
        let aligned = |n: u64| block_size.is_power_of_two() && n.is_multiple_of(block_size);
        if len == 0 || end > self.len || !aligned(start) || !(aligned(len) || end == self.len) {
            return None;
        }
        let shift = |p: &FilePos| FilePos {
            offset: p.offset + start,
            ..*p
        };
        Some(Candidate {
            members: self.members.iter().map(shift).collect(),
            len,
        })
    }
}

/// What a [`find`] did, and what its bounds made it leave out.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Coverage {
    pub written_blocks: u64,
    pub indexed_blocks: u64,
    /// Sampled blocks not indexed or linked because their content is too
    /// common ([`PER_FILE_CAP`], [`BUCKET_CAP`]).
    pub common_blocks_dropped: u64,
    /// Sampled blocks not indexed because the index was full.
    pub memory_blocks_dropped: u64,
    /// Block comparisons made.
    pub steps: u64,
    /// Diagonals not walked, or not to their end, because their file's
    /// allowance was spent.
    pub diagonals_cut_short: u64,
    /// Diagonals or classes that didn't fit in memory, or not whole.
    pub matches_dropped: u64,
    pub classes: u64,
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

/// Candidates come in a deterministic order, after all lookups; none do on
/// an error.
pub fn find<S: BlockSource>(
    files: &[FileInfo],
    options: Options,
    source: &mut S,
    mut emit: impl FnMut(Candidate),
) -> Result<Coverage, Error<S::Error>> {
    if !options.block_size.is_power_of_two() || options.min_size == 0 {
        return Err(InvalidInput("block_size must be a power of two and min_size nonzero").into());
    }
    let mut files = files.to_vec();
    files.sort_unstable_by_key(|file| file.id);
    if files.windows(2).any(|p| p[0].id == p[1].id) {
        return Err(InvalidInput("duplicate file id").into());
    }
    if files.iter().any(|f| i64::try_from(f.size).is_err()) {
        return Err(InvalidInput("file too large").into());
    }
    let mut coverage = Coverage::default();
    let index = index::build(&files, options, source, &mut coverage)?;
    let matches = walk::walk_all(&files, index, options, source, &mut coverage)?;
    let mut room = options.max_entries;
    classes::emit(&files, matches, options.block_size, |candidate| {
        if candidate.members.len() > room {
            coverage.matches_dropped += 1;
            return;
        }
        room -= candidate.members.len();
        coverage.classes += 1;
        emit(candidate);
    });
    Ok(coverage)
}

#[cfg(test)]
mod tests;
