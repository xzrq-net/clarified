//! Pure extent nomination. The planner does not close equality across classes.
//!
//! # Invariants and algorithm (policy v6)
//!
//! 1. Stream stable file ids in order. Index only sampled nonzero data, keyed
//!    by compatibility and visible length. Keep at most eight occurrences per
//!    file/hash, greedily spaced by ceil(min_size/block_size), and 4096 per
//!    bucket. Keys plus occurrences never exceed max_entries. Stream failures
//!    roll back that file's retained occurrences. Zero data counts as written;
//!    holes/preallocation neither seed nor extend.
//! 2. Predecessor and hub links supply at most 2E initial seeds. Search one
//!    extension per (file pair, delta), round-robin across groups and owners
//!    in slices of up to 256 steps (so a source's window cache serves any
//!    number of concurrent extensions). Discovery requires a maximal equal run
//!    of at least min_size. Equal partial EOF blocks have equal visible lengths.
//!    Sparse components suppress implied seeds, but are ONLY search proofs.
//! 3. Each discovered run anchors a bridge on its exact file pair and offset
//!    delta. Scan left, then right, crossing at most
//!    G = ceil(min_size/block_size) consecutive written mismatches; each equal
//!    block resets that streak. The (G+1)th mismatch stops that direction.
//!    Holes/preallocation, incompatible EOF lengths and file boundaries stop
//!    immediately. Retain each maximal equal segment, even below min_size,
//!    only after observing its boundary. An unfinished segment is discarded.
//!    Short segments never authorize discovery on another diagonal. Previously
//!    retained intervals suppress redundant seeds on this diagonal.
//! 4. Output closes witnessed equality explicitly. Consistent file translations
//!    define coordinate systems. Sweep maximal-run endpoints; within each slab
//!    emit the active graph's connected components as multi-member classes.
//!    Nested intervals become disjoint slabs, not repeated longer prefixes.
//!    Full blocks and partial EOF blocks are processed separately. Class slices
//!    may be shorter than min_size: that filter governs discovery, not anchored
//!    composition or the planner's representation. Classes need not be
//!    maximal. Their members are equal and their boundaries satisfy EqualRun.
//! 5. A same-file overlapping witness proves a periodic interval. Split it into
//!    non-overlapping tiles, including its final remainder, and emit tile
//!    classes. Arithmetic member descriptions avoid storing one entry per
//!    tile. Expanding them is the planner integration's output storage cost.
//! 6. A failed file is unlinked from its bucket chains, reconnecting surviving
//!    neighbours. Its completed pairs are discarded and implied seeds retried.
//!    No output escapes before lookup finishes. Fatal source errors abort.
//! 7. Let W be streamed written blocks, E retained occurrences, K keys, F files,
//!    and P initial seeds. Per-owner allowances are 16W_f+4P_f; repair/retry
//!    seeds and bridges use the same allowance. Thus lookups <=24W, including
//!    failures. Each owner buffers at most four bridge segments per retained
//!    occurrence; this is essential when few sampled anchors reach many short
//!    unsampled segments. Stops record capacity/work loss separately from seeds.
//!    Completed witness lengths charge to those lookups. Each sweep slab has
//!    at least one block; active-edge visits and output member-blocks charge
//!    to witness lengths. Sweep/component work is O((W+E) log(E+F+2)), index
//!    work O(T log(K+2)+F log(F+1)) for T stream records. Storage is
//!    O(K+E+F), including witnesses and tasks, excluding caller-retained output.
//!    Classes stream.
//! 8. P5 needs the same sampling policy (pinned in the cache) and min_size (an
//!    unchanged option), with stable ids/content and other options and no
//!    capacity/work loss. Coverage records both values.
//!    Sampling probability is per distinct native hash, not per block.
//!
//! # Coverage and trust boundaries
//!
//! Diverging bucket neighbours can hide unenumerated leaf pairs, even without
//! a capacity cap. For buckets of at most 2*PER_FILE_CAP members (including
//! every two-file bucket), audit every eligible pair: a direct completed search
//! or a retained witness at its exact diagonal and seed position explains it.
//! A completed below-minimum extension counts, including a one-block native
//! hash match from an isolated CRC32C collision. Three-member buckets enumerate
//! every pair, so such a collision leaves no unexplained relationship. The
//! native hashes agree at the seed; only byte confirmation can reject it.
//! Implication alone does not resolve a pair. Only unexplained buckets cause
//! selection uncertainty; larger divergent buckets remain conservative. This
//! adds O(E) storage and O(E log(E+2)) work, without additional block lookups. Runs
//! without retained seeds, and longer equality beyond an implied interval,
//! are not guaranteed. Conflicting translations and interacting periodic runs
//! retain sound direct evidence but report incomplete class closure. Coverage
//! gives a conservative block ceiling on potential retirement loss. Failed
//! streams add their unobserved logical blocks, never their lookup allowances.
//! Zero-only runs have no seeds; their written blocks also enter that ceiling.
//! Beyond a discovered anchor, all maximal equal segments reachable through
//! gaps of at most G written mismatches are retained on that diagonal, provided
//! files remain available and neither work nor segment capacity is exhausted.
//! Gap-limit, capacity, work and file stops name the direction, cursor and
//! discarded pending segment length; they do not estimate unobserved matches.
//! The gap limit is a boundary of that promise, not uncertainty or loss.
//! Resource/file stops mark both endpoints uncertain. No anchor means no
//! short-run discovery, even with M=1.
//! These bounds concern independent per-block allocations; actual retirement
//! also depends on the planner's roles, allocation sharing, and star semantics.
//!
//! Allowances remain charged to the later-id endpoint. A hostile neighbour can
//! consume that owner's allowance; predecessor priority can starve hub work,
//! and equally long groups can exhaust together. Exact skipped seeds expose
//! this loss. Bridges share that allowance and can compete with other diagonals
//! owned by the same file; a bridge's left wing can exhaust it before the right
//! wing runs. Unrelated owners retain their own allowances.
//!
//! Integration supplies stable streams, change detection, pinned policy and
//! confirmation digests. Only confirmation constructs Confirmed; only that
//! type converts to EqualRun. The digest provider and callers constructing the
//! planner's public EqualRun directly remain trusted. Native weak checksums
//! require keyed content confirmation; nomination alone is never proof.

mod classes;
mod components;
mod confirmation;
mod index;
mod policy;
mod search;
mod selection;

pub use confirmation::{Confirmed, confirm};
pub use policy::{BYTES_PER_ENTRY, IndexBudget, SamplingPolicy};

use crate::csum::Checksum;
use crate::plan::{Compat, EqualRun, FileId, FilePos};
use std::fmt;

pub const BUCKET_CAP: usize = 4096;
/// At most eight greedily spaced offsets per file and bucket.
pub const PER_FILE_CAP: usize = 8;
pub const LOOKUPS_PER_BLOCK: u128 = 16;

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
    /// Discovery minimum in bytes, nonzero; not necessarily block aligned.
    /// Anchored composition and class slicing can produce shorter candidates.
    pub min_size: u64,
    pub policy: SamplingPolicy,
    /// Each key and each retained occurrence consumes one entry.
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
    members: Members,
    len: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Members {
    Explicit(Vec<FilePos>),
    Tiles {
        first: FilePos,
        step: u64,
        count: u64,
    },
}

impl Candidate {
    /// Canonical members, generated lazily for periodic tile classes.
    pub fn members(&self) -> impl Iterator<Item = FilePos> + '_ {
        let count = self.member_count();
        (0..count).map(|i| match &self.members {
            Members::Explicit(members) => members[i as usize],
            Members::Tiles { first, step, .. } => FilePos {
                file: first.file,
                offset: first.offset + i * step,
            },
        })
    }
    pub fn member_count(&self) -> u64 {
        match &self.members {
            Members::Explicit(members) => members.len() as u64,
            Members::Tiles { count, .. } => *count,
        }
    }
    pub fn len_bytes(&self) -> u64 {
        self.len
    }

    /// The same class without the members `keep` rejects; `None` if fewer
    /// than two remain. Any subset of an equality class is one, so this
    /// confers nothing a [`Candidate`] didn't already claim.
    pub fn retain(&self, mut keep: impl FnMut(FilePos) -> bool) -> Option<Candidate> {
        let all = self.member_count();
        let members: Vec<FilePos> = self.members().filter(|&m| keep(m)).collect();
        match members.len() as u64 {
            0 | 1 => None,
            n if n == all => Some(self.clone()),
            _ => Some(Candidate {
                members: Members::Explicit(members),
                len: self.len,
            }),
        }
    }

    /// The class over bytes `[start, start + len)` of every member's range.
    /// Sub-ranges of equal ranges are equal; the shape stays one the planner
    /// accepts (`EqualRun`): `start` must be a multiple of `block_size`, and
    /// `len` too unless the slice ends where the class does. `None` if the
    /// slice is empty, out of range or misaligned.
    pub fn slice(&self, start: u64, len: u64, block_size: u64) -> Option<Candidate> {
        let end = start.checked_add(len)?;
        let aligned = |n: u64| block_size.is_power_of_two() && n.is_multiple_of(block_size);
        if len == 0 || end > self.len || !aligned(start) || !(aligned(len) || end == self.len) {
            return None;
        }
        let shift = |p: FilePos| FilePos {
            offset: p.offset + start,
            ..p
        };
        let members = match &self.members {
            Members::Explicit(members) => {
                Members::Explicit(members.iter().map(|&m| shift(m)).collect())
            }
            &Members::Tiles { first, step, count } => Members::Tiles {
                first: shift(first),
                step,
                count,
            },
        };
        Some(Candidate { members, len })
    }
}

/// A completed maximal witness, before equality closure and periodic tiling.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Pair {
    a: FilePos,
    b: FilePos,
    len: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Phase {
    Predecessor,
    Hub,
    Repair,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SkipReason {
    /// The owner's independent allowance is exhausted. Its FileCoverage
    /// records both the allowance and actual consumption.
    Budget,
    File {
        file: FileId,
        issue: FileIssue,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkippedSeed {
    /// Exact seed block offsets, not an unfinished candidate range.
    pub members: [FilePos; 2],
    pub owner: FileId,
    pub phase: Phase,
    pub lookups: u128,
    pub reason: SkipReason,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BridgeDirection {
    Left,
    Right,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BridgeStopReason {
    /// Encountered the (ceil(min_size/block_size)+1)th consecutive mismatch.
    /// A normal boundary of anchored coverage, not an incomplete search.
    GapLimit,
    /// The owner's existing neighbor lookup allowance is exhausted.
    Budget,
    /// Four retained bridge segments per indexed occurrence of the owner.
    Capacity,
    File {
        file: FileId,
        issue: FileIssue,
    },
}

/// An anchored direction reached its gap bound or stopped early. This names
/// the next comparison (or the excessive mismatch), not an invented count
/// of unseen matches. If a left cursor is before block zero, `next_blocks`
/// names the pending segment's start instead. Pending equal blocks were read
/// but not emitted; their boundary need not have been observed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BridgeStop {
    /// Seed positions inside the qualifying long run; not its full range.
    pub anchor: [FilePos; 2],
    /// Block indices in anchor file order; may name EOF, never read there.
    pub next_blocks: [u64; 2],
    pub direction: BridgeDirection,
    pub reason: BridgeStopReason,
    pub pending_blocks: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileCoverage {
    pub file: FileId,
    pub written_blocks: u128,
    /// Written zeros cannot seed a run on their own.
    pub zero_blocks: u128,
    /// On stream failure, the unobserved logical suffix of the declared file.
    /// Used only for a loss ceiling, never to enlarge the lookup allowance.
    pub unobserved_blocks: u128,
    pub owned_seeds: u128,
    pub lookup_limit: u128,
    /// Includes both endpoints' reads on this owner's tasks.
    pub lookups: u128,
    /// Retained bridge witnesses; ordinary seeded witnesses use no slots.
    pub bridge_segments: u128,
    /// Four slots per retained occurrence of this file; never enlarged by
    /// file size, a bridge, or a retry.
    pub bridge_limit: u128,
    pub invalidated: Option<FileIssue>,
    /// Conservative seed-selection loss: some of this file's runs may be hidden.
    pub selection_uncertain: bool,
    /// Equality at conflicting alignments was not closed across classes.
    pub closure_uncertain: bool,
    /// At least one anchored direction involving this file stopped at a
    /// resource limit or file failure. Gap-limit stops are not uncertainty.
    /// See Coverage::bridge_stops for details.
    pub bridge_uncertain: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub bridge_anchors: u128,
    pub bridge_lookups: u128,
    pub bridge_segments: u128,
    pub bridge_short_segments: u128,
    pub bridge_gap_stops: u128,
    pub bridge_budget_stops: u128,
    pub bridge_file_stops: u128,
    pub bridge_capacity_stops: u128,
    pub indexed_buckets: u128,
    pub indexed_occurrences: u128,
    pub sampled_occurrences: u128,
    pub spacing_dropped_occurrences: u128,
    pub invalidated_occurrences: u128,
    pub repaired_seed_pairs: u128,
    /// Divergent buckets whose relationships the bounded audit cannot explain.
    pub divergent_buckets: u128,
    pub conflicting_alignments: u128,
    /// Written blocks affected by reported loss, plus unobserved logical
    /// suffixes of failed streams. A ceiling on missed independent-block
    /// retirements within the supplied FileInfo sizes, not an estimate.
    /// Excludes matches outside the discovery and bounded-bridging promise.
    pub retirement_loss_bound_blocks: u128,
    pub output_member_bytes: u128,
    pub hot_buckets: u128,
    pub file_capped_groups: u128,
    pub file_dropped_occurrences: u128,
    pub bucket_dropped_occurrences: u128,
    pub capacity_dropped_occurrences: u128,
    pub seed_pairs: u128,
    pub completed_seed_pairs: u128,
    pub covered_seed_pairs: u128,
    pub implied_seed_pairs: u128,
    pub retried_seed_pairs: u128,
    pub distance_skipped_seed_pairs: u128,
    pub below_min_size_segments: u128,
    pub budget_skipped_seed_pairs: u128,
    pub unavailable_seed_pairs: u128,
    pub discarded_candidates: u128,
    pub duplicate_candidates: u128,
    pub emitted_candidates: u128,
    pub written_blocks: u128,
    pub neighbor_lookup_limit: u128,
    pub neighbor_lookups: u128,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Coverage {
    pub policy: SamplingPolicy,
    pub min_size: u64,
    pub max_entries: usize,
    pub bucket_cap: usize,
    pub per_file_cap: usize,
    pub counts: Counts,
    /// Stable id order; O(1) accounting per file.
    pub files: Vec<FileCoverage>,
    /// Exact failed seed attempts, bounded by retained occurrences.
    pub skipped: Vec<SkippedSeed>,
    /// At most two gap-boundary or exceptional stops per qualifying anchor.
    pub bridge_stops: Vec<BridgeStop>,
}

impl Coverage {
    fn new(files: &[FileInfo], options: Options) -> Self {
        Self {
            policy: options.policy,
            min_size: options.min_size,
            max_entries: options.max_entries,
            bucket_cap: BUCKET_CAP,
            per_file_cap: PER_FILE_CAP,
            counts: Counts::default(),
            skipped: Vec::new(),
            bridge_stops: Vec::new(),
            files: files
                .iter()
                .map(|f| FileCoverage {
                    file: f.id,
                    written_blocks: 0,
                    zero_blocks: 0,
                    unobserved_blocks: 0,
                    owned_seeds: 0,
                    lookup_limit: 0,
                    lookups: 0,
                    bridge_segments: 0,
                    bridge_limit: 0,
                    invalidated: None,
                    selection_uncertain: false,
                    closure_uncertain: false,
                    bridge_uncertain: false,
                })
                .collect(),
        }
    }

    /// This does not measure omissions inherent in sampling or seed selection.
    pub fn capped(&self) -> bool {
        let c = &self.counts;
        c.file_dropped_occurrences != 0
            || c.bucket_dropped_occurrences != 0
            || c.capacity_dropped_occurrences != 0
            || c.budget_skipped_seed_pairs != 0
            || c.bridge_budget_stops != 0
            || c.bridge_capacity_stops != 0
    }
    pub fn incomplete(&self) -> bool {
        self.capped()
            || self.counts.spacing_dropped_occurrences != 0
            || self.files.iter().any(|f| {
                f.invalidated.is_some()
                    || f.selection_uncertain
                    || f.closure_uncertain
                    || f.bridge_uncertain
            })
    }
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

/// Candidates are delivered only after successful lookup completion, in
/// deterministic class order. Changed files' candidates are removed.
/// Fatal errors deliver no candidates. Do not change the source while finding.
pub fn find<S: BlockSource>(
    files: &[FileInfo],
    options: Options,
    source: &mut S,
    emit: impl FnMut(Candidate),
) -> Result<Coverage, Error<S::Error>> {
    if !options.block_size.is_power_of_two() || options.min_size == 0 {
        return Err(InvalidInput("block_size must be a power of two and min_size nonzero").into());
    }
    let mut files = files.to_vec();
    files.sort_unstable_by_key(|file| file.id);
    if files.windows(2).any(|p| p[0].id == p[1].id) {
        return Err(InvalidInput("duplicate file id").into());
    }
    let mut coverage = Coverage::new(&files, options);
    let index = index::build(files, options, source, &mut coverage)?;
    let pairs = search::search(&index, options, source, &mut coverage)?;
    classes::emit(&index.files, pairs, options, &mut coverage, emit);
    // Sampling/retention omissions can conceal an arbitrarily long run.
    // Without a retained witness there is no tighter general data-based bound.
    let global_loss = options.policy.modulus() != 1
        || coverage.capped()
        || coverage.counts.spacing_dropped_occurrences != 0;
    coverage.counts.retirement_loss_bound_blocks = coverage
        .files
        .iter()
        .map(|f| {
            if global_loss
                || f.invalidated.is_some()
                || f.selection_uncertain
                || f.closure_uncertain
                || f.bridge_uncertain
            {
                f.written_blocks + f.unobserved_blocks
            } else {
                f.zero_blocks
            }
        })
        .sum();
    Ok(coverage)
}

fn check_hash(hash: BlockHash) -> Result<(), InvalidInput> {
    if let BlockHash::Data(hash) = hash
        && !matches!(hash.as_bytes().len(), 4 | 8 | 32)
    {
        return Err(InvalidInput("unsupported checksum length"));
    }
    Ok(())
}

#[cfg(test)]
mod bridge_tests;
#[cfg(test)]
mod collision_tests;
#[cfg(test)]
mod regressions;
#[cfg(test)]
mod tests;
