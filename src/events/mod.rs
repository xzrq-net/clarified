//! Producer-independent output records and streaming renderers.
//!
//! The wire contract is in [`schema`]; how producers and renderers keep it,
//! and the human output, in [`rendering`].
//! Producers supply observations; these records confer no filesystem authority.

mod check;
mod human;
mod human_format;
mod jsonl;
mod path;

pub use check::Checker;
pub use human::{Human, HumanOptions};
pub use human_format::{bytes as iec_bytes, skipped};
pub use jsonl::Jsonl;
pub use path::{EventPath, escape};

use std::collections::BTreeMap;

use serde::Serialize;

/// Version of the field names, reason codes and quantity semantics below.
pub const SCHEMA_VERSION: u64 = 10;

#[doc = include_str!("schema.md")]
pub mod schema {}

#[doc = include_str!("rendering.md")]
pub mod rendering {}

#[derive(Clone, Debug, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    RunStarted(RunStarted),
    Progress(Progress),
    Subvolume(Subvolume),
    Diagnostic(Diagnostic),
    Candidate(Candidate),
    Unretired(Unretired),
    Operation(Operation),
    RunFinished(RunFinished),
}

#[derive(Clone, Debug, Serialize)]
pub struct RunStarted {
    pub schema_version: u64,
    pub tool_version: String,
    pub intent: Intent,
    pub filesystem: Filesystem,
    pub mode: Mode,
    pub capabilities: Capabilities,
    pub scope: Scope,
    pub policies: Policies,
    pub cache: Cache,
    pub sampling: Sampling,
    /// Global notices known before discovery, also shown in the status block.
    pub warnings: Vec<Notice>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Intent {
    ReportOnly,
    Apply,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Root,
    Unprivileged,
}

#[derive(Clone, Debug, Serialize)]
pub struct Filesystem {
    pub uuid: String,
    pub checksum: String,
    /// The sector size: the block of checksums, sampling and alignment.
    pub block_size: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct Capabilities {
    pub tree_search: bool,
    pub logical_ino: bool,
    pub open_by_handle: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct Scope {
    /// The PATH arguments, resolved.
    pub paths: Vec<EventPath>,
    pub exclusions: Vec<EventPath>,
}

/// A subvolume the walk entered, reported as it is entered.
#[derive(Clone, Debug, Serialize)]
pub struct Subvolume {
    pub id: u64,
    /// Where the walk entered it.
    pub location: EventPath,
}

#[derive(Clone, Debug, Serialize)]
pub struct Policies {
    /// Effective policy: must be true in unprivileged mode.
    pub whole_files: bool,
    /// The shortest match, of files or ranges.
    pub min_size: u64,
    pub cross_owner: bool,
    /// Where data may be written to, to retire more; `None` if none is.
    pub copy_rest: Option<EventPath>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Cache {
    Disabled,
    Ready { location: EventPath, entries: u64 },
    Unavailable { reason: ReasonCode },
}

#[derive(Clone, Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Sampling {
    Disabled,
    Enabled {
        bucket_limit: u64,
        /// Occurrences of one hash indexed per file.
        per_file_limit: u64,
        /// Index entries this run's memory budget holds.
        index_entries: u64,
        /// That budget, and what bounds it.
        memory_budget: MemoryBudget,
    },
}

/// The index memory budget of a run: a quarter of the memory the process
/// may use, up to a fixed bound.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct MemoryBudget {
    pub bytes: u64,
    pub source: BudgetSource,
}

/// What bounded the memory budget.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetSource {
    /// Physical memory.
    Ram,
    /// The cgroup's `memory.max`, lower than physical memory.
    Cgroup,
    /// The budget's fixed upper bound.
    Bound,
}

#[derive(Clone, Debug, Serialize)]
pub struct Notice {
    pub reason: ReasonCode,
    pub message: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct Progress {
    pub phase: Phase,
    pub files_scanned: u64,
    pub bytes_scanned: u64,
    pub bytes_read: u64,
    /// How far the phase is, if it goes over a known set of files: not while
    /// walking, comparing the pairs matching nominated, or applying.
    pub pass: Option<Pass>,
    /// How far the phase is, if it goes over allocations.
    pub allocations: Option<Tally>,
    /// Cached hints used instead of reading data: a file's fingerprint and its
    /// block hashes for partial matching count once each.
    pub cache_hits: u64,
    /// Groups the apply phase is done with, whatever came of them.
    pub groups_done: u64,
}

/// The files a phase is done with, and all it goes over. Each phase starts
/// again from 0.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct Pass {
    pub files: u64,
    pub files_total: u64,
    pub bytes: u64,
    pub bytes_total: u64,
}

#[derive(Clone, Copy, Debug, Serialize)]
pub struct Tally {
    pub done: u64,
    pub total: u64,
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Walk,
    Scan,
    Match,
    Layout,
    Identify,
    Census,
    Apply,
}

#[derive(Clone, Debug, Serialize)]
pub struct Diagnostic {
    pub reason: ReasonCode,
    pub severity: Severity,
    pub kind: DiagnosticKind,
    /// Number of occurrences represented by this record, not an increment in
    /// addition to individual records. Final reason counts are authoritative.
    pub count: u64,
    pub file: Option<File>,
    pub errno: Option<u64>,
    pub message: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticKind {
    Skip,
    Notice,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Warning,
    Error,
}

#[derive(Clone, Debug, Serialize)]
pub struct File {
    pub identity: Option<Identity>,
    #[serde(flatten)]
    pub location: EventPath,
}

#[derive(Clone, Copy, Debug, Serialize)]
pub struct Identity {
    pub subvolume: u64,
    pub inode: u64,
    pub generation: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct FileRange {
    pub file: File,
    pub offset: u64,
    pub length: u64,
    /// The file's size as scanned: a range from 0 this long is the whole file.
    pub size: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct Allocation {
    pub disk_bytenr: u64,
    pub disk_num_bytes: u64,
    pub generation: u64,
}

#[derive(Clone, Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Allocations {
    Known { allocations: Vec<Allocation> },
    Unknown { reason: ReasonCode },
}

#[derive(Clone, Debug, Serialize)]
pub struct Candidate {
    pub group_id: u64,
    pub round: u64,
    pub actions: Vec<Action>,
    /// Destination allocations expected to disappear; not source allocations.
    pub allocations: Allocations,
    pub predicted_retired_bytes: Estimate,
    /// What the copies that actions without a source share take on disk.
    pub predicted_written_bytes: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct Action {
    /// Unique within this group; preserved in the terminal operation record.
    pub action_id: u64,
    /// `None`: a new copy of the destination's own data.
    pub source: Option<FileRange>,
    pub destination: FileRange,
}

#[derive(Clone, Debug, Serialize)]
pub struct Estimate {
    pub bytes: u64,
    pub basis: ByteBasis,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ByteBasis {
    Allocation,
    Logical,
}

/// Data with an equal copy elsewhere (or, per `equality`, possibly equal)
/// that the plan leaves duplicated, and why: one destination-side
/// allocation (root), one file's data (unprivileged), or a set of files
/// left out before planning (`already_shared`, `no_destination`, `shared`).
#[derive(Clone, Debug, Serialize)]
pub struct Unretired {
    pub reason: ReasonCode,
    /// For `source_only`: what makes `blocker` source-only.
    pub detail: Option<ReasonCode>,
    /// How far the copies are known to be equal.
    pub equality: Equality,
    /// The allocation (root mode), or null.
    pub allocation: Option<Allocation>,
    /// Its disk size (`allocation` basis), else the logical bytes of the
    /// files' data (each file counted).
    pub bytes: Estimate,
    /// Logical bytes of its data that have an equal copy elsewhere, each
    /// counted once: for an allocation, the part still duplicated (with
    /// partial matching, often far less than its size); for a set of
    /// files, `bytes`. Null when equality is `size_only` (not compared).
    pub duplicated_bytes: Option<u64>,
    /// The candidate files referencing it, or the equal files.
    pub files: Vec<File>,
    /// The file the reason is about (`source_only`, `preallocated`).
    pub blocker: Option<File>,
    /// What copying would cost (`copy_cost`).
    pub copy_cost: Option<CopyCost>,
    /// The estimated cost of what snapshots would no longer share (`metadata`).
    pub metadata_bytes: Option<u64>,
}

/// What it would cost to retire an allocation by copying what has no equal
/// copy: more than the allocation takes on disk.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct CopyCost {
    /// The sum: twice `written_bytes`, 128 KiB for each of `pieces`, and
    /// `metadata_bytes`.
    pub total_bytes: u64,
    pub written_bytes: u64,
    /// The next two are null if what is written is too much by itself.
    pub pieces: Option<u64>,
    pub metadata_bytes: Option<u64>,
}

/// What establishes that the copies an [`Unretired`] record describes are
/// equal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Equality {
    /// They reference the same extents (`already_shared`).
    Extents,
    /// Equal checksums. The kernel compares the contents before it dedupes.
    Csum,
    /// Same size (and owner) only; contents never compared, because no
    /// copy could be a destination.
    SizeOnly,
}

#[derive(Clone, Debug, Serialize)]
pub struct Operation {
    pub group_id: u64,
    /// One terminal result per candidate action, including unattempted actions.
    pub actions: Vec<ActionOutcome>,
    /// What copies written for this group take on disk.
    pub written_bytes: u64,
    /// Later verification, independent of the ioctl outcomes above.
    pub retirement: Retirement,
}

#[derive(Clone, Debug, Serialize)]
pub struct ActionOutcome {
    pub action_id: u64,
    pub outcome: Outcome,
    pub reason: Option<ReasonCode>,
    pub errno: Option<u64>,
    /// Remapped logical bytes from request arithmetic, never bytes_deduped.
    pub deduped_bytes: u64,
    /// Requested logical bytes whose remap could not be established.
    pub unknown_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Ok,
    Different,
    Partial,
    Skipped,
    Error,
}

#[derive(Clone, Debug, Serialize)]
pub struct Retirement {
    pub retired_bytes: ObservedBytes,
    /// Allocation bytes still held by subvolumes pending deletion.
    pub pending_bytes: u64,
}

/// An exact observation or an explicitly incomplete observation. `known_bytes`
/// is a lower bound, not an estimate of the unknown portion.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ObservedBytes {
    Known {
        bytes: u64,
    },
    Unknown {
        known_bytes: u64,
        reason: ReasonCode,
    },
    NotApplicable {
        reason: ReasonCode,
    },
}

#[derive(Clone, Debug, Serialize)]
pub struct RunFinished {
    pub completion: Completion,
    pub coverage: Completeness,
    pub totals: Totals,
    /// Authoritative occurrence counts: a diagnostic counts its `count`, so
    /// skips aggregated (without -v) count as their per-file records would.
    pub reason_counts: BTreeMap<ReasonCode, u64>,
    pub interruption: Option<Interruption>,
    /// What became of the cache this run (`run_started` said how it began).
    pub cache: CacheSave,
    /// What partial (extent-level) matching did.
    pub sampling: SamplingSummary,
}

/// What partial (extent-level) matching did in a run.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SamplingSummary {
    /// Not enabled (`run_started.sampling` is `disabled`).
    Disabled,
    /// Enabled, but it didn't finish: the run was interrupted, or the
    /// matcher failed (an `error` diagnostic says so). No partial matches.
    Stopped,
    Completed {
        /// Of every stretch of data this long, in bytes, a block was indexed:
        /// shorter matches can be missed. At least `min_size`.
        stretch: u64,
        /// Files streamed through the matcher.
        files: u64,
        /// Files with exactly another's extents (a snapshot's unchanged
        /// copy, a reflink), matched through that one.
        mirrors: u64,
        /// Blocks indexed.
        indexed: u64,
        /// Pairs of equal ranges found.
        matches: u64,
        /// Blocks not indexed: over a hot bucket's or a file's
        /// limit (`bucket_capped`, info), and over the memory budget
        /// (`memory_limit`, warning). Pairs of files sharing a block but not
        /// compared further: over the work limit (`work_limit`, info).
        bucket_dropped: u64,
        memory_dropped: u64,
        work_skipped: u64,
        /// Files left out because their extents didn't fit the memory
        /// budget (`memory_limit`).
        layouts_dropped: u64,
        /// Matches, and comparisons that could have found more, that the memory
        /// budget had no room for (`memory_limit`).
        matches_dropped: u64,
        /// Bytes read to hash blocks without a usable stored checksum.
        bytes_read: u64,
    },
}

#[derive(Clone, Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum CacheSave {
    /// No cache was in use: disabled, or unavailable at the start.
    Unused,
    /// Not saved, as the run learned nothing worth it. It holds `entries`
    /// records.
    Unchanged { entries: u64 },
    /// Replaced atomically, holding `entries` records, without the `expired`
    /// ones (their files not seen for 30 days) and the `evicted` ones (the
    /// oldest, to fit 1 GiB).
    Saved {
        entries: u64,
        expired: u64,
        evicted: u64,
    },
    /// Saving failed; the file on disk is as it was.
    Failed { reason: ReasonCode, message: String },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Completion {
    Completed,
    FatalError,
    Interrupted,
}

#[derive(Clone, Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Completeness {
    Complete,
    /// Coverage only: complete but for stable consequences of the declared
    /// policy ([`ReasonCode::is_limit`]), which rerunning won't change.
    Limited {
        reasons: Vec<ReasonCode>,
    },
    Incomplete {
        reasons: Vec<ReasonCode>,
    },
}

impl Completeness {
    pub fn is_complete(&self) -> bool {
        matches!(self, Self::Complete)
    }

    pub fn is_incomplete(&self) -> bool {
        matches!(self, Self::Incomplete { .. })
    }

    /// `Incomplete` if any reason is not a policy limit, else `Limited` if
    /// there are reasons, else `Complete`. Reasons are sorted, unique.
    pub fn of(mut reasons: Vec<ReasonCode>) -> Completeness {
        reasons.sort();
        reasons.dedup();
        if reasons.iter().any(|r| !r.is_limit()) {
            Completeness::Incomplete { reasons }
        } else if !reasons.is_empty() {
            Completeness::Limited { reasons }
        } else {
            Completeness::Complete
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Totals {
    pub candidate_bytes: u64,
    pub deduped_bytes: u64,
    pub retired_bytes: ObservedBytes,
    /// Logical bytes with unresolved remap outcomes, not unknown disk savings.
    pub unknown_bytes: u64,
    pub pending_retired_bytes: u64,
    /// The candidates' predictions summed (an estimate, as each is).
    pub predicted_retired_bytes: Estimate,
    /// The operations' `written_bytes` summed. What is freed is less by that.
    pub written_bytes: u64,
    /// The same for the candidates' predictions.
    pub predicted_written_bytes: u64,
    /// Operation groups with a non-`ok` action, other than those of the next
    /// two.
    pub groups_failed: u64,
    /// Operation groups not attempted because files or extents changed after
    /// the scan.
    pub groups_skipped: u64,
    /// Operation groups the run stopped before finishing: every non-`ok`
    /// action is `interrupted` or `run_stopped`, some perhaps after a
    /// partial remap.
    pub groups_stopped: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct Interruption {
    pub signal: u64,
}

/// How an operation group ended, for the totals.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupOutcome {
    /// Every action `ok`.
    Ok,
    /// The run stopped before finishing it: every non-`ok` action is
    /// `interrupted` or `run_stopped` (the group may have remapped part).
    Stopped,
    /// Nothing went wrong, but it no longer holds: something it rests on
    /// changed after the scan ([`ReasonCode::is_concurrent`]), or the kernel
    /// found the data different (then the group may have remapped part).
    Skipped,
    /// Anything else: a failed action, or one skipped for a failure.
    Failed,
}

impl Operation {
    pub fn outcome(&self) -> GroupOutcome {
        let overtaken = |a: &ActionOutcome| {
            a.outcome == Outcome::Skipped
                && a.errno.is_none()
                && a.reason.is_some_and(ReasonCode::is_concurrent)
        };
        if !self.actions.is_empty() && self.actions.iter().all(overtaken) {
            return GroupOutcome::Skipped;
        }
        let unfinished = || (self.actions.iter()).filter(|a| a.outcome != Outcome::Ok);
        let is = |code| move |a: &ActionOutcome| a.reason == Some(code);
        let (different, stopped) = (is(ReasonCode::Different), is(ReasonCode::GroupStopped));
        if unfinished().any(different) && unfinished().all(|a| different(a) || stopped(a)) {
            return GroupOutcome::Skipped;
        }
        let mut failed = unfinished();
        let stopped_by_run = |a: &ActionOutcome| {
            matches!(
                a.reason,
                Some(ReasonCode::Interrupted | ReasonCode::RunStopped)
            )
        };
        match failed.next() {
            None => GroupOutcome::Ok,
            Some(first) if stopped_by_run(first) && failed.all(stopped_by_run) => {
                GroupOutcome::Stopped
            }
            Some(_) => GroupOutcome::Failed,
        }
    }
}

impl RunFinished {
    /// CLI exit semantics, kept separate from completeness of observations.
    pub fn exit_code(&self) -> u8 {
        match self.completion {
            Completion::FatalError | Completion::Interrupted => 1,
            Completion::Completed
                if self.coverage.is_incomplete() || self.totals.groups_failed != 0 =>
            {
                3
            }
            Completion::Completed => 0,
        }
    }
}

// One stable spelling serves serde and reason-count map keys. Adding a
// code is additive; changing a spelling or meaning requires a schema version.
macro_rules! reason_codes {
    ($($variant:ident => $name:literal),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
        pub enum ReasonCode {
            $(#[serde(rename = $name)] $variant),+
        }
        impl ReasonCode {
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $name),+ }
            }
        }
    };
}

reason_codes! {
    Symlink => "symlink", Fifo => "fifo", CharDevice => "char_device",
    BlockDevice => "block_device", Socket => "socket", UnknownType => "unknown_type",
    MountPoint => "mount_point", Excluded => "excluded", NestedRoot => "nested_root",
    TooDeep => "too_deep", Revisited => "revisited", Vanished => "vanished",
    PermissionDenied => "permission_denied", ExcludeUnreached => "exclude_unreached",
    Error => "error",
    ReadonlyMount => "readonly_mount", Immutable => "immutable",
    AppendOnly => "append_only", Nocow => "nocow",
    Inline => "inline", Preallocated => "preallocated",
    AlreadyShared => "already_shared", Unsupported => "unsupported",
    Changed => "changed", CensusUnknown => "census_unknown", BucketCapped => "bucket_capped",
    MemoryLimit => "memory_limit",
    CacheCorrupt => "cache_corrupt", CacheVersion => "cache_version",
    QgroupsEnabled => "qgroups_enabled",
    Different => "different", SendInProgress => "send_in_progress",
    Quota => "quota", GroupStopped => "group_stopped", Interrupted => "interrupted",
    VerificationIncomplete => "verification_incomplete", MayHaveMoved => "may_have_moved",
    Unprivileged => "unprivileged",
    ReportOnly => "report_only",
    IoError => "io_error",
    Unreadable => "unreadable", Unclassified => "unclassified", Verity => "verity",
    NotWritable => "not_writable", Amplified => "amplified", Replaced => "replaced",
    OwnerChanged => "owner_changed", Remapped => "remapped",
    CopyCost => "copy_cost", CopyRounds => "copy_rounds",
    CopyNoRoom => "copy_no_room", CopyUnsettled => "copy_unsettled", CopyUnconfirmed => "copy_unconfirmed",
    CopyStored => "copy_stored", CopyNoChecksums => "copy_no_checksums",
    AllocationChanged => "allocation_changed", CensusChanged => "census_changed",
    RunStopped => "run_stopped", NoSpace => "no_space",
    NotAttempted => "not_attempted",
    SourceOnly => "source_only", ReferencedElsewhere => "referenced_elsewhere",
    NoSource => "no_source", UnfitSource => "unfit_source",
    Metadata => "metadata", Fragmentation => "fragmentation",
    NoDestination => "no_destination", Shared => "shared",
    CacheLocked => "cache_locked",

    CacheLocation => "cache_location",
    UnknownOwner => "unknown_owner", WorkLimit => "work_limit",
    ClassSizeLimit => "class_size_limit",
    OtherOwnerDenied => "other_owner_denied",

}

impl ReasonCode {
    /// A stable consequence of the declared policy: coverage is `limited`,
    /// not `incomplete`, and the run exits 0. Partial matching's caps on
    /// very common content and on work, the class size up to which its plan
    /// converges, the rounds that copy, and files whose data is too large for what it takes on disk.
    pub fn is_limit(self) -> bool {
        matches!(
            self,
            ReasonCode::BucketCapped
                | ReasonCode::WorkLimit
                | ReasonCode::ClassSizeLimit
                | ReasonCode::CopyRounds
                | ReasonCode::Amplified
                | ReasonCode::OtherOwnerDenied
        )
    }

    /// Why preflight (without an errno) leaves a group alone when someone else
    /// changed what it rests on. That is normal on a filesystem in use, not a
    /// failure.
    pub fn is_concurrent(self) -> bool {
        matches!(
            self,
            ReasonCode::Vanished
                | ReasonCode::Replaced
                | ReasonCode::Changed
                | ReasonCode::OwnerChanged
                | ReasonCode::Remapped
                | ReasonCode::Shared
                | ReasonCode::AllocationChanged
                | ReasonCode::CensusChanged
                // The file can no longer take its role.
                | ReasonCode::Nocow
                | ReasonCode::Immutable
                | ReasonCode::AppendOnly
                | ReasonCode::Verity
                | ReasonCode::ReadonlyMount
                | ReasonCode::NotWritable
        )
    }
}

#[cfg(test)]
mod tests;
