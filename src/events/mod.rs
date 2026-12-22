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
pub use human_format::bytes as iec_bytes;
pub use jsonl::Jsonl;
pub use path::{EventPath, escape};

use std::collections::BTreeMap;

use serde::Serialize;

/// Version of the field names, reason codes and quantity semantics below.
pub const SCHEMA_VERSION: u64 = 3;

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
    pub get_csums: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct Scope {
    pub kind: ScopeKind,
    /// Resolved user arguments, never silently expanded to filesystem scope.
    pub paths: Vec<EventPath>,
    pub exclusions: Vec<EventPath>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeKind {
    Paths,
    Filesystem,
}

/// A subvolume the walk entered, reported as it is entered.
#[derive(Clone, Debug, Serialize)]
pub struct Subvolume {
    pub id: u64,
    /// Where the walk entered it.
    pub location: EventPath,
    pub access: Access,
}

#[derive(Clone, Debug, Serialize)]
#[serde(tag = "role", rename_all = "snake_case")]
pub enum Access {
    SourceAndDestination,
    SourceOnly { reasons: Vec<ReasonCode> },
}

#[derive(Clone, Debug, Serialize)]
pub struct Policies {
    /// Effective policy: must be true in unprivileged mode.
    pub whole_files: bool,
    pub min_size: u64,
    pub modify_readonly: bool,
    pub cross_owner: bool,
    pub include_nocow: bool,
}

#[derive(Clone, Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Cache {
    Disabled,
    Ready {
        location: EventPath,
        entries: u64,
    },
    Unavailable {
        location: Option<EventPath>,
        reason: ReasonCode,
    },
}

#[derive(Clone, Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Sampling {
    Disabled,
    Enabled {
        /// One in this many block hashes is indexed.
        modulus: u64,
        bucket_limit: u64,
        /// Occurrences of one hash indexed per file.
        per_file_limit: u64,
        /// Index entries this run's memory budget holds.
        index_entries: u64,
        /// That budget, and what bounds it.
        memory_budget: MemoryBudget,
        /// Taken from the cache, where an earlier run pinned it: `pin` is
        /// `cached`.
        pinned: bool,
        pin: Pin,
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

/// Where a run's sampling policy comes from, and whether it stays.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Pin {
    /// Pinned in the cache by an earlier run.
    Cached,
    /// Chosen now from this run's memory budget (first run, or re-pinned
    /// coarser because the pinned policy no longer fits); pinned when the
    /// cache is saved.
    New,
    /// Chosen for this run only: the cache is disabled or unavailable, so
    /// later runs may choose differently.
    None,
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
    /// How far the phase is, where its extent is known: not while walking,
    /// comparing the pairs matching nominated, or applying.
    pub pass: Option<Pass>,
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
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Walk,
    Scan,
    Match,
    Plan,
    Apply,
    Verify,
    Cache,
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
}

#[derive(Clone, Debug, Serialize)]
pub struct Action {
    /// Unique within this group; preserved in the terminal operation record.
    pub action_id: u64,
    pub source: FileRange,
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
    /// Requested logical bytes whose remap could not be established, e.g. tails.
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
    pub knowledge: Completeness,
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
        /// Files streamed through the matcher.
        files: u64,
        /// Files with exactly another's extents (a snapshot's unchanged
        /// copy, a reflink), matched through that one.
        mirrors: u64,
        /// Sampled block hashes indexed.
        indexed: u64,
        /// Classes of equal ranges found.
        classes: u64,
        /// Sampled blocks not indexed: over a hot bucket's or a file's
        /// limit (`bucket_capped`, info), and over the memory budget
        /// (`memory_limit`, warning). Pairs of files sharing a block but not
        /// compared further: over the work limit (`work_limit`, info).
        bucket_dropped: u64,
        memory_dropped: u64,
        work_skipped: u64,
        /// Files left out because their extents didn't fit the memory
        /// budget (`memory_limit`), and mirrors left out because their
        /// extents were no longer exactly their file's when read again.
        layouts_dropped: u64,
        mirrors_dropped: u64,
        /// Bytes read to hash blocks without a usable stored checksum.
        bytes_read: u64,
    },
}

#[derive(Clone, Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum CacheSave {
    /// No cache was in use: disabled, or unavailable at the start.
    Unused,
    /// Replaced atomically, holding `entries` records. Before writing,
    /// `expired` records (last derived 30 or more days ago; use doesn't
    /// renew them) were dropped, `invalid` ones (malformed) too, and
    /// `evicted` ones, the oldest, to fit 1 GiB.
    Saved {
        entries: u64,
        expired: u64,
        invalid: u64,
        evicted: u64,
    },
    /// Not saved; the file on disk is as it was, or (if the failure came
    /// after the replacement) holds this run's records without a durability
    /// guarantee.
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
    /// Not attempted, since something it rests on changed after the scan
    /// ([`ReasonCode::is_concurrent`]): the next run looks again.
    Skipped,
    /// Anything else: a different, failed or skipped action.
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
        let mut failed = (self.actions.iter()).filter(|a| a.outcome != Outcome::Ok);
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
    Error => "error", ReadonlySubvolume => "readonly_subvolume",
    ReadonlyMount => "readonly_mount", Immutable => "immutable",
    AppendOnly => "append_only", Nocow => "nocow",
    Swapfile => "swapfile", Inline => "inline", Preallocated => "preallocated",
    AlreadyShared => "already_shared", Unsupported => "unsupported",
    Changed => "changed", CensusUnknown => "census_unknown", BucketCapped => "bucket_capped",
    MemoryLimit => "memory_limit", CacheUntrusted => "cache_untrusted",
    CacheCorrupt => "cache_corrupt", CacheVersion => "cache_version",
    QgroupsEnabled => "qgroups_enabled",
    Different => "different", SendInProgress => "send_in_progress",
    Quota => "quota", GroupStopped => "group_stopped", Interrupted => "interrupted",
    UncertainTail => "uncertain_tail", VerificationIncomplete => "verification_incomplete",
    PendingDeletion => "pending_deletion", Unprivileged => "unprivileged",
    ReportOnly => "report_only", MissingOperation => "missing_operation",
    CoverageIncomplete => "coverage_incomplete", IoError => "io_error",
    Unreadable => "unreadable", Unclassified => "unclassified", Verity => "verity",
    NotWritable => "not_writable", Amplified => "amplified", Replaced => "replaced",
    OwnerChanged => "owner_changed", Remapped => "remapped",
    AllocationChanged => "allocation_changed", CensusChanged => "census_changed",
    RunStopped => "run_stopped", FileSizeLimit => "file_size_limit", NoSpace => "no_space",
    NotAttempted => "not_attempted",
    SourceOnly => "source_only", ReferencedElsewhere => "referenced_elsewhere",
    NoSource => "no_source", Fragmentation => "fragmentation",
    NoDestination => "no_destination", Shared => "shared",
    CacheFile => "cache_file", CacheLocked => "cache_locked",
    CacheForeign => "cache_foreign", CacheTooLarge => "cache_too_large",
    CacheLocation => "cache_location", UnreachedSubvolume => "unreached_subvolume",
    UnknownOwner => "unknown_owner", WorkLimit => "work_limit",
    ClassSizeLimit => "class_size_limit",
    OtherOwnerDenied => "other_owner_denied",
    SamplingRepinned => "sampling_repinned", CacheDerivedDropped => "cache_derived_dropped",
}

impl ReasonCode {
    /// A stable consequence of the declared policy: coverage is `limited`,
    /// not `incomplete`, and the run exits 0. Partial matching's caps on
    /// very common content and on work, and the class size up to which its
    /// plan converges.
    pub fn is_limit(self) -> bool {
        matches!(
            self,
            ReasonCode::BucketCapped
                | ReasonCode::WorkLimit
                | ReasonCode::ClassSizeLimit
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
                | ReasonCode::ReadonlySubvolume
                | ReasonCode::ReadonlyMount
                | ReasonCode::NotWritable
        )
    }
}

#[cfg(test)]
mod tests;
