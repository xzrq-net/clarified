//! Library values → events (docs/design.md "Output";
//! `src/events/schema.md`). Pure mapping; the renderers check the result.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use clarified::apply::{
    ActionOutcome as Done, ActionResult, Applied, Cause, GroupResult, GroupState, Mismatch,
    Retirement as Observed, Stop,
};
use clarified::events::{
    self, Action, ActionOutcome, Allocation, Allocations, ByteBasis, CacheSave, Candidate,
    Completeness, Completion, CopyCost, Diagnostic, DiagnosticKind, Equality, Estimate, Event,
    EventPath, File, FileRange, GroupOutcome, Identity, Intent, Interruption, Mode, ObservedBytes,
    Operation, Outcome, Phase, Progress, ReasonCode, Retirement, RunFinished, SamplingSummary,
    Severity, Subvolume, Totals, Unretired,
};
use clarified::extent;
use clarified::plan::{self, Obstacle, Plan, Shortfall, Source};
use clarified::scan::{self, AllocIdentity, CensusGap, Scan};
use clarified::sys::Errno;
use clarified::walk::{self, Reason, Role};

/// Whether `owner` is another user's, in unprivileged mode: what other
/// users keep from you is expected for the mode, a stable limit, not
/// something a rerun or a fix would change.
pub fn other_owner(root: bool, owner: Option<u32>) -> bool {
    // SAFETY: geteuid has no preconditions.
    let euid = unsafe { libc::geteuid() };
    !root && owner.is_some_and(|o| o != euid)
}

/// The scan's and planner's findings, in the order the stream carries
/// them, each passed to `emit` as it is built (no list of them is kept:
/// routine skips can number millions). Those the scan's observer took
/// as they happened are not among them. `unavailable`: why partial
/// matching, declared, couldn't run at all (see [`partial_unavailable`]).
pub fn diagnostics<E>(
    scan: &Scan,
    plan: &Plan<Source>,
    unavailable: Option<&str>,
    mut emit: impl FnMut(Diagnostic) -> Result<(), E>,
) -> Result<(), E> {
    let root = scan.inventory.scope().mode().is_root();
    for d in &scan.walk_diagnostics {
        emit(walk_diagnostic(d, other_owner(root, d.owner)))?;
    }
    let duplicated: HashSet<AllocIdentity> = (plan.unretired.iter())
        .map(|u| scan.allocations[u.alloc.0])
        .collect();
    for d in &scan.diagnostics {
        // Unknown references only matter where they keep a duplicate.
        if let scan::Diagnostic::Census { alloc, .. } = d
            && alloc.is_identified()
            && !duplicated.contains(alloc)
        {
            continue;
        }
        emit(scan_diagnostic(scan, d))?;
    }
    if let Some(problem) = unavailable {
        emit(partial_unavailable(problem))?;
    }
    if let Some(report) = &scan.sampling {
        for d in sampling_diagnostics(report) {
            emit(d)?;
        }
    }
    for d in &plan.diagnostics {
        emit(plan_diagnostic(scan, d))?;
    }
    if plan.sparse_runs != 0 {
        emit(notice(
            ReasonCode::ClassSizeLimit,
            Severity::Info,
            plan.sparse_runs as u64,
            format!(
                "{} sets of equal data are stored in too many different ways to compare each \
                 with every other; a later run may find more to share among them",
                plan.sparse_runs
            ),
        ))?;
    }
    if plan.copies_cut_short {
        emit(notice(
            ReasonCode::CopyRounds,
            Severity::Info,
            1,
            "copying stopped at its limit of rounds; a later run may find more to retire by it"
                .into(),
        ))?;
    }
    Ok(())
}

/// Routine skips: info level (symlinks, inline files, excluded entries, …),
/// nothing to act on. Unless verbose, they are counted per reason in constant
/// memory: a reason seen once is reported as that one event, a reason seen
/// more often as one aggregate.
#[derive(Default)]
pub struct Routine {
    /// Per reason: occurrences, and the first one.
    counts: BTreeMap<ReasonCode, (u64, Diagnostic)>,
}

impl Routine {
    pub fn is_routine(d: &Diagnostic) -> bool {
        d.severity == Severity::Info && d.kind == DiagnosticKind::Skip
    }

    pub fn count(&mut self, d: &Diagnostic) {
        if !self.count_again(d.reason, d.count) {
            self.counts.insert(d.reason, (d.count, d.clone()));
        }
    }

    /// Counts more of `reason`, if one was counted already; else it takes a
    /// diagnostic. Making that involves a path.
    pub fn count_again(&mut self, reason: ReasonCode, count: u64) -> bool {
        let Some(counted) = self.counts.get_mut(&reason) else {
            return false;
        };
        counted.0 = counted.0.saturating_add(count);
        true
    }

    /// Per reason counted: the one event, or an aggregate with no file and
    /// the total count.
    pub fn aggregates(self) -> impl Iterator<Item = Diagnostic> {
        (self.counts.into_values()).map(|(count, first)| {
            if count == first.count {
                return first;
            }
            Diagnostic {
                count,
                file: None,
                errno: None,
                message: format!("{}; -v lists them", events::skipped(first.reason, count)),
                ..first
            }
        })
    }
}

/// Whether a diagnostic bears on coverage: a policy limit
/// ([`ReasonCode::is_limit`], coverage `limited`), or any warning (coverage
/// `incomplete`) except an `--exclude` that matched nothing (which narrowed
/// nothing).
pub fn affects_coverage(d: &Diagnostic) -> bool {
    d.reason.is_limit()
        || (!matches!(d.severity, Severity::Info) && d.reason != ReasonCode::ExcludeUnreached)
}

fn severity(s: walk::Severity) -> Severity {
    match s {
        walk::Severity::Info => Severity::Info,
        walk::Severity::Warning => Severity::Warning,
    }
}

fn errno_value(errno: Option<Errno>) -> Option<u64> {
    errno.map(|e| e.raw_os_error() as u64)
}

/// The OS's description of `errno`, e.g. "Permission denied".
pub fn strerror(errno: Errno) -> String {
    let text = std::io::Error::from_raw_os_error(errno.raw_os_error()).to_string();
    match text.rfind(" (os error ") {
        Some(end) => text[..end].to_owned(),
        None => text,
    }
}

fn with_errno(text: &str, errno: Option<Errno>) -> String {
    match errno {
        Some(errno) => format!("{text}: {}", strerror(errno)),
        None => text.to_owned(),
    }
}

/// `other_owner`: the entry is another user's, in unprivileged mode.
pub fn walk_diagnostic(d: &walk::Diagnostic, other_owner: bool) -> Diagnostic {
    use walk::Code;
    if d.code == Code::PermissionDenied && other_owner {
        return Diagnostic {
            reason: ReasonCode::OtherOwnerDenied,
            severity: Severity::Info,
            kind: DiagnosticKind::Skip,
            count: 1,
            file: Some(File {
                identity: None,
                location: EventPath(d.path.clone()),
            }),
            errno: errno_value(d.errno),
            message: "another user's directory, closed to you (expected without root)".into(),
        };
    }
    let (reason, text) = walk_reason(d.code, d.errno);
    let kind = match d.code {
        Code::Error | Code::ExcludeUnreached => DiagnosticKind::Notice,
        _ => DiagnosticKind::Skip,
    };
    Diagnostic {
        reason,
        severity: severity(d.severity()),
        kind,
        count: 1,
        file: Some(File {
            identity: None,
            location: EventPath(d.path.clone()),
        }),
        errno: errno_value(d.errno),
        message: match d.code {
            Code::Error | Code::PermissionDenied => with_errno(text, d.errno),
            _ => text.to_owned(),
        },
    }
}

/// The stream code of a walk [`walk::Code`], and what it says.
pub fn walk_reason(code: walk::Code, errno: Option<Errno>) -> (ReasonCode, &'static str) {
    use walk::Code;
    match code {
        Code::Symlink => (ReasonCode::Symlink, "symlink not followed"),
        Code::Fifo => (ReasonCode::Fifo, "FIFO not opened"),
        Code::CharDevice => (ReasonCode::CharDevice, "character device not opened"),
        Code::BlockDevice => (ReasonCode::BlockDevice, "block device not opened"),
        Code::Socket => (ReasonCode::Socket, "socket not opened"),
        Code::UnknownType => (ReasonCode::UnknownType, "unknown file type"),
        Code::MountPoint => (ReasonCode::MountPoint, "mount point not crossed"),
        Code::Excluded => (ReasonCode::Excluded, "excluded"),
        Code::NestedRoot => (ReasonCode::NestedRoot, "walked as its own PATH argument"),
        Code::TooDeep => (
            ReasonCode::TooDeep,
            "directory deeper than the file descriptor budget; subtree not walked",
        ),
        Code::Revisited => (ReasonCode::Revisited, "directory moved and reached again"),
        Code::Vanished => (ReasonCode::Vanished, "vanished during the walk"),
        Code::PermissionDenied => (ReasonCode::PermissionDenied, "permission denied"),
        Code::ExcludeUnreached => (
            ReasonCode::ExcludeUnreached,
            "--exclude path not reached by the walk; it excluded nothing",
        ),
        Code::Error => (error_reason(errno), "walk error"),
    }
}

/// The stream code of a walk [`Reason`] (the same spelling).
pub fn reason_code(reason: Reason) -> ReasonCode {
    match reason {
        Reason::Excluded => ReasonCode::Excluded,
        Reason::Nocow => ReasonCode::Nocow,
        Reason::Unreadable => ReasonCode::Unreadable,
        Reason::Unclassified => ReasonCode::Unclassified,
        Reason::Immutable => ReasonCode::Immutable,
        Reason::AppendOnly => ReasonCode::AppendOnly,
        Reason::Verity => ReasonCode::Verity,
        Reason::ReadonlyMount => ReasonCode::ReadonlyMount,
        Reason::NotWritable => ReasonCode::NotWritable,
        Reason::UnknownOwner => ReasonCode::UnknownOwner,
    }
}

/// The reason that limits a role most among `reasons`, if any limits it
/// below source-and-destination (first in [`Reason`] order on ties).
fn limiting(reasons: walk::Reasons) -> Option<Reason> {
    let mut found: Option<Reason> = None;
    for reason in reasons.iter() {
        let limit = reason.limit();
        if limit < Some(Role::SourceAndDestination) && found.is_none_or(|f| limit < f.limit()) {
            found = Some(reason);
        }
    }
    found
}

fn identity(identity: walk::Identity) -> Identity {
    Identity {
        subvolume: identity.subvol,
        inode: identity.ino,
        generation: u64::from(identity.generation),
    }
}

fn walk_file(scan: &Scan, id: walk::FileId) -> File {
    File {
        identity: Some(identity(scan.inventory.file(id).identity)),
        location: EventPath(scan.inventory.path(id)),
    }
}

fn model_file(scan: &Scan, file: plan::FileId) -> File {
    walk_file(scan, scan.files[file.0])
}

/// An allocation that isn't retired as its references aren't known.
fn census_gap(alloc: AllocIdentity, gap: CensusGap) -> Diagnostic {
    let why = match gap {
        CensusGap::Truncated => "too many references to list",
        CensusGap::Delayed => {
            "freed during the scan, or its references not yet committed (recent writes)"
        }
        CensusGap::Reallocated => "allocated during the scan, perhaps in place of another",
        CensusGap::Error(_) => "looking up it or its references failed",
    };
    let errno = match gap {
        CensusGap::Error(errno) => Some(errno),
        _ => None,
    };
    let at = match alloc {
        AllocIdentity::Extent {
            disk_bytenr,
            disk_num_bytes,
            ..
        } => format!(
            "allocation at {disk_bytenr} ({})",
            events::iec_bytes(disk_num_bytes)
        ),
        AllocIdentity::FileData { .. } => "allocation".to_owned(),
    };
    let (reason, severity) = if gap.is_concurrent() {
        (ReasonCode::AllocationChanged, Severity::Info)
    } else {
        (ReasonCode::CensusUnknown, Severity::Warning)
    };
    Diagnostic {
        reason,
        severity,
        kind: DiagnosticKind::Skip,
        count: 1,
        file: None,
        errno: errno_value(errno),
        message: with_errno(&format!("{at}: left alone: {why}"), errno),
    }
}

fn scan_diagnostic(scan: &Scan, d: &scan::Diagnostic) -> Diagnostic {
    match *d {
        scan::Diagnostic::File(ref left) => left_out(scan.inventory.tree(), left),
        scan::Diagnostic::Census { alloc, gap } => census_gap(alloc, gap),
        scan::Diagnostic::Sync { errno } => Diagnostic {
            reason: ReasonCode::Error,
            severity: Severity::Warning,
            kind: DiagnosticKind::Notice,
            count: 1,
            file: None,
            errno: errno_value(Some(errno)),
            message: with_errno("syncing the filesystem after the walk failed", Some(errno)),
        },
    }
}

/// A file the scan left out, as an event.
pub fn left_out(tree: &walk::Tree, left: &scan::Left) -> Diagnostic {
    let other = other_owner(tree.scope().mode().is_root(), left.uid);
    let (reason, severity, text) = left_out_reason(left, other);
    Diagnostic {
        reason,
        severity,
        kind: if left.code == scan::Code::Error {
            DiagnosticKind::Notice
        } else {
            DiagnosticKind::Skip
        },
        count: 1,
        file: Some(File {
            identity: left.identity.map(identity),
            location: EventPath(tree.path(left.place)),
        }),
        errno: errno_value(left.errno),
        message: with_errno(text, left.errno),
    }
}

/// The stream code of a file left out, and what it says. `other_owner`: the
/// file is another user's, in unprivileged mode.
pub fn left_out_reason(
    left: &scan::Left,
    other_owner: bool,
) -> (ReasonCode, Severity, &'static str) {
    use scan::Code;
    match left.code {
        Code::Ineligible(reasons) => {
            let reason = limiting(reasons).expect("an ineligible file has a reason");
            ineligible(reason, other_owner)
        }
        Code::Vanished => (
            ReasonCode::Vanished,
            Severity::Info,
            "vanished before it could be read",
        ),
        Code::Changed => (
            ReasonCode::Changed,
            Severity::Info,
            "changed during the scan: in use, so left out",
        ),
        Code::Inline => (
            ReasonCode::Inline,
            Severity::Info,
            "inline data; dedupe would copy it, not share it",
        ),
        Code::Unsupported => (
            ReasonCode::Unsupported,
            Severity::Warning,
            "unsupported extent encoding",
        ),
        Code::Amplified => (
            ReasonCode::Amplified,
            Severity::Info,
            "data spans far more than its disk footprint; not read",
        ),
        Code::Error => (error_reason(left.errno), Severity::Warning, "scan error"),
    }
}

/// [`left_out_reason`] for `reason`, one that rules out both roles.
fn ineligible(reason: Reason, other_owner: bool) -> (ReasonCode, Severity, &'static str) {
    let (severity, text) = match reason {
        Reason::Excluded => (Severity::Info, "excluded"),
        Reason::Nocow => (Severity::Info, "NOCOW file"),
        Reason::Unreadable if other_owner => {
            return (
                ReasonCode::OtherOwnerDenied,
                Severity::Info,
                "another user's file, not readable by you (expected without root)",
            );
        }
        Reason::Unreadable => (Severity::Warning, "not readable"),
        Reason::Unclassified => (Severity::Warning, "could not be classified"),
        Reason::UnknownOwner => (
            Severity::Info,
            "owner not mapped by the mount's idmapping or this user namespace; left out, \
             so that files of different owners never share data",
        ),
        Reason::Immutable
        | Reason::AppendOnly
        | Reason::Verity
        | Reason::ReadonlyMount
        | Reason::NotWritable => unreachable!("leaves a file the role of a source"),
    };
    (reason_code(reason), severity, text)
}

fn plan_diagnostic(scan: &Scan, d: &plan::Diagnostic) -> Diagnostic {
    let (file, problem) = match d {
        plan::Diagnostic::FileDropped { file, problem, .. } => {
            (Some(model_file(scan, *file)), *problem)
        }
        plan::Diagnostic::EqualDropped { problem, .. }
        | plan::Diagnostic::AllocationPinned { problem, .. } => (None, *problem),
    };
    Diagnostic {
        reason: ReasonCode::Error,
        severity: Severity::Warning,
        kind: DiagnosticKind::Notice,
        count: 1,
        file,
        errno: None,
        message: format!("planner left out malformed input: {problem}"),
    }
}

/// The memory budget can't hold any partial-matching index (`problem` says
/// why), so a run declared to match partially matches whole files only.
/// The `run_started` warning announces that; this diagnostic reports the
/// lost coverage (incomplete), like every other `memory_limit`
/// (docs/design.md "Coverage").
pub fn partial_unavailable(problem: &str) -> Diagnostic {
    Diagnostic {
        reason: ReasonCode::MemoryLimit,
        severity: Severity::Warning,
        kind: DiagnosticKind::Notice,
        count: 1,
        file: None,
        errno: None,
        message: format!("partial matching disabled: {problem}"),
    }
}

fn notice(reason: ReasonCode, severity: Severity, count: u64, message: String) -> Diagnostic {
    Diagnostic {
        reason,
        severity,
        kind: DiagnosticKind::Notice,
        count: count.max(1),
        file: None,
        errno: None,
        message,
    }
}

/// Partial matching's coverage losses (warnings, so coverage is
/// incomplete), limits and failure. An index coarser than `--min-size` is
/// no loss: coverage is relative to the stretch reported.
fn sampling_diagnostics(report: &scan::SamplingReport) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    if let Some(problem) = &report.failed {
        out.push(notice(
            ReasonCode::Error,
            Severity::Warning,
            1,
            format!("partial matching failed (a bug): {problem}; only whole files were matched"),
        ));
    }
    let Some(c) = &report.coverage else {
        return out;
    };
    let missed = "partial matches only they would have found are missed";
    if c.memory_blocks_dropped != 0 {
        out.push(notice(
            ReasonCode::MemoryLimit,
            Severity::Warning,
            c.memory_blocks_dropped,
            format!(
                "partial matching: {} blocks not indexed: the index is full (this \
                 run's memory budget holds {} entries); {missed}. A larger memory budget \
                 would index them",
                c.memory_blocks_dropped, report.index_entries
            ),
        ));
    }
    if report.layouts_over_budget != 0 {
        out.push(notice(
            ReasonCode::MemoryLimit,
            Severity::Warning,
            report.layouts_over_budget,
            format!(
                "partial matching: {} files' extents did not fit this run's memory \
                 budget; their partial matches were left out",
                report.layouts_over_budget
            ),
        ));
    }
    // Policy limits (coverage `limited`, exit 0): what every run with this
    // policy leaves, not something to fix.
    let hot = c.common_blocks_dropped;
    if hot != 0 {
        out.push(notice(
            ReasonCode::BucketCapped,
            Severity::Info,
            hot,
            format!(
                "partial matching: {hot} blocks not indexed: their content is very common \
                 (in more than {} places, or more than {} in one file), or made up to fill \
                 the index; {missed}",
                extent::BUCKET_CAP,
                extent::PER_FILE_CAP
            ),
        ));
    }
    if c.diagonals_cut_short != 0 {
        out.push(notice(
            ReasonCode::WorkLimit,
            Severity::Info,
            c.diagonals_cut_short,
            format!(
                "partial matching: {} comparisons of two files at one offset cut short: the \
                 work limit was reached",
                c.diagonals_cut_short,
            ),
        ));
    }
    let matches = c.matches_dropped + report.matches_over_budget;
    if matches != 0 {
        out.push(notice(
            ReasonCode::MemoryLimit,
            Severity::Warning,
            matches,
            format!(
                "partial matching: {matches} matches or comparisons left out: this run's \
                 memory budget had no room for them (matches take more the more snapshots \
                 and reflinks their files have)"
            ),
        ));
    }
    out
}

/// What partial matching did, for `run_finished`; `enabled` if
/// `run_started` said it would run.
pub fn sampling(scan: &Scan, enabled: bool) -> SamplingSummary {
    let Some(report) = &scan.sampling else {
        return if enabled {
            SamplingSummary::Stopped
        } else {
            SamplingSummary::Disabled
        };
    };
    let Some(c) = report.coverage.as_ref().filter(|_| !scan.cancelled) else {
        return SamplingSummary::Stopped;
    };
    SamplingSummary::Completed {
        stretch: report.stretch,
        files: report.files,
        mirrors: report.mirrors,
        indexed: c.indexed_blocks,
        matches: c.matches,
        bucket_dropped: c.common_blocks_dropped,
        memory_dropped: c.memory_blocks_dropped,
        work_skipped: c.diagonals_cut_short,
        layouts_dropped: report.layouts_over_budget,
        matches_dropped: c.matches_dropped + report.matches_over_budget,
        bytes_read: scan.stats.extent_bytes_read,
    }
}

/// A subvolume the walk entered.
pub fn subvolume(s: &walk::Subvolume) -> Subvolume {
    Subvolume {
        id: s.id,
        location: EventPath(s.path.clone()),
    }
}

/// The scan's totals so far, as progress in `phase`.
pub fn progress(phase: Phase, stats: &scan::Stats) -> Progress {
    Progress {
        phase,
        files_scanned: stats.considered,
        bytes_scanned: stats.considered_bytes,
        bytes_read: stats
            .fingerprint_bytes_read
            .saturating_add(stats.extent_bytes_read),
        pass: stats.pass.map(|p| events::Pass {
            files: p.files,
            files_total: p.files_total,
            bytes: p.bytes,
            bytes_total: p.bytes_total,
        }),
        allocations: (stats.allocations).map(|t| events::Tally {
            done: t.done,
            total: t.total,
        }),
        cache_hits: stats
            .fingerprint_cache_hits
            .saturating_add(stats.extent_cache_hits),
        groups_done: 0,
    }
}

/// Equal data the plan leaves duplicated: the planner's unretired
/// allocations, then the sets the scan left out of the model. One at a time, as they can be many.
pub fn unretired<E>(
    scan: &Scan,
    plan: &Plan<Source>,
    mut emit: impl FnMut(Unretired) -> Result<(), E>,
) -> Result<(), E> {
    for u in &plan.unretired {
        emit(planned_unretired(scan, u))?;
    }
    for u in &scan.unmodelled {
        let equality = match u.compared {
            scan::Compared::Extents => Equality::Extents,
            scan::Compared::Csum => Equality::Csum,
            scan::Compared::Size => Equality::SizeOnly,
        };
        let reason = match u.why {
            scan::NotModelled::AlreadyShared => ReasonCode::AlreadyShared,
            // `shared` names one file's data in the plan's records; a set
            // is more specific only where nothing else was compared.
            scan::NotModelled::Shared if equality == Equality::SizeOnly => ReasonCode::Shared,
            scan::NotModelled::Shared | scan::NotModelled::NoDestination => {
                ReasonCode::NoDestination
            }
        };
        // The duplicate bytes (if equal): all but one copy.
        let copies = u.files.len() as u64 - 1;
        emit(Unretired {
            reason,
            detail: None,
            equality,
            allocation: None,
            bytes: Estimate {
                bytes: u.size.saturating_mul(copies),
                basis: ByteBasis::Logical,
            },
            duplicated_bytes: (equality != Equality::SizeOnly)
                .then(|| u.size.saturating_mul(copies)),
            files: u.files.iter().map(|&f| walk_file(scan, f)).collect(),
            blocker: None,
            copy_cost: None,
            metadata_bytes: None,
        })?;
    }
    Ok(())
}

/// A planner's unretired allocation.
fn planned_unretired(scan: &Scan, u: &plan::Unretired) -> Unretired {
    let root = scan.inventory.scope().mode().is_root();
    let file = |f: plan::FileId| walk_file(scan, scan.files[f.0]);
    let (reason, detail, blocker) = match u.obstacle {
        Obstacle::SourceOnly { file: f } => {
            let record = scan.inventory.file(scan.files[f.0]);
            let why = limiting(record.reasons).map(reason_code);
            (ReasonCode::SourceOnly, why, Some(file(f)))
        }
        Obstacle::Prealloc { file: f } => (ReasonCode::Preallocated, None, Some(file(f))),
        // Unprivileged, an unknown census means FIEMAP showed sharing
        // (scan's model) with something unknown, possibly the very copies
        // listed: separate copies aren't established.
        Obstacle::Census(Shortfall::Unknown) if !root => (ReasonCode::Shared, None, None),
        Obstacle::Census(Shortfall::Outside | Shortfall::Shared) => {
            (ReasonCode::ReferencedElsewhere, None, None)
        }
        Obstacle::Census(Shortfall::Unknown | Shortfall::Mismatch) => {
            (ReasonCode::CensusUnknown, None, None)
        }
        Obstacle::Census(Shortfall::Malformed) => (ReasonCode::Error, None, None),
        Obstacle::NoSource => (ReasonCode::NoSource, None, None),
        Obstacle::CopyCost(_) => (ReasonCode::CopyCost, None, None),
        Obstacle::UnfitSource => (ReasonCode::UnfitSource, None, None),
        Obstacle::Metadata { .. } => (ReasonCode::Metadata, None, None),
        Obstacle::Fragmentation => (ReasonCode::Fragmentation, None, None),
    };
    let allocation = match scan.allocations[u.alloc.0] {
        AllocIdentity::Extent {
            disk_bytenr,
            disk_num_bytes,
            generation: Some(generation),
        } => Some(Allocation {
            disk_bytenr,
            disk_num_bytes,
            generation,
        }),
        _ => None,
    };
    let bytes = match &allocation {
        Some(a) => Estimate {
            bytes: a.disk_num_bytes,
            basis: ByteBasis::Allocation,
        },
        None => Estimate {
            bytes: u.logical_bytes,
            basis: ByteBasis::Logical,
        },
    };
    Unretired {
        reason,
        detail,
        equality: Equality::Csum,
        allocation,
        bytes,
        duplicated_bytes: Some(u.duplicated_bytes),
        files: u.files.iter().map(|&f| file(f)).collect(),
        blocker,
        copy_cost: match u.obstacle {
            Obstacle::CopyCost(cost) => Some(CopyCost {
                total_bytes: cost.total(),
                written_bytes: cost.written,
                pieces: cost.layout.map(|l| l.pieces),
                metadata_bytes: cost.layout.map(|l| l.metadata),
            }),
            _ => None,
        },
        metadata_bytes: match u.obstacle {
            Obstacle::Metadata { cost } => Some(cost),
            _ => None,
        },
    }
}

/// Group `g` of the plan's id in the stream.
pub fn group_id(g: usize) -> u64 {
    g as u64 + 1
}

/// One per plan group, each made when it is asked for: with its paths, a plan
/// is much larger as events.
pub fn candidates<'a>(
    scan: &'a Scan,
    plan: &'a Plan<Source>,
) -> impl Iterator<Item = Candidate> + 'a {
    let root = scan.inventory.scope().mode().is_root();
    (plan.groups.iter().enumerate()).map(move |(g, group)| {
        let range = |file: plan::FileId, offset, length| FileRange {
            file: model_file(scan, file),
            offset,
            length,
            size: scan.model.files[file.0].size,
        };
        let actions = (group.actions.iter().enumerate())
            .map(|(i, a)| Action {
                action_id: i as u64,
                source: match a.src {
                    Source::File(src) => Some(range(src, a.src_offset, a.len)),
                    Source::Scratch => None,
                },
                destination: range(a.dst, a.dst_offset, a.len),
            })
            .collect();
        let (allocations, predicted) = if root {
            let AllocIdentity::Extent {
                disk_bytenr,
                disk_num_bytes,
                generation: Some(generation),
            } = scan.allocations[group.retires.0]
            else {
                unreachable!("root mode retires identified extent allocations")
            };
            assert_eq!(group.retired_bytes, Some(disk_num_bytes));
            let allocations = vec![Allocation {
                disk_bytenr,
                disk_num_bytes,
                generation,
            }];
            let estimate = Estimate {
                bytes: disk_num_bytes,
                basis: ByteBasis::Allocation,
            };
            (Allocations::Known { allocations }, estimate)
        } else {
            let unknown = Allocations::Unknown {
                reason: ReasonCode::Unprivileged,
            };
            let estimate = Estimate {
                bytes: group.logical_bytes(),
                basis: ByteBasis::Logical,
            };
            (unknown, estimate)
        };
        Candidate {
            group_id: group_id(g),
            round: u64::from(group.round),
            actions,
            allocations,
            predicted_retired_bytes: predicted,
            predicted_written_bytes: group.written_bytes,
        }
    })
}

/// The reason for an error of the walk or the scan.
fn error_reason(errno: Option<Errno>) -> ReasonCode {
    match errno {
        Some(Errno::IO) => ReasonCode::IoError,
        _ => ReasonCode::Error,
    }
}

/// A failed call's errno as a stream reason.
fn errno_reason(errno: Errno) -> ReasonCode {
    match errno {
        Errno::AGAIN => ReasonCode::SendInProgress,
        Errno::DQUOT => ReasonCode::Quota,
        Errno::IO => ReasonCode::IoError,
        Errno::NOSPC => ReasonCode::NoSpace,
        Errno::ROFS => ReasonCode::ReadonlyMount,
        _ => ReasonCode::Error,
    }
}

/// Why preflight cancelled a group, and the errno if one caused it.
fn mismatch_reason(m: Mismatch) -> (ReasonCode, Option<Errno>) {
    let reason = match m {
        Mismatch::Vanished(_) => ReasonCode::Vanished,
        Mismatch::Replaced(_) => ReasonCode::Replaced,
        Mismatch::Changed(_) => ReasonCode::Changed,
        Mismatch::Owner(_) => ReasonCode::OwnerChanged,
        Mismatch::Role { reasons, .. } => {
            limiting(reasons).map_or(ReasonCode::Changed, reason_code)
        }
        Mismatch::Mapping(_) => ReasonCode::Remapped,
        Mismatch::Shared(_) => ReasonCode::Shared,
        Mismatch::Allocation(_) => ReasonCode::AllocationChanged,
        Mismatch::Census => ReasonCode::CensusChanged,
        Mismatch::CensusUnknown => ReasonCode::CensusUnknown,
        // Only the dedupe call says `EAGAIN` for a send. Reopening a file says
        // it while another process holds a write lease on it.
        Mismatch::Error {
            errno: Errno::AGAIN,
            ..
        } => return (ReasonCode::Error, Some(Errno::AGAIN)),
        Mismatch::Error { errno, .. } => return (errno_reason(errno), Some(errno)),
    };
    (reason, None)
}

/// Why a group's copy wasn't used, and the errno if one caused it.
fn not_copied_reason(why: clarified::apply::NotCopied) -> (ReasonCode, Option<Errno>) {
    use clarified::apply::NotCopied;
    match why {
        NotCopied::NoRoom => (ReasonCode::CopyNoRoom, None),
        NotCopied::Unsettled => (ReasonCode::CopyUnsettled, None),
        NotCopied::Unconfirmed => (ReasonCode::CopyUnconfirmed, None),
        NotCopied::Stored => (ReasonCode::CopyStored, None),
        NotCopied::NoChecksums => (ReasonCode::CopyNoChecksums, None),
        NotCopied::Changed(_) => (ReasonCode::Changed, None),
        NotCopied::Read(_, errno) | NotCopied::Write(errno) => {
            (error_reason(Some(errno)), Some(errno))
        }
    }
}

/// One action's terminal record.
fn action_outcome(
    action_id: u64,
    result: &ActionResult,
    state: GroupState,
    stop: Option<Stop>,
) -> ActionOutcome {
    let (deduped, unknown) = (result.deduped, result.uncertain);
    let remapped = deduped != 0 || unknown != 0;
    let partial_or = |otherwise| {
        if remapped {
            Outcome::Partial
        } else {
            otherwise
        }
    };
    let (outcome, reason, errno) = match state {
        GroupState::NotReached => {
            let reason = match stop {
                Some(Stop::Cancelled { .. }) => ReasonCode::Interrupted,
                _ => ReasonCode::RunStopped,
            };
            (Outcome::Skipped, Some(reason), None)
        }
        GroupState::Cancelled(mismatch) => {
            let (reason, errno) = mismatch_reason(mismatch);
            (Outcome::Skipped, Some(reason), errno)
        }
        GroupState::NotCopied(why) => {
            let (reason, errno) = not_copied_reason(why);
            (Outcome::Skipped, Some(reason), errno)
        }
        GroupState::Completed | GroupState::Stopped(_) => match result.outcome {
            Done::Ok => {
                // A partial last block, if a file changed during the call.
                let reason = (unknown != 0).then_some(ReasonCode::Changed);
                (Outcome::Ok, reason, None)
            }
            Done::Different => (
                partial_or(Outcome::Different),
                Some(ReasonCode::Different),
                None,
            ),
            Done::Failed(failure) => (
                if deduped != 0 {
                    Outcome::Partial
                } else {
                    Outcome::Error
                },
                Some(errno_reason(failure.errno)),
                Some(failure.errno),
            ),
            Done::Unfinished => {
                let reason = match state {
                    GroupState::Stopped(Cause::Cancelled) => ReasonCode::Interrupted,
                    _ => ReasonCode::GroupStopped,
                };
                (partial_or(Outcome::Skipped), Some(reason), None)
            }
        },
    };
    ActionOutcome {
        action_id,
        outcome,
        reason,
        errno: errno_value(errno),
        deduped_bytes: deduped,
        unknown_bytes: unknown,
    }
}

/// Verify's observation. Unprivileged retirement is never observable, so
/// anything but "nothing remapped" is unknown there, whatever stopped the
/// observation (an interrupted verify, say).
fn retirement(observed: Observed, root: bool) -> Retirement {
    let unprivileged = ObservedBytes::Unknown {
        known_bytes: 0,
        reason: ReasonCode::Unprivileged,
    };
    let (retired_bytes, pending_bytes) = match observed {
        Observed::NotAttempted => (
            ObservedBytes::NotApplicable {
                reason: ReasonCode::NotAttempted,
            },
            0,
        ),
        _ if !root => (unprivileged, 0),
        Observed::Retired { bytes } => (ObservedBytes::Known { bytes }, 0),
        Observed::Pending { bytes } => (ObservedBytes::Known { bytes: 0 }, bytes),
        Observed::Remains => (ObservedBytes::Known { bytes: 0 }, 0),
        // Gone, but the group didn't complete: not attributable to this run.
        Observed::Gone { .. } => (
            ObservedBytes::Unknown {
                known_bytes: 0,
                reason: ReasonCode::GroupStopped,
            },
            0,
        ),
        Observed::MayHaveMoved => (
            ObservedBytes::Unknown {
                known_bytes: 0,
                reason: ReasonCode::MayHaveMoved,
            },
            0,
        ),
        // Unobservable is unprivileged-only; treat it as unknown regardless.
        Observed::Unknown(_) | Observed::Unobservable => (
            ObservedBytes::Unknown {
                known_bytes: 0,
                reason: ReasonCode::VerificationIncomplete,
            },
            0,
        ),
    };
    Retirement {
        retired_bytes,
        pending_bytes,
    }
}

/// One terminal operation per plan group, including groups the run never
/// reached (all actions skipped).
pub fn operations(applied: &Applied, root: bool) -> impl Iterator<Item = Operation> {
    (applied.groups.iter().enumerate()).map(move |(g, result): (usize, &GroupResult)| Operation {
        group_id: group_id(g),
        actions: (result.actions.iter().enumerate())
            .map(|(i, a)| action_outcome(i as u64, a, result.state, applied.stopped))
            .collect(),
        written_bytes: result.written,
        retirement: retirement(result.retirement, root),
    })
}

/// A notice for an errno that stopped the run.
/// Its own reason (`run_stopped`): the errno's reason is already counted
/// by the operation that hit it.
pub fn fatal_stop(errno: Errno) -> Diagnostic {
    Diagnostic {
        reason: ReasonCode::RunStopped,
        severity: Severity::Error,
        kind: DiagnosticKind::Notice,
        count: 1,
        file: None,
        errno: errno_value(Some(errno)),
        message: with_errno("run stopped", Some(errno)),
    }
}

/// Why retirements couldn't be observed: the failed commit, or one notice
/// per errno, counting groups. An interrupted verification isn't one;
/// `completion` says that.
pub fn unverified(applied: &Applied) -> Vec<Diagnostic> {
    let notice = |severity, count, errno, text: &str| Diagnostic {
        reason: ReasonCode::VerificationIncomplete,
        severity,
        kind: DiagnosticKind::Notice,
        count,
        file: None,
        errno: errno_value(Some(errno)),
        message: with_errno(text, Some(errno)),
    };
    if let Some(errno) = applied.commit_failed {
        let text = "syncing the filesystem after apply failed; the space freed is unknown";
        return vec![notice(Severity::Error, 1, errno, text)];
    }
    let mut groups: BTreeMap<i32, u64> = BTreeMap::new();
    for group in &applied.groups {
        if let Observed::Unknown(errno) = group.retirement
            && errno != Errno::INTR
        {
            *groups.entry(errno.raw_os_error()).or_default() += 1;
        }
    }
    (groups.into_iter())
        .map(|(errno, count)| {
            let errno = Errno::from_raw_os_error(errno);
            let text = format!("observing whether allocations were freed failed ({count} of them)");
            notice(Severity::Warning, count, errno, &text)
        })
        .collect()
}

/// Running totals over the emitted stream, for `run_finished`.
#[derive(Default)]
pub struct Tally {
    /// From `run_started`: an apply run, in root mode.
    apply: bool,
    root: bool,
    reason_counts: BTreeMap<ReasonCode, u64>,
    coverage: BTreeSet<ReasonCode>,
    candidate_bytes: u64,
    deduped_bytes: u64,
    unknown_bytes: u64,
    retired_bytes: u64,
    retirement_unknown_reasons: BTreeSet<ReasonCode>,
    pending_bytes: u64,
    groups_failed: u64,
    groups_skipped: u64,
    groups_stopped: u64,
    predicted_bytes: u64,
    predicted_written_bytes: u64,
    written_bytes: u64,
}

impl Tally {
    pub fn record(&mut self, event: &Event) {
        match event {
            Event::Diagnostic(d) => {
                *self.reason_counts.entry(d.reason).or_default() += d.count;
                if affects_coverage(d) {
                    self.coverage.insert(d.reason);
                }
            }
            Event::Candidate(c) => {
                self.predicted_bytes += c.predicted_retired_bytes.bytes;
                self.predicted_written_bytes += c.predicted_written_bytes;
                for a in &c.actions {
                    self.candidate_bytes += a.destination.length;
                }
            }
            Event::Operation(op) => {
                self.written_bytes += op.written_bytes;
                for a in &op.actions {
                    if let Some(reason) = a.reason {
                        *self.reason_counts.entry(reason).or_default() += 1;
                    }
                    self.deduped_bytes += a.deduped_bytes;
                    self.unknown_bytes += a.unknown_bytes;
                }
                match op.outcome() {
                    GroupOutcome::Ok => {}
                    GroupOutcome::Skipped => self.groups_skipped += 1,
                    GroupOutcome::Stopped => self.groups_stopped += 1,
                    GroupOutcome::Failed => self.groups_failed += 1,
                }
                match op.retirement.retired_bytes {
                    ObservedBytes::Known { bytes } => self.retired_bytes += bytes,
                    ObservedBytes::Unknown {
                        known_bytes,
                        reason,
                    } => {
                        self.retired_bytes += known_bytes;
                        self.retirement_unknown_reasons.insert(reason);
                    }
                    ObservedBytes::NotApplicable { .. } => {}
                }
                self.pending_bytes += op.retirement.pending_bytes;
            }
            Event::Unretired(u) => *self.reason_counts.entry(u.reason).or_default() += 1,
            Event::RunStarted(start) => {
                self.apply = start.intent == Intent::Apply;
                self.root = start.mode == Mode::Root;
            }
            Event::Progress(_) | Event::Subvolume(_) | Event::RunFinished(_) => {}
        }
    }

    /// Coverage as of now: call before apply, whose notices concern
    /// execution, not coverage. An interrupted scan adds `interrupted` to
    /// the reasons its diagnostics gave.
    pub fn coverage(&self, interrupted_scan: bool) -> Completeness {
        let interrupted = interrupted_scan.then_some(ReasonCode::Interrupted);
        Completeness::of(self.coverage.iter().copied().chain(interrupted).collect())
    }

    pub fn finish(
        &self,
        coverage: Completeness,
        completion: Completion,
        signal: Option<u64>,
        cache: CacheSave,
        sampling: SamplingSummary,
    ) -> RunFinished {
        let (apply, root) = (self.apply, self.root);
        let retired_bytes = if !apply {
            ObservedBytes::NotApplicable {
                reason: ReasonCode::ReportOnly,
            }
        } else if !root {
            ObservedBytes::Unknown {
                known_bytes: 0,
                reason: ReasonCode::Unprivileged,
            }
        } else if let Some(&reason) = self.retirement_unknown_reasons.first() {
            // The operations have the others.
            ObservedBytes::Unknown {
                known_bytes: self.retired_bytes,
                reason,
            }
        } else {
            ObservedBytes::Known {
                bytes: self.retired_bytes,
            }
        };
        let interruption = match completion {
            Completion::Interrupted => Some(Interruption {
                signal: signal.expect("interrupted by a signal"),
            }),
            _ => None,
        };
        RunFinished {
            completion,
            coverage,
            totals: Totals {
                candidate_bytes: self.candidate_bytes,
                deduped_bytes: self.deduped_bytes,
                retired_bytes,
                unknown_bytes: self.unknown_bytes,
                pending_retired_bytes: self.pending_bytes,
                predicted_retired_bytes: Estimate {
                    bytes: self.predicted_bytes,
                    basis: if root {
                        ByteBasis::Allocation
                    } else {
                        ByteBasis::Logical
                    },
                },
                written_bytes: self.written_bytes,
                predicted_written_bytes: self.predicted_written_bytes,
                groups_failed: self.groups_failed,
                groups_skipped: self.groups_skipped,
                groups_stopped: self.groups_stopped,
            },
            reason_counts: self.reason_counts.clone(),
            interruption,
            cache,
            sampling,
        }
    }
}

#[cfg(test)]
mod tests {
    //! Every group result apply can return maps onto an operation the
    //! renderers accept, with the outcome the schema prescribes.

    use clarified::apply::Failure;
    use clarified::events::{
        Cache, Capabilities, Checker, Filesystem, Human, HumanOptions, Intent, Mode, Notice,
        Policies, RunStarted, Sampling,
    };

    use super::*;

    const BLOCK: u64 = 4096;
    /// Two blocks and a 100-byte EOF tail.
    const LEN: u64 = 2 * BLOCK + 100;

    fn started(root: bool) -> RunStarted {
        RunStarted {
            schema_version: clarified::events::SCHEMA_VERSION,
            tool_version: "test".into(),
            intent: Intent::Apply,
            filesystem: Filesystem {
                uuid: "u".into(),
                checksum: "crc32c".into(),
                block_size: 4096,
            },
            mode: if root { Mode::Root } else { Mode::Unprivileged },
            capabilities: Capabilities {
                tree_search: root,
                logical_ino: root,
                open_by_handle: root,
            },
            scope: clarified::events::Scope {
                paths: vec![EventPath(b"/x".to_vec())],
                exclusions: Vec::new(),
            },
            policies: Policies {
                whole_files: true,
                min_size: 128 << 10,
                cross_owner: false,
                copy_rest: None,
            },
            cache: Cache::Disabled,
            sampling: Sampling::Disabled,
            warnings: Vec::new(),
        }
    }

    fn candidate(root: bool) -> Candidate {
        let range = |name: &[u8]| FileRange {
            file: File {
                identity: None,
                location: EventPath(name.to_vec()),
            },
            offset: 0,
            length: LEN,
            size: LEN,
        };
        let (allocations, predicted) = if root {
            (
                Allocations::Known {
                    allocations: vec![Allocation {
                        disk_bytenr: 1 << 20,
                        disk_num_bytes: 3 * BLOCK,
                        generation: 7,
                    }],
                },
                Estimate {
                    bytes: 3 * BLOCK,
                    basis: ByteBasis::Allocation,
                },
            )
        } else {
            (
                Allocations::Unknown {
                    reason: ReasonCode::Unprivileged,
                },
                Estimate {
                    bytes: LEN,
                    basis: ByteBasis::Logical,
                },
            )
        };
        Candidate {
            group_id: 1,
            round: 0,
            actions: vec![Action {
                action_id: 0,
                source: Some(range(b"/x/a")),
                destination: range(b"/x/b"),
            }],
            allocations,
            predicted_retired_bytes: predicted,
            predicted_written_bytes: 0,
        }
    }

    /// Maps one group of one action and runs the whole stream through the
    /// JSONL renderer's checks.
    fn render(
        root: bool,
        state: GroupState,
        result: ActionResult,
        stop: Option<Stop>,
    ) -> (ActionOutcome, RunFinished) {
        let may_have_remapped = result.deduped > 0 || result.uncertain > 0;
        let retirement = match (may_have_remapped, root) {
            (false, _) => Observed::NotAttempted,
            (true, false) => Observed::Unobservable,
            (true, true) => Observed::Remains,
        };
        let applied = Applied {
            groups: vec![GroupResult {
                state,
                actions: vec![result],
                written: 0,
                retirement,
            }],
            stopped: stop,
            commit_failed: None,
        };
        let operation = operations(&applied, root).next().unwrap();
        let action = operation.actions[0].clone();
        let completion = match stop {
            None => Completion::Completed,
            Some(Stop::Cancelled { .. }) => Completion::Interrupted,
            Some(Stop::Fatal { .. }) => Completion::FatalError,
        };
        let events = [
            Event::RunStarted(started(root)),
            Event::Candidate(candidate(root)),
            Event::Operation(operation),
        ];
        let mut tally = Tally::default();
        let mut checker = Checker::default();
        for event in &events {
            tally.record(event);
            checker
                .accept(event)
                .unwrap_or_else(|e| panic!("{e}: {event:?}"));
        }
        let finished = tally.finish(
            Completeness::Complete,
            completion,
            Some(2),
            CacheSave::Unused,
            SamplingSummary::Disabled,
        );
        (checker.accept(&Event::RunFinished(finished.clone())))
            .unwrap_or_else(|e| panic!("{e}: {finished:?}"));
        (action, finished)
    }

    fn result(outcome: Done, deduped: u64, uncertain: u64) -> ActionResult {
        ActionResult {
            outcome,
            deduped,
            uncertain,
        }
    }

    fn check(
        state: GroupState,
        result: ActionResult,
        stop: Option<Stop>,
        expected: (Outcome, Option<ReasonCode>, u64, u64),
    ) -> RunFinished {
        let mut finished = None;
        for root in [true, false] {
            let (action, finish) = render(root, state, result, stop);
            let got = (
                action.outcome,
                action.reason,
                action.deduped_bytes,
                action.unknown_bytes,
            );
            assert_eq!(got, expected, "{state:?} {result:?} root {root}");
            finished = Some(finish);
        }
        finished.unwrap()
    }

    #[test]
    fn a_file_changed_during_the_call_leaves_its_last_block_unknown() {
        let done = check(
            GroupState::Completed,
            result(Done::Ok, LEN, 0),
            None,
            (Outcome::Ok, None, LEN, 0),
        );
        assert_eq!(done.exit_code(), 0);
        let uncertain = check(
            GroupState::Completed,
            result(Done::Ok, 2 * BLOCK, 100),
            None,
            (Outcome::Ok, Some(ReasonCode::Changed), 2 * BLOCK, 100),
        );
        assert_eq!(uncertain.exit_code(), 0);
    }

    #[test]
    fn stopped_groups_never_claim_remaps_on_different_or_skipped() {
        let different = Some(ReasonCode::Different);
        let stopped = GroupState::Stopped(Cause::Different);
        check(
            stopped,
            result(Done::Different, 0, 0),
            None,
            (Outcome::Different, different, 0, 0),
        );
        let partial = check(
            stopped,
            result(Done::Different, BLOCK, 0),
            None,
            (Outcome::Partial, different, BLOCK, 0),
        );
        // The kernel's comparison is no failure.
        assert_eq!(partial.exit_code(), 0);
        check(
            stopped,
            result(Done::Unfinished, 0, 0),
            None,
            (Outcome::Skipped, Some(ReasonCode::GroupStopped), 0, 0),
        );

        let quota = Failure {
            errno: Errno::DQUOT,
            top_level: false,
        };
        let failed = GroupState::Stopped(Cause::Failed(quota));
        check(
            failed,
            result(Done::Failed(quota), 0, LEN),
            None,
            (Outcome::Error, Some(ReasonCode::Quota), 0, LEN),
        );
        let io = Failure {
            errno: Errno::IO,
            top_level: true,
        };
        check(
            GroupState::Stopped(Cause::Failed(io)),
            result(Done::Failed(io), BLOCK, BLOCK + 100),
            Some(Stop::Fatal {
                group: 0,
                errno: Errno::IO,
            }),
            (
                Outcome::Partial,
                Some(ReasonCode::IoError),
                BLOCK,
                BLOCK + 100,
            ),
        );
    }

    #[test]
    fn interrupted_and_unreached_groups_are_reported() {
        let cancel = Some(Stop::Cancelled { group: 0 });
        let interrupted = Some(ReasonCode::Interrupted);
        let finished = check(
            GroupState::Stopped(Cause::Cancelled),
            result(Done::Unfinished, BLOCK, 0),
            cancel,
            (Outcome::Partial, interrupted, BLOCK, 0),
        );
        assert_eq!(finished.exit_code(), 1);
        assert_eq!(finished.interruption.unwrap().signal, 2);
        check(
            GroupState::NotReached,
            result(Done::Unfinished, 0, 0),
            cancel,
            (Outcome::Skipped, interrupted, 0, 0),
        );
        let fatal = Some(Stop::Fatal {
            group: 0,
            errno: Errno::NOSPC,
        });
        check(
            GroupState::NotReached,
            result(Done::Unfinished, 0, 0),
            fatal,
            (Outcome::Skipped, Some(ReasonCode::RunStopped), 0, 0),
        );
    }

    #[test]
    fn preflight_mismatches_skip_with_their_reason() {
        let file = plan::FileId(0);
        let nocow_and_immutable: walk::Reasons =
            [Reason::Immutable, Reason::Nocow].into_iter().collect();
        let cases = [
            (Mismatch::Vanished(file), ReasonCode::Vanished),
            (Mismatch::Replaced(file), ReasonCode::Replaced),
            (Mismatch::Changed(file), ReasonCode::Changed),
            (Mismatch::Owner(file), ReasonCode::OwnerChanged),
            (
                Mismatch::Role {
                    file,
                    reasons: nocow_and_immutable,
                },
                ReasonCode::Nocow,
            ),
            (Mismatch::Mapping(file), ReasonCode::Remapped),
            (Mismatch::Shared(file), ReasonCode::Shared),
            (
                Mismatch::Allocation(plan::AllocId(0)),
                ReasonCode::AllocationChanged,
            ),
            (Mismatch::Census, ReasonCode::CensusChanged),
            (Mismatch::CensusUnknown, ReasonCode::CensusUnknown),
            (
                Mismatch::Error {
                    file: None,
                    errno: Errno::IO,
                },
                ReasonCode::IoError,
            ),
            // A write lease, not a send: that is the dedupe call's EAGAIN.
            (
                Mismatch::Error {
                    file: Some(file),
                    errno: Errno::AGAIN,
                },
                ReasonCode::Error,
            ),
        ];
        for (mismatch, reason) in cases {
            let finished = check(
                GroupState::Cancelled(mismatch),
                result(Done::Unfinished, 0, 0),
                None,
                (Outcome::Skipped, Some(reason), 0, 0),
            );
            // Someone else's change is no failure.
            let concurrent = reason.is_concurrent();
            assert_eq!(finished.totals.groups_skipped, u64::from(concurrent));
            assert_eq!(finished.exit_code(), if concurrent { 0 } else { 3 });
        }
    }

    #[test]
    fn totals_keep_retirement_causes_and_known_bytes() {
        let stopped = Observed::Gone { bytes: 11 };
        let unknown = Observed::Unknown(Errno::IO);
        let first = ReasonCode::GroupStopped;
        for (observed, summary) in [
            (vec![stopped], first),
            (vec![unknown], ReasonCode::VerificationIncomplete),
            (vec![Observed::MayHaveMoved], ReasonCode::MayHaveMoved),
            (vec![stopped, unknown], first),
            (vec![unknown, stopped], first),
        ] {
            let mut tally = Tally::default();
            tally.record(&Event::RunStarted(started(true)));
            for observed in std::iter::once(Observed::Retired { bytes: 7 }).chain(observed) {
                tally.record(&Event::Operation(Operation {
                    group_id: 1,
                    actions: Vec::new(),
                    written_bytes: 0,
                    retirement: retirement(observed, true),
                }));
            }
            let finished = tally.finish(
                Completeness::Complete,
                Completion::Completed,
                None,
                CacheSave::Unused,
                SamplingSummary::Disabled,
            );
            assert!(matches!(
                finished.totals.retired_bytes,
                ObservedBytes::Unknown { known_bytes: 7, reason } if reason == summary
            ));
        }
    }

    /// On a filesystem in use there are always some allocations just written.
    #[test]
    fn allocations_in_use_do_not_affect_coverage() {
        let alloc = AllocIdentity::Extent {
            disk_bytenr: 4096,
            disk_num_bytes: 4096,
            generation: None,
        };
        for (gap, affects) in [
            (CensusGap::Delayed, false),
            (CensusGap::Reallocated, false),
            (CensusGap::Truncated, true),
            (CensusGap::Error(Errno::IO), true),
        ] {
            let d = census_gap(alloc, gap);
            assert_eq!(affects_coverage(&d), affects, "{gap:?}");
            assert_eq!(Routine::is_routine(&d), !affects, "{gap:?}");
        }
    }

    #[test]
    fn retirement_observations_map_to_the_schema() {
        let cases = [
            (
                Observed::Retired { bytes: 7 },
                ObservedBytes::Known { bytes: 7 },
                0,
            ),
            (Observed::Remains, ObservedBytes::Known { bytes: 0 }, 0),
            (
                Observed::Pending { bytes: 7 },
                ObservedBytes::Known { bytes: 0 },
                7,
            ),
        ];
        for (observed, bytes, pending) in cases {
            let r = retirement(observed, true);
            assert_eq!(
                (format!("{:?}", r.retired_bytes), r.pending_bytes),
                (format!("{bytes:?}"), pending)
            );
        }
        // An interrupted verify in unprivileged mode is still just unknown.
        let interrupted = retirement(Observed::Unknown(Errno::INTR), false);
        assert!(matches!(
            interrupted.retired_bytes,
            ObservedBytes::Unknown {
                known_bytes: 0,
                reason: ReasonCode::Unprivileged
            }
        ));
        let unknown = retirement(Observed::Unknown(Errno::IO), true);
        assert!(matches!(
            unknown.retired_bytes,
            ObservedBytes::Unknown {
                known_bytes: 0,
                reason: ReasonCode::VerificationIncomplete
            }
        ));
    }

    #[test]
    fn unfinished_matching_is_a_limit_or_memory_loss() {
        let report = scan::SamplingReport {
            index_entries: 1024,
            stretch: 128 << 10,
            files: 2,
            mirrors: 0,
            coverage: Some(clarified::extent::Coverage {
                diagonals_cut_short: 3,
                matches_dropped: 2,
                ..Default::default()
            }),
            failed: None,
            layouts_over_budget: 0,
            matches_over_budget: 1,
        };
        let found: Vec<(ReasonCode, Severity, u64)> = sampling_diagnostics(&report)
            .into_iter()
            .map(|d| (d.reason, d.severity, d.count))
            .collect();
        assert!(
            found.contains(&(ReasonCode::WorkLimit, Severity::Info, 3)),
            "{found:?}"
        );
        assert!(
            found.contains(&(ReasonCode::MemoryLimit, Severity::Warning, 3)),
            "{found:?}"
        );
        let coverage = Completeness::of(found.iter().map(|f| f.0).collect());
        assert!(coverage.is_incomplete());
    }

    #[test]
    fn routine_skips_are_counted_per_reason() {
        let skip = |reason, severity, name: &[u8]| Diagnostic {
            reason,
            severity,
            kind: DiagnosticKind::Skip,
            count: 1,
            file: Some(File {
                identity: None,
                location: EventPath(name.to_vec()),
            }),
            errno: None,
            message: "inline data".into(),
        };
        let mut routine = Routine::default();
        for d in [
            skip(ReasonCode::Inline, Severity::Info, b"/a"),
            skip(ReasonCode::Symlink, Severity::Info, b"/l"),
            skip(ReasonCode::Inline, Severity::Info, b"/b"),
            skip(ReasonCode::Inline, Severity::Info, b"/c"),
        ] {
            assert!(Routine::is_routine(&d));
            routine.count(&d);
        }
        let warning = skip(ReasonCode::Unreadable, Severity::Warning, b"/u");
        assert!(!Routine::is_routine(&warning));
        let out: Vec<Diagnostic> = routine.aggregates().collect();
        let shape: Vec<(ReasonCode, u64, bool)> = (out.iter())
            .map(|d| (d.reason, d.count, d.file.is_some()))
            .collect();
        assert_eq!(
            shape,
            [
                (ReasonCode::Symlink, 1, true), // seen once: keeps its file
                (ReasonCode::Inline, 3, false)
            ]
        );
        assert_eq!(out[1].message, "3 entries (inline data); -v lists them");
    }

    /// Partial matching declared but unable to start (no index fits the
    /// memory budget): whole files only, said up front by a warning, and
    /// coverage incomplete (exit 3) through a `memory_limit` diagnostic,
    /// which both renderers accept alongside the whole-file policy.
    #[test]
    fn partial_matching_that_cannot_start_makes_coverage_incomplete() {
        let mut start = started(true);
        start.intent = Intent::ReportOnly;
        start.warnings.push(Notice {
            reason: ReasonCode::MemoryLimit,
            message: "partial matching disabled: no index fits".into(),
        });
        let lost = partial_unavailable("no index fits");
        assert_eq!(
            (lost.reason, lost.severity, lost.count, lost.file.is_none()),
            (ReasonCode::MemoryLimit, Severity::Warning, 1, true)
        );
        let mut events = vec![Event::RunStarted(start), Event::Diagnostic(lost)];
        let mut tally = Tally::default();
        for event in &events {
            tally.record(event);
        }
        let coverage = tally.coverage(false);
        assert!(
            matches!(&coverage, Completeness::Incomplete { reasons } if *reasons == [ReasonCode::MemoryLimit]),
            "{coverage:?}"
        );
        let finished = tally.finish(
            coverage,
            Completion::Completed,
            None,
            CacheSave::Unused,
            SamplingSummary::Disabled,
        );
        assert_eq!(finished.exit_code(), 3);
        assert_eq!(
            finished.reason_counts.get(&ReasonCode::MemoryLimit),
            Some(&1)
        );
        events.push(Event::RunFinished(finished));
        let mut checker = Checker::default();
        let mut human = Human::new(Vec::new(), Vec::new(), HumanOptions::default());
        for event in &events {
            checker
                .accept(event)
                .unwrap_or_else(|e| panic!("{e}: {event:?}"));
            human
                .emit(event)
                .unwrap_or_else(|e| panic!("{e}: {event:?}"));
        }
        let out = String::from_utf8(human.into_inner().0).unwrap();
        assert!(
            out.contains("mode        root: whole-file matching\n")
                && out.contains("warning     partial matching disabled: no index fits\n")
                && out.contains("coverage incomplete: partial matching was short of memory\n"),
            "{out}"
        );
    }

    /// An interrupted scan's coverage is `interrupted` plus whatever its
    /// diagnostics had already cost, limits included.
    #[test]
    fn an_interrupted_scan_keeps_earlier_coverage_reasons() {
        let notice = |reason, severity| {
            Event::Diagnostic(Diagnostic {
                reason,
                severity,
                kind: DiagnosticKind::Notice,
                count: 1,
                file: None,
                errno: None,
                message: "m".into(),
            })
        };
        let mut start = started(true);
        start.intent = Intent::ReportOnly;
        start.policies.whole_files = false;
        start.sampling = Sampling::Enabled {
            bucket_limit: 1,
            per_file_limit: 1,
            index_entries: 1,
            memory_budget: events::MemoryBudget {
                bytes: 1 << 20,
                source: events::BudgetSource::Ram,
            },
        };
        let mut events = vec![Event::RunStarted(start)];
        let mut tally = Tally::default();
        tally.record(&events[0]);
        assert!(tally.coverage(false).is_complete());
        assert!(matches!(
            tally.coverage(true),
            Completeness::Incomplete { reasons } if reasons == [ReasonCode::Interrupted]
        ));
        for event in [
            notice(ReasonCode::MemoryLimit, Severity::Warning),
            notice(ReasonCode::WorkLimit, Severity::Info),
        ] {
            tally.record(&event);
            events.push(event);
        }
        let coverage = tally.coverage(true);
        let Completeness::Incomplete { reasons } = &coverage else {
            panic!("{coverage:?}");
        };
        let mut expected = vec![
            ReasonCode::Interrupted,
            ReasonCode::MemoryLimit,
            ReasonCode::WorkLimit,
        ];
        expected.sort();
        assert_eq!(*reasons, expected);
        let finished = tally.finish(
            coverage,
            Completion::Interrupted,
            Some(2),
            CacheSave::Unused,
            SamplingSummary::Stopped,
        );
        assert_eq!(finished.exit_code(), 1);
        events.push(Event::RunFinished(finished));
        let mut checker = Checker::default();
        for event in &events {
            checker
                .accept(event)
                .unwrap_or_else(|e| panic!("{e}: {event:?}"));
        }
    }
}
