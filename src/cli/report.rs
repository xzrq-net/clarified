//! Library values → events (docs/design.md "Output";
//! `src/events/schema.md`). Pure mapping; the renderers check the result.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use clarified::apply::{
    ActionOutcome as Done, ActionResult, Applied, Cause, GroupResult, GroupState, Mismatch,
    Retirement as Observed, Stop,
};
use clarified::events::{
    self, Access, Action, ActionOutcome, Allocation, Allocations, ByteBasis, CacheSave, Candidate,
    Completeness, Completion, Diagnostic, DiagnosticKind, Equality, Estimate, Event, EventPath,
    Evidence, File, FileRange, GroupOutcome, Identity, Intent, Interruption, Mode, ObservedBytes,
    Operation, Outcome, Phase, Progress, ReasonCode, Retirement, RunFinished, SamplingSummary,
    Severity, Subvolume, Totals, Unretired,
};
use clarified::extent;
use clarified::plan::{self, Obstacle, Plan, Shortfall};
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
    plan: &Plan,
    unavailable: Option<&str>,
    mut emit: impl FnMut(Diagnostic) -> Result<(), E>,
) -> Result<(), E> {
    let root = scan.inventory.scope().mode().is_root();
    for d in &scan.walk_diagnostics {
        emit(walk_diagnostic(d, other_owner(root, d.owner)))?;
    }
    let policy = scan.inventory.policy();
    for (id, record) in scan.inventory.files() {
        if record.role == Role::Neither {
            let other = other_owner(root, Some(record.uid));
            emit(neither(scan, id, record, policy, other))?;
        }
    }
    for d in &scan.diagnostics {
        emit(scan_diagnostic(scan, d))?;
    }
    if let Some(problem) = unavailable {
        emit(partial_unavailable(problem))?;
    }
    if let Some(report) = &scan.sampling {
        let block = scan.inventory.scope().fs_info().sectorsize;
        for d in sampling_diagnostics(report, block) {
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
            plan.sparse_runs as u128,
            format!(
                "{} sets of equal data are stored in too many different ways to compare each \
                 with every other; a later run may find more to share among them",
                plan.sparse_runs
            ),
        ))?;
    }
    Ok(())
}

/// Routine skips: per-file, info level (symlinks, inline files, excluded
/// entries, …), nothing to act on. Unless verbose, they are counted per
/// reason in constant memory: a reason seen once is reported as that one
/// event, a reason seen more often as one aggregate.
#[derive(Default)]
pub struct Routine {
    /// Per reason: occurrences, and the first one.
    counts: BTreeMap<ReasonCode, (u64, Diagnostic)>,
}

impl Routine {
    pub fn is_routine(d: &Diagnostic) -> bool {
        d.severity == Severity::Info && d.kind == DiagnosticKind::Skip && d.file.is_some()
    }

    pub fn count(&mut self, d: &Diagnostic) {
        let entry = (self.counts.entry(d.reason)).or_insert_with(|| (0, d.clone()));
        entry.0 = entry.0.saturating_add(d.count);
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
                message: format!("{} ({count} entries; -v lists them)", first.message),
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
    let (reason, text) = match d.code {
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
        Code::DeletedSubvolume => (
            ReasonCode::PendingDeletion,
            "deleted subvolume waiting for the cleaner; not walked",
        ),
        Code::UnreachedSubvolume => (
            ReasonCode::UnreachedSubvolume,
            "subvolume not reached by the walk (not linked from the top level, or under \
             a directory not walked); its files were not examined",
        ),
        Code::Error => (ReasonCode::Error, "walk error"),
    };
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

/// The stream code of a walk [`Reason`] (the same spelling).
pub fn reason_code(reason: Reason) -> ReasonCode {
    match reason {
        Reason::Excluded => ReasonCode::Excluded,
        Reason::Swapfile => ReasonCode::Swapfile,
        Reason::Cache => ReasonCode::CacheFile,
        Reason::Nocow => ReasonCode::Nocow,
        Reason::Unreadable => ReasonCode::Unreadable,
        Reason::Unclassified => ReasonCode::Unclassified,
        Reason::Immutable => ReasonCode::Immutable,
        Reason::AppendOnly => ReasonCode::AppendOnly,
        Reason::Verity => ReasonCode::Verity,
        Reason::ReadonlySubvolume => ReasonCode::ReadonlySubvolume,
        Reason::ReadonlyMount => ReasonCode::ReadonlyMount,
        Reason::NotWritable => ReasonCode::NotWritable,
        Reason::ReadonlyMountElsewhere => ReasonCode::ReadonlyMountElsewhere,
        Reason::UnknownOwner => ReasonCode::UnknownOwner,
    }
}

/// The reason that limits `reasons` most under `policy`, if any limits it
/// below source-and-destination (first in [`Reason`] order on ties).
fn limiting(reasons: walk::Reasons, policy: walk::Policy) -> Option<Reason> {
    let mut found: Option<Reason> = None;
    for reason in reasons.iter() {
        let limit = reason.limit(policy);
        if limit < Role::SourceAndDestination && found.is_none_or(|f| limit < f.limit(policy)) {
            found = Some(reason);
        }
    }
    found
}

fn identity(record: &walk::FileRecord) -> Identity {
    Identity {
        subvolume: record.identity.subvol,
        inode: record.identity.ino,
        generation: u64::from(record.identity.generation),
    }
}

fn walk_file(scan: &Scan, id: walk::FileId) -> File {
    inventory_file(&scan.inventory, id)
}

fn inventory_file(inventory: &walk::Inventory, id: walk::FileId) -> File {
    File {
        identity: Some(identity(inventory.file(id))),
        location: EventPath(inventory.path(id)),
    }
}

fn model_file(scan: &Scan, file: plan::FileId) -> File {
    walk_file(scan, scan.files[file.0])
}

/// A file the walk admitted but that takes neither role.
fn neither(
    scan: &Scan,
    id: walk::FileId,
    record: &walk::FileRecord,
    policy: walk::Policy,
    other_owner: bool,
) -> Diagnostic {
    let reason = limiting(record.reasons, policy).expect("a file of role neither has a reason");
    if reason == Reason::Unreadable && other_owner {
        return Diagnostic {
            reason: ReasonCode::OtherOwnerDenied,
            severity: Severity::Info,
            kind: DiagnosticKind::Skip,
            count: 1,
            file: Some(walk_file(scan, id)),
            errno: None,
            message: "another user's file, not readable by you (expected without root)".into(),
        };
    }
    let (severity, message) = match reason {
        Reason::Excluded => (Severity::Info, "excluded"),
        Reason::Swapfile => (Severity::Info, "active swapfile"),
        Reason::Cache => (Severity::Info, "clarified's own cache or lock file"),
        Reason::Nocow => (Severity::Info, "NOCOW file (--include-nocow includes it)"),
        Reason::Unreadable => (Severity::Warning, "not readable"),
        Reason::Unclassified => (Severity::Warning, "could not be classified"),
        Reason::UnknownOwner => (
            Severity::Info,
            "owner not mapped by the mount's idmapping or this user namespace; left out, \
             so that files of different owners never share data",
        ),
        _ => unreachable!("only these reasons exclude a file from both roles"),
    };
    Diagnostic {
        reason: reason_code(reason),
        severity,
        kind: DiagnosticKind::Skip,
        count: 1,
        file: Some(walk_file(scan, id)),
        errno: None,
        message: message.to_owned(),
    }
}

fn scan_diagnostic(scan: &Scan, d: &scan::Diagnostic) -> Diagnostic {
    match *d {
        scan::Diagnostic::File { file, code, errno } => {
            left_out(&scan.inventory, file, code, errno)
        }
        scan::Diagnostic::Census { alloc, gap } => {
            let why = match gap {
                CensusGap::Truncated => "too many references to list",
                CensusGap::Delayed => "references not yet committed (recent writes)",
                CensusGap::Reallocated => "allocation freed and reused during the scan",
                CensusGap::Stale => "references changed during the scan",
                CensusGap::Error(_) => "listing its references failed",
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
            Diagnostic {
                reason: ReasonCode::CensusUnknown,
                severity: Severity::Warning,
                kind: DiagnosticKind::Skip,
                count: 1,
                file: None,
                errno: errno_value(errno),
                message: with_errno(&format!("{at}: not retired: {why}"), errno),
            }
        }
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
pub fn left_out(
    inventory: &walk::Inventory,
    file: walk::FileId,
    code: scan::Code,
    errno: Option<Errno>,
) -> Diagnostic {
    use scan::Code;
    let (reason, text) = match code {
        Code::Vanished => (ReasonCode::Vanished, "vanished before it could be read"),
        Code::Busy => (
            ReasonCode::Busy,
            "being written: changed during the scan and still changing at its end; \
             left out",
        ),
        Code::Changed => (
            ReasonCode::Changed,
            "changed during the scan, then settled; a rerun may include it",
        ),
        Code::Inline => (
            ReasonCode::Inline,
            "inline data; dedupe would copy it, not share it",
        ),
        Code::Unsupported => (ReasonCode::Unsupported, "unsupported extent encoding"),
        Code::Amplified => (
            ReasonCode::Amplified,
            "data spans far more than its disk footprint; not read",
        ),
        Code::Error => (ReasonCode::Error, "scan error"),
    };
    Diagnostic {
        reason,
        severity: severity(code.severity()),
        kind: if code == Code::Error {
            DiagnosticKind::Notice
        } else {
            DiagnosticKind::Skip
        },
        count: 1,
        file: Some(inventory_file(inventory, file)),
        errno: errno_value(errno),
        message: with_errno(text, errno),
    }
}

fn plan_diagnostic(scan: &Scan, d: &plan::Diagnostic) -> Diagnostic {
    let (file, problem) = match d {
        plan::Diagnostic::FileDropped { file, problem, .. } => {
            (Some(model_file(scan, *file)), *problem)
        }
        plan::Diagnostic::EqualDropped { problem, .. }
        | plan::Diagnostic::RejectionWidened { problem, .. }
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

fn notice(reason: ReasonCode, severity: Severity, count: u128, message: String) -> Diagnostic {
    Diagnostic {
        reason,
        severity,
        kind: DiagnosticKind::Notice,
        count: u64::try_from(count).unwrap_or(u64::MAX).max(1),
        file: None,
        errno: None,
        message,
    }
}

/// Partial matching's coverage losses (warnings, so coverage is
/// incomplete) and failure. Sampling itself is no loss: coverage is
/// relative to the declared policy. Neither is the matcher's selection and
/// closure uncertainty, a property of the declared algorithm (which seeds
/// it extends, which classes it closes) that ordinary repeated content, and
/// random collisions of a weak checksum, trigger: that is an info notice
/// with its loss bound, not silence (human output shows it if verbose).
fn sampling_diagnostics(report: &scan::SamplingReport, block: u32) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    if let Some(problem) = &report.failed {
        out.push(notice(
            ReasonCode::Error,
            Severity::Warning,
            1,
            format!("partial matching failed (a bug): {problem}; only whole files were matched"),
        ));
    }
    let Some(c) = &report.counts else {
        return out;
    };
    let missed = "partial matches only they would have found are missed";
    if c.capacity_dropped_occurrences != 0 {
        out.push(notice(
            ReasonCode::MemoryLimit,
            Severity::Warning,
            c.capacity_dropped_occurrences,
            format!(
                "partial matching: {} sampled blocks not indexed: the index is full \
                 (this run's memory budget holds {} entries, at 1 in {}); {missed}. \
                 A larger memory budget would index them",
                c.capacity_dropped_occurrences,
                report.options.max_entries,
                report.options.policy.modulus()
            ),
        ));
    }
    if report.layouts_over_budget != 0 {
        out.push(notice(
            ReasonCode::MemoryLimit,
            Severity::Warning,
            u128::from(report.layouts_over_budget),
            format!(
                "partial matching: {} files' extents did not fit this run's memory \
                 budget; their partial matches were left out",
                report.layouts_over_budget
            ),
        ));
    }
    // Policy limits (coverage `limited`, exit 0): what every run with this
    // policy leaves, not something to fix.
    let hot = c.bucket_dropped_occurrences + c.file_dropped_occurrences;
    if hot != 0 {
        out.push(notice(
            ReasonCode::BucketCapped,
            Severity::Info,
            hot,
            format!(
                "partial matching: {hot} sampled blocks of very common content not indexed \
                 (more than {} places share it, or more than {} in one file); {missed}",
                extent::BUCKET_CAP,
                extent::PER_FILE_CAP
            ),
        ));
    }
    if report.uncertain_files != 0 {
        let bound = report.uncertain_blocks.saturating_mul(u128::from(block));
        out.push(notice(
            ReasonCode::UncertainMatches,
            Severity::Info,
            u128::from(report.uncertain_files),
            format!(
                "partial matching: matches among {} files may be incomplete (candidate \
                 matches diverged, the same data recurs at conflicting offsets, or extending a \
                 match past differing blocks stopped); at most {} of their data are affected",
                report.uncertain_files,
                events::iec_bytes(u64::try_from(bound).unwrap_or(u64::MAX))
            ),
        ));
    }
    if c.budget_skipped_seed_pairs != 0 {
        out.push(notice(
            ReasonCode::WorkLimit,
            Severity::Info,
            c.budget_skipped_seed_pairs,
            format!(
                "partial matching: {} candidate matches not compared: the work limit \
                 on block lookups was reached",
                c.budget_skipped_seed_pairs,
            ),
        ));
    }
    if c.bridge_budget_stops != 0 {
        out.push(notice(
            ReasonCode::WorkLimit,
            Severity::Info,
            c.bridge_budget_stops,
            format!(
                "partial matching: {} attempts to extend a match past differing blocks stopped \
                 at the work limit; equal ranges beyond them may be missed",
                c.bridge_budget_stops,
            ),
        ));
    }
    if c.bridge_capacity_stops != 0 {
        out.push(notice(
            ReasonCode::MemoryLimit,
            Severity::Warning,
            c.bridge_capacity_stops,
            format!(
                "partial matching: {} attempts to extend a match past differing blocks stopped: \
                 what they found didn't fit this run's memory budget; equal ranges beyond \
                 them may be missed. A larger memory budget would follow them",
                c.bridge_capacity_stops,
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
    let Some(c) = report.counts.as_ref().filter(|_| !scan.cancelled) else {
        return SamplingSummary::Stopped;
    };
    let block = u128::from(scan.inventory.scope().fs_info().sectorsize);
    let narrow = |n: u128| u64::try_from(n).unwrap_or(u64::MAX);
    SamplingSummary::Completed {
        files: report.files,
        mirrors: report.mirrors,
        indexed: narrow(c.indexed_occurrences),
        classes: report.classes,
        confirmed: report.runs,
        bucket_dropped: narrow(c.bucket_dropped_occurrences + c.file_dropped_occurrences),
        memory_dropped: narrow(c.capacity_dropped_occurrences),
        work_skipped: narrow(c.budget_skipped_seed_pairs),
        layouts_dropped: report.layouts_over_budget,
        mirrors_dropped: report.mirrors_dropped,
        uncertain_bytes: narrow(report.uncertain_blocks.saturating_mul(block)),
        bytes_read: scan.stats.extent_bytes_read,
    }
}

/// A subvolume as the walk entered it. Read-only mounts are per PATH, not
/// per subvolume, so they are notices in `run_started` instead.
/// `readonly_scope`: the scope's own mount is read-only, which no flag
/// waives (the kernel refuses with `EROFS`).
pub fn subvolume(s: &walk::Subvolume, policy: walk::Policy, readonly_scope: bool) -> Subvolume {
    let subvolume = match s.readonly {
        Some(false) => None,
        Some(true) => Some(ReasonCode::ReadonlySubvolume),
        None => Some(ReasonCode::Error),
    };
    let elsewhere = (s.readonly_mount_elsewhere && !readonly_scope)
        .then_some(ReasonCode::ReadonlyMountElsewhere);
    // Both are waived by --modify-readonly.
    let waivable = subvolume.into_iter().chain(elsewhere);
    let mut reasons: Vec<ReasonCode> = if policy.modify_readonly {
        Vec::new()
    } else {
        waivable.collect()
    };
    if readonly_scope {
        reasons.insert(0, ReasonCode::ReadonlyMount);
    }
    let access = if reasons.is_empty() {
        Access::SourceAndDestination
    } else {
        Access::SourceOnly { reasons }
    };
    Subvolume {
        id: s.id,
        location: EventPath(s.path.clone()),
        access,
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
            .saturating_add(stats.confirm_bytes_read)
            .saturating_add(stats.extent_bytes_read),
        cache_hits: stats
            .fingerprint_cache_hits
            .saturating_add(stats.confirm_cache_hits)
            .saturating_add(stats.extent_cache_hits),
    }
}

/// Equal data the plan leaves duplicated: the planner's unretired
/// allocations, those only classes left unconfirmed duplicate as the
/// provisional plan explained them, then the sets the scan left out of the
/// model.
pub fn unretired(scan: &Scan, plan: &Plan) -> Vec<Unretired> {
    let planned = match scan.evidence {
        scan::Evidence::Csum => Equality::Csum,
        scan::Evidence::Confirmed => Equality::Confirmed,
    };
    let mut out = Vec::new();
    for u in &plan.unretired {
        out.push(planned_unretired(
            scan,
            &scan.files,
            &scan.allocations,
            u,
            planned,
        ));
    }
    // Which data an allocation is, across the two plans' indices.
    let key = |files: &[walk::FileId], a: AllocIdentity| match a {
        AllocIdentity::Extent { disk_bytenr, .. } => (Some(disk_bytenr), None),
        AllocIdentity::FileData { file } => (None, Some(files[file.0])),
    };
    let explained: HashSet<_> = (plan.unretired.iter())
        .map(|u| key(&scan.files, scan.allocations[u.alloc.0]))
        .collect();
    let unconfirmed = &scan.unconfirmed;
    let unexplained = (unconfirmed.unretired.iter()).filter(|u| {
        let alloc = unconfirmed.allocations[u.alloc.0];
        !explained.contains(&key(&unconfirmed.files, alloc))
    });
    for u in unexplained {
        let (files, allocations) = (&unconfirmed.files, &unconfirmed.allocations);
        out.push(planned_unretired(
            scan,
            files,
            allocations,
            u,
            Equality::Unconfirmed,
        ));
    }
    for u in &scan.unmodelled {
        let equality = match u.compared {
            scan::Compared::Extents => Equality::Extents,
            scan::Compared::Csum => Equality::Csum,
            scan::Compared::Unconfirmed => Equality::Unconfirmed,
            scan::Compared::Confirmed => Equality::Confirmed,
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
        out.push(Unretired {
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
        });
    }
    out
}

/// A planner's unretired allocation; `files` and `allocations` map the
/// indices of the model it was planned from.
fn planned_unretired(
    scan: &Scan,
    files: &[walk::FileId],
    allocations: &[AllocIdentity],
    u: &plan::Unretired,
    equality: Equality,
) -> Unretired {
    let root = scan.inventory.scope().mode().is_root();
    let policy = scan.inventory.policy();
    let file = |f: plan::FileId| walk_file(scan, files[f.0]);
    let (reason, detail, blocker) = match u.obstacle {
        Obstacle::SourceOnly { file: f } => {
            let record = scan.inventory.file(files[f.0]);
            let why = limiting(record.reasons, policy).map(reason_code);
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
        Obstacle::Fragmentation => (ReasonCode::Fragmentation, None, None),
    };
    let allocation = match allocations[u.alloc.0] {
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
        equality,
        allocation,
        bytes,
        duplicated_bytes: Some(u.duplicated_bytes),
        files: u.files.iter().map(|&f| file(f)).collect(),
        blocker,
    }
}

/// Group `g` of the plan's id in the stream.
pub fn group_id(g: usize) -> u64 {
    g as u64 + 1
}

pub fn candidates(scan: &Scan, plan: &Plan) -> Vec<Candidate> {
    let root = scan.inventory.scope().mode().is_root();
    let evidence = match scan.evidence {
        scan::Evidence::Csum => Evidence::Csum,
        scan::Evidence::Confirmed => Evidence::Confirmed,
    };
    (plan.groups.iter().enumerate())
        .map(|(g, group)| {
            let actions = (group.actions.iter().enumerate())
                .map(|(i, a)| Action {
                    action_id: i as u64,
                    source: FileRange {
                        file: model_file(scan, a.src),
                        offset: a.src_offset,
                        length: a.len,
                        size: scan.model.files[a.src.0].size,
                    },
                    destination: FileRange {
                        file: model_file(scan, a.dst),
                        offset: a.dst_offset,
                        length: a.len,
                        size: scan.model.files[a.dst.0].size,
                    },
                    evidence,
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
            }
        })
        .collect()
}

/// A failed call's errno as a stream reason.
fn errno_reason(errno: Errno) -> ReasonCode {
    match errno {
        Errno::AGAIN => ReasonCode::SendInProgress,
        Errno::DQUOT => ReasonCode::Quota,
        Errno::TXTBSY => ReasonCode::Swapfile,
        Errno::IO => ReasonCode::IoError,
        Errno::NOSPC => ReasonCode::NoSpace,
        Errno::ROFS => ReasonCode::ReadonlyMount,
        _ => ReasonCode::Error,
    }
}

/// Why preflight cancelled a group, and the errno if one caused it.
fn mismatch_reason(m: Mismatch, policy: walk::Policy) -> (ReasonCode, Option<Errno>) {
    let reason = match m {
        Mismatch::Vanished(_) => ReasonCode::Vanished,
        Mismatch::Replaced(_) => ReasonCode::Replaced,
        Mismatch::Changed(_) => ReasonCode::Changed,
        Mismatch::Owner(_) => ReasonCode::OwnerChanged,
        Mismatch::Role { reasons, .. } => {
            limiting(reasons, policy).map_or(ReasonCode::Changed, reason_code)
        }
        Mismatch::Mapping(_) => ReasonCode::Remapped,
        Mismatch::Shared(_) => ReasonCode::Shared,
        Mismatch::Allocation(_) => ReasonCode::AllocationChanged,
        Mismatch::Census => ReasonCode::CensusChanged,
        Mismatch::CensusUnknown => ReasonCode::CensusUnknown,
        Mismatch::Error { errno, .. } => return (errno_reason(errno), Some(errno)),
    };
    (reason, None)
}

/// One action's terminal record. Remapped bytes: aligned bytes the kernel
/// reported `Same` for, plus a tail verify saw shared; unknown bytes: a
/// tail verify didn't see shared, and bytes of a failed call (btrfs may
/// have remapped part of them).
fn action_outcome(
    action_id: u64,
    result: &ActionResult,
    state: GroupState,
    stop: Option<Stop>,
    policy: walk::Policy,
) -> ActionOutcome {
    let (tail_shared, tail_unknown) = match result.tail {
        Some(tail) if tail.observed_shared => (tail.len, 0),
        Some(tail) => (0, tail.len),
        None => (0, 0),
    };
    let deduped = result.deduped + tail_shared;
    let unknown = result.uncertain + tail_unknown;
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
            let (reason, errno) = mismatch_reason(mismatch, policy);
            (Outcome::Skipped, Some(reason), errno)
        }
        GroupState::Completed | GroupState::Stopped(_) => match result.outcome {
            Done::Ok => {
                let reason = (tail_unknown != 0).then_some(ReasonCode::UncertainTail);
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
                    GroupState::Stopped(Cause::FileSizeLimit) => ReasonCode::FileSizeLimit,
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
pub fn operations(applied: &Applied, policy: walk::Policy, root: bool) -> Vec<Operation> {
    (applied.groups.iter().enumerate())
        .map(|(g, result): (usize, &GroupResult)| Operation {
            group_id: group_id(g),
            actions: (result.actions.iter().enumerate())
                .map(|(i, a)| action_outcome(i as u64, a, result.state, applied.stopped, policy))
                .collect(),
            retirement: retirement(result.retirement, root),
        })
        .collect()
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
    unknown_reasons: BTreeSet<ReasonCode>,
    retired_bytes: u64,
    retirement_unknown_reasons: BTreeSet<ReasonCode>,
    pending_bytes: u64,
    groups_failed: u64,
    groups_stopped: u64,
    predicted_bytes: u64,
    operations: u64,
    candidates: u64,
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
                self.candidates += 1;
                self.predicted_bytes += c.predicted_retired_bytes.bytes;
                for a in &c.actions {
                    self.candidate_bytes += a.destination.length;
                }
            }
            Event::Operation(op) => {
                self.operations += 1;
                for a in &op.actions {
                    if let Some(reason) = a.reason {
                        *self.reason_counts.entry(reason).or_default() += 1;
                        if a.unknown_bytes != 0 {
                            self.unknown_reasons.insert(reason);
                        }
                    }
                    self.deduped_bytes += a.deduped_bytes;
                    self.unknown_bytes += a.unknown_bytes;
                }
                match op.outcome() {
                    GroupOutcome::Ok => {}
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
            // The schema has one summary reason; keep every cause in
            // knowledge below, with a stable summary regardless of event order.
            ObservedBytes::Unknown {
                known_bytes: self.retired_bytes,
                reason,
            }
        } else {
            ObservedBytes::Known {
                bytes: self.retired_bytes,
            }
        };
        let mut gaps = Vec::new();
        match completion {
            Completion::Completed => {}
            Completion::Interrupted => gaps.push(ReasonCode::Interrupted),
            Completion::FatalError => gaps.push(ReasonCode::RunStopped),
        }
        // Policy limits are known, stable and listed: they leave what the
        // run reports fully known.
        if coverage.is_incomplete() {
            gaps.push(ReasonCode::CoverageIncomplete);
        }
        if apply && self.operations < self.candidates {
            gaps.push(ReasonCode::MissingOperation);
        }
        gaps.extend(self.unknown_reasons.iter().copied());
        gaps.extend(self.retirement_unknown_reasons.iter().copied());
        if self.pending_bytes != 0 {
            gaps.push(ReasonCode::PendingDeletion);
        }
        if let ObservedBytes::Unknown { reason, .. } = retired_bytes {
            gaps.push(reason);
        }
        gaps.sort();
        gaps.dedup();
        let interruption = match completion {
            Completion::Interrupted => Some(Interruption {
                signal: signal.expect("interrupted by a signal"),
            }),
            _ => None,
        };
        RunFinished {
            completion,
            coverage,
            knowledge: incomplete_if(gaps),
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
                groups_failed: self.groups_failed,
                groups_stopped: self.groups_stopped,
            },
            reason_counts: self.reason_counts.clone(),
            interruption,
            cache,
            sampling,
        }
    }
}

fn incomplete_if(reasons: Vec<ReasonCode>) -> Completeness {
    if reasons.is_empty() {
        Completeness::Complete
    } else {
        Completeness::Incomplete { reasons }
    }
}

#[cfg(test)]
mod tests {
    //! Every group result apply can return maps onto an operation the
    //! renderers accept, with the outcome the schema prescribes.

    use clarified::apply::{Failure, Tail};
    use clarified::events::{
        Cache, Capabilities, Filesystem, Human, HumanOptions, Intent, Jsonl, Mode, Notice,
        Policies, RunStarted, Sampling, ScopeKind,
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
                get_csums: true,
            },
            scope: clarified::events::Scope {
                kind: ScopeKind::Paths,
                paths: vec![EventPath(b"/x".to_vec())],
                exclusions: Vec::new(),
            },
            policies: Policies {
                whole_files: true,
                min_size: 0,
                modify_readonly: false,
                cross_owner: false,
                include_nocow: false,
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
                source: range(b"/x/a"),
                destination: range(b"/x/b"),
                evidence: Evidence::Confirmed,
            }],
            allocations,
            predicted_retired_bytes: predicted,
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
        let may_have_remapped = result.deduped > 0 || result.tail.is_some() || result.uncertain > 0;
        let retirement = match (may_have_remapped, root) {
            (false, _) => Observed::NotAttempted,
            (true, false) => Observed::Unobservable,
            (true, true) => Observed::Remains,
        };
        let applied = Applied {
            groups: vec![GroupResult {
                state,
                actions: vec![result],
                retirement,
            }],
            stopped: stop,
            rejections: Vec::new(),
        };
        let operation = operations(&applied, walk::Policy::default(), root).remove(0);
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
        let mut jsonl = Jsonl::new(Vec::new());
        for event in &events {
            tally.record(event);
            jsonl
                .emit(event)
                .unwrap_or_else(|e| panic!("{e}: {event:?}"));
        }
        let finished = tally.finish(
            Completeness::Complete,
            completion,
            Some(2),
            CacheSave::Unused,
            SamplingSummary::Disabled,
        );
        (jsonl.emit(&Event::RunFinished(finished.clone())))
            .unwrap_or_else(|e| panic!("{e}: {finished:?}"));
        (action, finished)
    }

    fn result(outcome: Done, deduped: u64, uncertain: u64, tail: Option<bool>) -> ActionResult {
        ActionResult {
            outcome,
            deduped,
            uncertain,
            tail: tail.map(|observed_shared| Tail {
                len: 100,
                observed_shared,
            }),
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
    fn completed_actions_count_tails_only_when_observed() {
        let done = check(
            GroupState::Completed,
            result(Done::Ok, 2 * BLOCK, 0, Some(true)),
            None,
            (Outcome::Ok, None, LEN, 0),
        );
        assert_eq!(done.exit_code(), 0);
        let uncertain = check(
            GroupState::Completed,
            result(Done::Ok, 2 * BLOCK, 0, Some(false)),
            None,
            (Outcome::Ok, Some(ReasonCode::UncertainTail), 2 * BLOCK, 100),
        );
        assert!(!uncertain.knowledge.is_complete());
        assert_eq!(uncertain.exit_code(), 0);
    }

    #[test]
    fn stopped_groups_never_claim_remaps_on_different_or_skipped() {
        let different = Some(ReasonCode::Different);
        let stopped = GroupState::Stopped(Cause::Different);
        check(
            stopped,
            result(Done::Different, 0, 0, None),
            None,
            (Outcome::Different, different, 0, 0),
        );
        let partial = check(
            stopped,
            result(Done::Different, BLOCK, 0, None),
            None,
            (Outcome::Partial, different, BLOCK, 0),
        );
        assert_eq!(partial.exit_code(), 3);
        check(
            stopped,
            result(Done::Unfinished, 0, 0, None),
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
            result(Done::Failed(quota), 0, LEN, None),
            None,
            (Outcome::Error, Some(ReasonCode::Quota), 0, LEN),
        );
        let io = Failure {
            errno: Errno::IO,
            top_level: true,
        };
        check(
            GroupState::Stopped(Cause::Failed(io)),
            result(Done::Failed(io), BLOCK, BLOCK + 100, None),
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
        check(
            GroupState::Stopped(Cause::FileSizeLimit),
            result(Done::Unfinished, 0, 0, None),
            None,
            (Outcome::Skipped, Some(ReasonCode::FileSizeLimit), 0, 0),
        );
    }

    #[test]
    fn interrupted_and_unreached_groups_are_reported() {
        let cancel = Some(Stop::Cancelled { group: 0 });
        let interrupted = Some(ReasonCode::Interrupted);
        let finished = check(
            GroupState::Stopped(Cause::Cancelled),
            result(Done::Unfinished, BLOCK, 0, None),
            cancel,
            (Outcome::Partial, interrupted, BLOCK, 0),
        );
        assert_eq!(finished.exit_code(), 1);
        assert_eq!(finished.interruption.unwrap().signal, 2);
        check(
            GroupState::NotReached,
            result(Done::Unfinished, 0, 0, None),
            cancel,
            (Outcome::Skipped, interrupted, 0, 0),
        );
        let fatal = Some(Stop::Fatal {
            group: 0,
            errno: Errno::NOSPC,
        });
        check(
            GroupState::NotReached,
            result(Done::Unfinished, 0, 0, None),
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
        ];
        for (mismatch, reason) in cases {
            let finished = check(
                GroupState::Cancelled(mismatch),
                result(Done::Unfinished, 0, 0, None),
                None,
                (Outcome::Skipped, Some(reason), 0, 0),
            );
            assert_eq!(finished.exit_code(), 3);
        }
    }

    #[test]
    fn totals_keep_retirement_causes_and_known_bytes() {
        let stopped = Observed::Gone { bytes: 11 };
        let unknown = Observed::Unknown(Errno::IO);
        for (observed, reasons) in [
            (vec![stopped], vec![ReasonCode::GroupStopped]),
            (vec![unknown], vec![ReasonCode::VerificationIncomplete]),
            (
                vec![stopped, unknown],
                vec![ReasonCode::GroupStopped, ReasonCode::VerificationIncomplete],
            ),
            (
                vec![unknown, stopped],
                vec![ReasonCode::GroupStopped, ReasonCode::VerificationIncomplete],
            ),
        ] {
            let mut tally = Tally::default();
            tally.record(&Event::RunStarted(started(true)));
            for observed in std::iter::once(Observed::Retired { bytes: 7 }).chain(observed) {
                tally.record(&Event::Operation(Operation {
                    group_id: 1,
                    actions: Vec::new(),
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
                ObservedBytes::Unknown { known_bytes: 7, reason } if reason == reasons[0]
            ));
            assert!(matches!(
                finished.knowledge,
                Completeness::Incomplete { reasons: actual } if actual == reasons
            ));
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
    fn stopped_bridges_are_limits_or_memory_losses() {
        let report = scan::SamplingReport {
            options: scan::ExtentOptions {
                min_size: 128 << 10,
                policy: clarified::extent::SamplingPolicy::new(1).unwrap(),
                max_entries: 1024,
            },
            files: 2,
            mirrors: 0,
            counts: Some(clarified::extent::Counts {
                bridge_budget_stops: 3,
                bridge_capacity_stops: 2,
                ..Default::default()
            }),
            invalidated_files: 0,
            uncertain_files: 0,
            uncertain_blocks: 0,
            failed: None,
            bridge_stops: Vec::new(),
            layouts_over_budget: 0,
            mirrors_dropped: 0,
            classes: 0,
            runs: 0,
        };
        let found: Vec<(ReasonCode, Severity, u64)> = sampling_diagnostics(&report, 4096)
            .into_iter()
            .map(|d| (d.reason, d.severity, d.count))
            .collect();
        assert!(
            found.contains(&(ReasonCode::WorkLimit, Severity::Info, 3)),
            "{found:?}"
        );
        assert!(
            found.contains(&(ReasonCode::MemoryLimit, Severity::Warning, 2)),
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
        assert_eq!(out[1].message, "inline data (3 entries; -v lists them)");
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
        let mut jsonl = Jsonl::new(Vec::new());
        let mut human = Human::new(Vec::new(), Vec::new(), HumanOptions::default());
        for event in &events {
            jsonl
                .emit(event)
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
        start.policies.min_size = 128 << 10;
        start.sampling = Sampling::Enabled {
            policy: "extent-v1".into(),
            modulus: 1,
            bucket_limit: 1,
            per_file_limit: 1,
            index_entries: 1,
            memory_budget: events::MemoryBudget {
                bytes: 1 << 20,
                source: events::BudgetSource::Ram,
            },
            pinned: false,
            pin: events::Pin::None,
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
            notice(ReasonCode::UncertainMatches, Severity::Info),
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
        let mut jsonl = Jsonl::new(Vec::new());
        for event in &events {
            jsonl
                .emit(event)
                .unwrap_or_else(|e| panic!("{e}: {event:?}"));
        }
    }
}
