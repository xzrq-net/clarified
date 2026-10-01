use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Write},
};

use super::*;

/// Writes one JSON object and LF per event, flushing each record. Producers
/// rate-limit progress. Any error poisons the renderer: retrying after a short
/// write could splice two records into one. Dropping it never invents a finish.
pub struct Jsonl<W> {
    writer: W,
    session: Session,
}

impl<W: Write> Jsonl<W> {
    pub fn new(writer: W) -> Self {
        Self {
            writer,
            session: Session::default(),
        }
    }

    pub fn emit(&mut self, event: &Event) -> io::Result<()> {
        let result = (|| {
            self.session.accept(event)?;
            let mut line = serde_json::to_vec(event).map_err(io::Error::other)?;
            line.push(b'\n');
            self.writer.write_all(&line)?;
            self.writer.flush()
        })();
        if result.is_err() {
            self.session.poisoned = true;
        }
        result
    }

    pub fn into_inner(self) -> W {
        self.writer
    }
}

#[derive(Default)]
pub(super) struct Session {
    pub poisoned: bool,
    start: Option<(Intent, Mode)>,
    /// `run_started` reported a usable cache.
    cache_ready: bool,
    /// `run_started` enabled partial matching (sampling).
    sampling: bool,
    /// `run_started`'s checksum is collision resistant (`Some(true)`), weak
    /// (`Some(false)`), or unknown: what the evidence for equality can be.
    strong_checksum: Option<bool>,
    finished: bool,
    applying: bool,
    // Retain IDs even after completion to reject duplicates. Pending groups
    // keep lengths so terminal operation accounting can be checked.
    groups: BTreeMap<u64, Option<PendingGroup>>,
    destination_allocations: BTreeSet<(u64, u64)>,
    subvolumes: BTreeSet<u64>,
    pub group_count: u64,
    pub action_count: u64,
    pub candidate_bytes: u64,
    pub predicted_bytes: u64,
    pub unconfirmed_actions: u64,
    deduped_bytes: u64,
    unknown_bytes: u64,
    retired_bytes: u64,
    pending_bytes: u64,
    retirement_unknown: bool,
    groups_failed: u64,
    groups_stopped: u64,
}

struct PendingGroup {
    actions: BTreeMap<u64, u64>,
    allocation_bytes: Option<u64>,
}

fn require(condition: bool, message: &'static str) -> io::Result<()> {
    if condition {
        Ok(())
    } else {
        Err(io::Error::new(io::ErrorKind::InvalidInput, message))
    }
}

fn add(total: &mut u64, value: u64) -> io::Result<()> {
    *total = total.checked_add(value).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "event byte/count total overflows u64",
        )
    })?;
    Ok(())
}

fn observed(bytes: &ObservedBytes) -> u64 {
    match bytes {
        ObservedBytes::Known { bytes } => *bytes,
        ObservedBytes::Unknown { known_bytes, .. } => *known_bytes,
        ObservedBytes::NotApplicable { .. } => 0,
    }
}

impl Session {
    pub fn accept(&mut self, event: &Event) -> io::Result<()> {
        require(!self.poisoned, "renderer is poisoned by an earlier error")?;
        require(!self.finished, "event after run_finished")?;
        if let Event::RunStarted(start) = event {
            require(self.start.is_none(), "duplicate run_started")?;
            require(
                start.schema_version == SCHEMA_VERSION,
                "unsupported schema version",
            )?;
            if start.scope.kind == ScopeKind::Filesystem {
                require(
                    start.scope.paths.len() == 1,
                    "filesystem scope is named by one path",
                )?;
            }
            if start.mode == Mode::Unprivileged {
                require(
                    start.policies.whole_files,
                    "unprivileged mode requires whole-file policy",
                )?;
                require(
                    start.scope.kind == ScopeKind::Paths,
                    "filesystem scope requires root mode",
                )?;
            }
            require(
                start.filesystem.block_size.is_power_of_two(),
                "block size must be a power of two",
            )?;
            if let Sampling::Enabled {
                modulus,
                bucket_limit,
                per_file_limit,
                index_entries,
                pinned,
                pin,
                ..
            } = start.sampling
            {
                require(
                    modulus != 0 && bucket_limit != 0 && per_file_limit != 0 && index_entries != 0,
                    "sampling parameters must be positive",
                )?;
                require(pinned == (pin == Pin::Cached), "pinned disagrees with pin")?;
                let cache_ready = matches!(start.cache, Cache::Ready { .. });
                require(
                    (pin == Pin::None) != cache_ready,
                    "a sampling policy is pinned exactly when the cache is in use",
                )?;
            }
            let sampling = matches!(start.sampling, Sampling::Enabled { .. });
            require(
                sampling != start.policies.whole_files,
                "partial matching (sampling) disagrees with the whole-file policy",
            )?;
            self.sampling = sampling;
            self.start = Some((start.intent, start.mode));
            self.cache_ready = matches!(start.cache, Cache::Ready { .. });
            self.strong_checksum = match start.filesystem.checksum.as_str() {
                "sha256" | "blake2b" => Some(true),
                "crc32c" | "xxhash64" => Some(false),
                _ => None,
            };
            return Ok(());
        }
        let (intent, mode) = self.start.ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "run_started must be first")
        })?;
        match event {
            Event::RunStarted(_) => unreachable!(),
            Event::Progress(progress) => {
                // Apply-phase progress means the plan is complete.
                if matches!(progress.phase, Phase::Apply | Phase::Verify) {
                    require(intent == Intent::Apply, "apply progress in report-only run")?;
                    self.applying = true;
                }
            }
            Event::Subvolume(subvolume) => {
                require(
                    self.subvolumes.insert(subvolume.id),
                    "subvolume reported twice",
                )?;
                if let Access::SourceOnly { reasons } = &subvolume.access {
                    require(!reasons.is_empty(), "source-only scope needs a reason")?;
                }
            }
            Event::Unretired(unretired) => {
                require(!self.applying, "unretired data after operations began")?;
                require(!unretired.files.is_empty(), "unretired data names no file")?;
                require(
                    unretired.detail.is_none() || unretired.reason == ReasonCode::SourceOnly,
                    "only source_only has a detail",
                )?;
                require(
                    (unretired.equality == Equality::Extents)
                        == (unretired.reason == ReasonCode::AlreadyShared),
                    "exactly the already shared are equal by extents",
                )?;
                let by_checksum = match unretired.equality {
                    Equality::Csum => Some(true),
                    Equality::Confirmed | Equality::Unconfirmed => Some(false),
                    Equality::Extents | Equality::SizeOnly => None,
                };
                require(
                    by_checksum.is_none() || by_checksum == self.strong_checksum,
                    "equality evidence disagrees with the checksum algorithm",
                )?;
                if unretired.equality == Equality::SizeOnly {
                    require(
                        matches!(
                            unretired.reason,
                            ReasonCode::NoDestination | ReasonCode::Shared
                        ) && unretired.allocation.is_none(),
                        "only sets without a destination go uncompared",
                    )?;
                }
                require(
                    unretired.duplicated_bytes.is_none()
                        == (unretired.equality == Equality::SizeOnly),
                    "duplicated bytes are known exactly when contents were compared",
                )?;
                if let Some(duplicated) = unretired.duplicated_bytes {
                    require(
                        duplicated != 0
                            && (unretired.bytes.basis == ByteBasis::Allocation
                                || duplicated <= unretired.bytes.bytes),
                        "duplicated bytes must be positive and within the data",
                    )?;
                }
                match &unretired.allocation {
                    Some(allocation) => {
                        require(mode == Mode::Root, "allocation identity needs root mode")?;
                        require(
                            unretired.bytes.basis == ByteBasis::Allocation
                                && unretired.bytes.bytes == allocation.disk_num_bytes
                                && allocation.disk_num_bytes != 0,
                            "unretired bytes disagree with the allocation",
                        )?;
                        // Disjoint from candidates: not retired, not twice.
                        require(
                            self.destination_allocations
                                .insert((allocation.disk_bytenr, allocation.generation)),
                            "unretired allocation also appears elsewhere",
                        )?;
                    }
                    None => require(
                        unretired.bytes.basis == ByteBasis::Logical,
                        "unretired bytes without an allocation are logical",
                    )?,
                }
            }
            Event::Diagnostic(diagnostic) => {
                require(diagnostic.count > 0, "diagnostic count must be positive")?;
                require(diagnostic.errno != Some(0), "errno must be positive")?;
            }
            Event::Candidate(candidate) => {
                require(!self.applying, "candidate after operations began")?;
                require(
                    !self.groups.contains_key(&candidate.group_id),
                    "duplicate candidate group_id",
                )?;
                require(!candidate.actions.is_empty(), "candidate has no actions")?;
                let basis = if mode == Mode::Root {
                    ByteBasis::Allocation
                } else {
                    ByteBasis::Logical
                };
                require(
                    candidate.predicted_retired_bytes.basis == basis,
                    "estimate basis disagrees with mode",
                )?;
                let allocation_bytes = match (&candidate.allocations, mode) {
                    (Allocations::Known { allocations }, Mode::Root) => {
                        require(!allocations.is_empty(), "candidate has no allocations")?;
                        let mut bytes = 0;
                        for allocation in allocations {
                            require(
                                allocation.disk_num_bytes != 0,
                                "allocation size must be positive",
                            )?;
                            require(
                                self.destination_allocations
                                    .insert((allocation.disk_bytenr, allocation.generation)),
                                "destination allocation appears in multiple retirement entries",
                            )?;
                            add(&mut bytes, allocation.disk_num_bytes)?;
                        }
                        require(
                            bytes == candidate.predicted_retired_bytes.bytes,
                            "retirement estimate disagrees with allocations",
                        )?;
                        Some(bytes)
                    }
                    (
                        Allocations::Unknown {
                            reason: ReasonCode::Unprivileged,
                        },
                        Mode::Unprivileged,
                    ) => None,
                    _ => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "allocation knowledge disagrees with mode",
                        ));
                    }
                };
                let mut actions = BTreeMap::new();
                for action in &candidate.actions {
                    let length = action.destination.length;
                    require(
                        length != 0 && action.source.length == length,
                        "candidate range lengths must be equal and positive",
                    )?;
                    require(
                        action.source.offset.checked_add(length).is_some()
                            && action.destination.offset.checked_add(length).is_some(),
                        "candidate range overflows u64",
                    )?;
                    require(
                        action.source.offset + length <= action.source.size
                            && action.destination.offset + length <= action.destination.size,
                        "candidate range ends past its file's size",
                    )?;
                    require(
                        actions.insert(action.action_id, length).is_none(),
                        "duplicate action_id",
                    )?;
                    add(&mut self.candidate_bytes, length)?;
                    add(&mut self.action_count, 1)?;
                    let strong = matches!(action.evidence, Evidence::Csum);
                    require(
                        self.strong_checksum == Some(strong),
                        "evidence disagrees with the checksum algorithm",
                    )?;
                    if strong {
                        add(&mut self.unconfirmed_actions, 1)?;
                    }
                }
                add(&mut self.group_count, 1)?;
                add(
                    &mut self.predicted_bytes,
                    candidate.predicted_retired_bytes.bytes,
                )?;
                self.groups.insert(
                    candidate.group_id,
                    Some(PendingGroup {
                        actions,
                        allocation_bytes,
                    }),
                );
            }
            Event::Operation(operation) => {
                require(intent == Intent::Apply, "operation in report-only run")?;
                let expected = self
                    .groups
                    .get_mut(&operation.group_id)
                    .and_then(Option::take)
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "operation has unknown or completed group_id",
                        )
                    })?;
                require(
                    expected.actions.len() == operation.actions.len(),
                    "operation must account for every candidate action",
                )?;
                let mut remaining = expected.actions;
                for action in &operation.actions {
                    let length = remaining.remove(&action.action_id).ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "operation has unknown or duplicate action_id",
                        )
                    })?;
                    require(
                        action
                            .deduped_bytes
                            .checked_add(action.unknown_bytes)
                            .is_some_and(|bytes| bytes <= length),
                        "operation exceeds requested bytes",
                    )?;
                    if action.outcome == Outcome::Ok {
                        require(
                            action.deduped_bytes + action.unknown_bytes == length,
                            "ok action must account for every requested byte",
                        )?;
                        require(action.errno.is_none(), "ok action cannot have errno")?;
                    }
                    require(action.errno != Some(0), "errno must be positive")?;
                    require(
                        action.unknown_bytes == 0 || action.reason.is_some(),
                        "unknown remap bytes need a reason",
                    )?;
                    if matches!(action.outcome, Outcome::Different | Outcome::Skipped) {
                        require(
                            action.deduped_bytes == 0 && action.unknown_bytes == 0,
                            "different/skipped action cannot have remapped bytes",
                        )?;
                    }
                    require(
                        action.outcome == Outcome::Ok || action.reason.is_some(),
                        "unsuccessful action needs a reason",
                    )?;
                    add(&mut self.deduped_bytes, action.deduped_bytes)?;
                    add(&mut self.unknown_bytes, action.unknown_bytes)?;
                }
                // Retirement is observed (or unknown) once anything may have
                // been remapped; a group that remapped nothing has none.
                let not_attempted = matches!(
                    operation.retirement.retired_bytes,
                    ObservedBytes::NotApplicable {
                        reason: ReasonCode::NotAttempted
                    }
                );
                let remapped = operation
                    .actions
                    .iter()
                    .any(|action| action.deduped_bytes != 0 || action.unknown_bytes != 0);
                require(
                    !matches!(
                        operation.retirement.retired_bytes,
                        ObservedBytes::NotApplicable { .. }
                    ) || (not_attempted && !remapped),
                    "apply retirement must be observed or unknown",
                )?;
                require(
                    !not_attempted || operation.retirement.pending_bytes == 0,
                    "unattempted retirement cannot be pending",
                )?;
                if mode == Mode::Unprivileged && !not_attempted {
                    require(
                        matches!(
                            operation.retirement.retired_bytes,
                            ObservedBytes::Unknown {
                                known_bytes: 0,
                                reason: ReasonCode::Unprivileged
                            }
                        ),
                        "unprivileged retirement is unknown",
                    )?;
                    require(
                        operation.retirement.pending_bytes == 0,
                        "unprivileged pending allocations are not observable",
                    )?;
                }
                if let Some(bound) = expected.allocation_bytes {
                    require(
                        observed(&operation.retirement.retired_bytes)
                            .checked_add(operation.retirement.pending_bytes)
                            .is_some_and(|bytes| bytes <= bound),
                        "observed retirement exceeds candidate allocations",
                    )?;
                }
                match operation.outcome() {
                    GroupOutcome::Ok => {}
                    GroupOutcome::Stopped => add(&mut self.groups_stopped, 1)?,
                    GroupOutcome::Failed => add(&mut self.groups_failed, 1)?,
                }
                add(
                    &mut self.retired_bytes,
                    observed(&operation.retirement.retired_bytes),
                )?;
                add(&mut self.pending_bytes, operation.retirement.pending_bytes)?;
                self.retirement_unknown |= matches!(
                    operation.retirement.retired_bytes,
                    ObservedBytes::Unknown { .. }
                );
                self.applying = true;
            }
            Event::RunFinished(finish) => {
                let totals = &finish.totals;
                require(
                    totals.groups_failed == self.groups_failed
                        && totals.groups_stopped == self.groups_stopped,
                    "failed or stopped group total disagrees with operations",
                )?;
                require(
                    totals.groups_stopped == 0 || finish.completion != Completion::Completed,
                    "only a stopped run leaves groups stopped",
                )?;
                let basis = match mode {
                    Mode::Root => ByteBasis::Allocation,
                    Mode::Unprivileged => ByteBasis::Logical,
                };
                require(
                    totals.predicted_retired_bytes.bytes == self.predicted_bytes
                        && totals.predicted_retired_bytes.basis == basis,
                    "predicted total disagrees with candidates",
                )?;
                for completeness in [&finish.coverage, &finish.knowledge] {
                    match completeness {
                        Completeness::Complete => {}
                        Completeness::Limited { reasons } => require(
                            !reasons.is_empty() && reasons.iter().all(|r| r.is_limit()),
                            "limited coverage needs reasons that are all policy limits",
                        )?,
                        Completeness::Incomplete { reasons } => require(
                            reasons.iter().any(|r| !r.is_limit()),
                            "incompleteness needs a reason that is not a policy limit",
                        )?,
                    }
                }
                require(
                    !matches!(finish.knowledge, Completeness::Limited { .. }),
                    "knowledge is complete or incomplete, never limited",
                )?;
                require(
                    (finish.completion == Completion::Interrupted) == finish.interruption.is_some(),
                    "interruption disagrees with completion",
                )?;
                require(
                    self.cache_ready != matches!(finish.cache, CacheSave::Unused),
                    "cache outcome disagrees with run_started",
                )?;
                require(
                    self.sampling != matches!(finish.sampling, SamplingSummary::Disabled),
                    "partial matching outcome disagrees with run_started",
                )?;
                require(
                    totals.candidate_bytes == self.candidate_bytes,
                    "candidate total disagrees with events",
                )?;
                require(
                    totals.deduped_bytes == self.deduped_bytes
                        && totals.unknown_bytes == self.unknown_bytes,
                    "dedupe totals disagree with operations",
                )?;
                require(
                    observed(&totals.retired_bytes) == self.retired_bytes
                        && totals.pending_retired_bytes == self.pending_bytes,
                    "retirement totals disagree with operations",
                )?;
                if intent == Intent::ReportOnly {
                    require(
                        matches!(
                            totals.retired_bytes,
                            ObservedBytes::NotApplicable {
                                reason: ReasonCode::ReportOnly
                            }
                        ),
                        "report-only retirement is not applicable",
                    )?;
                } else if mode == Mode::Unprivileged {
                    require(
                        matches!(
                            totals.retired_bytes,
                            ObservedBytes::Unknown {
                                known_bytes: 0,
                                reason: ReasonCode::Unprivileged
                            }
                        ),
                        "unprivileged retirement is unknown",
                    )?;
                } else {
                    require(
                        !matches!(totals.retired_bytes, ObservedBytes::NotApplicable { .. }),
                        "apply retirement must be observed or unknown",
                    )?;
                }
                require(
                    !self.retirement_unknown
                        || matches!(totals.retired_bytes, ObservedBytes::Unknown { .. }),
                    "unknown retirement lost from totals",
                )?;
                let pending = intent == Intent::Apply && self.groups.values().any(Option::is_some);
                require(
                    finish.completion != Completion::Completed || !pending,
                    "completed apply requires an operation for every candidate",
                )?;
                if finish.knowledge.is_complete() {
                    require(
                        !pending,
                        "complete knowledge requires an operation for every candidate",
                    )?;
                    require(
                        finish.completion == Completion::Completed
                            && !finish.coverage.is_incomplete(),
                        "complete knowledge requires completed execution and coverage",
                    )?;
                    require(
                        totals.unknown_bytes == 0
                            && totals.pending_retired_bytes == 0
                            && !matches!(totals.retired_bytes, ObservedBytes::Unknown { .. }),
                        "complete knowledge cannot contain unknown or pending bytes",
                    )?;
                }
                self.finished = true;
            }
        }
        Ok(())
    }
}
