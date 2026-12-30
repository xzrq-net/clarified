use std::collections::{BTreeMap, BTreeSet};

use super::*;

/// What is wrong with an event.
type Result<T = ()> = std::result::Result<T, &'static str>;

/// Checks a stream against the contract (schema.md): order of events, ids,
/// ranges, and that every total is the sum of its parts. It keeps every group,
/// so the binary runs it only in debug builds, as the tests do; it can't tell
/// whether what a producer claims is true of the filesystem.
#[derive(Default)]
pub struct Checker {
    start: Option<(Intent, Mode)>,
    /// `run_started` said that data may be copied.
    copying: bool,
    /// `run_started` reported a usable cache.
    cache_ready: bool,
    /// `run_started` enabled partial matching (sampling).
    sampling: bool,
    finished: bool,
    applying: bool,
    // Retain IDs even after completion to reject duplicates. Pending groups
    // keep lengths so terminal operation accounting can be checked.
    groups: BTreeMap<u64, Option<PendingGroup>>,
    destination_allocations: BTreeSet<(u64, u64)>,
    subvolumes: BTreeSet<u64>,
    candidate_bytes: u64,
    predicted_bytes: u64,
    predicted_written: u64,
    written_bytes: u64,
    deduped_bytes: u64,
    unknown_bytes: u64,
    retired_bytes: u64,
    pending_bytes: u64,
    retirement_unknown: bool,
    groups_failed: u64,
    groups_skipped: u64,
    groups_stopped: u64,
}

struct PendingGroup {
    actions: BTreeMap<u64, u64>,
    allocation_bytes: Option<u64>,
    written_bytes: u64,
}

fn require(condition: bool, message: &'static str) -> Result {
    if condition { Ok(()) } else { Err(message) }
}

fn add(total: &mut u64, value: u64) -> Result {
    *total = total
        .checked_add(value)
        .ok_or("event byte/count total overflows u64")?;
    Ok(())
}

fn observed(bytes: &ObservedBytes) -> u64 {
    match bytes {
        ObservedBytes::Known { bytes } => *bytes,
        ObservedBytes::Unknown { known_bytes, .. } => *known_bytes,
        ObservedBytes::NotApplicable { .. } => 0,
    }
}

impl Checker {
    /// Takes the next event, or says what is wrong with it.
    pub fn accept(&mut self, event: &Event) -> Result {
        require(!self.finished, "event after run_finished")?;
        if let Event::RunStarted(start) = event {
            require(self.start.is_none(), "duplicate run_started")?;
            require(
                start.schema_version == SCHEMA_VERSION,
                "unsupported schema version",
            )?;
            if start.mode == Mode::Unprivileged {
                require(
                    start.policies.whole_files,
                    "unprivileged mode requires whole-file policy",
                )?;
                require(
                    start.policies.copy_rest.is_none(),
                    "unprivileged mode can't copy",
                )?;
            }
            require(
                start.filesystem.block_size.is_power_of_two(),
                "block size must be a power of two",
            )?;
            if let Sampling::Enabled {
                bucket_limit,
                per_file_limit,
                index_entries,
                ..
            } = start.sampling
            {
                require(
                    bucket_limit != 0 && per_file_limit != 0 && index_entries != 0,
                    "sampling parameters must be positive",
                )?;
            }
            let sampling = matches!(start.sampling, Sampling::Enabled { .. });
            require(
                sampling != start.policies.whole_files,
                "partial matching (sampling) disagrees with the whole-file policy",
            )?;
            self.sampling = sampling;
            self.copying = start.policies.copy_rest.is_some();
            self.start = Some((start.intent, start.mode));
            self.cache_ready = matches!(start.cache, Cache::Ready { .. });
            return Ok(());
        }
        let (intent, mode) = self.start.ok_or("run_started must be first")?;
        match event {
            Event::RunStarted(_) => unreachable!(),
            Event::Progress(progress) => {
                // Apply-phase progress means the plan is complete.
                if matches!(progress.phase, Phase::Apply) {
                    require(intent == Intent::Apply, "apply progress in report-only run")?;
                    self.applying = true;
                }
            }
            Event::Subvolume(subvolume) => {
                require(
                    self.subvolumes.insert(subvolume.id),
                    "subvolume reported twice",
                )?;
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
                require(
                    unretired.copy_cost.is_some() == (unretired.reason == ReasonCode::CopyCost)
                        && (self.copying || unretired.copy_cost.is_none()),
                    "exactly copy_cost has one, and only when copying",
                )?;
                require(
                    unretired.metadata_bytes.is_some()
                        == (unretired.reason == ReasonCode::Metadata)
                        && unretired
                            .metadata_bytes
                            .is_none_or(|n| n >= unretired.bytes.bytes),
                    "exactly metadata has a cost in it, and no less than is freed",
                )?;
                if let Some(cost) = &unretired.copy_cost {
                    let layout = (cost.pieces.unwrap_or(0).checked_mul(128 << 10))
                        .and_then(|b| b.checked_add(cost.metadata_bytes.unwrap_or(0)));
                    let total = (cost.written_bytes.checked_mul(2))
                        .and_then(|b| b.checked_add(layout?))
                        .ok_or("copy cost overflows u64")?;
                    require(
                        cost.pieces.is_some() == cost.metadata_bytes.is_some()
                            && cost.written_bytes != 0
                            && cost.total_bytes == total
                            && total > unretired.bytes.bytes,
                        "copy cost must be its parts' sum, and more than is freed",
                    )?;
                }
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
                        return Err("known allocations disagree with mode");
                    }
                };
                let copies = candidate.actions.iter().any(|a| a.source.is_none());
                let written = candidate.predicted_written_bytes;
                require(
                    copies == (written != 0) && (self.copying || !copies),
                    "bytes are written for exactly the actions without a source, if allowed",
                )?;
                require(
                    !copies || written <= candidate.predicted_retired_bytes.bytes / 2,
                    "no more is written than half of what is freed",
                )?;
                add(&mut self.predicted_written, written)?;
                let mut actions = BTreeMap::new();
                for action in &candidate.actions {
                    let length = action.destination.length;
                    for range in action.source.iter().chain([&action.destination]) {
                        require(
                            length != 0 && range.length == length,
                            "candidate range lengths must be equal and positive",
                        )?;
                        let end = (range.offset.checked_add(length))
                            .ok_or("candidate range overflows u64")?;
                        require(
                            end <= range.size,
                            "candidate range ends past its file's size",
                        )?;
                    }
                    require(
                        actions.insert(action.action_id, length).is_none(),
                        "duplicate action_id",
                    )?;
                    add(&mut self.candidate_bytes, length)?;
                }
                add(
                    &mut self.predicted_bytes,
                    candidate.predicted_retired_bytes.bytes,
                )?;
                self.groups.insert(
                    candidate.group_id,
                    Some(PendingGroup {
                        actions,
                        allocation_bytes,
                        written_bytes: written,
                    }),
                );
            }
            Event::Operation(operation) => {
                require(intent == Intent::Apply, "operation in report-only run")?;
                let expected = self
                    .groups
                    .get_mut(&operation.group_id)
                    .and_then(Option::take)
                    .ok_or("operation has unknown or completed group_id")?;
                require(
                    expected.actions.len() == operation.actions.len(),
                    "operation must account for every candidate action",
                )?;
                let mut remaining = expected.actions;
                for action in &operation.actions {
                    let length = remaining
                        .remove(&action.action_id)
                        .ok_or("operation has unknown or duplicate action_id")?;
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
                    operation.written_bytes <= expected.written_bytes
                        && (remapped || operation.written_bytes == 0),
                    "more written than planned, or for nothing",
                )?;
                add(&mut self.written_bytes, operation.written_bytes)?;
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
                    GroupOutcome::Skipped => add(&mut self.groups_skipped, 1)?,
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
                        && totals.groups_skipped == self.groups_skipped
                        && totals.groups_stopped == self.groups_stopped,
                    "failed, skipped or stopped group total disagrees with operations",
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
                require(
                    totals.predicted_written_bytes == self.predicted_written
                        && totals.written_bytes == self.written_bytes,
                    "written totals disagree with candidates or operations",
                )?;
                match &finish.coverage {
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
                require(
                    self.retirement_unknown
                        || mode == Mode::Unprivileged
                        || finish.completion != Completion::Completed
                        || !matches!(totals.retired_bytes, ObservedBytes::Unknown { .. }),
                    "retirement total unknown, though every operation's is known",
                )?;
                let pending = intent == Intent::Apply && self.groups.values().any(Option::is_some);
                require(
                    finish.completion != Completion::Completed || !pending,
                    "completed apply requires an operation for every candidate",
                )?;
                self.finished = true;
            }
        }
        Ok(())
    }
}
