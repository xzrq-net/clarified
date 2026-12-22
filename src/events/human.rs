use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Write},
    rc::Rc,
};

use super::{
    human_format::{bytes, count, lower_bound_bytes, reason, reasons, skipped},
    jsonl::poisoning,
    path::escape_text,
    *,
};

/// The CLI decides whether stderr is a terminal. Redirected output defaults to
/// no progress; verbosity controls plan detail and per-file skip diagnostics.
#[derive(Clone, Copy, Debug, Default)]
pub struct HumanOptions {
    pub verbose: bool,
    pub stderr_is_tty: bool,
}

/// How many of each kind of thing that grows with the filesystem are shown
/// unless verbose: pairs of files, groups, diagnostics of one
/// reason, and failed groups.
const SHOWN: usize = 10;
/// The same for ranges within one pair.
const SHOWN_RANGES: usize = 4;
/// The same for subvolumes: more of one kind are summed up in a line.
const SHOWN_SUBVOLUMES: usize = 5;

/// Status, scan summary, plan and results on stdout; diagnostics and optional
/// updating progress on stderr. Any error poisons the renderer, as with Jsonl.
/// Unless verbose, the output's length doesn't depend on how large the
/// filesystem is.
pub struct Human<O, E> {
    stdout: O,
    stderr: E,
    options: HumanOptions,
    poisoned: bool,
    intent: Intent,
    mode: Mode,
    whole_files: bool,
    plan_shown: bool,
    progress_active: bool,
    last_progress: Option<Progress>,
    group_count: u64,
    candidate_bytes: u64,
    predicted_bytes: u64,
    unconfirmed_actions: u64,
    // Default output retains only the ten largest groups, not the whole plan.
    displayed_groups: Vec<Candidate>,
    /// With partial matching: the plan by (destination, source) file.
    pairs: BTreeMap<FilePair, Pair>,
    /// The paths of the plan, each kept once.
    paths: BTreeSet<Rc<str>>,
    /// When applying: what to say of each group without a result yet.
    pending: BTreeMap<u64, PendingGroup>,
    /// Failed groups: which files and why.
    failures: Vec<String>,
    failed_groups: u64,
    applied_groups: u64,
    retirement_shortfall: u64,
    failed_reasons: BTreeSet<ReasonCode>,
    uncertain_reasons: BTreeSet<ReasonCode>,
    skips: BTreeMap<ReasonCode, u64>,
    /// Diagnostics naming a file, by reason: how many were shown, and how many
    /// not.
    about_files: BTreeMap<ReasonCode, (usize, u64)>,
    unretired: BTreeMap<(Section, ReasonCode, Option<ReasonCode>), UnretiredSummary>,
    /// Every (destination, source) pair of files the plan touches.
    file_pairs: BTreeSet<FilePair>,
    /// Subvolumes not yet shown (unless verbose, that waits for the scan's end):
    /// (id, location, why source only).
    subvolumes: Vec<(u64, String, Option<String>)>,
    /// Groups the run stopped before finishing, and how many of those had
    /// remapped part of their data.
    stopped_groups: u64,
    partly_applied: u64,
    /// The scan was interrupted, so nothing was planned.
    unplanned: bool,
}

/// (Destination, source).
type FilePair = (Rc<str>, Rc<str>);

struct PendingGroup {
    predicted: u64,
    /// By action.
    files: Vec<FilePair>,
}

/// Unretired records of one section and reason; the records themselves
/// only if verbose.
#[derive(Default)]
struct UnretiredSummary {
    count: u64,
    bytes: u64,
    /// Of which duplicated (`Unretired::duplicated_bytes`, where known).
    duplicated: u64,
    files: u64,
    records: Vec<Unretired>,
}

/// Where the plan shows an unretired record: by what is known of equality.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Section {
    /// Equal, and not retired: a shortfall with a reason.
    Equal,
    /// Equal checksums, not confirmed: nothing could be retired anyway.
    Unconfirmed,
    /// Already sharing their data: nothing to gain.
    Shared,
    /// Same size, never compared: nothing could be retired anyway.
    NotCompared,
}

impl Section {
    fn of(equality: Equality) -> Section {
        match equality {
            Equality::Csum | Equality::Confirmed => Section::Equal,
            Equality::Unconfirmed => Section::Unconfirmed,
            Equality::Extents => Section::Shared,
            Equality::SizeOnly => Section::NotCompared,
        }
    }
}

impl<O: Write, E: Write> Human<O, E> {
    pub fn new(stdout: O, stderr: E, options: HumanOptions) -> Self {
        Self {
            stdout,
            stderr,
            options,
            poisoned: false,
            intent: Intent::ReportOnly,
            mode: Mode::Root,
            whole_files: false,
            plan_shown: false,
            progress_active: false,
            last_progress: None,
            group_count: 0,
            candidate_bytes: 0,
            predicted_bytes: 0,
            unconfirmed_actions: 0,
            displayed_groups: Vec::new(),
            pairs: BTreeMap::new(),
            paths: BTreeSet::new(),
            pending: BTreeMap::new(),
            failures: Vec::new(),
            failed_groups: 0,
            applied_groups: 0,
            retirement_shortfall: 0,
            failed_reasons: BTreeSet::new(),
            uncertain_reasons: BTreeSet::new(),
            skips: BTreeMap::new(),
            about_files: BTreeMap::new(),
            unretired: BTreeMap::new(),
            file_pairs: BTreeSet::new(),
            subvolumes: Vec::new(),
            stopped_groups: 0,
            partly_applied: 0,
            unplanned: false,
        }
    }

    pub fn emit(&mut self, event: &Event) -> io::Result<()> {
        let mut poisoned = self.poisoned;
        let result = poisoning(&mut poisoned, || self.render(event));
        self.poisoned = poisoned;
        result
    }

    pub fn into_inner(self) -> (O, E) {
        (self.stdout, self.stderr)
    }

    fn render(&mut self, event: &Event) -> io::Result<()> {
        match event {
            Event::RunStarted(start) => {
                self.intent = start.intent;
                self.mode = start.mode;
                self.whole_files = start.policies.whole_files;
                self.status(start)?;
            }
            Event::Progress(progress) => {
                self.last_progress = Some(progress.clone());
                // The plan is complete once applying starts: show it before
                // the work rather than after.
                let applying = matches!(progress.phase, Phase::Apply | Phase::Verify);
                if applying {
                    self.plan()?;
                }
                if self.options.stderr_is_tty {
                    write!(self.stderr, "\r\x1b[2K{}", phase(progress.phase))?;
                    if applying {
                        let done = progress.groups_done;
                        write!(self.stderr, ": {done} of {} groups", self.group_count)?;
                    } else {
                        match progress.pass {
                            Some(p) => {
                                let what = match progress.phase {
                                    Phase::Confirm => "ranges",
                                    _ => "files",
                                };
                                write!(
                                    self.stderr,
                                    ": {} of {} {what}, {} of {}",
                                    p.files,
                                    p.files_total,
                                    bytes(p.bytes),
                                    bytes(p.bytes_total)
                                )?;
                            }
                            None => write!(
                                self.stderr,
                                ": {}, {}",
                                count(progress.files_scanned, "file", "files"),
                                bytes(progress.bytes_scanned)
                            )?,
                        }
                        if progress.bytes_read != 0 {
                            write!(self.stderr, " ({} read)", bytes(progress.bytes_read))?;
                        }
                    }
                    self.progress_active = true;
                }
            }
            Event::Subvolume(subvolume) => {
                let why = match &subvolume.access {
                    Access::SourceAndDestination => None,
                    Access::SourceOnly { reasons } => {
                        let each = reasons.iter().map(|&code| match code {
                            ReasonCode::ReadonlySubvolume => "read-only".to_owned(),
                            code => reason(code),
                        });
                        Some(each.collect::<Vec<_>>().join(", "))
                    }
                };
                let location = subvolume.location.to_string();
                self.subvolumes.push((subvolume.id, location, why));
                if self.options.verbose {
                    self.clear_progress()?;
                    self.flush_subvolumes()?;
                }
            }
            Event::Unretired(unretired) => {
                let section = Section::of(unretired.equality);
                let key = (section, unretired.reason, unretired.detail);
                let entry = self.unretired.entry(key).or_default();
                entry.count += 1;
                entry.bytes = entry.bytes.saturating_add(unretired.bytes.bytes);
                let duplicated = unretired.duplicated_bytes.unwrap_or(0);
                entry.duplicated = entry.duplicated.saturating_add(duplicated);
                entry.files = entry.files.saturating_add(unretired.files.len() as u64);
                if self.options.verbose {
                    entry.records.push(unretired.clone());
                }
            }
            Event::Diagnostic(diagnostic) => self.diagnostic(diagnostic)?,
            Event::Candidate(candidate) => self.candidate(candidate),
            Event::Operation(operation) => {
                self.plan()?;
                self.record_operation(operation);
            }
            Event::RunFinished(finish) => {
                self.clear_progress()?;
                // An interrupted scan stops before planning: an empty plan
                // is no conclusion then.
                self.unplanned = !self.plan_shown
                    && matches!(
                        &finish.coverage,
                        Completeness::Incomplete { reasons } if reasons.contains(&ReasonCode::Interrupted)
                    );
                self.plan()?;
                self.hidden_diagnostics()?;
                self.skip_summary()?;
                self.results(finish)?;
            }
        }
        self.stdout.flush()?;
        self.stderr.flush()
    }

    fn candidate(&mut self, candidate: &Candidate) {
        let predicted = candidate.predicted_retired_bytes.bytes;
        self.group_count += 1;
        self.predicted_bytes = self.predicted_bytes.saturating_add(predicted);
        let mut files = Vec::with_capacity(candidate.actions.len());
        for a in &candidate.actions {
            self.candidate_bytes = self.candidate_bytes.saturating_add(a.destination.length);
            self.unconfirmed_actions += u64::from(matches!(a.evidence, Evidence::Csum));
            let pair = (self.path(&a.destination), self.path(&a.source));
            self.file_pairs.insert(pair.clone());
            files.push(pair);
        }
        // With partial matching, a group within one pair of files is listed
        // under the pair; others stay groups.
        if !self.whole_files && files.windows(2).all(|w| w[0] == w[1]) {
            let pair = self.pairs.entry(files[0].clone()).or_default();
            pair.groups += 1;
            pair.estimate = pair.estimate.saturating_add(predicted);
            for action in &candidate.actions {
                pair.add(action);
            }
        } else {
            self.displayed_groups.push(candidate.clone());
            if !self.options.verbose {
                self.sort_groups();
                self.displayed_groups.truncate(SHOWN);
            }
        }
        if self.intent == Intent::Apply {
            let group = PendingGroup { predicted, files };
            self.pending.insert(candidate.group_id, group);
        }
    }

    fn path(&mut self, range: &FileRange) -> Rc<str> {
        let path = range.file.location.to_string();
        if let Some(known) = self.paths.get(path.as_str()) {
            return known.clone();
        }
        let path: Rc<str> = path.into();
        self.paths.insert(path.clone());
        path
    }

    fn clear_progress(&mut self) -> io::Result<()> {
        if self.progress_active {
            self.stderr.write_all(b"\r\x1b[2K")?;
            self.stderr.flush()?;
            self.progress_active = false;
        }
        Ok(())
    }

    fn diagnostic(&mut self, diagnostic: &Diagnostic) -> io::Result<()> {
        if diagnostic.kind == DiagnosticKind::Skip {
            let total = self.skips.entry(diagnostic.reason).or_default();
            *total = total.checked_add(diagnostic.count).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "skip count overflows u64")
            })?;
            if !self.options.verbose {
                return Ok(());
            }
        }
        if diagnostic.file.is_some() && !self.options.verbose {
            let (shown, hidden) = self.about_files.entry(diagnostic.reason).or_default();
            if *shown == SHOWN {
                *hidden = hidden.saturating_add(diagnostic.count);
                return Ok(());
            }
            *shown += 1;
        }
        self.clear_progress()?;
        let label = if diagnostic.kind == DiagnosticKind::Skip {
            "skipped"
        } else {
            match diagnostic.severity {
                Severity::Info => "info",
                Severity::Warning => "warning",
                Severity::Error => "error",
            }
        };
        write!(self.stderr, "{label}: ")?;
        if let Some(file) = &diagnostic.file {
            write!(self.stderr, "{}: ", file.location)?;
        }
        let message = if diagnostic.message.is_empty() {
            reason(diagnostic.reason)
        } else {
            escape_text(&diagnostic.message)
        };
        write!(self.stderr, "{message}")?;
        if diagnostic.count > 1 {
            write!(self.stderr, " ({} occurrences)", diagnostic.count)?;
        }
        if let Some(errno) = diagnostic.errno {
            write!(self.stderr, " (errno {errno})")?;
        }
        writeln!(self.stderr)
    }

    /// Counts the diagnostics about files that weren't shown.
    fn hidden_diagnostics(&mut self) -> io::Result<()> {
        for (&code, (_, hidden)) in &mut self.about_files {
            let hidden = std::mem::take(hidden);
            if hidden != 0 {
                let what = count(hidden, "more file", "more files");
                writeln!(self.stderr, "{what}: {} (-v lists them)", reason(code))?;
            }
        }
        Ok(())
    }

    fn skip_summary(&mut self) -> io::Result<()> {
        // Inline files are tiny and can't be shared, on every run: not
        // news unless verbose (reason_counts keeps the count).
        let shown = |code: &ReasonCode| self.options.verbose || *code != ReasonCode::Inline;
        let summaries = (self.skips.iter())
            .filter(|(code, _)| shown(code))
            .map(|(code, n)| skipped(*code, *n))
            .collect::<Vec<_>>();
        if !summaries.is_empty() {
            writeln!(
                self.stdout,
                "skipped: {}{}",
                summaries.join(", "),
                if self.options.verbose {
                    ""
                } else {
                    " (-v for details)"
                }
            )?;
        }
        Ok(())
    }

    fn sort_groups(&mut self) {
        self.displayed_groups.sort_by_key(|group| {
            (
                std::cmp::Reverse(group.predicted_retired_bytes.bytes),
                group.group_id,
            )
        });
    }

    /// Shows the subvolumes held back, those that may be destinations first:
    /// each if verbose or if there are few, else one summary line per kind.
    fn flush_subvolumes(&mut self) -> io::Result<()> {
        let mut by_why: BTreeMap<Option<String>, Vec<(u64, String)>> = BTreeMap::new();
        for (id, location, why) in self.subvolumes.drain(..) {
            by_why.entry(why).or_default().push((id, location));
        }
        for (why, held) in by_why {
            if self.options.verbose || held.len() <= SHOWN_SUBVOLUMES {
                let why = why.map_or(String::new(), |why| format!("  {why}: source only"));
                for (id, location) in &held {
                    writeln!(self.stdout, "subvolume   {id:<6} {location}{why}")?;
                }
                continue;
            }
            writeln!(
                self.stdout,
                "subvolumes  {}{}: {} … {} (-v lists them)",
                held.len(),
                why.map_or(String::new(), |why| format!(" {why}, source only")),
                held[0].1,
                held[held.len() - 1].1
            )?;
        }
        Ok(())
    }

    fn plan(&mut self) -> io::Result<()> {
        if self.plan_shown {
            return Ok(());
        }
        self.clear_progress()?;
        self.flush_subvolumes()?;
        self.hidden_diagnostics()?;
        writeln!(self.stdout)?;
        if let Some(progress) = &self.last_progress
            && (progress.files_scanned != 0
                || progress.bytes_scanned != 0
                || progress.bytes_read != 0)
        {
            write!(
                self.stdout,
                "scanned {}, {}",
                count(progress.files_scanned, "file", "files"),
                bytes(progress.bytes_scanned)
            )?;
            let mut extra = Vec::new();
            if progress.bytes_read != 0 {
                extra.push(format!("{} read", bytes(progress.bytes_read)));
            }
            if progress.cache_hits != 0 {
                extra.push(count(progress.cache_hits, "cache hit", "cache hits"));
            }
            if !extra.is_empty() {
                write!(self.stdout, " ({})", extra.join(", "))?;
            }
            writeln!(self.stdout)?;
        }
        if self.unplanned {
            writeln!(
                self.stdout,
                "plan: none: the scan was interrupted before planning"
            )?;
        } else if self.group_count == 0 {
            writeln!(self.stdout, "plan: nothing to dedupe")?;
        } else {
            let mut groups = count(self.group_count, "group", "groups");
            let pairs = self.file_pairs.len() as u64;
            if pairs != self.group_count {
                groups = format!("{} in {groups}", count(pairs, "file pair", "file pairs"));
            }
            let data = bytes(self.candidate_bytes);
            if self.mode == Mode::Root {
                writeln!(
                    self.stdout,
                    "plan: {groups} {} an estimated {} ({data} of file data)",
                    match self.intent {
                        Intent::ReportOnly => "would retire",
                        Intent::Apply => "to retire",
                    },
                    bytes(self.predicted_bytes)
                )?;
            } else {
                writeln!(
                    self.stdout,
                    "plan: {groups}, {data} of file data; retirement unknown (unprivileged mode)"
                )?;
            }
            let mut pairs: Vec<_> = self.pairs.iter().collect();
            pairs.sort_by_key(|(key, pair)| (std::cmp::Reverse((pair.estimate, pair.bytes)), *key));
            let shown = if self.options.verbose {
                pairs.len()
            } else {
                SHOWN
            };
            for ((destination, source), pair) in pairs.iter().take(shown) {
                pair.render(&mut self.stdout, destination, source, self.options.verbose)?;
            }
            if pairs.len() > shown {
                let hidden = pairs.len() - shown;
                writeln!(
                    self.stdout,
                    "  … and {} (-v for all)",
                    count(hidden as u64, "more pair of files", "more pairs of files")
                )?;
            }
            self.sort_groups();
            for group in &self.displayed_groups {
                render_group(
                    &mut self.stdout,
                    group,
                    self.whole_files,
                    self.options.verbose,
                )?;
            }
            let in_pairs: u64 = self.pairs.values().map(|p| p.groups).sum();
            let hidden = self.group_count - in_pairs - self.displayed_groups.len() as u64;
            if hidden != 0 {
                writeln!(self.stdout, "  … and {hidden} more (-v for all)")?;
            }
            if self.unconfirmed_actions != 0 {
                writeln!(
                    self.stdout,
                    "  {} matched by checksum only; not confirmed by reading",
                    count(self.unconfirmed_actions, "range", "ranges")
                )?;
            }
        }
        self.unretired_summary()?;
        self.displayed_groups = Vec::new();
        self.plan_shown = true;
        Ok(())
    }

    /// Why equal data stays duplicated, by reason; each case if verbose.
    /// Data already shared and sets never compared are not shortfalls, so
    /// they come after, on lines of their own.
    fn unretired_summary(&mut self) -> io::Result<()> {
        let root = self.mode == Mode::Root;
        let mut reasons: Vec<_> = self.unretired.iter().collect();
        reasons.sort_by_key(|((section, code, detail), summary)| {
            let size = (summary.duplicated, summary.bytes);
            (*section, std::cmp::Reverse(size), *code, *detail)
        });
        let mut heading = None;
        for (&(section, code, detail), summary) in reasons {
            let n = summary.count;
            let why = match (code, detail) {
                (ReasonCode::SourceOnly, Some(detail)) => {
                    format!("also referenced by source-only files ({})", reason(detail))
                }
                _ => reason(code),
            };
            // Sets left out before planning, or the plan's allocations.
            let what = match code {
                ReasonCode::NoDestination if section == Section::Unconfirmed => count(
                    n,
                    "set of files with matching checksums",
                    "sets of files with matching checksums",
                ),
                ReasonCode::NoDestination => count(n, "set of equal files", "sets of equal files"),
                _ if self.mode == Mode::Root => count(n, "allocation", "allocations"),
                _ => count(n, "file's data", "files' data"),
            };
            let title = match section {
                Section::Equal => Some("not retired, though equal data exists:"),
                Section::Unconfirmed => Some(
                    "not retired; checksums match, but no space could be freed, \
                     so contents were not compared:",
                ),
                Section::Shared | Section::NotCompared => None,
            };
            if let Some(title) = title
                && heading != Some(section)
            {
                writeln!(self.stdout, "{title}")?;
                heading = Some(section);
            }
            match section {
                Section::Equal | Section::Unconfirmed => writeln!(
                    self.stdout,
                    "  {}: {why}",
                    duplicated(summary.duplicated, summary.bytes, &what, root)
                )?,
                Section::Shared => writeln!(
                    self.stdout,
                    "already shared: {} ({} of copies that take no extra space)",
                    count(n, "set of equal files", "sets of equal files"),
                    bytes(summary.bytes)
                )?,
                Section::NotCompared => writeln!(
                    self.stdout,
                    "not compared: {} ({}): {}",
                    count(n, "set of same-size files", "sets of same-size files"),
                    count(summary.files, "file", "files"),
                    match code {
                        ReasonCode::Shared => {
                            "every one that may be a destination shares data with other \
                             files, so unprivileged mode can't tell what deduping would free"
                        }
                        _ => "none may be a destination (source-only, preallocated or shared)",
                    }
                )?,
            }
            // One line per set of files and blocker, however many
            // allocations (a compressed file has one per 128 KiB).
            // Keyed by every file, shown by the first four.
            type Set = (Vec<Vec<u8>>, Option<Vec<u8>>);
            let mut sets: BTreeMap<Set, (String, Option<String>, u64, u64, u64)> = BTreeMap::new();
            for record in &summary.records {
                let key = (
                    record.files.iter().map(|f| f.location.0.clone()).collect(),
                    record.blocker.as_ref().map(|b| b.location.0.clone()),
                );
                let entry = sets.entry(key).or_insert_with(|| {
                    let mut files: Vec<String> = (record.files.iter().take(4))
                        .map(|f| f.location.to_string())
                        .collect();
                    if record.files.len() > 4 {
                        files.push(format!("… {} more", record.files.len() - 4));
                    }
                    let blocker = record.blocker.as_ref().map(|b| b.location.to_string());
                    (files.join(", "), blocker, 0, 0, 0)
                });
                entry.2 += 1;
                entry.3 = entry.3.saturating_add(record.bytes.bytes);
                entry.4 = (entry.4).saturating_add(record.duplicated_bytes.unwrap_or(0));
            }
            for (files, blocker, records, total, dup) in sets.into_values() {
                write!(self.stdout, "    {files}")?;
                if section != Section::NotCompared {
                    if records > 1 && !matches!(code, ReasonCode::NoDestination) {
                        let what = if self.mode == Mode::Root {
                            count(records, "allocation", "allocations")
                        } else {
                            count(records, "file's data", "files' data")
                        };
                        write!(self.stdout, "  {}", duplicated(dup, total, &what, root))?;
                    } else if dup != total
                        && matches!(section, Section::Equal | Section::Unconfirmed)
                    {
                        let one = if root {
                            "an allocation"
                        } else {
                            "a file's data"
                        };
                        write!(self.stdout, "  {}", duplicated(dup, total, one, root))?;
                    } else {
                        write!(self.stdout, "  {}", bytes(total))?;
                    }
                }
                if let Some(blocker) = blocker {
                    write!(self.stdout, ", held by {blocker}")?;
                }
                writeln!(self.stdout)?;
            }
        }
        Ok(())
    }

    fn record_operation(&mut self, operation: &Operation) {
        let Some(group) = self.pending.remove(&operation.group_id) else {
            return;
        };
        match operation.outcome() {
            GroupOutcome::Stopped => {
                self.stopped_groups += 1;
                let remapped = (operation.actions.iter())
                    .any(|a| a.deduped_bytes != 0 || a.unknown_bytes != 0);
                self.partly_applied += u64::from(remapped);
            }
            GroupOutcome::Failed => {
                self.failed_groups += 1;
                let failed = (operation.actions.iter().zip(&group.files))
                    .filter(|(a, _)| a.outcome != Outcome::Ok)
                    .filter_map(|(a, files)| Some((a.reason?, files)));
                // The first that isn't only a consequence of another.
                let cause = (failed.clone())
                    .find(|(code, _)| *code != ReasonCode::GroupStopped)
                    .or(failed.clone().next());
                // A check of the whole group fails every range in it, so the
                // first is not necessarily the one at fault.
                let alike = failed
                    .clone()
                    .filter(|(c, _)| Some(*c) == cause.map(|c| c.0));
                let more = match alike.count() as u64 {
                    0 | 1 => String::new(),
                    n => format!(" and {}", count(n - 1, "more range", "more ranges")),
                };
                self.failed_reasons.extend(failed.map(|(code, _)| code));
                if let Some((code, (destination, source))) = cause
                    && (self.options.verbose || self.failures.len() < SHOWN)
                {
                    let failure = format!("{destination} ← {source}{more}: {}", reason(code));
                    self.failures.push(failure);
                }
            }
            GroupOutcome::Ok => {}
        }
        let all_ok = operation
            .actions
            .iter()
            .all(|action| action.outcome == Outcome::Ok);
        if all_ok {
            if operation
                .actions
                .iter()
                .all(|action| action.unknown_bytes == 0)
            {
                self.applied_groups += 1;
            }
            if self.mode == Mode::Root
                && let ObservedBytes::Known { bytes } = operation.retirement.retired_bytes
            {
                let seen = bytes.saturating_add(operation.retirement.pending_bytes);
                self.retirement_shortfall += group.predicted.saturating_sub(seen);
            }
        }
        for action in &operation.actions {
            if let Some(reason) = action.reason
                && action.unknown_bytes != 0
            {
                self.uncertain_reasons.insert(reason);
            }
        }
    }

    fn results(&mut self, finish: &RunFinished) -> io::Result<()> {
        if self.intent == Intent::Apply {
            let mut parts = Vec::new();
            if self.applied_groups != 0 {
                parts.push(format!(
                    "{} applied",
                    count(self.applied_groups, "group", "groups")
                ));
            }
            if finish.totals.deduped_bytes != 0 {
                parts.push(format!("{} deduped", bytes(finish.totals.deduped_bytes)));
            }
            match &finish.totals.retired_bytes {
                ObservedBytes::Known { bytes: value } if *value != 0 => {
                    parts.push(format!("{} retired", bytes(*value)))
                }
                ObservedBytes::Unknown {
                    known_bytes,
                    reason: code,
                } => {
                    if *known_bytes != 0 {
                        parts.push(format!(
                            "at least {} retired",
                            lower_bound_bytes(*known_bytes)
                        ));
                    }
                    parts.push(format!("retirement unknown ({})", reason(*code)));
                }
                _ => {}
            }
            if parts.is_empty() {
                parts.push(
                    if self.unplanned {
                        "nothing applied: the scan was interrupted before planning"
                    } else if self.group_count == 0 {
                        "nothing to dedupe"
                    } else {
                        "no remaps confirmed"
                    }
                    .into(),
                );
            }
            writeln!(
                self.stdout,
                "{}: {}",
                if finish.completion == Completion::Completed {
                    "done"
                } else {
                    "stopped"
                },
                parts.join(", ")
            )?;
            if finish.totals.groups_failed != 0 {
                writeln!(
                    self.stdout,
                    "failed: {} ({})",
                    count(finish.totals.groups_failed, "group", "groups"),
                    reasons(&self.failed_reasons)
                )?;
                for failure in &self.failures {
                    writeln!(self.stdout, "  {failure}")?;
                }
                let more = self.failed_groups - self.failures.len() as u64;
                if more != 0 {
                    writeln!(self.stdout, "  … and {more} more (-v for all)")?;
                }
            }
            if self.stopped_groups != 0 {
                write!(
                    self.stdout,
                    "unfinished: {}, the run stopped first",
                    count(self.stopped_groups, "group", "groups")
                )?;
                if self.partly_applied != 0 {
                    write!(self.stdout, " ({} partly applied)", self.partly_applied)?;
                }
                writeln!(self.stdout)?;
            }
            let unreported = self.pending.len() as u64;
            if unreported != 0 {
                writeln!(
                    self.stdout,
                    "{} without results (the run stopped)",
                    count(unreported, "group", "groups")
                )?;
            }
            if self.retirement_shortfall != 0 {
                writeln!(
                    self.stdout,
                    "retired {} less than estimated (allocations still present; cause unknown)",
                    bytes(self.retirement_shortfall)
                )?;
            }
        }
        if finish.totals.unknown_bytes != 0 {
            writeln!(
                self.stdout,
                "uncertain: {} of file data ({})",
                bytes(finish.totals.unknown_bytes),
                reasons(&self.uncertain_reasons)
            )?;
        }
        if finish.totals.pending_retired_bytes != 0 {
            writeln!(
                self.stdout,
                "pending retirement: {} (subvolumes awaiting deletion)",
                bytes(finish.totals.pending_retired_bytes)
            )?;
        }
        match &finish.cache {
            CacheSave::Saved {
                entries,
                expired,
                invalid,
                evicted,
            } if expired + invalid + evicted != 0 => {
                let mut dropped = Vec::new();
                if *expired != 0 {
                    dropped.push(format!(
                        "{expired} expired (last computed 30 or more days ago)"
                    ));
                }
                if *invalid != 0 {
                    dropped.push(format!("{invalid} invalid"));
                }
                if *evicted != 0 {
                    dropped.push(format!("{evicted} oldest, to fit 1 GiB"));
                }
                writeln!(
                    self.stdout,
                    "cache: {} saved; dropped {}",
                    count(*entries, "entry", "entries"),
                    dropped.join(", ")
                )?;
            }
            CacheSave::Failed { message, .. } => {
                writeln!(self.stdout, "cache not saved: {}", escape_text(message))?
            }
            _ => {}
        }
        for (label, completeness) in [
            ("coverage", &finish.coverage),
            ("knowledge", &finish.knowledge),
        ] {
            match completeness {
                Completeness::Complete => {}
                // The line above said so.
                Completeness::Incomplete { reasons: codes }
                    if codes[..] == [ReasonCode::CoverageIncomplete] => {}
                Completeness::Limited { reasons: codes } => {
                    writeln!(self.stdout, "{label} limited: {}", reasons(codes))?
                }
                Completeness::Incomplete { reasons: codes } => {
                    writeln!(self.stdout, "{label} incomplete: {}", reasons(codes))?
                }
            }
        }
        match finish.completion {
            Completion::Completed => {}
            Completion::FatalError => writeln!(self.stdout, "stopped by a fatal error")?,
            Completion::Interrupted => writeln!(
                self.stdout,
                "interrupted by signal {}",
                finish
                    .interruption
                    .as_ref()
                    .expect("validated interruption")
                    .signal
            )?,
        }
        Ok(())
    }

    fn status(&mut self, start: &RunStarted) -> io::Result<()> {
        writeln!(
            self.stdout,
            "clarified {} — {}",
            escape_text(&start.tool_version),
            match start.intent {
                Intent::ReportOnly => "REPORT ONLY: nothing is changed (pass --apply to dedupe)",
                Intent::Apply => "APPLYING",
            }
        )?;
        writeln!(
            self.stdout,
            "filesystem  {} ({})",
            escape_text(&start.filesystem.uuid),
            escape_text(&start.filesystem.checksum)
        )?;
        write!(
            self.stdout,
            "mode        {}",
            match start.mode {
                Mode::Root => "root: whole-file",
                Mode::Unprivileged => "unprivileged: whole-file",
            }
        )?;
        if !start.policies.whole_files {
            write!(self.stdout, " and partial")?;
        }
        writeln!(self.stdout, " matching")?;
        if self.options.verbose && start.mode == Mode::Root {
            writeln!(
                self.stdout,
                "            counts every reference to the data (snapshots, reflinks) to predict the space freed"
            )?;
        }
        if start.mode == Mode::Unprivileged {
            writeln!(
                self.stdout,
                "            destinations must be owned or writable, with no shared or preallocated data"
            )?;
            writeln!(
                self.stdout,
                "            (partial matching needs root: allocations can't be observed)"
            )?;
        }
        if !start.policies.whole_files {
            writeln!(
                self.stdout,
                "matching    ranges where two files share {} or more, at any block-aligned offset",
                bytes(start.policies.min_size)
            )?;
            // The policy's name versions the algorithm: for JSON, not here.
            if let Sampling::Enabled {
                modulus,
                pin,
                memory_budget,
                ..
            } = &start.sampling
            {
                if *modulus != 1 {
                    let blocks = start.policies.min_size / start.filesystem.block_size.max(1);
                    writeln!(
                        self.stdout,
                        "sampling    1 in {modulus} blocks indexed, to fit memory: a {} match is \
                         found with {} probability if its blocks differ from each other",
                        bytes(start.policies.min_size),
                        hit_probability(*modulus, blocks)
                    )?;
                } else if self.options.verbose {
                    writeln!(self.stdout, "sampling    every block indexed")?;
                }
                if self.options.verbose {
                    let budget = format!(
                        "this run's {} memory budget ({})",
                        bytes(memory_budget.bytes),
                        match memory_budget.source {
                            BudgetSource::Ram => "a quarter of physical memory",
                            BudgetSource::Cgroup => "a quarter of the cgroup's memory.max",
                            BudgetSource::Bound => "its fixed bound",
                        }
                    );
                    let why = match pin {
                        Pin::Cached => "kept from an earlier run (in the cache); delete the cache \
                                        file to choose again"
                            .to_owned(),
                        Pin::New => {
                            format!(
                                "chosen to fit {budget}; to be kept in the cache for later runs"
                            )
                        }
                        Pin::None => {
                            format!("chosen to fit {budget}, for this run only (no cache)")
                        }
                    };
                    writeln!(self.stdout, "            {why}")?;
                }
            }
        }
        match start.scope.kind {
            ScopeKind::Filesystem => {
                writeln!(
                    self.stdout,
                    "scope       entire filesystem of {}, including unmounted subvolumes",
                    start.scope.paths[0]
                )?;
                writeln!(
                    self.stdout,
                    "            (paths start at its top-level subvolume, fs:/)"
                )?;
            }
            ScopeKind::Paths => {
                for (index, path) in start.scope.paths.iter().enumerate() {
                    let label = if index == 0 { "scope" } else { "" };
                    writeln!(self.stdout, "{label:<12}{path}")?;
                }
            }
        }
        for exclusion in &start.scope.exclusions {
            writeln!(self.stdout, "            excluded {exclusion}")?;
        }
        let mut exceptions = Vec::new();
        if start.policies.modify_readonly {
            exceptions.push("modify-readonly (read-only subvolumes may be destinations)");
        }
        if start.policies.cross_owner {
            exceptions.push("cross-owner (sharing may disclose equal content)");
        }
        if start.policies.include_nocow {
            exceptions.push("include-nocow (sharing makes later writes COW)");
        }
        if !exceptions.is_empty() {
            writeln!(self.stdout, "exceptions  {}", exceptions.join("; "))?;
        }
        match &start.cache {
            Cache::Disabled => writeln!(self.stdout, "cache       disabled (--no-cache)")?,
            Cache::Ready { location, entries } => writeln!(
                self.stdout,
                "cache       {location} ({})",
                count(*entries, "entry", "entries")
            )?,
            Cache::Unavailable {
                location,
                reason: code,
            } => {
                // A bare "io error" says nothing; the warning below names the
                // path and errno.
                let why = match code {
                    ReasonCode::IoError => "see the warning below".to_owned(),
                    _ => reason(*code),
                };
                write!(self.stdout, "cache       unavailable ({why})")?;
                if let Some(path) = location {
                    write!(self.stdout, ": {path}")?;
                }
                writeln!(self.stdout)?;
            }
        }
        for warning in &start.warnings {
            writeln!(self.stdout, "warning     {}", escape_text(&warning.message))?;
        }
        Ok(())
    }
}

/// With partial matching, what the plan does from one source file to one
/// destination file: the groups entirely within the pair.
#[derive(Default)]
struct Pair {
    groups: u64,
    /// File data the actions redirect.
    bytes: u64,
    /// The groups' predicted retirement.
    estimate: u64,
    /// The sizes of the two files, as scanned.
    sizes: (u64, u64),
    /// Destination ranges, merged where contiguous at one alignment:
    /// (source offset − destination offset, destination start) → end.
    ranges: BTreeMap<(i128, u64), u64>,
}

impl Pair {
    fn add(&mut self, action: &Action) {
        let (dst, src) = (&action.destination, &action.source);
        self.bytes = self.bytes.saturating_add(dst.length);
        self.sizes = (dst.size, src.size);
        let delta = i128::from(src.offset) - i128::from(dst.offset);
        let (mut start, mut end) = (dst.offset, dst.offset + dst.length);
        if let Some((&(d, s), &e)) = self.ranges.range(..=(delta, start)).next_back()
            && d == delta
            && e >= start
        {
            start = s;
            end = end.max(e);
            self.ranges.remove(&(d, s));
        }
        while let Some((&(d, s), &e)) = self.ranges.range((delta, start)..).next()
            && d == delta
            && s <= end
        {
            end = end.max(e);
            self.ranges.remove(&(d, s));
        }
        self.ranges.insert((delta, start), end);
    }

    /// One line for the pair, then (unless it is one whole file) its
    /// ranges in destination order, at most four unless `verbose`.
    fn render(
        &self,
        out: &mut impl Write,
        destination: &str,
        source: &str,
        verbose: bool,
    ) -> io::Result<()> {
        let mut ranges: Vec<(u64, u64, i128)> = (self.ranges.iter())
            .map(|(&(d, s), &e)| (s, e, d))
            .collect();
        ranges.sort_unstable();
        // The destination's data, once even if two rounds remapped a range.
        let mut data = 0;
        let mut reach = 0;
        for &(start, end, _) in &ranges {
            data += end.saturating_sub(start.max(reach));
            reach = reach.max(end);
        }
        write!(
            out,
            "  {destination} ← {source}   {}, estimated retirement {}",
            bytes(data),
            bytes(self.estimate)
        )?;
        let whole = ranges.len() == 1
            && ranges[0].0 == 0
            && ranges[0].2 == 0
            && ranges[0].1 == self.sizes.0
            && self.sizes.0 == self.sizes.1;
        if whole {
            return writeln!(out, " (whole file)");
        }
        writeln!(out)?;
        let shown = if verbose { ranges.len() } else { SHOWN_RANGES };
        for &(start, end, delta) in ranges.iter().take(shown) {
            let from = |offset: u64| u64::try_from(i128::from(offset) + delta).unwrap_or(0);
            writeln!(
                out,
                "      {} ← {}",
                span(start, end, verbose),
                span(from(start), from(end), verbose)
            )?;
        }
        if ranges.len() > shown {
            writeln!(
                out,
                "      … and {} (-v for all)",
                count((ranges.len() - shown) as u64, "more range", "more ranges")
            )?;
        }
        Ok(())
    }
}

/// "3 MiB in 3 allocations"; or where the duplicated data differs from
/// their size (only part matched, or compressed), "1 MiB duplicated, in 3
/// allocations (172 MiB on disk)": the duplicated data first, the size as
/// context. `root`: sizes are allocations' disk bytes, else file data.
fn duplicated(duplicated: u64, size: u64, what: &str, root: bool) -> String {
    if duplicated == size {
        format!("{} in {what}", bytes(size))
    } else {
        let unit = if root { "on disk" } else { "of file data" };
        format!(
            "{} duplicated, in {what} ({} {unit})",
            bytes(duplicated),
            bytes(size)
        )
    }
}

/// `start–end` in one IEC unit: the largest in which the two ends still
/// differ at one decimal (bytes if none), or exactly in bytes if
/// `verbose`.
fn span(start: u64, end: u64, verbose: bool) -> String {
    if verbose {
        return format!("{start}–{end}");
    }
    const UNITS: [&str; 7] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
    // Tenths of `unit`, rounded to nearest, in integers.
    let tenths = |value: u64, unit: u128| (u128::from(value) * 10 + unit / 2) / unit;
    let show = |t: u128| {
        if t.is_multiple_of(10) {
            format!("{}", t / 10)
        } else {
            format!("{}.{}", t / 10, t % 10)
        }
    };
    let mut index = 0;
    while index + 1 < UNITS.len() && u128::from(end) >= 1024u128.pow(index as u32 + 1) {
        index += 1;
    }
    loop {
        let unit = 1024u128.pow(index as u32);
        let (a, b) = (tenths(start, unit), tenths(end, unit));
        if index == 0 {
            return format!("{start}–{end} B");
        }
        if a != b {
            return format!("{}–{} {}", show(a), show(b), UNITS[index]);
        }
        index -= 1;
    }
}

/// The chance that a run of `blocks` distinct blocks has one of 1 in
/// `modulus` sampled (1 − (1 − 1/M)^n, the matcher's ideal model for
/// non-adversarial data), rounded down to a tenth of a percent: shown as a
/// lower bound, never more than it is.
fn hit_probability(modulus: u64, blocks: u64) -> String {
    let miss = (-1.0 / modulus as f64).ln_1p() * blocks as f64;
    // Short of certain, however close: at most 99.9%.
    let tenths = ((-miss.exp_m1() * 1000.0).floor() as u64).min(999);
    match tenths {
        0 => "< 0.1%".to_owned(),
        t => format!("≥ {}.{}%", t / 10, t % 10),
    }
}

/// The group in one line, naming the first of its ranges; every range on a
/// line of its own if verbose.
fn render_group(
    out: &mut impl Write,
    group: &Candidate,
    whole_files: bool,
    verbose: bool,
) -> io::Result<()> {
    let retirement = match group.predicted_retired_bytes.basis {
        ByteBasis::Allocation => format!(
            "estimated retirement {}",
            bytes(group.predicted_retired_bytes.bytes)
        ),
        ByteBasis::Logical => "retirement unknown".to_owned(),
    };
    let data = |actions: &[Action]| {
        let lengths = actions.iter().map(|a| a.destination.length);
        bytes(lengths.fold(0, u64::saturating_add))
    };
    let line = |a: &Action| {
        let (source, destination) = (
            range(&a.source, whole_files),
            range(&a.destination, whole_files),
        );
        format!("{destination} ← {source}")
    };
    let first = line(&group.actions[0]);
    let more = match group.actions.len() as u64 - 1 {
        0 => String::new(),
        n => format!(" and {}", count(n, "more range", "more ranges")),
    };
    if more.is_empty() || !verbose {
        let data = data(&group.actions);
        return writeln!(out, "  {first}{more}   {data}, {retirement}");
    }
    let n = count(group.actions.len() as u64, "range", "ranges");
    writeln!(
        out,
        "  group {}: {retirement} ({n} together)",
        group.group_id
    )?;
    for action in &group.actions {
        let data = data(std::slice::from_ref(action));
        writeln!(out, "    {}   {data}", line(action))?;
    }
    Ok(())
}

fn range(range: &FileRange, whole_files: bool) -> String {
    if whole_files && range.offset == 0 {
        range.file.location.to_string()
    } else {
        format!("{} at {}", range.file.location, bytes(range.offset))
    }
}

fn phase(value: Phase) -> &'static str {
    match value {
        Phase::Walk => "walk",
        Phase::Scan => "scan",
        Phase::Match => "match",
        Phase::Confirm => "confirm",
        Phase::Plan => "plan",
        Phase::Apply => "apply",
        Phase::Verify => "verify",
        Phase::Cache => "cache",
    }
}
