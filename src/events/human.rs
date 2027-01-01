use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Write},
    rc::Rc,
};

use super::{
    human_format::{bytes, count, lower_bound_bytes, reason, reasons, skipped, upper_bound_bytes},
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
/// unless verbose: entries of the plan, diagnostics of one reason, and failed groups.
const SHOWN: usize = 10;
/// The same for ranges within one entry of the plan.
const SHOWN_RANGES: usize = 4;
/// The same for files on one side of an entry. (One more takes the line that would
/// count it.)
const SHOWN_FILES: usize = 2;
/// The same for subvolumes: more are only counted.
const SHOWN_SUBVOLUMES: usize = 5;
/// Mounts skipped below the PATHs, or one less and a count, unless verbose.
const SHOWN_MOUNTS: usize = 5;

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
    copying: bool,
    min_size: u64,
    plan_shown: bool,
    progress_active: bool,
    last_progress: Option<Progress>,
    group_count: u64,
    candidate_bytes: u64,
    predicted_bytes: u64,
    predicted_written: u64,
    /// The plan by the files it involves.
    entries: BTreeMap<Files, Entry>,
    /// The files that the plan changes.
    destinations: BTreeSet<Rc<Named>>,
    /// The files of the plan, each kept once.
    files: BTreeSet<Rc<Named>>,
    /// When applying: what to say of each group without a result yet.
    pending: BTreeMap<u64, PendingGroup>,
    /// Failed groups: which files and why.
    failures: Vec<String>,
    failed_groups: u64,
    applied_groups: u64,
    retirement_shortfall: u64,
    failed_reasons: BTreeSet<ReasonCode>,
    /// Groups skipped because something changed after the scan, and what.
    skipped_reasons: BTreeSet<ReasonCode>,
    uncertain_reasons: BTreeSet<ReasonCode>,
    skips: BTreeMap<ReasonCode, u64>,
    /// Diagnostics naming a file, by reason: how many were shown, and how many
    /// not.
    about_files: BTreeMap<ReasonCode, (usize, u64)>,
    unretired: BTreeMap<(Section, ReasonCode, Option<ReasonCode>), UnretiredSummary>,
    /// Subvolumes not yet shown (unless verbose, that waits for the scan's end):
    /// (id, location).
    subvolumes: Vec<(u64, String)>,
    subvolume_count: u64,
    /// Groups the run stopped before finishing, and how many of those had
    /// remapped part of their data.
    stopped_groups: u64,
    partly_applied: u64,
    /// The scan was interrupted, so nothing was planned.
    unplanned: bool,
}

/// (Destination, source or a new copy).
type FilePair = (Rc<Named>, Option<Rc<Named>>);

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

/// Unretired records of one reason with the same files and blocker, summed.
#[derive(Default)]
struct Alike {
    /// The first few, and how many more there are.
    files: Vec<String>,
    file_count: u64,
    blocker: Option<String>,
    records: u64,
    total: u64,
    dup: u64,
    costs: Costs,
    metadata: u64,
}

/// Where the plan shows an unretired record: by what is known of equality.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Section {
    /// Equal, and not retired: a shortfall with a reason.
    Equal,
    /// Already sharing their data: nothing to gain.
    Shared,
    /// Same size, never compared: nothing could be retired anyway.
    NotCompared,
}

impl Section {
    fn of(equality: Equality) -> Section {
        match equality {
            Equality::Csum => Section::Equal,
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
            copying: false,
            min_size: 0,
            plan_shown: false,
            progress_active: false,
            last_progress: None,
            group_count: 0,
            candidate_bytes: 0,
            predicted_bytes: 0,
            predicted_written: 0,
            entries: BTreeMap::new(),
            destinations: BTreeSet::new(),
            files: BTreeSet::new(),
            pending: BTreeMap::new(),
            failures: Vec::new(),
            failed_groups: 0,
            applied_groups: 0,
            retirement_shortfall: 0,
            failed_reasons: BTreeSet::new(),
            skipped_reasons: BTreeSet::new(),
            uncertain_reasons: BTreeSet::new(),
            skips: BTreeMap::new(),
            about_files: BTreeMap::new(),
            unretired: BTreeMap::new(),
            subvolumes: Vec::new(),
            subvolume_count: 0,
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
                self.min_size = start.policies.min_size;
                self.copying = start.policies.copy_rest.is_some();
                self.status(start)?;
            }
            Event::Progress(progress) => {
                self.last_progress = Some(progress.clone());
                // The plan is complete once applying starts: show it before
                // the work rather than after.
                let applying = matches!(progress.phase, Phase::Apply);
                if applying {
                    self.plan()?;
                }
                if self.options.stderr_is_tty {
                    write!(self.stderr, "\r\x1b[2K{}", phase(progress.phase))?;
                    if applying {
                        let done = progress.groups_done;
                        write!(self.stderr, ": {done} of {} groups", self.group_count)?;
                    } else {
                        match (progress.pass, progress.allocations) {
                            (_, Some(Tally { done, total })) => {
                                write!(self.stderr, ": {done} of {total} extents")?;
                            }
                            (Some(p), None) => {
                                let (files, total) = (p.files, p.files_total);
                                write!(self.stderr, ": {files} of {total} files")?;
                                if p.bytes_total != 0 {
                                    let (done, total) = (bytes(p.bytes), bytes(p.bytes_total));
                                    write!(self.stderr, ", {done} of {total}")?;
                                }
                            }
                            (None, None) => {
                                let files = count(progress.files_scanned, "file", "files");
                                write!(self.stderr, ": {files}")?;
                                if progress.bytes_scanned != 0 {
                                    write!(self.stderr, ", {}", bytes(progress.bytes_scanned))?;
                                }
                            }
                        }
                        if progress.bytes_read != 0 {
                            write!(self.stderr, " ({} read)", bytes(progress.bytes_read))?;
                        }
                    }
                    self.progress_active = true;
                }
            }
            Event::Subvolume(subvolume) => {
                let location = subvolume.location.to_string();
                self.subvolumes.push((subvolume.id, location));
                self.subvolume_count += 1;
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
        self.predicted_written =
            (self.predicted_written).saturating_add(candidate.predicted_written_bytes);
        let mut files = Vec::with_capacity(candidate.actions.len());
        let mut parts = Vec::with_capacity(candidate.actions.len());
        for a in &candidate.actions {
            self.candidate_bytes = self.candidate_bytes.saturating_add(a.destination.length);
            let destination = self.named(&a.destination);
            self.destinations.insert(destination.clone());
            let source = (a.source.as_ref()).map(|s| (self.named(s), s.offset, s.size));
            files.push((destination.clone(), source.as_ref().map(|s| s.0.clone())));
            parts.push(Part {
                destination,
                offset: a.destination.offset,
                length: a.destination.length,
                size: a.destination.size,
                source,
            });
        }
        let entry = self.entries.entry(Files::of(&parts)).or_default();
        entry.estimate = entry.estimate.saturating_add(predicted);
        entry.written = (entry.written).saturating_add(candidate.predicted_written_bytes);
        entry.add(parts, self.options.verbose);
        if self.intent == Intent::Apply {
            let group = PendingGroup { predicted, files };
            self.pending.insert(candidate.group_id, group);
        }
    }

    fn named(&mut self, range: &FileRange) -> Rc<Named> {
        let file = Rc::new(Named::new(&range.file));
        if let Some(known) = self.files.get(&file) {
            return known.clone();
        }
        self.files.insert(file.clone());
        file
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
            let to_look_at = diagnostic.severity != Severity::Info && diagnostic.file.is_some();
            if !self.options.verbose && !to_look_at {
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

    /// Shows the subvolumes held back, if they are few; the scan summary counts them.
    fn flush_subvolumes(&mut self) -> io::Result<()> {
        let held = std::mem::take(&mut self.subvolumes);
        if self.options.verbose || held.len() <= SHOWN_SUBVOLUMES {
            for (id, location) in &held {
                writeln!(self.stdout, "subvolume   {id:<6} {location}")?;
            }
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
            && (self.subvolume_count > SHOWN_SUBVOLUMES as u64
                || progress.files_scanned != 0
                || progress.bytes_scanned != 0
                || progress.bytes_read != 0)
        {
            write!(
                self.stdout,
                "scanned {}{}, {}",
                count(progress.files_scanned, "file", "files"),
                match self.subvolume_count {
                    0 | 1 => String::new(),
                    n => format!(" in {n} subvolumes"),
                },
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
            self.planned()?;
        }
        self.unretired_summary()?;
        // Only `pending` is needed from here on, which can take long.
        self.entries = BTreeMap::new();
        self.destinations = BTreeSet::new();
        self.files = BTreeSet::new();
        self.unretired = BTreeMap::new();
        self.plan_shown = true;
        Ok(())
    }

    /// The plan: its sums, then what it does to which files, the largest first.
    fn planned(&mut self) -> io::Result<()> {
        let root = self.mode == Mode::Root;
        let would = match self.intent {
            Intent::ReportOnly => "would ",
            Intent::Apply => "",
        };
        let what = format!(
            "{} of data in {} ({})",
            bytes(self.candidate_bytes),
            count(self.destinations.len() as u64, "file", "files"),
            count(self.group_count, "group", "groups")
        );
        if root {
            let freed = bytes(self.predicted_bytes);
            write!(self.stdout, "plan: {would}free an estimated {freed}")?;
            if self.predicted_written != 0 {
                let net = self.predicted_bytes.saturating_sub(self.predicted_written);
                let written = bytes(self.predicted_written);
                write!(self.stdout, " and write {written}: {} net", bytes(net))?;
            }
            writeln!(self.stdout, ", redirecting {what}")?;
        } else {
            writeln!(
                self.stdout,
                "plan: {would}redirect {what}; what that frees can't be told without root"
            )?;
        }
        writeln!(
            self.stdout,
            "{:>COLUMN$}  files to change ← the file whose data on disk they will share \
             (contents stay the same)",
            match (root, self.predicted_written) {
                (true, 0) => "frees",
                (true, _) => "net gain",
                (false, _) => "to share",
            }
        )?;
        let mut entries: Vec<_> = self.entries.iter().collect();
        let gain = |e: &Entry| e.estimate.saturating_sub(e.written);
        entries.sort_by_key(|(files, e)| (std::cmp::Reverse((gain(e), e.bytes)), *files));
        let verbose = self.options.verbose;
        let shown = if verbose { entries.len() } else { SHOWN };
        for (files, entry) in entries.iter().take(shown) {
            let size = if root { gain(entry) } else { entry.bytes };
            entry.render(&mut self.stdout, files, size, verbose)?;
        }
        if entries.len() > shown {
            let hidden = entries.len() - shown;
            writeln!(
                self.stdout,
                "{:COLUMN$}  … and {hidden} more (-v for all)",
                ""
            )?;
        }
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
                (ReasonCode::SourceOnly | ReasonCode::NoDestination, Some(detail)) => {
                    let what = match code {
                        ReasonCode::SourceOnly => reason(code),
                        _ => "none can be changed".to_owned(),
                    };
                    format!("{what} ({})", reason(detail))
                }
                (ReasonCode::ReferencedElsewhere, _) if root => {
                    format!("{}, in a snapshot outside your PATHs, say", reason(code))
                }
                (ReasonCode::NoSource, _) if root => format!(
                    "{}, and an extent is only freed whole{}",
                    reason(code),
                    match self.copying {
                        true => "",
                        false => " (--copy-rest can free some)",
                    }
                ),
                _ => reason(code),
            };
            // Sets left out before planning, or the plan's allocations.
            let what = match code {
                ReasonCode::NoDestination => count(n, "set of equal files", "sets of equal files"),
                _ if self.mode == Mode::Root => count(n, "extent", "extents"),
                _ => count(n, "file's data", "files' data"),
            };
            let title = match section {
                Section::Equal => Some("duplicated, but left alone:"),
                Section::Shared | Section::NotCompared => None,
            };
            if let Some(title) = title
                && heading != Some(section)
            {
                writeln!(self.stdout, "{title}")?;
                heading = Some(section);
            }
            match section {
                Section::Equal => writeln!(
                    self.stdout,
                    "  {}{}:\n    {why}",
                    duplicated(summary.duplicated, summary.bytes, &what, root),
                    match code {
                        ReasonCode::NoDestination => " (counting all but one copy)",
                        _ => " (counting every copy, originals included)",
                    }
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
                            "those that could be changed share data already, so it can't be \
                             told without root what deduping them would free"
                        }
                        _ => &why,
                    }
                )?,
            }
            // Once per set of files and blocker, however many
            // allocations (a compressed file has one per 128 KiB).
            // Keyed by every file, shown by the first four.
            type Key = (Vec<u8>, Option<Identity>);
            type Set = (Vec<Key>, Option<Key>);
            let key = |f: &File| (f.location.0.clone(), f.identity);
            let mut sets: BTreeMap<Set, Alike> = BTreeMap::new();
            for record in &summary.records {
                let key = (
                    record.files.iter().map(key).collect(),
                    record.blocker.as_ref().map(key),
                );
                let entry = sets.entry(key).or_insert_with(|| {
                    let mut files: Vec<String> = (record.files.iter().take(4))
                        .map(|f| f.location.to_string())
                        .collect();
                    if record.files.len() > 4 {
                        files.push(format!("… and {} more", record.files.len() - 4));
                    }
                    let blocker = record.blocker.as_ref().map(|b| b.location.to_string());
                    Alike {
                        files,
                        file_count: record.files.len() as u64,
                        blocker,
                        ..Alike::default()
                    }
                });
                entry.records += 1;
                entry.total = entry.total.saturating_add(record.bytes.bytes);
                entry.dup = (entry.dup).saturating_add(record.duplicated_bytes.unwrap_or(0));
                if let Some(cost) = &record.copy_cost {
                    entry.costs.add(cost);
                }
                entry.metadata =
                    (entry.metadata).saturating_add(record.metadata_bytes.unwrap_or(0));
            }
            for Alike {
                files,
                file_count,
                blocker,
                records,
                total,
                dup,
                costs,
                metadata,
            } in sets.into_values()
            {
                write!(self.stdout, "    {}", count(file_count, "file", "files"))?;
                if section == Section::NotCompared {
                    // All but one of them are counted.
                    let size = total / records / (file_count - 1).max(1);
                    write!(self.stdout, " of {}", bytes(size))?;
                } else if section == Section::Equal && code != ReasonCode::NoDestination {
                    let what = if root {
                        count(records, "extent", "extents")
                    } else {
                        count(records, "file's data", "files' data")
                    };
                    write!(self.stdout, ", {}", duplicated(dup, total, &what, root))?;
                } else {
                    write!(self.stdout, ", {}", bytes(total))?;
                }
                if let Some(blocker) = blocker {
                    write!(self.stdout, ", held by {blocker}")?;
                }
                if code == ReasonCode::CopyCost {
                    write!(self.stdout, ", copying costs {costs}")?;
                }
                if code == ReasonCode::Metadata {
                    write!(self.stdout, ", metadata {}", bytes(metadata))?;
                }
                writeln!(self.stdout)?;
                for file in files {
                    writeln!(self.stdout, "      {file}")?;
                }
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
            GroupOutcome::Skipped => {
                let reasons = operation.actions.iter().filter_map(|a| a.reason);
                self.skipped_reasons.extend(reasons);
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
                let alike: BTreeSet<_> = (failed.clone())
                    .filter(|(c, _)| Some(*c) == cause.map(|c| c.0))
                    .map(|(_, (destination, _))| destination)
                    .collect();
                let more = match alike.len() as u64 {
                    0 | 1 => String::new(),
                    n => format!(" and {}", count(n - 1, "more file", "more files")),
                };
                self.failed_reasons.extend(failed.map(|(code, _)| code));
                if let Some((code, (destination, source))) = cause
                    && (self.options.verbose || self.failures.len() < SHOWN)
                {
                    let failure = format!(
                        "{destination}{more}\n    ← {}: {}",
                        source.as_ref().map_or(COPY, |s| &s.path),
                        reason(code)
                    );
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
                self.retirement_shortfall += group.predicted.saturating_sub(bytes);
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
            match &finish.totals.retired_bytes {
                ObservedBytes::Known { bytes: value } if *value != 0 => {
                    parts.push(format!("{} freed", bytes(*value)))
                }
                ObservedBytes::Unknown {
                    known_bytes,
                    reason: code,
                } => {
                    if *known_bytes != 0 {
                        parts.push(format!(
                            "at least {} freed",
                            lower_bound_bytes(*known_bytes)
                        ));
                    }
                    parts.push(format!("space freed unknown ({})", reason(*code)));
                }
                _ => {}
            }
            let written = finish.totals.written_bytes;
            if written != 0 {
                parts.push(match finish.totals.retired_bytes {
                    ObservedBytes::Known { bytes: retired } if retired >= written => {
                        format!(
                            "{} written: {} net",
                            bytes(written),
                            bytes(retired - written)
                        )
                    }
                    ObservedBytes::Known { bytes: retired } => format!(
                        "{} written: {} more than was freed",
                        bytes(written),
                        bytes(written - retired)
                    ),
                    _ => format!("{} written", bytes(written)),
                });
            }
            let space = parts.join(", ");
            let mut parts = Vec::new();
            if finish.totals.deduped_bytes != 0 {
                let redirected = bytes(finish.totals.deduped_bytes);
                parts.push(format!("{redirected} of data redirected"));
            }
            if self.applied_groups != 0 {
                let groups = count(self.applied_groups, "group", "groups");
                parts.push(format!("{groups} applied"));
            }
            let work = parts.join(", ");
            let mut parts = [space, work].to_vec();
            parts.retain(|part| !part.is_empty());
            if parts.is_empty() {
                parts.push(
                    if self.unplanned {
                        "nothing applied: the scan was interrupted before planning"
                    } else if self.group_count == 0 {
                        "nothing to dedupe"
                    } else if finish.totals.unknown_bytes != 0 {
                        "nothing confirmed as deduped"
                    } else {
                        "nothing deduped"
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
                parts.join("; ")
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
            if finish.totals.groups_skipped != 0 {
                writeln!(
                    self.stdout,
                    "skipped: {}, no longer as scanned ({})",
                    count(finish.totals.groups_skipped, "group", "groups"),
                    reasons(&self.skipped_reasons)
                )?;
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
                    "freed {} less than estimated for the groups applied (something still uses the rest, if only a \
                     deleted subvolume that btrfs hasn't cleaned up yet)",
                    bytes(self.retirement_shortfall)
                )?;
            }
        }
        if finish.totals.unknown_bytes != 0 {
            writeln!(
                self.stdout,
                "uncertain: up to {} of data may have been redirected ({}); file contents are not affected",
                upper_bound_bytes(finish.totals.unknown_bytes),
                reasons(&self.uncertain_reasons)
            )?;
        }
        match &finish.cache {
            CacheSave::Saved {
                entries,
                expired,
                evicted,
            } if expired + evicted != 0 => {
                let mut dropped = Vec::new();
                if *expired != 0 {
                    dropped.push(format!("{expired} older than 30 days"));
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
        if let SamplingSummary::Completed { stretch, .. } = finish.sampling
            && stretch > self.min_size
        {
            writeln!(
                self.stdout,
                "the index is coarser than --min-size: matches shorter than {} can be missed",
                bytes(stretch)
            )?;
        }
        match &finish.coverage {
            Completeness::Complete => {}
            Completeness::Limited { reasons: codes } => {
                writeln!(self.stdout, "coverage limited: {}", reasons(codes))?
            }
            Completeness::Incomplete { reasons: codes } => {
                writeln!(self.stdout, "coverage incomplete: {}", reasons(codes))?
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
            "filesystem  {} ({} checksums)",
            escape_text(&start.filesystem.uuid),
            escape_text(&start.filesystem.checksum)
        )?;
        writeln!(
            self.stdout,
            "mode        {}",
            match start.mode {
                Mode::Root => "root",
                Mode::Unprivileged => "unprivileged",
            }
        )?;
        if self.options.verbose && start.mode == Mode::Root {
            writeln!(
                self.stdout,
                "            counts every reference to the data (snapshots, reflinks) to predict the space freed"
            )?;
        }
        if start.mode == Mode::Unprivileged {
            writeln!(
                self.stdout,
                "            changes only files you own or can write, without shared or preallocated data"
            )?;
            writeln!(
                self.stdout,
                "            (as root it also matches parts of files, and can tell what is freed)"
            )?;
        }
        writeln!(
            self.stdout,
            "matching    {} of {} or more",
            match start.policies.whole_files {
                true => "whole files",
                false => "whole files, and parts of files,",
            },
            bytes(start.policies.min_size)
        )?;
        if let Sampling::Enabled { memory_budget, .. } = &start.sampling
            && self.options.verbose
        {
            writeln!(
                self.stdout,
                "            index memory: at most {} ({})",
                bytes(memory_budget.bytes),
                match memory_budget.source {
                    BudgetSource::Ram => "a quarter of physical memory",
                    BudgetSource::Cgroup => "a quarter of the cgroup's memory.max",
                    BudgetSource::Bound => "its fixed bound",
                }
            )?;
        }
        for (index, path) in start.scope.paths.iter().enumerate() {
            let label = if index == 0 { "scope" } else { "" };
            writeln!(self.stdout, "{label:<12}{path}")?;
        }
        for exclusion in &start.scope.exclusions {
            writeln!(self.stdout, "            excluded {exclusion}")?;
        }
        let mounts = &start.scope.skipped_mounts;
        let all = self.options.verbose || mounts.len() <= SHOWN_MOUNTS;
        let shown = if all { mounts.len() } else { SHOWN_MOUNTS - 1 };
        for mount in &mounts[..shown] {
            writeln!(
                self.stdout,
                "            skipped {mount} (separate mount, needs its own PATH)"
            )?;
        }
        if !all {
            let more = mounts.len() - shown;
            writeln!(
                self.stdout,
                "            skipped {more} more mounts (-v lists them)"
            )?;
        }
        if start.policies.cross_owner {
            writeln!(
                self.stdout,
                "exceptions  cross-owner (sharing may disclose equal content)"
            )?;
        }
        if let Some(directory) = &start.policies.copy_rest {
            writeln!(
                self.stdout,
                "copying     the part of an extent that has no copy, if that frees at least twice \
                 what it writes\n            (through temporary files in {directory})"
            )?;
        }
        match &start.cache {
            Cache::Disabled => writeln!(self.stdout, "cache       disabled (--no-cache)")?,
            Cache::Ready { location, entries } => writeln!(
                self.stdout,
                "cache       {location} ({})",
                match entries {
                    0 => "empty".to_owned(),
                    n => count(*n, "entry", "entries"),
                }
            )?,
            Cache::Unavailable { reason: code } => {
                // A bare "io error" says nothing; the warning below names the
                // path and errno.
                let why = match code {
                    ReasonCode::IoError => "see the warning below".to_owned(),
                    _ => reason(*code),
                };
                writeln!(self.stdout, "cache       unavailable ({why})")?;
            }
        }
        for warning in &start.warnings {
            writeln!(self.stdout, "warning     {}", escape_text(&warning.message))?;
        }
        Ok(())
    }
}

/// What stands for the source of an action that shares a new copy.
const COPY: &str = "a new copy";

/// What copying would have cost, summed over allocations.
#[derive(Default)]
struct Costs {
    total: u64,
    written: u64,
    pieces: u64,
    metadata: u64,
    /// Of some, only what is written was worked out.
    at_least: bool,
}

impl Costs {
    fn add(&mut self, cost: &CopyCost) {
        let add = |sum: &mut u64, n: u64| *sum = sum.saturating_add(n);
        add(&mut self.total, cost.total_bytes);
        add(&mut self.written, cost.written_bytes);
        add(&mut self.pieces, cost.pieces.unwrap_or(0));
        add(&mut self.metadata, cost.metadata_bytes.unwrap_or(0));
        self.at_least |= cost.pieces.is_none();
    }
}

/// "4 MiB (2 × 1 MiB written, 8 × 128 KiB for more pieces, 1 MiB of metadata)"
impl std::fmt::Display for Costs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (at_least, total) = if self.at_least {
            ("at least ", lower_bound_bytes(self.total))
        } else {
            ("", bytes(self.total))
        };
        write!(f, "{at_least}{total} (2 × {} written", bytes(self.written))?;
        if self.pieces != 0 {
            write!(f, ", {} × 128 KiB for more pieces", self.pieces)?;
        }
        if self.metadata != 0 {
            write!(f, ", {} of metadata", bytes(self.metadata))?;
        }
        write!(f, ")")
    }
}

/// How wide the plan's first column is, that of sizes.
const COLUMN: usize = 10;

/// A file as it is shown. Two files can have the same path, if one was mounted over
/// the other. They sort by the length of the path first, so that a file
/// comes before its namesakes in snapshots.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Named {
    length: usize,
    path: Box<str>,
    identity: Option<Identity>,
}

impl Named {
    fn new(file: &File) -> Named {
        let path = file.location.to_string().into_boxed_str();
        Named {
            length: path.len(),
            path,
            identity: file.identity,
        }
    }
}

impl std::fmt::Display for Named {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.path)
    }
}

/// The files that an entry of the plan involves, sorted.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Files {
    destinations: Vec<Rc<Named>>,
    sources: Vec<Rc<Named>>,
}

impl Files {
    fn of(parts: &[Part]) -> Files {
        let sorted = |mut files: Vec<Rc<Named>>| {
            files.sort_unstable();
            files.dedup();
            files
        };
        let sources = parts.iter().filter_map(|p| p.source.as_ref());
        Files {
            destinations: sorted(parts.iter().map(|p| p.destination.clone()).collect()),
            sources: sorted(sources.map(|s| s.0.clone()).collect()),
        }
    }
}

/// An action, for the plan.
struct Part {
    destination: Rc<Named>,
    offset: u64,
    length: u64,
    /// Of the destination.
    size: u64,
    /// File, offset and file size; `None` for a new copy.
    source: Option<(Rc<Named>, u64, u64)>,
}

/// What the plan does with one set of files.
#[derive(Default)]
struct Entry {
    /// File data the actions redirect.
    bytes: u64,
    /// The groups' predicted retirement.
    estimate: u64,
    written: u64,
    /// The sizes of a destination and the source, as scanned.
    sizes: (u64, u64),
    /// Destination ranges, merged where contiguous at one alignment:
    /// (source offset − destination offset, destination start) → end. They are of the
    /// groups that do the same to every destination, from the one source.
    ranges: BTreeMap<(i128, u64), u64>,
    /// There are other groups.
    mixed: bool,
    /// Their actions, if verbose.
    parts: Vec<Part>,
}

impl Entry {
    /// Adds the actions of a group.
    fn add(&mut self, parts: Vec<Part>, verbose: bool) {
        let mut each: BTreeMap<&Named, Vec<_>> = BTreeMap::new();
        for p in &parts {
            self.bytes = self.bytes.saturating_add(p.length);
            let source = p.source.as_ref();
            let source = source.map(|(file, offset, size)| (file, *offset, *size));
            let range = (p.offset, p.length, p.size, source);
            each.entry(&p.destination).or_default().push(range);
        }
        for ranges in each.values_mut() {
            ranges.sort_unstable();
        }
        let mut each = each.into_values();
        let first = each.next().unwrap_or_default();
        let one_source = (first.iter()).all(|r| match (r.3, first[0].3) {
            (Some(a), Some(b)) => a.0 == b.0,
            _ => false,
        });
        if one_source && each.all(|ranges| ranges == first) {
            for (offset, length, size, source) in first {
                let (_, from, source_size) = source.expect("checked above");
                self.sizes = (size, source_size);
                self.add_range(offset, length, from);
            }
            return;
        }
        drop((each, first));
        self.mixed = true;
        if verbose {
            self.parts.extend(parts);
        }
    }

    fn add_range(&mut self, offset: u64, length: u64, from: u64) {
        let delta = i128::from(from) - i128::from(offset);
        let (mut start, mut end) = (offset, offset + length);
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

    /// The destinations, the sources, then (unless whole files are shared) the ranges
    /// in destination order, a few unless `verbose`.
    fn render(
        &self,
        out: &mut impl Write,
        files: &Files,
        size: u64,
        verbose: bool,
    ) -> io::Result<()> {
        let few = |paths: &[Rc<Named>]| {
            // The line that counts the rest might as well name one.
            let all = verbose || paths.len() <= SHOWN_FILES + 1;
            let shown = if all { paths.len() } else { SHOWN_FILES };
            let mut lines: Vec<String> = paths[..shown].iter().map(|p| p.to_string()).collect();
            if shown < paths.len() {
                lines.push(format!("… and {} more files", paths.len() - shown));
            }
            lines
        };
        let mut size = bytes(size);
        for destination in few(&files.destinations) {
            writeln!(out, "{:>COLUMN$}  {destination}", std::mem::take(&mut size))?;
        }
        let mut ranges: Vec<(u64, u64, i128)> = (self.ranges.iter())
            .map(|(&(d, s), &e)| (s, e, d))
            .collect();
        ranges.sort_unstable();
        let whole = !self.mixed
            && ranges.len() == 1
            && ranges[0] == (0, self.sizes.0, 0)
            && self.sizes.0 == self.sizes.1;
        for source in few(&files.sources) {
            let how = match (whole, self.mixed, verbose) {
                (true, ..) => " (whole file)",
                (_, true, false) => " (parts; -v lists them)",
                (_, true, true) => " (parts)",
                _ => "",
            };
            writeln!(out, "{:COLUMN$}← {source}{how}", "")?;
        }
        if self.written != 0 {
            writeln!(
                out,
                "{:COLUMN$}← {COPY}: writes {}",
                "",
                bytes(self.written)
            )?;
        }
        if whole {
            return Ok(());
        }
        if self.mixed && !verbose {
            return Ok(());
        }
        for p in &self.parts {
            let exact = |offset| span(offset, offset + p.length, true);
            let source = match &p.source {
                Some((file, offset, _)) => format!("{file} {}", exact(*offset)),
                None => COPY.to_owned(),
            };
            let (destination, at) = (&p.destination, exact(p.offset));
            writeln!(out, "{:COLUMN$}    {destination} {at} ← {source}", "")?;
        }
        let shown = if verbose { ranges.len() } else { SHOWN_RANGES };
        for &(start, end, delta) in ranges.iter().take(shown) {
            let from = |offset: u64| u64::try_from(i128::from(offset) + delta).unwrap_or(0);
            writeln!(
                out,
                "{:COLUMN$}    {} ← {}",
                "",
                span(start, end, verbose),
                span(from(start), from(end), verbose)
            )?;
        }
        if ranges.len() > shown {
            writeln!(
                out,
                "{:COLUMN$}    … and {} (-v for all)",
                "",
                count((ranges.len() - shown) as u64, "more range", "more ranges")
            )?;
        }
        Ok(())
    }
}

/// "3 extents, 3 MiB"; or where the duplicated data differs from their size (only
/// part matched, or compressed), "3 extents, 172 MiB on disk, with 1 MiB of duplicated
/// data". `root`: sizes are allocations' disk bytes, else file data.
fn duplicated(duplicated: u64, size: u64, what: &str, root: bool) -> String {
    let size_text = bytes(size);
    if duplicated == size {
        return format!("{what}, {size_text}");
    }
    let on_disk = if root { " on disk" } else { "" };
    let duplicated = bytes(duplicated);
    format!("{what}, {size_text}{on_disk}, with {duplicated} of duplicated data")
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

fn phase(value: Phase) -> &'static str {
    match value {
        Phase::Walk => "walk",
        Phase::Scan => "scan",
        Phase::Match => "match",
        Phase::Layout => "layout",
        Phase::Identify => "identify",
        Phase::Census => "census",
        Phase::Apply => "apply",
    }
}
