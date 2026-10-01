use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Write},
};

use super::{
    human_format::{bytes, count, lower_bound_bytes, reason, reasons, skipped},
    path::escape_text,
    render::Session,
    *,
};

/// The CLI decides whether stderr is a terminal. Redirected output defaults to
/// no progress; verbosity controls plan detail and per-file skip diagnostics.
#[derive(Clone, Copy, Debug, Default)]
pub struct HumanOptions {
    pub verbose: bool,
    pub stderr_is_tty: bool,
}

/// Status, scan summary, plan and results on stdout; diagnostics and optional
/// updating progress on stderr. Any error poisons the renderer, as with Jsonl.
pub struct Human<O, E> {
    stdout: O,
    stderr: E,
    options: HumanOptions,
    session: Session,
    intent: Intent,
    mode: Mode,
    whole_files: bool,
    plan_shown: bool,
    progress_active: bool,
    last_progress: Option<Progress>,
    // Default output retains only the ten largest groups, not the whole plan.
    displayed_groups: Vec<Candidate>,
    predictions: BTreeMap<u64, u64>,
    operations: u64,
    applied_groups: u64,
    retirement_shortfall: u64,
    failed_reasons: BTreeSet<ReasonCode>,
    uncertain_reasons: BTreeSet<ReasonCode>,
    skips: BTreeMap<ReasonCode, u64>,
    unretired: BTreeMap<(Section, ReasonCode, Option<ReasonCode>), UnretiredSummary>,
}

/// Unretired records of one section and reason; the records themselves
/// only if verbose.
#[derive(Default)]
struct UnretiredSummary {
    count: u64,
    bytes: u64,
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
            session: Session::default(),
            intent: Intent::ReportOnly,
            mode: Mode::Root,
            whole_files: false,
            plan_shown: false,
            progress_active: false,
            last_progress: None,
            displayed_groups: Vec::new(),
            predictions: BTreeMap::new(),
            operations: 0,
            applied_groups: 0,
            retirement_shortfall: 0,
            failed_reasons: BTreeSet::new(),
            uncertain_reasons: BTreeSet::new(),
            skips: BTreeMap::new(),
            unretired: BTreeMap::new(),
        }
    }

    pub fn emit(&mut self, event: &Event) -> io::Result<()> {
        let result = self.render(event);
        if result.is_err() {
            self.session.poisoned = true;
        }
        result
    }

    pub fn into_inner(self) -> (O, E) {
        (self.stdout, self.stderr)
    }

    fn render(&mut self, event: &Event) -> io::Result<()> {
        self.session.accept(event)?;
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
                        write!(self.stderr, "…")?;
                    } else {
                        write!(
                            self.stderr,
                            ": {}, {} read",
                            count(progress.files_scanned, "file", "files"),
                            bytes(progress.bytes_read)
                        )?;
                    }
                    self.progress_active = true;
                }
            }
            Event::Subvolume(subvolume) => {
                self.clear_progress()?;
                write!(
                    self.stdout,
                    "subvolume   {:<6} {}",
                    subvolume.id, subvolume.location
                )?;
                if let Access::SourceOnly { reasons: codes } = &subvolume.access {
                    let why = (codes.iter())
                        .map(|&code| match code {
                            ReasonCode::ReadonlySubvolume => "read-only".to_owned(),
                            code => reason(code),
                        })
                        .collect::<Vec<_>>()
                        .join(", ");
                    write!(self.stdout, "  {why}: source only")?;
                }
                writeln!(self.stdout)?;
            }
            Event::Unretired(unretired) => {
                let section = Section::of(unretired.equality);
                let key = (section, unretired.reason, unretired.detail);
                let entry = self.unretired.entry(key).or_default();
                entry.count += 1;
                entry.bytes = entry.bytes.saturating_add(unretired.bytes.bytes);
                entry.files = entry.files.saturating_add(unretired.files.len() as u64);
                if self.options.verbose {
                    entry.records.push(unretired.clone());
                }
            }
            Event::Diagnostic(diagnostic) => self.diagnostic(diagnostic)?,
            Event::Candidate(candidate) => {
                self.predictions
                    .insert(candidate.group_id, candidate.predicted_retired_bytes.bytes);
                self.displayed_groups.push(candidate.clone());
                if !self.options.verbose {
                    self.sort_groups();
                    self.displayed_groups.truncate(10);
                }
            }
            Event::Operation(operation) => {
                self.plan()?;
                self.record_operation(operation);
            }
            Event::RunFinished(finish) => {
                self.clear_progress()?;
                self.plan()?;
                self.skip_summary()?;
                self.results(finish)?;
            }
        }
        self.stdout.flush()?;
        self.stderr.flush()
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
            if !self.options.verbose || diagnostic.file.is_none() {
                return Ok(());
            }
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

    fn skip_summary(&mut self) -> io::Result<()> {
        if !self.skips.is_empty() {
            let summaries = self
                .skips
                .iter()
                .map(|(code, n)| skipped(*code, *n))
                .collect::<Vec<_>>();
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

    fn plan(&mut self) -> io::Result<()> {
        if self.plan_shown {
            return Ok(());
        }
        self.clear_progress()?;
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
        if self.session.group_count == 0 {
            writeln!(self.stdout, "plan: nothing to dedupe")?;
        } else {
            let groups = count(self.session.group_count, "group", "groups");
            let data = bytes(self.session.candidate_bytes);
            if self.mode == Mode::Root {
                writeln!(
                    self.stdout,
                    "plan: {groups} {} an estimated {} ({data} of file data)",
                    match self.intent {
                        Intent::ReportOnly => "would retire",
                        Intent::Apply => "to retire",
                    },
                    bytes(self.session.predicted_bytes)
                )?;
            } else {
                writeln!(
                    self.stdout,
                    "plan: {groups}, {data} of file data; retirement unknown (unprivileged mode)"
                )?;
            }
            self.sort_groups();
            for group in &self.displayed_groups {
                render_group(&mut self.stdout, group, self.whole_files)?;
            }
            let hidden = self.session.group_count - self.displayed_groups.len() as u64;
            if hidden != 0 {
                writeln!(self.stdout, "  … and {hidden} more (-v for all)")?;
            }
            if self.session.unconfirmed_actions != 0 {
                writeln!(
                    self.stdout,
                    "  {} with checksum-only evidence; not confirmed by reading",
                    count(self.session.unconfirmed_actions, "action", "actions")
                )?;
            }
        }
        self.unretired_summary()?;
        self.plan_shown = true;
        Ok(())
    }

    /// Why equal data stays duplicated, by reason; each case if verbose.
    /// Data already shared and sets never compared are not shortfalls, so
    /// they come after, on lines of their own.
    fn unretired_summary(&mut self) -> io::Result<()> {
        let mut reasons: Vec<_> = self.unretired.iter().collect();
        reasons.sort_by_key(|((section, code, detail), summary)| {
            (*section, std::cmp::Reverse(summary.bytes), *code, *detail)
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
                    "not retired; checksums match, but nothing could be retired, \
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
                Section::Equal | Section::Unconfirmed => {
                    writeln!(self.stdout, "  {} in {what}: {why}", bytes(summary.bytes))?
                }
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
            for record in &summary.records {
                let mut files: Vec<String> = (record.files.iter().take(4))
                    .map(|f| f.location.to_string())
                    .collect();
                if record.files.len() > 4 {
                    files.push(format!("… {} more", record.files.len() - 4));
                }
                write!(self.stdout, "    {}", files.join(", "))?;
                if section != Section::NotCompared {
                    write!(self.stdout, "  {}", bytes(record.bytes.bytes))?;
                }
                if let Some(blocker) = &record.blocker {
                    write!(self.stdout, ", because of {}", blocker.location)?;
                }
                writeln!(self.stdout)?;
            }
        }
        Ok(())
    }

    fn record_operation(&mut self, operation: &Operation) {
        // Session already checked IDs, sums and bounds against these estimates.
        let predicted = self
            .predictions
            .remove(&operation.group_id)
            .expect("validated group");
        self.operations += 1;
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
                self.retirement_shortfall += predicted - bytes - operation.retirement.pending_bytes;
            }
        }
        for action in &operation.actions {
            if let Some(reason) = action.reason {
                if action.outcome != Outcome::Ok {
                    self.failed_reasons.insert(reason);
                }
                if action.unknown_bytes != 0 {
                    self.uncertain_reasons.insert(reason);
                }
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
                    if self.session.group_count == 0 {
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
            }
            let unreported = self.session.group_count - self.operations;
            if unreported != 0 {
                writeln!(
                    self.stdout,
                    "{} without operation results (run stopped)",
                    count(unreported, "group", "groups")
                )?;
            }
            if self.retirement_shortfall != 0 {
                writeln!(
                    self.stdout,
                    "retirement shortfall: {} (allocations still present; cause unknown)",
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
                    dropped.push(format!("{expired} unseen for 30 days"));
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
            if let Completeness::Incomplete { reasons: codes } = completeness {
                writeln!(self.stdout, "{label} incomplete: {}", reasons(codes))?;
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
                Intent::ReportOnly =>
                    "REPORT ONLY: no dedupe will be applied (pass --apply to dedupe)",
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
                Mode::Root => "root: exact reference census; whole-file",
                Mode::Unprivileged => "unprivileged: whole-file",
            }
        )?;
        if !start.policies.whole_files {
            write!(self.stdout, " and partial")?;
        }
        writeln!(self.stdout, " matching")?;
        if start.mode == Mode::Unprivileged {
            writeln!(
                self.stdout,
                "            destinations must be owned or writable, with no shared or unwritten ranges"
            )?;
        }
        if !start.policies.whole_files {
            writeln!(
                self.stdout,
                "matching    partial matches from {}",
                bytes(start.policies.min_size)
            )?;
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
                write!(self.stdout, "cache       unavailable ({})", reason(*code))?;
                if let Some(path) = location {
                    write!(self.stdout, ": {path}")?;
                }
                writeln!(self.stdout)?;
            }
        }
        if let Sampling::Enabled {
            policy,
            modulus,
            bucket_limit,
            pinned,
        } = &start.sampling
        {
            writeln!(
                self.stdout,
                "sampling    {}; 1 in {modulus} hashes, bucket limit {bucket_limit}{}",
                escape_text(policy),
                if *pinned { " (pinned)" } else { "" }
            )?;
        }
        for warning in &start.warnings {
            writeln!(self.stdout, "warning     {}", escape_text(&warning.message))?;
        }
        Ok(())
    }
}

fn render_group(out: &mut impl Write, group: &Candidate, whole_files: bool) -> io::Result<()> {
    let retirement = match group.predicted_retired_bytes.basis {
        ByteBasis::Allocation => format!(
            "estimated retirement {}",
            bytes(group.predicted_retired_bytes.bytes)
        ),
        ByteBasis::Logical => "retirement unknown".to_owned(),
    };
    let single = group.actions.len() == 1;
    if !single {
        writeln!(
            out,
            "  group {}: {retirement} ({} together)",
            group.group_id,
            count(group.actions.len() as u64, "range", "ranges")
        )?;
    }
    for action in &group.actions {
        let source = range(&action.source, whole_files);
        let destination = range(&action.destination, whole_files);
        write!(
            out,
            "{}{destination} ← {source}   {}",
            if single { "  " } else { "    " },
            bytes(action.destination.length)
        )?;
        if single {
            write!(out, ", {retirement}")?;
        }
        writeln!(out)?;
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
        Phase::Confirm => "confirm",
        Phase::Plan => "plan",
        Phase::Apply => "apply",
        Phase::Verify => "verify",
        Phase::Cache => "cache",
    }
}
