//! The command-line tool: resolve the scope, scan, plan, report, and with
//! `--apply` dedupe and verify (docs/design.md "Pipeline", "Output").

pub mod args;
mod cache;
mod report;
mod sampling;
mod signals;
#[cfg(feature = "vm-tests")]
mod test_hooks;

use std::cell::RefCell;
use std::io::{self, IsTerminal, Stderr, Stdout, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use clarified::apply;
use clarified::events::{
    self, Capabilities, Completion, Event, EventPath, Filesystem, Human, HumanOptions, Intent,
    Jsonl, Mode, Notice, Phase, Pin, Policies, ReasonCode, RunStarted, Sampling, ScopeKind,
};
use clarified::extent;
use clarified::lock::{LockError, RunLock};
use clarified::plan;
use clarified::scan;
use clarified::sys::{self, CsumType, Errno, FsInfo};
use clarified::walk::{self, Scope, ScopeError};

use args::Args;
use report::strerror;

/// An error that ends the run before or instead of its event stream.
struct Fatal {
    code: u8,
    message: String,
}

impl Fatal {
    fn new(message: impl Into<String>) -> Fatal {
        Fatal {
            code: 1,
            message: message.into(),
        }
    }

    fn usage(message: impl Into<String>) -> Fatal {
        Fatal {
            code: 2,
            message: message.into(),
        }
    }
}

/// Runs the tool; returns the exit status.
pub fn run(args: Args) -> u8 {
    let tty = io::stderr().is_terminal();
    match run_checked(&args, tty) {
        Ok(code) => code,
        Err(fatal) => {
            if tty {
                eprint!("\r\x1b[2K");
            }
            eprintln!("clarified: {}", fatal.message);
            fatal.code
        }
    }
}

fn run_checked(args: &Args, tty: bool) -> Result<u8, Fatal> {
    signals::ignore_file_size_signal();
    raise_soft_limit(libc::RLIMIT_NOFILE, "RLIMIT_NOFILE");
    raise_soft_limit(libc::RLIMIT_FSIZE, "RLIMIT_FSIZE");

    let scope = if args.filesystem {
        let [path] = args.paths.as_slice() else {
            return Err(Fatal::usage(
                "--filesystem takes exactly one PATH, naming the filesystem",
            ));
        };
        Scope::resolve_filesystem(path, &args.exclude)
    } else {
        Scope::resolve(&args.paths, &args.exclude)
    };
    let scope = scope.map_err(|error| scope_error(error, args))?;
    #[cfg(feature = "vm-tests")]
    test_hooks::resolved_pause();
    let fs = *scope.fs_info();
    let checksum = match fs.csum_type {
        CsumType::Crc32c => "crc32c",
        CsumType::XxHash64 => "xxhash64",
        CsumType::Sha256 => "sha256",
        CsumType::Blake2b => "blake2b",
        CsumType::Other(id) => {
            return Err(Fatal::new(format!(
                "unsupported data checksum algorithm (type {id}); clarified computes \
                 crc32c, xxhash64, sha256 and blake2b"
            )));
        }
    };
    let get_csums = sys::get_csums_supported(scope.fs_fd())
        .map_err(|errno| Fatal::new(format!("probing BTRFS_IOC_GET_CSUMS: {}", strerror(errno))))?;
    if !get_csums {
        return Err(Fatal::new(
            "this kernel lacks BTRFS_IOC_GET_CSUMS, which clarified requires",
        ));
    }
    let mode = scope.mode();
    let probed = mode.capabilities();
    let mut warnings = Vec::new();
    let readonly_mount = |path: &[u8], files: &str| Notice {
        reason: ReasonCode::ReadonlyMount,
        message: format!(
            "{} is on a read-only mount: {files} source only",
            events::escape(path)
        ),
    };
    let (kind, paths) = match scope.filesystem() {
        Some(filesystem) => {
            if filesystem.readonly_mount() {
                warnings.push(readonly_mount(filesystem.path(), "every file is"));
            }
            (
                ScopeKind::Filesystem,
                vec![EventPath(filesystem.path().to_vec())],
            )
        }
        None => {
            for root in scope.roots() {
                if root.readonly_mount() {
                    warnings.push(readonly_mount(root.path(), "files under it are"));
                }
            }
            let paths = (scope.roots().iter())
                .map(|r| EventPath(r.path().to_vec()))
                .collect();
            (ScopeKind::Paths, paths)
        }
    };
    // The scope's own mount is read-only (every root's, or the
    // filesystem's): every file is source only, which the warning above
    // says, so read-only mounts elsewhere add nothing.
    let readonly_scope = match scope.filesystem() {
        Some(filesystem) => filesystem.readonly_mount(),
        None => scope.roots().iter().all(|r| r.readonly_mount()),
    };
    let elsewhere = scope.readonly_mounts();
    let (located, unlocated): (&[Vec<u8>], &[Vec<u8>]) = if readonly_scope {
        (&[], &[])
    } else {
        (elsewhere.located(), elsewhere.unlocated())
    };
    let waived = if args.modify_readonly {
        " (waived by --modify-readonly)"
    } else {
        ""
    };
    for point in located {
        warnings.push(Notice {
            reason: ReasonCode::ReadonlyMountElsewhere,
            message: format!(
                "this filesystem is mounted read-only at {}: files under that mount's root \
                 are source only{waived}",
                events::escape(point)
            ),
        });
    }
    for point in unlocated {
        warnings.push(Notice {
            reason: ReasonCode::ReadonlyMountElsewhere,
            message: format!(
                "this filesystem is mounted read-only at {}, whose root could not be \
                 identified (hidden or unreachable): every file is source only{waived}",
                events::escape(point)
            ),
        });
    }
    if qgroups_enabled(&fs) {
        warnings.push(Notice {
            reason: ReasonCode::QgroupsEnabled,
            message: "qgroups enabled: each dedupe has an accounting cost, and a qgroup \
                      limit can refuse it"
                .into(),
        });
    }
    let exclusions = scope.exclusions().map(|p| EventPath(p.to_vec())).collect();

    // Taken before scanning: a held lock fails at once instead of after a
    // long scan, and no other apply changes the filesystem under the scan.
    let lock = if args.apply {
        Some(RunLock::acquire(&fs).map_err(lock_error)?)
    } else {
        None
    };
    // Also before scanning: its own files must be left out of the walk.
    let mut cache = cache::open(args.no_cache, &fs);
    warnings.extend(cache.warning.take());

    // Partial matching (root only): its minimum size, and the sampling
    // policy pinned in the cache or chosen now (and pinned if the cache is
    // in use).
    let sector = u64::from(fs.sectorsize);
    let min_size = args.min_size.unwrap_or(args::DEFAULT_MIN_SIZE);
    if !min_size.is_multiple_of(sector) {
        return Err(Fatal::usage(format!(
            "--min-size {min_size}: must be a multiple of the filesystem's block size \
             ({sector} bytes)"
        )));
    }
    let root = mode.is_root();
    // Why partial matching, declared, can't run at all: then only whole
    // files are matched, which the warning says up front and a diagnostic
    // reports as lost coverage.
    let mut partial_unavailable = None;
    let sampling = if root && !args.whole_files {
        match sampling::choose(cache.state.pinned_sampling(), scope.fs_fd(), fs.sectorsize) {
            Ok(chosen) => {
                if let Some(from) = chosen.repinned_from {
                    cache.state.repin_sampling(chosen.policy);
                    let pinned = if matches!(cache.status, events::Cache::Ready { .. }) {
                        "to be kept in the cache for later runs"
                    } else {
                        "for this run"
                    };
                    warnings.push(Notice {
                        reason: ReasonCode::SamplingRepinned,
                        message: format!(
                            "partial matching: the sampling rate kept in the cache (1 in {from}) needs \
                             more index memory than {}; using 1 in {} instead, {pinned}. The \
                             next run may still find new matches under the new rate; after \
                             that, results settle",
                            budget_text(chosen.budget),
                            chosen.policy.modulus()
                        ),
                    });
                } else if !chosen.pinned {
                    cache.state.pin_sampling(chosen.policy);
                }
                Some(chosen)
            }
            Err(problem) => {
                warnings.push(Notice {
                    reason: ReasonCode::MemoryLimit,
                    message: format!(
                        "partial matching disabled: {problem}; only whole files are matched"
                    ),
                });
                partial_unavailable = Some(problem);
                None
            }
        }
    } else {
        None
    };

    // The walk needs a directory fd beyond what the scope holds (one per
    // PATH, or two for --filesystem, and one per --exclude) and its own
    // transient ones; the scan after it needs more of those.
    let fd_budget = walk::default_fd_budget();
    if fd_budget <= scope.held_fds() + scan::TRANSIENT_FDS {
        return Err(Fatal::new(format!(
            "too many PATH and --exclude arguments ({}) for the open file limit \
             (RLIMIT_NOFILE {})",
            scope.held_fds(),
            2 * fd_budget
        )));
    }

    // From here on a signal stops the run cleanly: the scan polls for it
    // between files, apply before each call.
    signals::install();
    let policy = walk::Policy {
        include_nocow: args.include_nocow,
        modify_readonly: args.modify_readonly,
    };
    let started = RunStarted {
        schema_version: events::SCHEMA_VERSION,
        tool_version: env!("CARGO_PKG_VERSION").into(),
        intent: if args.apply {
            Intent::Apply
        } else {
            Intent::ReportOnly
        },
        filesystem: Filesystem {
            uuid: fs.uuid(),
            checksum: checksum.into(),
            block_size: sector,
        },
        mode: if root { Mode::Root } else { Mode::Unprivileged },
        capabilities: Capabilities {
            tree_search: probed.tree_search,
            logical_ino: probed.logical_ino,
            open_by_handle: probed.open_by_handle,
            get_csums,
        },
        scope: events::Scope {
            kind,
            paths,
            exclusions,
        },
        policies: Policies {
            // Whole files have no minimum size.
            whole_files: sampling.is_none(),
            min_size: if sampling.is_some() { min_size } else { 0 },
            modify_readonly: args.modify_readonly,
            cross_owner: args.cross_owner,
            include_nocow: args.include_nocow,
        },
        cache: cache.status.clone(),
        sampling: match sampling {
            None => Sampling::Disabled,
            Some(chosen) => Sampling::Enabled {
                modulus: chosen.policy.modulus(),
                bucket_limit: extent::BUCKET_CAP as u64,
                per_file_limit: extent::PER_FILE_CAP as u64,
                index_entries: chosen.max_entries as u64,
                memory_budget: chosen.budget,
                pinned: chosen.pinned,
                pin: match (chosen.pinned, &cache.status) {
                    (true, _) => Pin::Cached,
                    (false, events::Cache::Ready { .. }) => Pin::New,
                    (false, _) => Pin::None,
                },
            },
        },
        warnings,
    };
    let mut stream = Stream {
        out: Output::new(args, tty),
        tally: report::Tally::default(),
        #[cfg(debug_assertions)]
        checker: events::Checker::default(),
    };
    stream.emit(Event::RunStarted(started))?;
    if let Some(dropped) = cache.dropped.take() {
        stream.emit(Event::Diagnostic(dropped))?;
    }

    let options = scan::Options {
        policy,
        cross_owner: args.cross_owner,
        extent: sampling.map(|chosen| scan::ExtentOptions {
            min_size,
            policy: chosen.policy,
            max_entries: chosen.max_entries,
        }),
        ..scan::Options::default()
    };
    #[cfg_attr(not(feature = "vm-tests"), allow(unused_mut))]
    let mut options = options;
    #[cfg(feature = "vm-tests")]
    {
        options.hook = test_hooks::scan_hook();
    }
    let mut observer = ScanObserver {
        stream: &mut stream,
        policy,
        root,
        verbose: args.verbose,
        routine: report::Routine::default(),
        last_progress: None,
        error: None,
    };
    let hints = cache.state.hints();
    let scanned = scan::scan_with(scope, fd_budget, options, &hints, &mut observer);
    drop(hints);
    let ScanObserver {
        error, mut routine, ..
    } = observer;
    if let Some(fatal) = error {
        // What the scan established is kept, though it can't be reported.
        if let Ok(scan) = &scanned {
            let _ = cache.state.save(scan, &[]);
        }
        return Err(fatal);
    }
    let scan = scanned.map_err(|error| match error {
        scan::ScanError::UnsupportedCsum(csum) => {
            Fatal::new(format!("unsupported data checksum algorithm ({})", csum.0))
        }
        scan::ScanError::MinSize {
            min_size,
            sector_size,
        } => Fatal::usage(format!(
            "--min-size {min_size}: must be a multiple of the filesystem's block size \
             ({sector_size} bytes)"
        )),
        scan::ScanError::Thread(error) => Fatal::new(format!("start a thread: {error}")),
    })?;
    // Reports, plans and applies. A failure (of output, say) ends the run,
    // but only once the cache has kept what the run established.
    let mut rejections = Vec::new();
    let reported = (|rejections: &mut Vec<apply::Rejection>| {
        stream.emit(Event::Progress(report::progress(Phase::Scan, &scan.stats)))?;
        let interrupted_scan = scan.cancelled || signals::received().is_some();
        let plan = if interrupted_scan {
            // Nothing is planned from a partial scan; what it found is reported.
            plan::Plan::default()
        } else {
            plan::plan(&scan.model)
                .map_err(|error| Fatal::new(format!("planning failed: {error}")))?
        };
        // Routine skips are counted, one aggregate per reason, unless
        // verbose: per-file events only then.
        report::diagnostics(&scan, &plan, partial_unavailable.as_deref(), |d| {
            if !args.verbose && report::Routine::is_routine(&d) {
                routine.count(&d);
                Ok(())
            } else {
                stream.emit(Event::Diagnostic(d))
            }
        })?;
        for aggregate in std::mem::take(&mut routine).aggregates() {
            stream.emit(Event::Diagnostic(aggregate))?;
        }
        for candidate in report::candidates(&scan, &plan) {
            stream.emit(Event::Candidate(candidate))?;
        }
        report::unretired(&scan, &plan, |u| stream.emit(Event::Unretired(u)))?;
        let coverage = stream.tally.coverage(interrupted_scan);

        let completion = match &lock {
            _ if interrupted_scan => Completion::Interrupted,
            None => Completion::Completed,
            Some(lock) => {
                let mut options = apply::Options::new(&signals::CANCEL);
                #[cfg(feature = "vm-tests")]
                let pause = test_hooks::Pause::from_env();
                #[cfg(feature = "vm-tests")]
                let hook = |stage| {
                    if let Some(pause) = &pause {
                        pause.at(stage);
                    }
                    test_hooks::shutdown_at_verify(stage);
                };
                #[cfg(feature = "vm-tests")]
                {
                    options.hook = Some(&hook);
                }
                // Ends the candidates; the human plan is printed before the work.
                stream.emit(Event::Progress(report::progress(Phase::Apply, &scan.stats)))?;
                // An output failure ends the run, but only after apply, which
                // verifies what it did.
                let output = RefCell::new((&mut stream, Ok(()), Instant::now()));
                let progress = |groups_done| {
                    let (stream, result, last) = &mut *output.borrow_mut();
                    if result.is_ok() && last.elapsed() >= PROGRESS_INTERVAL {
                        *last = Instant::now();
                        *result = stream.emit(Event::Progress(events::Progress {
                            groups_done,
                            ..report::progress(Phase::Apply, &scan.stats)
                        }));
                    }
                };
                options.progress = &progress;
                let mut applied = apply::apply(&scan, &plan, lock, &options);
                *rejections = std::mem::take(&mut applied.rejections);
                let (_, written, _) = output.into_inner();
                written?;
                if let Some(apply::Stop::Fatal { errno, .. }) = applied.stopped {
                    stream.emit(Event::Diagnostic(report::fatal_stop(errno)))?;
                }
                for unverified in report::unverified(&applied) {
                    stream.emit(Event::Diagnostic(unverified))?;
                }
                for operation in report::operations(&applied, policy, root) {
                    stream.emit(Event::Operation(operation))?;
                }
                match applied.stopped {
                    _ if applied.commit_failed.is_some() => Completion::FatalError,
                    Some(apply::Stop::Fatal { .. }) => Completion::FatalError,
                    Some(apply::Stop::Cancelled { .. }) => Completion::Interrupted,
                    None => Completion::Completed,
                }
            }
        };
        Ok((coverage, completion))
    })(&mut rejections);
    // Saved after interruption too: what was established stays established.
    let cache_save = cache.state.save(&scan, &rejections);
    let (coverage, completion) = reported?;
    // A signal that came too late to stop a group (during verification,
    // while reporting, or while saving the cache) still interrupted the
    // run: verification may be cut short, and the user asked to stop.
    let completion = match (completion, signals::received()) {
        (Completion::Completed, Some(_)) => Completion::Interrupted,
        (completion, _) => completion,
    };
    let finished = (stream.tally).finish(
        coverage,
        completion,
        signals::received(),
        cache_save,
        report::sampling(&scan, sampling.is_some()),
    );
    let code = finished.exit_code();
    stream.emit(Event::RunFinished(finished))?;
    // Held through verify (inside apply) and reporting.
    drop(lock);
    drop(cache);
    Ok(code)
}

/// Streams the scan's discoveries and progress, and stops it on a signal
/// or when output fails.
struct ScanObserver<'a> {
    stream: &'a mut Stream,
    policy: walk::Policy,
    root: bool,
    /// Routine skips are reported per file (as they happen), else counted.
    verbose: bool,
    routine: report::Routine,
    last_progress: Option<Instant>,
    /// The first output failure; the scan is cancelled after it.
    error: Option<Fatal>,
}

/// How often progress is reported at most.
const PROGRESS_INTERVAL: Duration = Duration::from_millis(250);

impl ScanObserver<'_> {
    fn emit(&mut self, event: Event) {
        if self.error.is_none()
            && let Err(fatal) = self.stream.emit(event)
        {
            self.error = Some(fatal);
        }
    }

    /// Takes `d` if it is a routine skip (streamed if verbose, else
    /// counted): `false` if the scan should keep it for later.
    fn routine(&mut self, d: events::Diagnostic) -> bool {
        if !report::Routine::is_routine(&d) {
            return false;
        }
        if self.verbose {
            self.emit(Event::Diagnostic(d));
        } else {
            self.routine.count(&d);
        }
        true
    }
}

impl scan::Observer for ScanObserver<'_> {
    fn subvolume(&mut self, subvolume: &walk::Subvolume) {
        let event = Event::Subvolume(report::subvolume(subvolume, self.policy));
        self.emit(event);
    }

    fn progress(&mut self, phase: scan::Phase, stats: &scan::Stats) {
        let now = Instant::now();
        if self
            .last_progress
            .is_some_and(|last| now.duration_since(last) < PROGRESS_INTERVAL)
        {
            return;
        }
        self.last_progress = Some(now);
        let phase = match phase {
            scan::Phase::Walk => Phase::Walk,
            scan::Phase::Fingerprint => Phase::Scan,
            scan::Phase::Match => Phase::Match,
        };
        self.emit(Event::Progress(report::progress(phase, stats)));
    }

    fn cancelled(&mut self) -> bool {
        self.error.is_some() || signals::CANCEL.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn walk_diagnostic(&mut self, d: walk::Diagnostic) -> Option<walk::Diagnostic> {
        let other = report::other_owner(self.root, d.owner);
        let event = report::walk_diagnostic(&d, other);
        (!self.routine(event)).then_some(d)
    }

    fn left_out(
        &mut self,
        inventory: &walk::Inventory,
        file: walk::FileId,
        code: scan::Code,
        errno: Option<Errno>,
    ) -> bool {
        // Warnings (and `changed`, which may yet become `busy`) are kept.
        if code.severity() != walk::Severity::Info {
            return true;
        }
        !self.routine(report::left_out(inventory, file, code, errno))
    }
}

/// "a 1 GiB budget (a quarter of the cgroup's memory.max)", say.
fn budget_text(budget: events::MemoryBudget) -> String {
    format!(
        "this run's {} budget ({})",
        events::iec_bytes(budget.bytes),
        budget_source(budget.source)
    )
}

/// What bounds the memory budget, in words.
pub fn budget_source(source: events::BudgetSource) -> &'static str {
    match source {
        events::BudgetSource::Ram => "a quarter of physical memory",
        events::BudgetSource::Cgroup => "a quarter of the cgroup's memory.max",
        events::BudgetSource::Bound => "the budget's fixed bound",
    }
}

/// Raises the soft limit to the hard one. `RLIMIT_NOFILE` bounds the walk's
/// depth (`walk::default_fd_budget`); `RLIMIT_FSIZE` silently shortens
/// dedupe calls, so apply refuses calls past it.
fn raise_soft_limit(resource: libc::__rlimit_resource_t, name: &str) {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: limit is the struct getrlimit and setrlimit take.
    let raised = unsafe {
        libc::getrlimit(resource, &mut limit) == 0
            && (limit.rlim_cur == limit.rlim_max || {
                limit.rlim_cur = limit.rlim_max;
                libc::setrlimit(resource, &limit) == 0
            })
    };
    if !raised {
        eprintln!(
            "clarified: warning: could not raise the soft {name} to the hard limit: {}",
            io::Error::last_os_error()
        );
    }
}

/// Whether quotas are on: btrfs adds `/sys/fs/btrfs/<fsid>/qgroups` when they
/// are enabled (`btrfs_sysfs_add_qgroups`, fs/btrfs/sysfs.c). Unknown (no
/// sysfs) counts as no.
fn qgroups_enabled(fs: &FsInfo) -> bool {
    Path::new("/sys/fs/btrfs")
        .join(fs.uuid())
        .join("qgroups")
        .is_dir()
}

fn scope_error(error: ScopeError, args: &Args) -> Fatal {
    let path = |p: &[u8]| events::escape(p);
    let named = |list: &[std::path::PathBuf], p: &[u8]| {
        list.iter().any(|q| q.as_os_str().as_encoded_bytes() == p)
    };
    match error {
        ScopeError::NoPaths => Fatal::usage("no PATH given"),
        // An exclusion protects what it names: one that names nothing
        // can't be honored, and dropping it silently could dedupe the very
        // tree it was meant to keep out.
        ScopeError::Path { path: p, errno }
            if matches!(errno, Errno::NOENT | Errno::NOTDIR)
                && named(&args.exclude, &p)
                && !named(&args.paths, &p) =>
        {
            Fatal::usage(format!(
                "--exclude {}: {}. An exclusion must name something that exists, since a \
                 mistyped one would leave the tree it was meant to protect in scope; if \
                 there is nothing to exclude there, drop the flag",
                path(&p),
                strerror(errno)
            ))
        }
        ScopeError::Path { path: p, errno } => {
            let message = format!("{}: {}", path(&p), strerror(errno));
            match errno {
                Errno::NOENT | Errno::NOTDIR | Errno::LOOP | Errno::NAMETOOLONG => {
                    Fatal::usage(message)
                }
                _ => Fatal::new(message),
            }
        }
        ScopeError::NotDirectoryOrFile { path: p } => {
            Fatal::usage(format!("{}: not a directory or regular file", path(&p)))
        }
        ScopeError::DirectoryUnknown { path: p } => Fatal::usage(format!(
            "{}: cannot tell which directory holds this file: the path it is shown under \
             leads elsewhere (another mount hides it, or it was moved)",
            path(&p)
        )),
        ScopeError::NotBtrfs { path: p } => Fatal::usage(format!("{}: not on btrfs", path(&p))),
        ScopeError::OtherFilesystem { path: p } => Fatal::usage(format!(
            "{}: not on the same btrfs filesystem as the first PATH",
            path(&p)
        )),
        ScopeError::RootExcluded { root, exclude } => Fatal::usage(format!(
            "{} is excluded by --exclude {}",
            path(&root),
            path(&exclude)
        )),
        ScopeError::MixedIdMappings { path: p } => Fatal::usage(format!(
            "{} is on an ID-mapped mount and another PATH is on a different mount: file \
             owners can't be compared across them. Run once per mount, or give all PATHs \
             through one mount",
            path(&p)
        )),
        ScopeError::Probe(errno) => {
            Fatal::new(format!("probing privileges failed: {}", strerror(errno)))
        }
        ScopeError::MountCopy { path: p, errno } => Fatal::new(format!(
            "{}: cannot make the private copy of its mount that --filesystem walks \
             (open_tree): {}",
            path(&p),
            strerror(errno)
        )),
        ScopeError::Unsupported { syscall, errno } => Fatal::new(format!(
            "{syscall}(2) is unavailable here ({}): clarified needs statmount(2) and \
             listmount(2) (Linux 6.8 and later) to tell filesystems and mounts apart; a \
             seccomp filter (as some container runtimes install) may be refusing it",
            strerror(errno)
        )),
        ScopeError::FilesystemNeedsRoot => Fatal::usage(
            "--filesystem needs root mode (CAP_SYS_ADMIN and CAP_DAC_READ_SEARCH), \
             which this process lacks; without it, give the trees to deduplicate as PATHs",
        ),
    }
}

/// `path` with its `..` components resolved lexically: trust checks name
/// an ancestor as `DIR/..`, and the directories they check are free of
/// symlinks, so this is the directory itself.
pub fn resolved(path: &Path) -> std::path::PathBuf {
    let mut out = std::path::PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::ParentDir => {
                out.pop();
            }
            component => out.push(component),
        }
    }
    out
}

/// A trust-check path for a message: resolved, reversibly escaped.
pub fn shown_dir(path: &Path) -> String {
    events::escape(resolved(path).as_os_str().as_encoded_bytes())
}

fn lock_error(error: LockError) -> Fatal {
    let message = match &error {
        LockError::Held { path } => format!(
            "another clarified run is applying on this filesystem (lock {} is held)",
            shown_dir(path)
        ),
        LockError::Io { path, errno } => {
            format!("run lock {}: {}", shown_dir(path), strerror(*errno))
        }
        LockError::Untrusted { path, problem } => {
            format!("run lock {}: untrusted: {problem}", shown_dir(path))
        }
        LockError::NoRuntimeDir => format!("run lock: {error}"),
    };
    Fatal::new(message)
}

/// The renderer, and the totals `run_finished` needs.
struct Stream {
    out: Output,
    tally: report::Tally,
    /// Debug builds, which the tests run, check the stream's contract.
    #[cfg(debug_assertions)]
    checker: events::Checker,
}

impl Stream {
    fn emit(&mut self, event: Event) -> Result<(), Fatal> {
        #[cfg(debug_assertions)]
        if let Err(problem) = self.checker.accept(&event) {
            panic!("{problem}: {event:?}");
        }
        self.tally.record(&event);
        self.out.emit(&event)
    }
}

/// The renderer for this run: stdout carries only the chosen format.
enum Output {
    Human(Box<Human<Stdout, Stderr>>),
    Jsonl(Jsonl<Stdout>),
}

impl Output {
    fn new(args: &Args, tty: bool) -> Output {
        if args.json {
            Output::Jsonl(Jsonl::new(io::stdout()))
        } else {
            let options = HumanOptions {
                verbose: args.verbose,
                stderr_is_tty: tty,
            };
            Output::Human(Box::new(Human::new(io::stdout(), io::stderr(), options)))
        }
    }

    fn emit(&mut self, event: &Event) -> Result<(), Fatal> {
        let result = match self {
            Output::Human(human) => human.emit(event),
            Output::Jsonl(jsonl) => jsonl.emit(event),
        };
        result.map_err(|error| Fatal::new(format!("writing output: {error}")))
    }
}

impl Drop for Output {
    fn drop(&mut self) {
        let _ = io::stdout().flush();
    }
}
