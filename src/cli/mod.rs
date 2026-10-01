//! The command-line tool: resolve the scope, scan, plan, report, and with
//! `--apply` dedupe and verify (docs/design.md "Pipeline", "CLI").

pub mod args;
mod report;
mod signals;
#[cfg(feature = "vm-tests")]
mod test_hooks;

use std::io::{self, IsTerminal, Stderr, Stdout, Write};
use std::path::Path;

use clarified::apply;
use clarified::events::{
    self, Cache, Capabilities, Completion, Event, EventPath, Filesystem, Human, HumanOptions,
    Intent, Jsonl, Mode, Notice, Phase, Policies, Progress, ReasonCode, RunStarted, Sampling,
    ScopeKind,
};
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
    raise_soft_limit(libc::RLIMIT_NOFILE, "RLIMIT_NOFILE");
    raise_soft_limit(libc::RLIMIT_FSIZE, "RLIMIT_FSIZE");

    let scope = Scope::resolve(&args.paths, &args.exclude).map_err(scope_error)?;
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
    for root in scope.roots() {
        if root.readonly_mount() {
            warnings.push(Notice {
                reason: ReasonCode::ReadonlyMount,
                message: format!(
                    "{} is on a read-only mount: files under it are source only",
                    events::escape(root.path())
                ),
            });
        }
    }
    if qgroups_enabled(&fs) {
        warnings.push(Notice {
            reason: ReasonCode::QgroupsEnabled,
            message: "qgroups enabled: each dedupe has an accounting cost, and a qgroup \
                      limit can refuse it"
                .into(),
        });
    }
    let paths = (scope.roots().iter())
        .map(|r| EventPath(r.path().to_vec()))
        .collect();
    let exclusions = scope.exclusions().map(|p| EventPath(p.to_vec())).collect();

    // Taken before scanning: a held lock fails at once instead of after a
    // long scan, and no other apply changes the filesystem under the scan.
    let lock = if args.apply {
        Some(RunLock::acquire(&fs).map_err(lock_error)?)
    } else {
        None
    };

    // The walk needs a directory fd beyond what the scope holds (one per
    // PATH and --exclude) and its own transient ones.
    let fd_budget = walk::default_fd_budget();
    if fd_budget <= scope.held_fds() + walk::TRANSIENT_FDS {
        return Err(Fatal::new(format!(
            "too many PATH and --exclude arguments ({}) for the open file limit \
             (RLIMIT_NOFILE {})",
            scope.held_fds(),
            2 * fd_budget
        )));
    }

    if tty {
        eprint!("scanning…");
    }
    let policy = walk::Policy {
        include_nocow: args.include_nocow,
        modify_readonly: args.modify_readonly,
    };
    let options = scan::Options {
        policy,
        cross_owner: args.cross_owner,
        ..scan::Options::default()
    };
    let scan = scan::scan(scope, fd_budget, options).map_err(|error| {
        let scan::ScanError::UnsupportedCsum(csum) = error;
        Fatal::new(format!("unsupported data checksum algorithm ({})", csum.0))
    })?;
    let plan =
        plan::plan(&scan.model).map_err(|error| Fatal::new(format!("planning failed: {error}")))?;
    if tty {
        eprint!("\r\x1b[2K");
    }

    let root = mode.is_root();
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
        },
        mode: if root { Mode::Root } else { Mode::Unprivileged },
        capabilities: Capabilities {
            tree_search: probed.tree_search,
            logical_ino: probed.logical_ino,
            open_by_handle: probed.open_by_handle,
            get_csums,
        },
        scope: events::Scope {
            kind: ScopeKind::Paths,
            paths,
            exclusions,
            subvolumes: report::subvolumes(&scan),
        },
        policies: Policies {
            // Extent-level matching arrives in M4; until then every match
            // is a whole file, with no minimum size.
            whole_files: true,
            min_size: 0,
            modify_readonly: args.modify_readonly,
            cross_owner: args.cross_owner,
            include_nocow: args.include_nocow,
        },
        // The cache arrives in M3.
        cache: Cache::Unavailable {
            location: None,
            reason: ReasonCode::NotImplemented,
        },
        sampling: Sampling::Disabled,
        warnings,
    };

    let mut stream = Stream {
        out: Output::new(args, tty),
        tally: report::Tally::default(),
    };
    stream.emit(Event::RunStarted(started))?;
    stream.emit(Event::Progress(report::progress(&scan)))?;
    for diagnostic in report::diagnostics(&scan, &plan) {
        stream.emit(Event::Diagnostic(diagnostic))?;
    }
    for candidate in report::candidates(&scan, &plan) {
        stream.emit(Event::Candidate(candidate))?;
    }
    let coverage = stream.tally.coverage();

    let completion = match &lock {
        None => Completion::Completed,
        Some(lock) => {
            signals::install();
            #[cfg_attr(not(feature = "vm-tests"), allow(unused_mut))]
            let mut options = apply::Options::new(&signals::CANCEL);
            #[cfg(feature = "vm-tests")]
            let pause = test_hooks::Pause::from_env();
            #[cfg(feature = "vm-tests")]
            let hook = |stage| {
                if let Some(pause) = &pause {
                    pause.at(stage);
                }
            };
            #[cfg(feature = "vm-tests")]
            {
                options.hook = Some(&hook);
            }
            // Ends the candidates; the human plan is printed before the work.
            stream.emit(Event::Progress(Progress {
                phase: Phase::Apply,
                ..report::progress(&scan)
            }))?;
            let applied = apply::apply(&scan, &plan, lock, &options);
            if let Some(apply::Stop::Fatal { errno, .. }) = applied.stopped {
                stream.emit(Event::Diagnostic(report::fatal_stop(errno)))?;
            }
            let policy = scan.inventory.policy();
            for operation in report::operations(&applied, policy, root) {
                stream.emit(Event::Operation(operation))?;
            }
            match applied.stopped {
                Some(apply::Stop::Fatal { .. }) => Completion::FatalError,
                Some(apply::Stop::Cancelled { .. }) => Completion::Interrupted,
                None => Completion::Completed,
            }
        }
    };
    // A signal that came too late to stop a group (during verification, or
    // while reporting) still interrupted the run: verification may be cut
    // short, and the user asked to stop.
    let completion = match (completion, signals::received()) {
        (Completion::Completed, Some(_)) => Completion::Interrupted,
        (completion, _) => completion,
    };
    let finished =
        (stream.tally).finish(args.apply, root, coverage, completion, signals::received());
    let code = finished.exit_code();
    stream.emit(Event::RunFinished(finished))?;
    // Held through verify (inside apply) and reporting.
    drop(lock);
    Ok(code)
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

fn scope_error(error: ScopeError) -> Fatal {
    let path = |p: &[u8]| events::escape(p);
    match error {
        ScopeError::NoPaths => Fatal::usage("no PATH given"),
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
        ScopeError::Probe(errno) => {
            Fatal::new(format!("probing privileges failed: {}", strerror(errno)))
        }
    }
}

fn lock_error(error: LockError) -> Fatal {
    let message = match &error {
        LockError::Held { path } => format!(
            "another clarified run is applying on this filesystem (lock {} is held)",
            events::escape(path.as_os_str().as_encoded_bytes())
        ),
        LockError::Io { path, errno } => format!(
            "run lock {}: {}",
            events::escape(path.as_os_str().as_encoded_bytes()),
            strerror(*errno)
        ),
        _ => format!("run lock: {error}"),
    };
    Fatal::new(message)
}

/// The renderer, and the totals `run_finished` needs.
struct Stream {
    out: Output,
    tally: report::Tally,
}

impl Stream {
    fn emit(&mut self, event: Event) -> Result<(), Fatal> {
        self.tally.record(&event);
        self.out.emit(&event)
    }
}

/// The renderer for this run: stdout carries only the chosen format.
enum Output {
    Human(Human<Stdout, Stderr>),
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
            Output::Human(Human::new(io::stdout(), io::stderr(), options))
        }
    }

    /// Validation failures are bugs in the producer (this module); other
    /// errors are output failures. Either way the stream can't continue.
    fn emit(&mut self, event: &Event) -> Result<(), Fatal> {
        let result = match self {
            Output::Human(human) => human.emit(event),
            Output::Jsonl(jsonl) => jsonl.emit(event),
        };
        result.map_err(|error| {
            if error.kind() == io::ErrorKind::InvalidInput {
                Fatal::new(format!(
                    "internal error: inconsistent event ({error}); this is a bug"
                ))
            } else {
                Fatal::new(format!("writing output: {error}"))
            }
        })
    }
}

impl Drop for Output {
    fn drop(&mut self) {
        let _ = io::stdout().flush();
    }
}
