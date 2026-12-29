//! The safe walker: which files are in scope, and under what names
//! (docs/design.md "Walk and scope").
//!
//! It goes through directories, and through nothing else:
//!
//! 1. **Pin** a directory with `openat2(parent, name, O_PATH | O_NOFOLLOW)`
//!    and `RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV`. An
//!    `O_PATH` open runs no open handler (fs/open.c `do_dentry_open`), so
//!    should a FIFO, device or socket have taken the directory's place, it
//!    isn't opened, and a symlink is pinned as itself. Anything mounted on the
//!    entry fails with `EXDEV` (`traverse_mounts`). No automount fires either:
//!    btrfs dentries are never automount points, an automount point is itself a
//!    mount on some other filesystem (`EXDEV`), and `follow_automount` returns
//!    `EXDEV` under `RESOLVE_NO_XDEV` (fs/namei.c:1559) or `EISDIR` for an
//!    `O_PATH` final component that is already populated (fs/namei.c:1553).
//! 2. **Check** the pin with statx. The unique mount id equals the root's by
//!    induction (each pin is resolved with `RESOLVE_NO_XDEV` from a directory
//!    on the root's mount), which is asserted rather than checked.
//! 3. Only then **open** it, as `"."` from the pin with `O_DIRECTORY`, and list
//!    its entries, which come with their type and inode number.
//!
//! Symlinks, FIFOs, devices and sockets are skipped by the type they are
//! listed with. Regular files are not opened. In root mode they are not even
//! looked at: a listed inode number is all it takes to read its inode item,
//! many at a time, which is for the scan to do. As an inode doesn't tell when
//! something is mounted on one of its names, such names are found once the
//! walk is over (`listing.rs`). Unprivileged, each file is pinned like a
//! directory, for statx, its handle, and whether the user may read and write
//! it.
//!
//! Each directory is listed to its end as it is entered, and closed once the
//! directories in it are. Directories deeper than the fd budget allows are
//! skipped with a diagnostic. A directory is walked at most once, however it is
//! moved around meanwhile.
//!
//! Several threads walk, each depth-first (`worker.rs`), and share what is ahead
//! of them (`crew.rs`). None of that shows: what they find is put in *walk
//! order* ([`Place`]), which depends on the tree alone (`assemble.rs`). That
//! makes a [`Listing`], which the scan reduces to one name per file.
//! [`Inventory::reopen`] opens the files that take part.
//!
//! Left to later stages: in root mode, all that takes looking at a file;
//! unprivileged, NOCOW, inline files and `NODATASUM`, which take opening it. In
//! both, pair rules (same owner, matching `NODATASUM`), which use
//! [`FileRecord::uid`].

mod assemble;
mod classify;
mod crew;
mod diag;
mod inventory;
mod listing;
mod look;
mod notes;
mod scope;
mod swaps;
mod tree;
mod worker;

use std::collections::{HashMap, HashSet};
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use std::{io, panic, thread};

use rustix::fs::{OFlags, ResolveFlags};

pub use classify::{Attributes, Facts, Policy, Reason, Reasons, Role, Rules};
pub use diag::{Code, Diagnostic, Severity};
pub(crate) use inventory::Observed;
pub use inventory::{ContentMarker, FileId, FileRecord, Found, Identity, Inventory, Reopen};
pub use listing::Listing;
pub(crate) use listing::{Files, Link, Monitor};
pub use notes::{Event, Skipped};
pub use scope::{Root, Scope, ScopeError};
pub use tree::{Place, Subvolume, Tree};

use crate::sys::{self, Errno};
use assemble::Walked;
use crew::{Crew, Fds, StopOnPanic};
use worker::{Job, Shared, Worker};

/// `(subvol, ino)`: an inode of the scope's filesystem.
pub type InodeKey = (u64, u64);

/// Fds that each thread of a walk may hold besides those of the directories it
/// goes through: an entry's pin, and what it is asked with.
pub const TRANSIENT_FDS: usize = 2;

/// The default total fd budget for a walk: half the current soft
/// `RLIMIT_NOFILE`, leaving the rest to later stages. The library never
/// changes the limit; the CLI raises the soft limit to the hard one at
/// startup, before resolving the scope.
pub fn default_fd_budget() -> usize {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: limit is the struct getrlimit fills.
    let ret = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) };
    assert_eq!(ret, 0, "getrlimit(RLIMIT_NOFILE) can't fail");
    usize::try_from(limit.rlim_cur / 2).unwrap_or(usize::MAX)
}

/// Pinning flags: `O_PATH` runs no open handler; `O_NOFOLLOW` pins a symlink
/// as itself.
const PIN: OFlags = OFlags::PATH.union(OFlags::NOFOLLOW);
/// Resolution never follows symlinks (or /proc magic links) and never
/// crosses or triggers mounts.
const STRICT: ResolveFlags = ResolveFlags::NO_SYMLINKS
    .union(ResolveFlags::NO_MAGICLINKS)
    .union(ResolveFlags::NO_XDEV);

/// Opens with `O_NOATIME`, or without it if refused: it needs ownership or
/// `CAP_FOWNER` (`EPERM` otherwise; `may_open`, fs/namei.c). Always tried,
/// since a process may hold `CAP_FOWNER` in either mode.
fn with_noatime(open: impl Fn(OFlags) -> sys::Result<OwnedFd>) -> sys::Result<OwnedFd> {
    match open(OFlags::NOATIME) {
        Err(Errno::PERM) => open(OFlags::empty()),
        fd => fd,
    }
}

/// How often a walk looks up from waiting for its threads.
const TICK: Duration = Duration::from_millis(50);

/// What [`Walk::hooked`] is called with.
#[cfg(feature = "vm-tests")]
#[doc(hidden)]
pub type ListedHook = dyn Fn(&[u8]) + Sync;

/// How a walk divides the fds it has for directories.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Plan {
    /// Directories on the way to one, itself included: what the walk can enter
    /// depends on it, so it follows from the fds alone.
    max_depth: usize,
    /// Slots for whichever threads come first ([`Fds`]). One thread may go
    /// beyond, by `max_depth`.
    shared: usize,
    threads: usize,
}

impl Plan {
    /// Levels that a walk can always do with, fds permitting, before it keeps
    /// any for more threads.
    const DEPTH: usize = 64;

    fn new(fds: usize, threads: usize) -> Plan {
        let max_depth = (fds - TRANSIENT_FDS).min((fds / 2).max(Plan::DEPTH));
        let shared = |threads: usize| (fds - max_depth).checked_sub(threads * TRANSIENT_FDS);
        // Threads that would only wait for an fd are no use.
        let (threads, shared) = match shared(threads) {
            Some(shared) if shared >= threads => (threads, shared),
            _ => (1, shared(1).expect("left by the depth")),
        };
        Plan {
            max_depth,
            shared,
            threads,
        }
    }
}

/// The walk over a [`Scope`].
pub struct Walk {
    scope: Scope,
    rules: Arc<Rules>,
    /// Told before anything else.
    first: Vec<Diagnostic>,
    /// Fds for directories, and for looking at what is in them.
    fds: usize,
    threads: usize,
    count_skipped: bool,
    /// Names of files, and directories, that there may be: ids have 32 bits.
    limit: usize,
    #[cfg(feature = "vm-tests")]
    hook: Option<Box<ListedHook>>,
}

impl Walk {
    /// A walk holding at most `fd_budget` fds at once, counting the scope's
    /// ([`Scope::held_fds`]) and [`TRANSIENT_FDS`] per thread; the rest bound
    /// the depth. See [`default_fd_budget`].
    ///
    /// The walk's threads get their credentials from the thread that runs it,
    /// which is to be this one.
    ///
    /// # Panics
    ///
    /// If the budget leaves no fd for the root directory.
    pub fn new(scope: Scope, policy: Policy, fd_budget: usize) -> Walk {
        let reserved = scope.held_fds() + TRANSIENT_FDS;
        assert!(
            fd_budget > reserved,
            "fd budget {fd_budget} leaves no directory fd ({reserved} reserved)"
        );
        let mut first = Vec::new();
        let mut failed = |path: &str, errno| {
            first.push(Diagnostic {
                code: Code::Error,
                path: path.into(),
                errno: Some(errno),
                owner: None,
            });
        };
        let swapfiles = swaps::active_swapfiles(scope.superblock).unwrap_or_else(|errno| {
            failed("/proc/swaps", errno);
            HashSet::new()
        });
        let owners_mapped = all_uids_mapped() && !scope.roots().iter().any(|r| r.idmapped);
        let unmapped_uid = (!owners_mapped).then(|| {
            overflow_uid().unwrap_or_else(|errno| {
                failed(OVERFLOW_UID, errno);
                DEFAULT_OVERFLOW_UID
            })
        });
        let rules = Rules {
            policy,
            unprivileged: !scope.mode().is_root(),
            euid: geteuid(),
            unmapped_uid,
            swapfiles,
            excluded: scope.excludes.iter().filter_map(|e| e.key).collect(),
            root_dirs: (scope.roots().iter())
                .filter(|r| r.is_dir())
                .map(|r| r.key())
                .collect(),
        };
        Walk {
            fds: fd_budget - scope.held_fds(),
            scope,
            rules: Arc::new(rules),
            first,
            threads: crate::THREADS,
            count_skipped: false,
            limit: u32::MAX as usize,
            #[cfg(feature = "vm-tests")]
            hook: None,
        }
    }

    /// Has the walk count the entries that it skips for a type it knows, instead
    /// of noting each: one [`Event::Skipped`] or a few then tell of all of a
    /// type.
    pub fn counting_skipped(mut self) -> Walk {
        self.count_skipped = true;
        self
    }

    /// Test hook: takes at most `files` names of files (and enters as many
    /// directories), as if ids ran out.
    #[cfg(feature = "vm-tests")]
    #[doc(hidden)]
    pub fn limited(mut self, files: usize) -> Walk {
        self.limit = files;
        self
    }

    /// Test hook: uses this many threads, if it has fds for them.
    #[cfg(feature = "vm-tests")]
    #[doc(hidden)]
    pub fn threads(mut self, threads: usize) -> Walk {
        self.threads = threads;
        self
    }

    /// Test hook: calls `hook` with the path of each directory once it is
    /// listed, before the directories in it are entered (or, unprivileged, its
    /// files looked at) by the thread that listed it.
    #[cfg(feature = "vm-tests")]
    #[doc(hidden)]
    pub fn hooked(mut self, hook: impl Fn(&[u8]) + Sync + 'static) -> Walk {
        self.hook = Some(Box::new(hook));
        self
    }

    /// Walks. Calls `tick` at once and then several times a second, with the
    /// number of names of files so far; `true` ends the walk early.
    ///
    /// Fails if it can't start a thread.
    pub fn run(self, mut tick: impl FnMut(u64) -> bool) -> io::Result<Listing> {
        let Walk {
            scope,
            rules,
            first,
            fds,
            threads,
            count_skipped,
            limit,
            #[cfg(feature = "vm-tests")]
            hook,
        } = self;
        let plan = Plan::new(fds, threads);
        let fds = Fds::new(plan.shared);
        let crew = Crew::new(&fds, (0..scope.roots().len()).map(Job::Root));
        let shared = Shared {
            scope: &scope,
            rules: &rules,
            count_skipped,
            crew: &crew,
            max_depth: plan.max_depth,
            limit,
            files: AtomicUsize::new(0),
            dirs: AtomicUsize::new(0),
            full: AtomicBool::new(false),
            visited: Mutex::new(HashSet::new()),
            subvolumes: Mutex::new(HashMap::new()),
            #[cfg(feature = "vm-tests")]
            hook: hook.as_deref(),
        };
        let mut cancelled = false;
        let outputs = thread::scope(|scope| {
            let _stop = StopOnPanic(&crew);
            let mut running = Vec::new();
            for _ in 0..plan.threads {
                let share = fds.share();
                let work = || {
                    let _stop = StopOnPanic(&crew);
                    Worker::new(&shared, share).run()
                };
                match thread::Builder::new().spawn_scoped(scope, work) {
                    Ok(thread) => running.push(thread),
                    Err(e) if running.is_empty() => return Err(e),
                    // Fewer do as well.
                    Err(_) => break,
                }
            }
            loop {
                if tick(shared.files.load(Ordering::Relaxed) as u64) {
                    cancelled = true;
                    crew.stop();
                }
                if crew.wait_for_end(TICK) {
                    break;
                }
            }
            let end = |thread: thread::ScopedJoinHandle<'_, _>| {
                thread.join().unwrap_or_else(|p| panic::resume_unwind(p))
            };
            Ok(running.into_iter().map(end).collect())
        })?;
        let mut subvolumes: Vec<_> = (shared.subvolumes.into_inner())
            .unwrap_or_else(PoisonError::into_inner)
            .into_values()
            .collect();
        subvolumes.sort_unstable_by_key(|s| s.index);
        let walked = Walked {
            outputs,
            subvolumes,
            complete: !cancelled && !shared.full.into_inner(),
        };
        drop(crew);
        Ok(assemble::assemble(scope, rules, first, walked))
    }
}

const OVERFLOW_UID: &str = "/proc/sys/kernel/overflowuid";
/// The kernel's default (`DEFAULT_OVERFLOWUID`, include/linux/highuid.h),
/// assumed if the sysctl can't be read.
const DEFAULT_OVERFLOW_UID: u32 = 65534;

/// The uid statx reports for owners it can't map (`from_kuid_munged`).
fn overflow_uid() -> sys::Result<u32> {
    let text = sys::read_procfs(OVERFLOW_UID)?;
    let text = std::str::from_utf8(&text).map_err(|_| Errno::INVAL)?;
    text.trim().parse().map_err(|_| Errno::INVAL)
}

/// Whether this process's user namespace maps every uid to itself, as the
/// initial one does.
fn all_uids_mapped() -> bool {
    sys::read_procfs("/proc/self/uid_map").is_ok_and(|map| {
        let fields = map.split(u8::is_ascii_whitespace).filter(|f| !f.is_empty());
        fields.eq([&b"0"[..], b"0", b"4294967295"])
    })
}

fn geteuid() -> u32 {
    // SAFETY: geteuid has no preconditions. It reads the calling thread's
    // credentials, which can differ between threads (raw setresuid).
    unsafe { libc::geteuid() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_walk_has_fds_for_all_it_does() {
        let mut last = 0;
        for fds in TRANSIENT_FDS + 1..5000 {
            for threads in [1, 2, 8, 16] {
                let plan = Plan::new(fds, threads);
                let most = plan.shared + plan.max_depth + plan.threads * TRANSIENT_FDS;
                assert!(most <= fds, "{plan:?} of {fds}");
                assert!(plan.threads == 1 || plan.shared >= threads);
                assert_eq!(plan.max_depth, Plan::new(fds, 1).max_depth);
            }
            let plan = Plan::new(fds, 8);
            assert!(plan.max_depth >= last.max(1), "more fds, less depth");
            last = plan.max_depth;
            assert_eq!(
                plan.threads == 8,
                fds >= Plan::DEPTH + 8 * (TRANSIENT_FDS + 1)
            );
        }
    }
}
