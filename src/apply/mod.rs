//! Apply a plan, then verify what it did (docs/design.md "Apply", "Verify").
//!
//! [`apply`] takes the plan's retirement groups one at a time, in plan order
//! (so round `n` runs after every group of earlier rounds):
//!
//! 1. **Preflight** (`preflight`): reopen every source and destination
//!    (by handle in root mode, by re-walking the admission path otherwise),
//!    compare each file's size, mtime and ctime with the scan's content
//!    marker and its owner with the walk's, classify it again by the
//!    walk's rules (immutable, append-only, NOCOW, read-only mount,
//!    writable), and re-read both sides' mappings: every range must
//!    map what the plan's actions expect, which for later rounds includes
//!    sharing created by earlier ones. Root mode also re-takes the census of
//!    the allocation to retire, which must list exactly the group's
//!    destination ranges; unprivileged mode re-checks that destinations show
//!    no FIEMAP `SHARED` or `UNWRITTEN`. Any difference cancels the group
//!    with a [`Mismatch`]; nothing is issued. Changes between preflight and
//!    the ioctl are not covered: the kernel's byte comparison keeps them
//!    content-safe, and verify reports what came of them.
//! 2. **Copy** (`scratch`), for a group that has blocks without a source: write
//!    them to an unnamed file, and check that btrfs stored it as planned. If
//!    not, or if there is no room, nothing is issued for the group.
//! 3. **Calls** (`calls`): `FIDEDUPERANGE` for one action after the other, in
//!    chunks of at most 16 MiB (one btrfs remap piece each). The group stops at
//!    the first call that isn't `Same`. The run goes on with the next group, unless the errno (or one from
//!    preflight) is `EROFS` or `ENOSPC`: the filesystem takes no more dedupes.
//! 4. **Cancellation**: [`Options::cancel`] is checked before each group
//!    and before each call, so a set flag lets the current call finish and
//!    then stops the run.
//!
//! Then **verify** (`verify`) observes, in root mode and separately from the
//! ioctl outcomes, whether each planned allocation is gone, after committing
//! the transaction.
//!
//! Deduped bytes are request arithmetic over calls reported `Same`.

mod calls;
mod layout;
mod moves;
mod preflight;
mod room;
mod scratch;
mod verify;

use std::collections::{HashMap, HashSet};
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::lock::RunLock;
use crate::plan::{AllocId, FileId, Group, Plan, Source};
use crate::scan::{AllocIdentity, ContentMarker, Scan};
use crate::sys::Errno;
use crate::walk::{self, Identity, Reasons};

pub use calls::CHUNK_LEN;
pub use room::{Layout, Unready};
pub use scratch::{Copying, NotCopied, RESERVE, UNCONFIRMED};

/// How to run.
pub struct Options<'a> {
    /// Checked before each group and each call; set it (from a SIGINT or
    /// SIGTERM handler, say) to stop after the call in progress.
    pub cancel: &'a AtomicBool,
    /// Called before each group with the number of groups done.
    pub progress: &'a dyn Fn(u64),
    /// Where to copy to: needed for a plan that copies.
    pub copying: Option<Copying<'a>>,
    /// Test hook: called at each stage boundary, before the stage.
    #[cfg(feature = "vm-tests")]
    #[doc(hidden)]
    pub hook: Option<&'a dyn Fn(Stage)>,
}

impl<'a> Options<'a> {
    pub fn new(cancel: &'a AtomicBool) -> Options<'a> {
        Options {
            cancel,
            progress: &|_| {},
            copying: None,
            #[cfg(feature = "vm-tests")]
            hook: None,
        }
    }

    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }

    #[allow(unused_variables)]
    fn hook(&self, stage: Stage) {
        #[cfg(feature = "vm-tests")]
        if let Some(hook) = self.hook {
            hook(stage);
        }
    }
}

/// A stage boundary, for the test hook.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum Stage {
    /// Before plan group `group`'s preflight.
    Preflight { group: usize },
    /// Before the `call`th dedupe call of group `group` (counting from 0).
    Call { group: usize, call: usize },
    /// Before verification.
    Verify,
    /// Before verification observes group `group` (one that remapped, or
    /// may have).
    Observe { group: usize },
}

/// What [`apply`] did.
#[derive(Debug)]
pub struct Applied {
    /// One per plan group, in plan order.
    pub groups: Vec<GroupResult>,
    /// Why the run stopped before the end of the plan, if it did.
    pub stopped: Option<Stop>,
    /// Committing the remaps (`syncfs`, before verification) failed: every
    /// retirement is unknown, and the filesystem is in trouble.
    pub commit_failed: Option<Errno>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    /// [`Options::cancel`] was set; group `group` was not started, or not
    /// finished.
    Cancelled { group: usize },
    /// Group `group` hit an errno that stops the run: `EROFS` or `ENOSPC`.
    Fatal { group: usize, errno: Errno },
}

#[derive(Debug)]
pub struct GroupResult {
    pub state: GroupState,
    /// One per plan action, in plan order.
    pub actions: Vec<ActionResult>,
    /// What the group's copy takes on disk: only of its extents that a file
    /// references now (or may), as the others are gone with scratch.
    pub written: u64,
    /// Verify's observation of the planned allocation.
    pub retirement: Retirement,
}

impl GroupResult {
    /// Whether any call of the group remapped, or may have remapped,
    /// anything.
    pub fn may_have_remapped(&self) -> bool {
        (self.actions.iter()).any(|a| a.deduped > 0 || a.uncertain > 0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupState {
    /// Not started: the run stopped earlier.
    NotReached,
    /// Preflight found the filesystem no longer as planned; nothing was
    /// issued.
    Cancelled(Mismatch),
    /// Root: what the group has no source for couldn't be copied; nothing was
    /// issued.
    NotCopied(NotCopied),
    /// Every call reported `Same`.
    Completed,
    /// The group stopped before its last call. Earlier calls' remaps stand
    /// (and are content-safe), but the allocation won't be retired.
    Stopped(Cause),
}

/// Why a group stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    /// The kernel compared a range and found it different.
    Different,
    Failed(Failure),
    /// [`Options::cancel`] was set.
    Cancelled,
}

/// A failed dedupe call, for one destination or the whole call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Failure {
    pub errno: Errno,
    /// The call itself failed (no destination was tried), rather than this
    /// destination's status.
    pub top_level: bool,
}

/// Whether an errno, from preflight or a call, stops the run rather than only
/// skipping the group: it says that the filesystem takes no more dedupes. It
/// is read-only (which is also what btrfs becomes after a failed
/// transaction), or out of metadata space. Any other errno may concern just
/// the group's files (`EIO` or `EUCLEAN` for a damaged block, `EAGAIN` for a
/// send in progress) or pass.
fn stops_run(errno: Errno) -> bool {
    matches!(errno, Errno::ROFS | Errno::NOSPC)
}

/// Why preflight cancelled a group. Files are model files of the scan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mismatch {
    /// Deleted, or (unprivileged) no longer at its admission path.
    Vanished(FileId),
    /// Unprivileged: another file now sits at the admission path.
    Replaced(FileId),
    /// Size, mtime or ctime differ from the scan's content marker.
    Changed(FileId),
    /// The owner differs from the walk's.
    Owner(FileId),
    /// Classified again, the file may no longer take its part in the group
    /// (a destination must still be one): `reasons` is what limits it now.
    Role { file: FileId, reasons: Reasons },
    /// A range no longer maps what the plan expects (written data of the
    /// planned allocation), or a destination has references to the
    /// allocation that the group doesn't redirect.
    Mapping(FileId),
    /// Unprivileged: the destination's data shows as shared (FIEMAP
    /// `SHARED`), so redirecting it would retire nothing.
    Shared(FileId),
    /// Root: an allocation the group names was freed or replaced.
    Allocation(AllocId),
    /// Root: the census of the allocation to retire lists references the
    /// group doesn't redirect (a new reflink or snapshot, say).
    Census,
    /// Root: the census came back truncated or empty, so completeness is
    /// unknown.
    CensusUnknown,
    /// A call failed.
    Error { file: Option<FileId>, errno: Errno },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActionResult {
    pub outcome: ActionOutcome,
    /// Bytes remapped by calls reported `Same`.
    pub deduped: u64,
    /// Bytes that may have been remapped: of a call that failed for this
    /// destination with an errno (btrfs remaps item by item), and a partial
    /// block at EOF if one of the files changed before the call was over (the
    /// kernel silently leaves it out if a file has grown).
    pub uncertain: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActionOutcome {
    /// Every call for the action reported `Same`.
    Ok,
    /// A call found the ranges different.
    Different,
    /// A call failed.
    Failed(Failure),
    /// The group (or run) stopped, or was cancelled, before all of the
    /// action's calls were issued. `deduped` tells whether any were.
    Unfinished,
}

/// Verify's observation of a group's planned allocation, made after all
/// groups ran. If the cancel flag is set during verification (it was clear
/// when verification began), the remaining observations are
/// `Unknown(EINTR)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Retirement {
    /// No call of the group remapped (or may have remapped) anything:
    /// nothing of ours to observe.
    NotAttempted,
    /// Unprivileged mode: allocations are not observable.
    Unobservable,
    /// Root, for a [`GroupState::Completed`] group: the allocation's extent
    /// item is gone, or its address now holds a newer allocation. `bytes` is
    /// its size on disk.
    Retired { bytes: u64 },
    /// Root, for a group that didn't complete: the allocation is gone too,
    /// but this run didn't redirect all of its references, so something
    /// else (a deletion, a balance moving it) at least helped. Not counted
    /// as retired by this run.
    Gone { bytes: u64 },
    /// Root: still present, referenced only by subvolumes pending deletion;
    /// freed when the cleaner gets to them.
    Pending { bytes: u64 },
    /// Root: still present and referenced.
    Remains,
    /// Root: gone from its address, or going, but btrfs may have moved extents since
    /// the group's preflight (a balance, say). So it may be somewhere else, and in use.
    MayHaveMoved,
    /// The observation failed.
    Unknown(Errno),
}

/// The process's `RLIMIT_FSIZE`, if it has one. The kernel shortens a dedupe to
/// it silently (`generic_write_check_limits`, fs/read_write.c), so what was
/// remapped couldn't be told.
pub fn file_size_limit() -> Option<u64> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: limit is the struct getrlimit fills.
    let ret = unsafe { libc::getrlimit(libc::RLIMIT_FSIZE, &mut limit) };
    assert_eq!(ret, 0, "getrlimit(RLIMIT_FSIZE) can't fail");
    (limit.rlim_cur != libc::RLIM_INFINITY).then_some(limit.rlim_cur)
}

/// Applies `plan`, which must have been computed from `scan.model`, under
/// the run lock of the scanned filesystem, then verifies. Reads credentials
/// from the calling thread, like the walk.
///
/// # Panics
///
/// If the process has a [`file_size_limit`] (nor may it get one while this
/// runs), if `lock` is for another filesystem, or if the plan doesn't fit the scan:
/// ids out of range, an empty group, overlapping destination ranges, an
/// action reading from the allocation its group retires or between files
/// that aren't pair-compatible, or a range not block aligned that doesn't
/// end at both files' EOF. (Plans from [`crate::plan`] of `scan.model` fit.) Also if the plan copies, and
/// [`Options::copying`] is `None` or the scan isn't in root mode.
pub fn apply<S: Copy + Into<Source>>(
    scan: &Scan,
    plan: &Plan<S>,
    lock: &RunLock,
    options: &Options<'_>,
) -> Applied {
    let ctx = Context::new(scan);
    let mut copier = options.copying.map(scratch::Copier::new);
    assert_eq!(file_size_limit(), None, "RLIMIT_FSIZE is set");
    assert_eq!(
        lock.fsid(),
        scan.inventory.scope().fs_info().fsid,
        "the run lock is for another filesystem"
    );
    for group in &plan.groups {
        assert!(
            group.written_bytes == 0 || (ctx.root && copier.is_some()),
            "the plan copies, and has nowhere to"
        );
        ctx.check_shape(&group.sourced());
    }
    let mut groups: Vec<GroupResult> = (plan.groups.iter())
        .map(|g| GroupResult {
            state: GroupState::NotReached,
            actions: vec![ActionResult::NONE; g.actions.len()],
            written: 0,
            retirement: Retirement::NotAttempted,
        })
        .collect();
    let mut stopped = None;
    // Per group: the look at `ctx.moves` before its preflight.
    let mut since = Vec::new();
    for (g, group) in plan.groups.iter().enumerate() {
        if options.cancelled() {
            stopped = Some(Stop::Cancelled { group: g });
            break;
        }
        (options.progress)(g as u64);
        options.hook(Stage::Preflight { group: g });
        let group = &group.sourced();
        since.push(ctx.moves.look());
        let files = match preflight::check(&ctx, group, options) {
            Ok(Some(files)) => files,
            Ok(None) => {
                stopped = Some(Stop::Cancelled { group: g });
                break;
            }
            Err(mismatch) => {
                groups[g].state = GroupState::Cancelled(mismatch);
                if let Mismatch::Error { errno, .. } = mismatch
                    && stops_run(errno)
                {
                    stopped = Some(Stop::Fatal { group: g, errno });
                    break;
                }
                continue;
            }
        };
        let mut scratch = None;
        if group.written_bytes != 0 {
            let copier = copier.as_mut().expect("checked above");
            match copier.stage(&ctx, group, &files, since[g]) {
                Ok(copy) => scratch = Some(copy),
                Err(why) => {
                    groups[g].state = GroupState::NotCopied(why);
                    continue;
                }
            }
        }
        let results = &mut groups[g].actions;
        let ran = calls::run(&ctx, g, group, &files, scratch.as_ref(), options, results);
        groups[g].state = ran.state;
        groups[g].written = written(group, &groups[g].actions, ctx.block);
        if let Some(stop) = ran.stop {
            stopped = Some(stop);
            break;
        }
    }
    options.hook(Stage::Verify);
    let retires = plan.groups.iter().map(|g| g.retires);
    let commit_failed = verify::run(&ctx, retires, &since, options, &mut groups);
    Applied {
        groups,
        stopped,
        commit_failed,
    }
}

/// [`GroupResult::written`].
fn written(group: &Group<Source>, results: &[ActionResult], block: u64) -> u64 {
    let held: HashSet<AllocId> = (group.actions.iter().zip(results))
        .filter(|(a, r)| a.src == Source::Scratch && (r.deduped > 0 || r.uncertain > 0))
        .map(|(a, _)| a.src_alloc)
        .collect();
    (group.copies().iter())
        .filter(|c| held.contains(&c.alloc))
        .map(|c| c.len.next_multiple_of(block))
        .sum()
}

impl ActionResult {
    const NONE: ActionResult = ActionResult {
        outcome: ActionOutcome::Unfinished,
        deduped: 0,
        uncertain: 0,
    };
}

/// What every stage needs to know about the scan.
struct Context<'a> {
    scan: &'a Scan,
    root: bool,
    block: u64,
    moves: moves::Moves,
}

impl<'a> Context<'a> {
    fn new(scan: &'a Scan) -> Context<'a> {
        Context {
            scan,
            root: scan.inventory.scope().mode().is_root(),
            block: u64::from(scan.inventory.scope().fs_info().sectorsize),
            moves: moves::Moves::watch(scan.inventory.scope().fs_info()),
        }
    }

    /// Commits the transaction, which also frees what nothing references any
    /// more.
    fn commit(&self) -> crate::sys::Result<()> {
        rustix::fs::syncfs(self.scan.inventory.scope().fs_fd())
    }

    /// Root mode: where allocation `alloc` is, and its generation, if known.
    fn extent(&self, alloc: AllocId) -> (layout::AllocKey, Option<u64>) {
        match self.scan.allocations[alloc.0] {
            AllocIdentity::Extent {
                disk_bytenr,
                disk_num_bytes,
                generation,
            } => {
                let key = layout::AllocKey {
                    disk_bytenr,
                    disk_num_bytes,
                };
                (key, generation)
            }
            AllocIdentity::FileData { .. } => panic!("plan does not fit the scan: mode"),
        }
    }

    fn walk_id(&self, file: FileId) -> walk::FileId {
        self.scan.files[file.0]
    }

    fn record(&self, file: FileId) -> &walk::FileRecord {
        self.scan.inventory.file(self.walk_id(file))
    }

    fn identity(&self, file: FileId) -> Identity {
        self.record(file).identity
    }

    /// The content marker the scan took, which the plan rests on.
    fn marker(&self, file: FileId) -> ContentMarker {
        self.scan.markers[file.0]
    }

    /// The file's size as modelled.
    fn size(&self, file: FileId) -> u64 {
        self.scan.model.files[file.0].size
    }

    fn round_up(&self, n: u64) -> u64 {
        n.next_multiple_of(self.block)
    }

    /// Asserts the group is shaped as the planner makes them: actions of
    /// block-aligned ranges (but for a partial block at both EOFs) between
    /// pair-compatible files.
    fn check_shape(&self, group: &Group<Source>) {
        let scanned = |alloc: AllocId| alloc.0 < self.scan.allocations.len();
        assert!(
            scanned(group.retires) && !group.actions.is_empty(),
            "plan does not fit the scan"
        );
        let compat = |f: FileId| self.scan.model.files[f.0].compat;
        // Unprivileged allocations stand for one file's data, so they bind
        // to the files the actions name. (Root mode binds allocations to
        // ranges at preflight, by mapping.)
        let holder = |alloc: AllocId| match self.scan.allocations.get(alloc.0) {
            Some(&AllocIdentity::FileData { file }) => Some(file),
            Some(AllocIdentity::Extent { .. }) | None => None,
        };
        // Allocations are extent items in root mode, file data otherwise.
        let of_mode = |alloc: AllocId| self.root == holder(alloc).is_none();
        assert!(
            of_mode(group.retires),
            "plan does not fit the scan: allocation kind vs mode"
        );
        let mut dsts: Vec<(FileId, u64, u64)> = (group.actions.iter())
            .map(|a| (a.dst, a.dst_offset, a.dst_offset.saturating_add(a.len)))
            .collect();
        dsts.sort();
        assert!(
            dsts.windows(2)
                .all(|w| w[0].0 != w[1].0 || w[0].2 <= w[1].1),
            "plan does not fit the scan: overlapping destinations"
        );
        let from_scratch = group.actions.iter().filter(|a| a.src == Source::Scratch);
        let scratch_end = (from_scratch
            .map(|a| a.src_offset.saturating_add(a.len))
            .max())
        .unwrap_or(0);
        for a in &group.actions {
            let aligned = |n: u64| n.is_multiple_of(self.block);
            // The ranges, rounded up to whole blocks, fit in u64.
            let fits = |offset: u64| {
                let len = a.len.checked_next_multiple_of(self.block);
                len.and_then(|len| offset.checked_add(len)).is_some()
            };
            // (Scratch ends where the last action that reads it does.)
            let src_size = match a.src {
                Source::File(src) => self.size(src),
                Source::Scratch => scratch_end,
            };
            let at_eofs =
                || a.src_offset + a.len == src_size && a.dst_offset + a.len == self.size(a.dst);
            let fit = |check: bool, what: &str| {
                assert!(check, "plan does not fit the scan: {what}: {a:?}");
            };
            // What is copied has no equal, so no other group reads a copy.
            fit(
                scanned(a.src_alloc) == (a.src != Source::Scratch),
                "no such allocation",
            );
            fit(
                a.len > 0 && fits(a.src_offset) && fits(a.dst_offset),
                "range overflows",
            );
            fit(
                aligned(a.src_offset) && aligned(a.dst_offset),
                "offset not block aligned",
            );
            fit(
                aligned(a.len) || at_eofs(),
                "unaligned length not at both EOFs",
            );
            // Rule 2: a group never reads from what it retires.
            fit(
                a.src_alloc != group.retires,
                "reads from the allocation it retires",
            );
            fit(of_mode(a.src_alloc), "allocation kind vs mode");
            fit(
                holder(a.src_alloc).is_none_or(|f| Source::File(f) == a.src)
                    && holder(group.retires).is_none_or(|f| f == a.dst),
                "allocation of another file",
            );
            if let Source::File(src) = a.src {
                fit(compat(src) == compat(a.dst), "files not pair-compatible");
            }
        }
    }
}

/// The open files of a group that passed preflight.
type Files = HashMap<FileId, OwnedFd>;
