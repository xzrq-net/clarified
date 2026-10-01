//! Apply a plan, then verify what it did (docs/design.md "Apply", "Verify").
//!
//! [`apply`] takes the plan's retirement groups one at a time, in plan order
//! (so round `n` runs after every group of earlier rounds):
//!
//! 1. **Preflight** (`preflight`): reopen every source and destination
//!    (by handle in root mode, by re-walking the admission path otherwise),
//!    compare each file's size, mtime and ctime with the scan's content
//!    marker and its owner with the walk's, classify it again under the
//!    walk's policy (immutable, append-only, NOCOW, read-only subvolume or
//!    mount, writable), and re-read both sides' mappings: every range must
//!    map what the plan's actions expect, which for later rounds includes
//!    sharing created by earlier ones. Root mode also re-takes the census of
//!    the allocation to retire, which must list exactly the group's
//!    destination ranges; unprivileged mode re-checks that destinations show
//!    no FIEMAP `SHARED` or `UNWRITTEN`. Any difference cancels the group
//!    with a [`Mismatch`]; nothing is issued. Changes between preflight and
//!    the ioctl are not covered: the kernel's byte comparison keeps them
//!    content-safe, and verify reports what came of them.
//! 2. **Calls** (`calls`): `FIDEDUPERANGE` in chunks of at most 16 MiB (one
//!    btrfs remap piece each) and at most 64 destinations per call;
//!    destinations of actions with the same source range share calls. A call
//!    that would reach past `RLIMIT_FSIZE` is not issued: the kernel would
//!    silently shorten it, or signal `SIGXFSZ`. The group stops at the first
//!    call with any destination not `Same`. `DIFFERS` yields a [`Rejection`]; `EAGAIN`,
//!    `EPERM`, `ETXTBSY`, `EINVAL` and `EDQUOT` skip the group; any other
//!    errno stops the run ([`Failure::stops_run`]).
//! 3. **Cancellation**: [`Options::cancel`] is checked before each group
//!    and before each call, so a set flag lets the current call finish and
//!    then stops the run.
//!
//! Then **verify** (`verify`) observes, separately from the ioctl
//! outcomes: whether each requested EOF tail is shared (the kernel silently
//! drops a tail whose destination grew), and in root mode, after committing
//! the transaction, whether each planned allocation is gone.
//!
//! Deduped bytes are request arithmetic over calls reported `Same`, counting
//! block-aligned lengths only; tails count only once observed shared.

mod calls;
mod layout;
mod preflight;
mod verify;

use std::collections::HashMap;
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::lock::RunLock;
use crate::plan::{AllocId, FileId, Group, Plan};
use crate::scan::{AllocIdentity, ContentMarker, Scan};
use crate::sys::Errno;
use crate::walk::{self, Identity, Reasons};

pub use calls::{CHUNK_LEN, MAX_DESTS};

/// How to run.
pub struct Options<'a> {
    /// Checked before each group and each call; set it (from a SIGINT or
    /// SIGTERM handler, say) to stop after the call in progress.
    pub cancel: &'a AtomicBool,
    /// Test hook: called at each stage boundary, before the stage.
    #[cfg(feature = "vm-tests")]
    #[doc(hidden)]
    pub hook: Option<&'a dyn Fn(Stage)>,
}

impl<'a> Options<'a> {
    pub fn new(cancel: &'a AtomicBool) -> Options<'a> {
        Options {
            cancel,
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
    /// The kernel's `DIFFERS` verdicts, for the cache's rejection evidence.
    pub rejections: Vec<Rejection>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    /// [`Options::cancel`] was set; group `group` was not started, or not
    /// finished.
    Cancelled { group: usize },
    /// Group `group` hit an errno that stops the run.
    Fatal { group: usize, errno: Errno },
}

#[derive(Debug)]
pub struct GroupResult {
    pub state: GroupState,
    /// One per plan action, in plan order.
    pub actions: Vec<ActionResult>,
    /// Verify's observation of the planned allocation.
    pub retirement: Retirement,
}

impl GroupResult {
    /// Whether any call of the group remapped, or may have remapped,
    /// anything: aligned bytes, a requested tail, or a failed call's range.
    pub fn may_have_remapped(&self) -> bool {
        (self.actions.iter()).any(|a| a.deduped > 0 || a.tail.is_some() || a.uncertain > 0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupState {
    /// Not started: the run stopped earlier.
    NotReached,
    /// Preflight found the filesystem no longer as planned; nothing was
    /// issued.
    Cancelled(Mismatch),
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
    /// The next call would reach past the process's `RLIMIT_FSIZE`, which
    /// the kernel applies to dedupe destinations; it was not issued.
    FileSizeLimit,
}

/// A failed dedupe call, for one destination or the whole call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Failure {
    pub errno: Errno,
    /// The call itself failed (no destination was tried), rather than this
    /// destination's status.
    pub top_level: bool,
}

impl Failure {
    /// Whether this failure stops the run rather than only skipping the
    /// group. Skipped: `EAGAIN` (a send is using the destination's
    /// subvolume), `EPERM` (immutable, or not permitted), `ETXTBSY`
    /// (swapfile), `EINVAL` (layout or `NODATASUM` mismatch, a range past
    /// EOF), `EDQUOT` (qgroup limit). Everything else, including `EIO`,
    /// `ENOSPC`, `EROFS` and `ENOMEM`, says the filesystem or system is in
    /// no state to continue.
    pub fn stops_run(&self) -> bool {
        !matches!(
            self.errno,
            Errno::AGAIN | Errno::PERM | Errno::TXTBSY | Errno::INVAL | Errno::DQUOT
        )
    }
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
    /// Bytes remapped by calls reported `Same`: their lengths rounded down to
    /// the block size, which the kernel never shortens further (calls
    /// within `RLIMIT_FSIZE`).
    pub deduped: u64,
    /// Bytes requested by a call that failed for this destination with an
    /// errno. btrfs remaps item by item, so some of them may be remapped
    /// (content-safe, but not established).
    pub uncertain: u64,
    /// The EOF tail (the action's length past its last block boundary), if
    /// the call carrying it reported `Same`.
    pub tail: Option<Tail>,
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

/// A partial EOF block the kernel reported `Same` for. It may have remapped
/// it, or silently dropped it (if the destination had grown): only verify's
/// observation tells.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tail {
    pub len: u64,
    /// Verify found the destination's tail block mapping the source's.
    pub observed_shared: bool,
}

/// Verify's observation of a group's planned allocation, made after all
/// groups ran. If the cancel flag is set during verification (it was clear
/// when verification began), the remaining observations are
/// `Unknown(EINTR)` and remaining tails stay unobserved.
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
    /// The observation failed.
    Unknown(Errno),
}

/// The kernel found `len` bytes at `src_offset` of `src` and at
/// `dst_offset` of `dst` different, while both files had these content
/// markers (verified at preflight; taken at the scan).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rejection {
    pub src: Identity,
    pub src_marker: ContentMarker,
    pub src_offset: u64,
    pub dst: Identity,
    pub dst_marker: ContentMarker,
    pub dst_offset: u64,
    pub len: u64,
}

/// Applies `plan`, which must have been computed from `scan.model`, under
/// the run lock of the scanned filesystem, then verifies. Reads credentials
/// from the calling thread, like the walk.
///
/// The process's `RLIMIT_FSIZE` must not be lowered while this runs (by
/// another thread, or by `prlimit` from another process of the user): the
/// kernel shortens a remap to it silently, so a limit lowered between the
/// check before a call and the call would make `deduped` overstate.
///
/// # Panics
///
/// If `lock` is for another filesystem, or the plan doesn't fit the scan:
/// ids out of range, an empty group, overlapping destination ranges, an
/// action reading from the allocation its group retires or between files
/// that aren't pair-compatible, or a range not block aligned that doesn't
/// end at both files' EOF. (Plans from [`crate::plan::plan`] of `scan.model` fit.)
pub fn apply(scan: &Scan, plan: &Plan, lock: &RunLock, options: &Options<'_>) -> Applied {
    let ctx = Context::new(scan);
    assert_eq!(
        lock.fsid(),
        scan.inventory.scope().fs_info().fsid,
        "the run lock is for another filesystem"
    );
    for group in &plan.groups {
        ctx.check_shape(group);
    }
    let mut groups: Vec<GroupResult> = (plan.groups.iter())
        .map(|g| GroupResult {
            state: GroupState::NotReached,
            actions: vec![ActionResult::NONE; g.actions.len()],
            retirement: Retirement::NotAttempted,
        })
        .collect();
    let mut stopped = None;
    let mut rejections = Vec::new();
    for (g, group) in plan.groups.iter().enumerate() {
        if options.cancelled() {
            stopped = Some(Stop::Cancelled { group: g });
            break;
        }
        options.hook(Stage::Preflight { group: g });
        let files = match preflight::check(&ctx, group, options) {
            Ok(Some(files)) => files,
            Ok(None) => {
                stopped = Some(Stop::Cancelled { group: g });
                break;
            }
            Err(mismatch) => {
                groups[g].state = GroupState::Cancelled(mismatch);
                if let Mismatch::Error { errno, .. } = mismatch
                    && preflight::stops_run(errno)
                {
                    stopped = Some(Stop::Fatal { group: g, errno });
                    break;
                }
                continue;
            }
        };
        let ran = calls::run(&ctx, g, group, &files, options, &mut groups[g].actions);
        rejections.extend(ran.rejections);
        groups[g].state = ran.state;
        if let Some(stop) = ran.stop {
            stopped = Some(stop);
            break;
        }
    }
    options.hook(Stage::Verify);
    verify::run(&ctx, plan, options, &mut groups);
    Applied {
        groups,
        stopped,
        rejections,
    }
}

impl ActionResult {
    const NONE: ActionResult = ActionResult {
        outcome: ActionOutcome::Unfinished,
        deduped: 0,
        uncertain: 0,
        tail: None,
    };
}

/// What every stage needs to know about the scan.
struct Context<'a> {
    scan: &'a Scan,
    root: bool,
    block: u64,
    euid: u32,
    markers: HashMap<walk::FileId, ContentMarker>,
}

impl<'a> Context<'a> {
    fn new(scan: &'a Scan) -> Context<'a> {
        let markers = (scan.fingerprints.iter())
            .map(|(id, fingerprint)| (*id, fingerprint.marker))
            .collect();
        Context {
            scan,
            root: scan.inventory.scope().mode().is_root(),
            block: u64::from(scan.inventory.scope().fs_info().sectorsize),
            // SAFETY: geteuid has no preconditions.
            euid: unsafe { libc::geteuid() },
            markers,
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
        let id = self.walk_id(file);
        *(self.markers.get(&id)).expect("model files were fingerprinted")
    }

    /// The file's size as modelled.
    fn size(&self, file: FileId) -> u64 {
        self.scan.model.files[file.0].size
    }

    fn round_up(&self, n: u64) -> u64 {
        n.next_multiple_of(self.block)
    }

    /// Asserts the group is shaped as the planner makes them: actions of
    /// block-aligned ranges (but for tails at both EOFs) between
    /// pair-compatible files.
    fn check_shape(&self, group: &Group) {
        assert!(
            group.retires.0 < self.scan.allocations.len() && !group.actions.is_empty(),
            "plan does not fit the scan"
        );
        let compat = |f: FileId| self.scan.model.files[f.0].compat;
        // Unprivileged allocations stand for one file's data, so they bind
        // to the files the actions name. (Root mode binds allocations to
        // ranges at preflight, by mapping.)
        let holder = |alloc: AllocId| match self.scan.allocations[alloc.0] {
            AllocIdentity::FileData { file } => Some(file),
            AllocIdentity::Extent { .. } => None,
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
        for a in &group.actions {
            let aligned = |n: u64| n.is_multiple_of(self.block);
            // The ranges, rounded up to whole blocks, fit in u64.
            let fits = |offset: u64| {
                let len = a.len.checked_next_multiple_of(self.block);
                len.and_then(|len| offset.checked_add(len)).is_some()
            };
            let at_eofs = || {
                a.src_offset + a.len == self.size(a.src) && a.dst_offset + a.len == self.size(a.dst)
            };
            let fit = |check: bool, what: &str| {
                assert!(check, "plan does not fit the scan: {what}: {a:?}");
            };
            fit(
                a.src_alloc.0 < self.scan.allocations.len(),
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
                holder(a.src_alloc).is_none_or(|f| f == a.src)
                    && holder(group.retires).is_none_or(|f| f == a.dst),
                "allocation of another file",
            );
            fit(compat(a.src) == compat(a.dst), "files not pair-compatible");
        }
    }
}

/// The open files of a group that passed preflight.
type Files = HashMap<FileId, OwnedFd>;
