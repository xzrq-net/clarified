//! From a walk to the planner's input, for whole-file and (root mode)
//! extent-level dedupe (docs/design.md "Fingerprint", "Nominate",
//! "Confirm", "Cache", and "Plan": census input).
//!
//! [`scan`] runs in passes, opening one file at a time:
//!
//! 1. **Walk.** Each admitted file that may take part is noted with its size
//!    and owner. Nothing is read: a whole-file class needs two files of one
//!    size (and one owner, unless `--cross-owner`), so most files go no
//!    further. In root mode, the filesystem is then synced once, so that the
//!    extent tree has every allocation written so far (the census and
//!    allocation identities need it).
//! 2. **Survey** each file of such a *candidate set*: reopened through the
//!    inventory, its content marker ([`ContentMarker`]), extent layout and
//!    `NODATASUM` flag, with the marker unchanged after them. (In a
//!    read-only subvolume, the layout is read without waiting for writes:
//!    `Scanner::waits_for_writes`.) A group of one compatibility ([`Compat`]) goes on
//!    only if it has two members, one a possible destination, and they
//!    don't all reference the same bytes already. Sets and groups that stop
//!    here unread are reported ([`Unmodelled`], compared by size only).
//! 3. **Fingerprint** the survivors' block hashes, ending with the content
//!    marker again: a file whose marker changed since the survey (or since
//!    the walk) is left out of this run, with a diagnostic. A cached
//!    fingerprint ([`Cached`]) of the same identity, marker and `NODATASUM`
//!    flag is used instead of reading; so is the digest of a file laid out
//!    exactly like one already fingerprinted, where `Layout::reuse_key`
//!    allows. Neither opens the file again: the survey's layout is the
//!    file's as of that marker. A file of the latter kind gets no cache
//!    record of its own ([`Scan::fingerprints`]).
//! 4. **Nominate** classes: equal compatibility and block hash digest.
//!    In root mode, unless [`Options::extent`] is `None`, also extent-level
//!    classes: equal ranges of any files at least `min_size` long, whatever
//!    their sizes (`partial.rs`). Whole-file classes stay: they are exact
//!    (no sampling) and have no minimum size; an extent-level class that
//!    only restates one is dropped, and the planner counts retirement per
//!    allocation, so equality stated twice is never counted twice.
//! 5. If the filesystem's csum is weak (crc32c, xxhash64): **plan
//!    provisionally** on the model of every nominated class (in root mode,
//!    taking the census of each allocation that could be retired), then
//!    **confirm** by reading the members the planner could use, split by
//!    content. A class whose every allocation the provisional plan finds
//!    pinned (by a source-only or preallocated reference, or an incomplete
//!    census) can't retire anything even if equal, so it is reported as
//!    that plan explains it ([`Scan::unconfirmed`]), unread.
//!    Cached confirmation digests of unchanged files are used instead of
//!    reading. (Extent-level classes are always confirmed, under a strong
//!    csum by their native block hashes: see `partial.rs`.)
//! 6. **Model**: the (confirmed) classes' members, their extents and
//!    allocations, in root mode the census of each allocation that a class
//!    touches and that could be retired, and the cached rejections that
//!    still hold.
//!
//! Cached hints never establish anything: a fingerprint only nominates, a
//! weak one is confirmed (by reading, or by a digest under the cache's
//! secret key), and the kernel compares every byte before it remaps.

mod census;
mod confirm;
mod fingerprint;
mod layout;
mod memo;
mod model;
mod partial;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::os::fd::{AsFd, OwnedFd};
use std::time::Duration;

use rustix::fs::Advice;

pub use census::CensusGap;
pub use confirm::ConfirmKey;
pub use fingerprint::Digest;
pub use memo::BlockHashes;

use crate::apply::Rejection;
use crate::cache::{CacheFile, FileFingerprint, FileHashes, ObservedHashes, RangeDigest};
use crate::csum::UnsupportedCsumType;
use crate::extent::{self, SamplingPolicy};
use crate::plan::{self, Compat, Role};
use crate::sys::{self, CsumType, Errno, FsInfo, Stat, Timestamp};
use crate::walk::{self, Event, Identity, Inventory, Reopen, Scope, Walk};
use layout::Layout;

/// The user's opt-ins.
#[derive(Clone, Copy, Debug, Default)]
pub struct Options {
    /// Role opt-ins (`--include-nocow`, `--modify-readonly`).
    pub policy: walk::Policy,
    /// `--cross-owner`: files of different owners may share data.
    pub cross_owner: bool,
    /// Extent-level matching (root mode only; ignored otherwise). `None`:
    /// whole files only (`--whole-files`).
    pub extent: Option<ExtentOptions>,
    /// Test hook, called at each [`Stage`] of each file.
    #[cfg(feature = "vm-tests")]
    #[doc(hidden)]
    pub hook: Option<fn(Stage, &Inventory, walk::FileId)>,
}

/// How extent-level matching runs (docs/design.md "Nominate").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtentOptions {
    /// `--min-size`: the shortest maximal match considered, in bytes. A
    /// positive multiple of the sector size. (Parts of a match may be
    /// planned in shorter pieces.)
    pub min_size: u64,
    /// The sampling policy; pinned in the cache for P5.
    pub policy: SamplingPolicy,
    /// Index entries this run may use ([`extent::Options::max_entries`]).
    pub max_entries: usize,
}

/// What extent-level matching did ([`Scan::sampling`]).
#[derive(Clone, Debug)]
pub struct SamplingReport {
    pub options: ExtentOptions,
    /// Files streamed through the matcher.
    pub files: u64,
    /// Files with exactly another's extents, matched through that one.
    pub mirrors: u64,
    /// The matcher's accounting; `None` if it didn't finish (cancelled, or
    /// `failed`).
    pub counts: Option<extent::Counts>,
    /// Files matched (or mirrors) that were left out later, while matched,
    /// read again or confirmed (changed, vanished, unreadable; each has a
    /// diagnostic): their matches were dropped.
    pub invalidated_files: u64,
    /// Files whose matches may be incomplete beyond sampling: a bucket's
    /// members diverged, equality at conflicting alignments wasn't closed,
    /// or a bridge across mismatches stopped (the matcher's selection,
    /// closure and bridge uncertainty).
    pub uncertain_files: u64,
    /// The written blocks of the invalidated and uncertain files (and the
    /// unobserved rest of a failed stream): a ceiling on what their missed
    /// or dropped matches could retire, beyond what sampling misses.
    pub uncertain_blocks: u128,
    /// The matcher refused its input, which is a bug: no extent-level
    /// classes this run.
    pub failed: Option<String>,
    /// Where bridges across mismatches stopped short: the gap limit, the
    /// work limit, segment capacity or a failed file
    /// ([`extent::Coverage::bridge_stops`]; their counts are in `counts`).
    pub bridge_stops: Vec<BridgeStop>,
    /// Confirmed classes too varied for pairwise runs, modelled as stars:
    /// a second run may still find more in them (no P5 promise).
    pub star_classes: u64,
    /// Members' layouts not read because their extents would exceed the
    /// memory budget: their files take no part, and coverage is incomplete.
    pub layouts_over_budget: u64,
    /// Mirrors dropped because their extents were no longer exactly their
    /// file's when read again (relocation, say): they take no part.
    pub mirrors_dropped: u64,
    /// Classes the matcher found, and runs confirmed into the model.
    pub classes: u64,
    pub runs: u64,
}

/// One of [`SamplingReport::bridge_stops`].
#[derive(Clone, Debug)]
pub struct BridgeStop {
    /// The anchor's two files (`stop`'s own file ids are the matcher's).
    pub files: [walk::FileId; 2],
    pub stop: extent::BridgeStop,
}

/// Where the test hook is called.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// Before the file is reopened to survey it.
    Survey,
    /// After its hashes are read (not for a fingerprint taken from the
    /// cache or a file laid out the same way), before the closing marker.
    Fingerprint,
    /// Before it is reopened to confirm it.
    Confirm,
    /// At the end of the scan, before a file left out as changed is looked
    /// at again ([`Scanner::settle_changed`]).
    Settle,
}

/// What a cache supplies to a scan. Hints only: each is used where this
/// run observes the same identity and content marker, and none of them can
/// make the kernel remap unequal bytes.
#[derive(Debug, Default)]
pub struct Cached<'a> {
    /// The run's own cache and lock files: they take neither role.
    pub own_files: Vec<CacheFile>,
    /// Earlier fingerprints, indexed by identity without copying the records.
    pub files: HashMap<Identity, &'a FileFingerprint>,
    /// Earlier kernel `DIFFERS` verdicts. Those whose files both still have
    /// the recorded markers keep the planner from pairing the ranges again.
    pub rejections: Vec<Rejection>,
    /// Earlier confirmation digests of ranges, by (identity, offset,
    /// length), with the marker they hold for: used, like `files`'
    /// confirmation digests, only under the same key and marker.
    pub ranges: HashMap<(Identity, u64, u64), (ContentMarker, Digest)>,
    /// Earlier block hashes that could only be had by reading, by identity:
    /// used where the marker and `NODATASUM` flag are the same.
    pub hashes: HashMap<Identity, &'a FileHashes>,
    /// The key of the `files`' confirmation digests, and of this run's. If
    /// `None`, this run confirms under a random key of its own, reuses no
    /// confirmation digest, and reports none ([`Scan::confirmed`]).
    pub confirm_key: Option<ConfirmKey>,
}

/// What a scan found.
pub struct Scan {
    /// Everything the walk admitted; reopens files for apply.
    pub inventory: Inventory,
    /// The planner's input. Its files are the members of its runs: whole-file
    /// classes and extent-level classes (with mirrors).
    pub model: plan::Model,
    /// Model file `i` is inventory file `files[i]`.
    pub files: Vec<walk::FileId>,
    /// What model allocation `i` is.
    pub allocations: Vec<AllocIdentity>,
    /// Model file `i`'s content marker, which its runs rest on (apply's
    /// preflight compares it).
    pub markers: Vec<ContentMarker>,
    /// What extent-level matching did, if it ran.
    pub sampling: Option<SamplingReport>,
    /// How the model's equal runs were established.
    pub evidence: Evidence,
    /// Every file fingerprinted by reading, or whose cached fingerprint was
    /// used, whether or not it ended up in a class: the records a cache
    /// keeps. Files laid out exactly like one of these (snapshot copies,
    /// reflinks) are left out: their fingerprint is derived from its.
    pub fingerprints: Vec<(walk::FileId, Fingerprint)>,
    /// The files of `fingerprints` whose fingerprint came from a cached
    /// hint rather than from what this run read.
    pub hinted: HashSet<walk::FileId>,
    /// Confirmation digests this run derived by reading (directly, or from
    /// a file laid out the same way) under [`Cached::confirm_key`], each for
    /// the file's fingerprint marker. Cached digests used are not repeated
    /// here; empty without a cached key.
    pub confirmed: Vec<(walk::FileId, Digest)>,
    /// Range confirmation digests this run derived by reading, for the
    /// cache (as `confirmed`: none taken from it, none without its key).
    pub range_digests: Vec<RangeDigest>,
    /// Block hashes this run read, for the cache: the files partial
    /// matching streamed by reading some blocks (not those it had all from
    /// the cache).
    pub block_hashes: Vec<ObservedHashes>,
    /// The walk's diagnostics, in order: those the observer returned
    /// ([`Observer::walk_diagnostic`]).
    pub walk_diagnostics: Vec<walk::Diagnostic>,
    pub diagnostics: Vec<Diagnostic>,
    /// Sets of same-size files that the model leaves out, and why.
    pub unmodelled: Vec<Unmodelled>,
    /// Classes left unconfirmed because every allocation of theirs is
    /// pinned: why, per allocation, under their own indices.
    pub unconfirmed: Unconfirmed,
    pub stats: Stats,
    /// [`Observer::cancelled`] ended the scan early: the inventory and
    /// diagnostics cover what was reached, and the model is empty.
    pub cancelled: bool,
}

/// A set of same-size files that the model leaves out, since no retirement
/// can come of them, and how far they were compared before that was clear.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unmodelled {
    /// In walk order.
    pub files: Vec<walk::FileId>,
    /// Each file's size.
    pub size: u64,
    pub why: NotModelled,
    pub compared: Compared,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotModelled {
    /// They all reference the same extents already.
    AlreadyShared,
    /// None of them may be a destination: all are source-only, or
    /// (unprivileged) those that may be by their role show preallocated or
    /// shared extents.
    NoDestination,
    /// Unprivileged: every one that may be a destination by its role shows
    /// `SHARED` extents, so whether separate copies exist can't be
    /// established.
    Shared,
}

/// What the files of an [`Unmodelled`] set are known to have in common.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Compared {
    /// They reference the same extents: equal, without reading.
    Extents,
    /// Equal block hashes under a collision-resistant csum (sha256,
    /// blake2b), not read.
    Csum,
    /// Equal block hashes under a weak csum, not read to confirm.
    Unconfirmed,
    /// Equal block hashes, then equal keyed BLAKE3 hashes of the bytes.
    Confirmed,
    /// Only their size (and owner): never compared.
    Size,
}

/// The provisional plan's explanation of the allocations of classes whose
/// every allocation is pinned, which were therefore not confirmed. Their
/// equality rests on weak block hashes only. Indices are into `files` and
/// `allocations`, not [`Scan::model`]'s.
#[derive(Clone, Debug, Default)]
pub struct Unconfirmed {
    /// Index `i` is inventory file `files[i]`.
    pub files: Vec<walk::FileId>,
    pub allocations: Vec<AllocIdentity>,
    pub unretired: Vec<plan::Unretired>,
}

/// What a scan reports while it runs, and how it is stopped. Called on the
/// scanning thread.
pub trait Observer {
    /// The walk entered a subvolume (each once, in walk order).
    fn subvolume(&mut self, _subvolume: &walk::Subvolume) {}
    /// After each file handled in `phase`, with the totals so far. Often:
    /// rate-limit what you do with it.
    fn progress(&mut self, _phase: Phase, _stats: &Stats) {}
    /// Polled before each file; `true` ends the scan (see [`Scan::cancelled`]).
    fn cancelled(&mut self) -> bool {
        false
    }
    /// A walk diagnostic, as it happens. Return it for the scan to keep in
    /// [`Scan::walk_diagnostics`], or `None` if the observer dealt with it
    /// (counted or reported it: a tree with millions of symlinks needn't
    /// keep a path for each).
    fn walk_diagnostic(&mut self, diagnostic: walk::Diagnostic) -> Option<walk::Diagnostic> {
        Some(diagnostic)
    }
    /// A file left out ([`Diagnostic::File`]), as it happens: `true` to keep
    /// it in [`Scan::diagnostics`], `false` if the observer dealt with it. A
    /// file left out as [`Code::Changed`] may still turn into
    /// [`Code::Busy`] at the end of the scan, so keep those.
    fn left_out(
        &mut self,
        _inventory: &Inventory,
        _file: walk::FileId,
        _code: Code,
        _errno: Option<Errno>,
    ) -> bool {
        true
    }
}

/// The scan's passes, for [`Observer::progress`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// Walking: [`Stats::considered`] grows.
    Walk,
    /// Surveying and fingerprinting candidate files.
    Fingerprint,
    /// Reading candidates to confirm them.
    Confirm,
}

/// Observes nothing and never cancels.
struct Quiet;

impl Observer for Quiet {}

/// What a model allocation stands for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AllocIdentity {
    /// Root mode: the extent item `(disk_bytenr, EXTENT_ITEM,
    /// disk_num_bytes)` with this generation (`None` if it wasn't found). An
    /// address reused for a new allocation gets a new generation.
    Extent {
        disk_bytenr: u64,
        disk_num_bytes: u64,
        generation: Option<u64>,
    },
    /// Unprivileged mode: all data of model file `file`, whose allocations
    /// can't be told apart (see [`crate::plan`]).
    FileData { file: plan::FileId },
}

/// The basis on which the model's equal runs are believed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Evidence {
    /// Equal block hashes under a collision-resistant csum (sha256,
    /// blake2b), not read.
    Csum,
    /// Equal block hashes, then equal keyed BLAKE3 hashes of the bytes.
    Confirmed,
}

/// A file's content as of a moment: equal markers taken before and after
/// reading mean nothing changed in between. Multigrain timestamps give a
/// write after an observed ctime a new ctime (docs/design.md "Kernel
/// facts").
///
/// Not sound against direct-IO overwrites: they stamp mtime and ctime when
/// they start (`btrfs_direct_write`, fs/btrfs/direct-io.c:874, via
/// `file_modified`), before the data lands, and hold the inode lock only
/// shared, as reads do. A marker taken after the stamp and a hash taken
/// before the data landed agree with a later marker. Only someone who can
/// write the file can do that, so at worst a file they control joins a
/// class it doesn't belong to, and the kernel's compare refuses the dedupe
/// (`EBADE`). On weak csums, confirmation reads the file again later, which
/// narrows the window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ContentMarker {
    pub size: u64,
    pub mtime: Timestamp,
    pub ctime: Timestamp,
}

impl ContentMarker {
    fn of(stat: &Stat) -> ContentMarker {
        ContentMarker {
            size: stat.size,
            mtime: stat.mtime,
            ctime: stat.ctime,
        }
    }
}

/// One file's fingerprint: what a cache keeps per identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fingerprint {
    /// The fingerprint holds while the marker does.
    pub marker: ContentMarker,
    pub nodatasum: bool,
    /// The digest of the file's block hash sequence.
    pub digest: Digest,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Admitted files that may take part (a role other than neither), and
    /// their total size: what the scan considered.
    pub considered: u64,
    pub considered_bytes: u64,
    /// Files fingerprinted.
    pub fingerprinted: u64,
    /// Of those, files whose digest was reused from an identically laid out
    /// file.
    pub layout_shortcuts: u64,
    /// Bytes read to hash blocks without a usable stored csum.
    pub fingerprint_bytes_read: u64,
    /// Bytes read to confirm classes.
    pub confirm_bytes_read: u64,
    /// Files whose confirmation was reused from an identically laid out
    /// member of their class.
    pub confirm_shortcuts: u64,
    /// Class members left out unread at confirmation, because the planner
    /// could neither retire their data nor use them as the class's source.
    pub confirm_skipped: u64,
    /// Classes left unconfirmed (unread) because every allocation of theirs
    /// is pinned.
    pub unconfirmed_classes: u64,
    /// Files whose cached fingerprint was used instead of reading.
    pub fingerprint_cache_hits: u64,
    /// Files whose cached confirmation digest was used instead of reading
    /// (a file can count here and in `fingerprint_cache_hits`).
    pub confirm_cache_hits: u64,
    /// Allocations without a census because they can't be retired anyway
    /// (referenced by a source-only file or as prealloc, or touched by no
    /// class).
    pub census_not_taken: u64,
    /// Extent-level: files streamed through the matcher.
    pub extent_files: u64,
    /// Extent-level: files with exactly another's extents, matched through
    /// that one instead of streamed.
    pub extent_mirrors: u64,
    /// Extent-level: lookup windows fetched (one `GET_CSUMS` call or read
    /// each).
    pub extent_windows: u64,
    /// Extent-level: bytes read to hash blocks without a usable stored csum,
    /// streaming and looking up.
    pub extent_bytes_read: u64,
    /// Extent-level: files streamed with block hashes from the cache
    /// instead of reading.
    pub extent_cache_hits: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Diagnostic {
    /// A file left out of this run's candidates.
    File {
        file: walk::FileId,
        code: Code,
        errno: Option<Errno>,
    },
    /// An allocation that could otherwise be retired has no usable census.
    Census {
        alloc: AllocIdentity,
        gap: CensusGap,
    },
    /// Root mode: syncing the filesystem before the census failed, so data
    /// written before the scan may be missing from it.
    Sync { errno: Errno },
}

/// Why a file was left out. The codes are stable: they appear in the event
/// stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Code {
    /// Deleted since the walk, or (unprivileged) no longer at the path it
    /// was admitted by.
    Vanished,
    /// Its content marker changed during the run (and had settled when
    /// looked at again at the end of the scan: a rerun may include it).
    Changed,
    /// It changed during the run and was still changing at the end of the
    /// scan: being written. Left out; rerunning won't help while it is.
    Busy,
    /// It has an inline extent: dedupe would copy it, not share it, so it
    /// takes neither role.
    Inline,
    /// An extent encoding or layout this tool doesn't handle (encryption).
    Unsupported,
    /// Its data spans far more bytes than it occupies on disk (one
    /// allocation referenced many times over within the file), so reading
    /// it would cost out of proportion. Skipped to bound the scan's work.
    Amplified,
    /// Another failure; `errno` says which.
    Error,
}

impl Code {
    pub fn as_str(self) -> &'static str {
        match self {
            Code::Vanished => "vanished",
            Code::Changed => "changed",
            Code::Busy => "busy",
            Code::Inline => "inline",
            Code::Unsupported => "unsupported",
            Code::Amplified => "amplified",
            Code::Error => "error",
        }
    }

    pub fn severity(self) -> walk::Severity {
        match self {
            Code::Vanished | Code::Inline | Code::Busy => walk::Severity::Info,
            Code::Changed | Code::Unsupported | Code::Amplified | Code::Error => {
                walk::Severity::Warning
            }
        }
    }
}

/// Why a scan couldn't run at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanError {
    /// The filesystem's data csum algorithm isn't one this tool computes.
    UnsupportedCsum(UnsupportedCsumType),
    /// [`ExtentOptions::min_size`] isn't a positive multiple of the sector
    /// size.
    MinSize { min_size: u64, sector_size: u32 },
}

/// Why one file was left out: a [`Diagnostic::File`] without the file.
#[derive(Clone, Copy, Debug)]
struct Problem {
    code: Code,
    errno: Option<Errno>,
}

impl From<Code> for Problem {
    fn from(code: Code) -> Problem {
        Problem { code, errno: None }
    }
}

impl From<Errno> for Problem {
    fn from(errno: Errno) -> Problem {
        Problem {
            code: Code::Error,
            errno: Some(errno),
        }
    }
}

/// A file left out as changed whose last change is this recent at the end
/// of the scan is still being written ([`Scanner::settle_changed`]).
const SETTLE: Duration = Duration::from_secs(1);

/// A file's data may cost this many times its disk bytes to read, plus
/// [`AMPLIFICATION_SLACK`]. Compression alone stays under it (at most 128
/// KiB of data per 4 KiB block), and so do bookends.
const AMPLIFICATION_LIMIT: u64 = 64;
const AMPLIFICATION_SLACK: u64 = 64 << 20;

/// Whether reading the data of a file of `size` bytes laid out as `layout`
/// would cost out of proportion to its disk footprint ([`Code::Amplified`]).
fn amplified(layout: &Layout, size: u64, block: u64) -> bool {
    let end = size.next_multiple_of(block);
    let data = layout.data_bytes(end);
    let disk = layout.data_disk_bytes(end);
    data > disk
        .saturating_mul(AMPLIFICATION_LIMIT)
        .saturating_add(AMPLIFICATION_SLACK)
}

/// Walks `scope` (holding at most `fd_budget` fds, see [`Walk::new`]), then
/// fingerprints, nominates and confirms classes of equal content (whole
/// files, and in root mode with [`Options::extent`] equal ranges) and
/// models them for the planner. The scan runs the walk itself, so it sees
/// every file the walk admits. Reads credentials from the calling thread,
/// like the walk.
pub fn scan(scope: Scope, fd_budget: usize, options: Options) -> Result<Scan, ScanError> {
    scan_with(scope, fd_budget, options, &Cached::default(), &mut Quiet)
}

/// [`scan`], using `cached` hints, reporting to and cancellable by
/// `observer`.
pub fn scan_with(
    scope: Scope,
    fd_budget: usize,
    options: Options,
    cached: &Cached<'_>,
    observer: &mut dyn Observer,
) -> Result<Scan, ScanError> {
    // Extent-level matching needs root mode's extent items and census.
    let extent_options = options.extent.filter(|_| scope.mode().is_root());
    if let Some(x) = extent_options {
        let sector_size = scope.fs_info().sectorsize;
        if x.min_size == 0 || !x.min_size.is_multiple_of(u64::from(sector_size)) {
            return Err(ScanError::MinSize {
                min_size: x.min_size,
                sector_size,
            });
        }
    }
    let mut walk = Walk::reserving(scope, options.policy, fd_budget, &cached.own_files);
    let mut walk_diagnostics = Vec::new();
    let mut stats = Stats::default();
    let mut cancelled = false;
    let mut subvolumes = 0;
    // Pass 1: candidate sets by (size, owner unless cross-owner); for
    // extent-level matching, every file at least min_size long.
    let mut sets: BTreeMap<(u64, Option<u32>), Vec<Seen>> = BTreeMap::new();
    let mut long_files: Vec<Seen> = Vec::new();
    loop {
        if observer.cancelled() {
            cancelled = true;
            break;
        }
        let file = match walk.poll() {
            walk::Poll::Done => break,
            walk::Poll::Pending => None,
            walk::Poll::Ready(Event::Diagnostic(d)) => {
                walk_diagnostics.extend(observer.walk_diagnostic(d));
                None
            }
            walk::Poll::Ready(Event::File(file)) => {
                let role = match file.record.role {
                    walk::Role::Neither => None,
                    walk::Role::SourceOnly => Some(Role::SourceOnly),
                    walk::Role::SourceAndDestination => Some(Role::Both),
                };
                role.map(|role| (file.id, role, *file.stat))
            }
        };
        // Entered while finding this file, so reported before it.
        for subvolume in &walk.subvolumes()[subvolumes..] {
            observer.subvolume(subvolume);
        }
        subvolumes = walk.subvolumes().len();
        let Some((id, role, stat)) = file else {
            continue;
        };
        stats.considered += 1;
        stats.considered_bytes = stats.considered_bytes.saturating_add(stat.size);
        if stat.size != 0 {
            let owner = (!options.cross_owner).then_some(stat.uid);
            let seen = Seen {
                id,
                role,
                uid: stat.uid,
                marker: ContentMarker::of(&stat),
            };
            if extent_options.is_some_and(|x| stat.size >= x.min_size) {
                long_files.push(seen);
            }
            sets.entry((stat.size, owner)).or_default().push(seen);
        }
        observer.progress(Phase::Walk, &stats);
    }
    // Entered by the last steps (empty subvolumes at the end of the walk).
    for subvolume in &walk.subvolumes()[subvolumes..] {
        observer.subvolume(subvolume);
    }
    let inventory = walk.into_inventory();

    let fs = *inventory.scope().fs_info();
    if let CsumType::Other(id) = fs.csum_type {
        return Err(ScanError::UnsupportedCsum(UnsupportedCsumType(id)));
    }
    let root = inventory.scope().mode().is_root();
    let mut diagnostics = Vec::new();
    // Data written before now reaches the extent tree, so its allocations
    // can be identified and their census taken (otherwise LOGICAL_INO_V2
    // sees delayed refs as nothing). This writes back all of the
    // filesystem's dirty data, like `sync`.
    let mut synced = false;
    if !cancelled && root {
        match rustix::fs::syncfs(inventory.scope().fs_fd()) {
            Ok(()) => synced = true,
            Err(errno) => diagnostics.push(Diagnostic::Sync { errno }),
        }
    }
    let confirm_key = (confirm::needed(fs.csum_type))
        .then(|| cached.confirm_key.unwrap_or_else(ConfirmKey::random));
    let mut scanner = Scanner {
        inventory: &inventory,
        fs,
        root,
        options,
        observer,
        cancelled,
        cached,
        confirm_key,
        fingerprints: Vec::new(),
        hinted: HashSet::new(),
        confirmed: Vec::new(),
        range_digests: Vec::new(),
        block_hashes: Vec::new(),
        diagnostics,
        unmodelled: Vec::new(),
        left: HashSet::new(),
        changed: HashMap::new(),
        synced,
        long_surveys: HashMap::new(),
        stats,
    };
    // Passes 2 to 4, a candidate set at a time.
    let mut nominated = Vec::new();
    for set in sets.into_values() {
        if scanner.cancelled {
            break;
        }
        if set.len() < 2 {
            continue;
        }
        if !set.iter().any(|s| s.role == Role::Both) {
            let (size, files) = (set[0].marker.size, set.iter().map(|s| s.id).collect());
            scanner.leave_set(files, size, NotModelled::NoDestination, Compared::Size);
            continue;
        }
        for group in scanner.survey(set) {
            let scanned = scanner.fingerprint(group);
            nominated.extend(scanner.nominate(scanned));
        }
    }
    // Extent-level nomination, given what whole files already cover.
    let mut partial = None;
    let mut sampling = None;
    if let Some(x) = extent_options
        && !scanner.cancelled
    {
        let mut covered: HashMap<walk::FileId, usize> = HashMap::new();
        for (i, class) in nominated.iter().enumerate() {
            covered.extend(class.iter().map(|s| (s.id, i)));
        }
        for (j, set) in scanner.unmodelled.iter().enumerate() {
            covered.extend(set.files.iter().map(|&f| (f, nominated.len() + j)));
        }
        let (found, report) = scanner.partial(&long_files, x, &covered);
        partial = Some(found);
        sampling = Some(report);
    }
    drop(long_files);

    // Passes 5 and 6.
    let block = u64::from(fs.sectorsize);
    let layouts = (nominated.iter().flatten())
        .map(|s| (s.id, &s.layout))
        .chain((partial.iter()).flat_map(|p| p.files.iter().map(|(&id, f)| (id, &f.layout))));
    let mut builder = model::Builder::new(&inventory, block, layouts);
    let mut unconfirmed = Unconfirmed::default();
    let (classes, extent_runs) = if scanner.cancelled {
        (Vec::new(), Vec::new())
    } else if scanner.confirm_key.is_none() {
        // A strong csum: whole files are equal by their block hashes;
        // extent-level classes still go through confirmation.
        let runs = match (&partial, &mut sampling) {
            (Some(partial), Some(report)) => scanner.confirm_partial(partial, None, report),
            _ => Vec::new(),
        };
        (nominated, runs)
    } else {
        let provisional = {
            let extent_runs: Vec<model::Run> = (partial.iter())
                .flat_map(|p| p.classes.iter().map(|c| p.provisional_run(c)))
                .collect();
            let files = model_files(&nominated, partial.as_ref());
            let mut runs = whole_runs(&nominated);
            runs.extend(extent_runs);
            builder.build(&files, &runs, &cached.rejections)
        };
        let (viable, skipped, explained) = triage(provisional, nominated, partial.as_mut());
        scanner.stats.unconfirmed_classes = skipped as u64;
        unconfirmed = explained;
        let mut confirmed = Vec::new();
        for class in viable {
            confirmed.extend(scanner.confirm(class));
        }
        let runs = match (&partial, &mut sampling) {
            (Some(partial), Some(report)) => {
                scanner.confirm_partial(partial, scanner.confirm_key, report)
            }
            _ => Vec::new(),
        };
        (confirmed, runs)
    };
    scanner.settle_changed();
    let Scanner {
        fingerprints,
        hinted,
        confirmed,
        range_digests,
        block_hashes,
        mut diagnostics,
        unmodelled,
        left,
        stats,
        cancelled,
        ..
    } = scanner;

    // A cancelled scan models nothing: its classes are a partial view.
    let (classes, extent_runs) = if cancelled {
        (Vec::new(), Vec::new())
    } else {
        (classes, extent_runs)
    };
    // A file left out at any point (changed, say, while partial matching
    // read it after its whole-file class was confirmed) takes no part in
    // any class: its diagnostic says so, and the plan agrees.
    let classes: Vec<Vec<Scanned>> = (classes.into_iter())
        .map(|class| {
            (class.into_iter())
                .filter(|s| !left.contains(&s.id))
                .collect::<Vec<_>>()
        })
        .filter(|class| class.len() >= 2)
        .collect();
    let built = {
        let files = model_files(&classes, partial.as_ref());
        let mut runs = whole_runs(&classes);
        runs.extend(extent_runs);
        builder.build(&files, &runs, &cached.rejections)
    };
    for (alloc, gap) in builder.census_gaps() {
        diagnostics.push(Diagnostic::Census { alloc, gap });
    }
    let stats = Stats {
        census_not_taken: built.census_not_taken,
        ..stats
    };
    Ok(Scan {
        model: built.model,
        files: built.files,
        allocations: built.allocations,
        markers: built.markers,
        sampling,
        evidence: match confirm_key {
            Some(_) => Evidence::Confirmed,
            None => Evidence::Csum,
        },
        inventory,
        fingerprints,
        hinted,
        confirmed,
        range_digests,
        block_hashes,
        walk_diagnostics,
        diagnostics,
        unmodelled,
        unconfirmed,
        stats,
        cancelled,
    })
}

/// Every file a model of `whole` classes and `partial`'s classes may
/// include. A file in both has the same marker in each (both equal the
/// walk's); its extent-level layout is the later read.
fn model_files<'a>(
    whole: &'a [Vec<Scanned>],
    partial: Option<&'a partial::Partial>,
) -> BTreeMap<walk::FileId, model::ModelFile<'a>> {
    let mut files = BTreeMap::new();
    for s in whole.iter().flatten() {
        let file = model::ModelFile {
            role: s.role,
            compat: s.compat,
            marker: s.fingerprint.marker,
            layout: &s.layout,
        };
        files.insert(s.id, file);
    }
    for (&id, f) in partial.iter().flat_map(|p| &p.files) {
        let file = model::ModelFile {
            role: f.role,
            compat: f.compat,
            marker: f.marker,
            layout: &f.layout,
        };
        files.insert(id, file);
    }
    files
}

/// Whole-file classes as runs: every member from 0, the file size long.
fn whole_runs(classes: &[Vec<Scanned>]) -> Vec<model::Run> {
    (classes.iter())
        .map(|class| model::Run {
            members: class.iter().map(|s| (s.id, 0)).collect(),
            len: class[0].fingerprint.marker.size,
        })
        .collect()
}

/// Splits nominated classes (whole-file ones, and `partial`'s, filtered in
/// place) into those worth confirming and those that can retire nothing
/// even if equal, by the provisional plan of `provisional` (their model).
/// Returns the whole-file classes worth confirming, the number left
/// unconfirmed, and the plan's account of their allocations.
///
/// A class is left unconfirmed only if every allocation its members
/// reference within its ranges is pinned for reasons no choice of sources
/// changes ([`plan::Obstacle::is_structural`]). Confirmation can split a
/// class, and a split class gets other hubs and so other pairings, so the
/// provisional plan's sources (its groups, or `no_source` and
/// `fragmentation`) prove nothing.
fn triage(
    provisional: model::Built,
    nominated: Vec<Vec<Scanned>>,
    partial: Option<&mut partial::Partial>,
) -> (Vec<Vec<Scanned>>, usize, Unconfirmed) {
    let Ok(plan) = plan::plan(&provisional.model) else {
        // Not a model the planner takes: confirm everything, as without the
        // provisional plan, and let the final plan report the error.
        return (nominated, 0, Unconfirmed::default());
    };
    let pinned: HashSet<plan::AllocId> = (plan.unretired.iter())
        .filter(|u| u.obstacle.is_structural())
        .map(|u| u.alloc)
        .collect();
    let index: HashMap<walk::FileId, plan::FileId> = (provisional.files.iter())
        .enumerate()
        .map(|(i, &id)| (id, plan::FileId(i)))
        .collect();
    // Whether every allocation referenced within `len` bytes from each
    // member is pinned.
    let all_pinned = |members: &[(walk::FileId, u64)], len: u64| {
        members.iter().all(|&(id, offset)| {
            // The builder lists a file's extents in layout order: sorted and
            // disjoint, so the overlapping ones are a slice.
            let extents = &provisional.model.files[index[&id].0].extents;
            debug_assert!(extents.windows(2).all(|w| w[0].offset < w[1].offset));
            let end = offset.saturating_add(len);
            let first = extents.partition_point(|e| e.offset + e.len <= offset);
            (extents[first..].iter())
                .take_while(|e| e.offset < end)
                .all(|e| pinned.contains(&e.alloc))
        })
    };
    let (skipped, viable): (Vec<_>, Vec<_>) = nominated.into_iter().partition(|class| {
        let len = class[0].fingerprint.marker.size;
        let members: Vec<(walk::FileId, u64)> = class.iter().map(|s| (s.id, 0)).collect();
        all_pinned(&members, len)
    });
    let mut skipped_files: HashSet<walk::FileId> = skipped.iter().flatten().map(|s| s.id).collect();
    let mut viable_files: HashSet<walk::FileId> = viable.iter().flatten().map(|s| s.id).collect();
    let mut count = skipped.len();
    if let Some(partial) = partial {
        let classes = std::mem::take(&mut partial.classes);
        for class in classes {
            let run = partial.provisional_run(&class);
            let files = run.members.iter().map(|m| m.0);
            if all_pinned(&run.members, run.len) {
                count += 1;
                skipped_files.extend(files);
            } else {
                viable_files.extend(files);
                partial.classes.push(class);
            }
        }
    }
    // Explained here only where no viable class models the same files:
    // otherwise the final plan explains their allocations.
    let left: HashSet<walk::FileId> = skipped_files.difference(&viable_files).copied().collect();
    let unretired = (plan.unretired.into_iter())
        .filter(|u| (u.files.iter()).all(|f| left.contains(&provisional.files[f.0])))
        .collect();
    let unconfirmed = Unconfirmed {
        files: provisional.files,
        allocations: provisional.allocations,
        unretired,
    };
    (viable, count, unconfirmed)
}

/// An admitted file that may take part, as the walk saw it.
#[derive(Clone, Copy)]
struct Seen {
    id: walk::FileId,
    role: Role,
    uid: u32,
    marker: ContentMarker,
}

/// A file surveyed: its marker, layout and compatibility.
struct Surveyed {
    id: walk::FileId,
    role: Role,
    compat: Compat,
    marker: ContentMarker,
    layout: Layout,
    /// The planner could retire this file's data: it may be a destination,
    /// and (unprivileged) FIEMAP showed nothing shared and no prealloc, so
    /// its census is asserted complete.
    destination: bool,
}

/// A fingerprinted file.
struct Scanned {
    id: walk::FileId,
    role: Role,
    compat: Compat,
    destination: bool,
    fingerprint: Fingerprint,
    layout: Layout,
}

/// Digests by layout ([`Layout::reuse_key`]), for files laid out the same
/// way, and whether each came from a cached hint.
type ByLayout = HashMap<Vec<layout::Extent>, (Digest, bool)>;

/// Where a file's fingerprint came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Source {
    /// Its cached fingerprint, for its marker.
    Cache,
    /// A file laid out the same way, fingerprinted before it this run.
    Layout,
    /// Its block hashes, read this run.
    Read,
}

/// What [`Scanner::keep`] looks at in a member of a group or class.
struct Member<'a> {
    id: walk::FileId,
    role: Role,
    destination: bool,
    layout: &'a Layout,
}

impl Surveyed {
    fn member(&self) -> Member<'_> {
        Member {
            id: self.id,
            role: self.role,
            destination: self.destination,
            layout: &self.layout,
        }
    }
}

impl Scanned {
    fn member(&self) -> Member<'_> {
        Member {
            id: self.id,
            role: self.role,
            destination: self.destination,
            layout: &self.layout,
        }
    }
}

/// What a group or class of one size and compatibility can lead to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    /// A retirement may come of it: two members, one a possible
    /// destination, and not all of them referencing the same bytes.
    Worth,
    /// Fewer than two members: nothing to share.
    Single,
    /// Every member references the same bytes already
    /// ([`Layout::sharing_key`]; unprivileged, only shared files qualify,
    /// and none of them is a destination).
    AlreadyShared,
    /// No member may be a destination.
    NoDestination,
}

fn verdict<'a>(members: impl IntoIterator<Item = Member<'a>>, nodatasum: bool) -> Verdict {
    let mut count = 0;
    let mut destination = false;
    let mut keys = Vec::new();
    for m in members {
        count += 1;
        destination |= m.destination;
        keys.push(m.layout.sharing_key(nodatasum));
    }
    if count < 2 {
        Verdict::Single
    } else if keys[0].is_some() && keys.windows(2).all(|w| w[0] == w[1]) {
        Verdict::AlreadyShared
    } else if !destination {
        Verdict::NoDestination
    } else {
        Verdict::Worth
    }
}

struct Scanner<'a> {
    inventory: &'a Inventory,
    fs: FsInfo,
    root: bool,
    options: Options,
    observer: &'a mut dyn Observer,
    /// Set once the observer cancels; every pass then stops.
    cancelled: bool,
    cached: &'a Cached<'a>,
    unmodelled: Vec<Unmodelled>,
    /// Present when the csum is weak: classes are confirmed by reading.
    confirm_key: Option<ConfirmKey>,
    fingerprints: Vec<(walk::FileId, Fingerprint)>,
    hinted: HashSet<walk::FileId>,
    confirmed: Vec<(walk::FileId, Digest)>,
    range_digests: Vec<RangeDigest>,
    block_hashes: Vec<ObservedHashes>,
    diagnostics: Vec<Diagnostic>,
    /// Files left out with a diagnostic: each is reported once, and takes
    /// no further part.
    left: HashSet<walk::FileId>,
    /// Files left out as changed, with their marker just after (`None` if
    /// they couldn't be reopened).
    changed: HashMap<walk::FileId, Option<ContentMarker>>,
    /// Root mode: the filesystem was synced after the walk (see
    /// [`Scanner::waits_for_writes`]).
    synced: bool,
    /// Files at least `--min-size` long that a whole-file survey has looked
    /// at already: extent-level matching takes them from here.
    long_surveys: HashMap<walk::FileId, partial::LongSurvey>,
    stats: Stats,
}

impl Scanner<'_> {
    fn block(&self) -> u64 {
        u64::from(self.fs.sectorsize)
    }

    #[cfg_attr(not(feature = "vm-tests"), allow(unused_variables))]
    fn hook(&self, stage: Stage, id: walk::FileId) {
        #[cfg(feature = "vm-tests")]
        if let Some(hook) = self.options.hook {
            hook(stage, self.inventory, id);
        }
    }

    /// Whether reading file `id`'s extent items should first wait for its
    /// writes to reach them. Not for a file of a read-only subvolume (as
    /// the walk found it) once the filesystem was synced after the walk:
    /// the sync waited for every write made before it, and a write after it
    /// changes the file's marker, which every use of its layout checks.
    /// btrfs stamps mtime and ctime as a write starts (`btrfs_write_check`,
    /// fs/btrfs/file.c:1062), even through a descriptor opened before the
    /// subvolume became read-only, and refuses mmap writes while it is
    /// (`btrfs_update_time`). Snapshots make most files such files.
    fn waits_for_writes(&self, id: walk::FileId) -> bool {
        let readonly = (self.inventory.file(id).reasons).contains(walk::Reason::ReadonlySubvolume);
        !(self.synced && readonly)
    }

    /// Polls the observer before a file; once cancelled, stays cancelled.
    fn cancel_now(&mut self) -> bool {
        self.cancelled = self.cancelled || self.observer.cancelled();
        self.cancelled
    }

    /// The cached fingerprint of admitted file `id`, if any.
    fn cached(&self, id: walk::FileId) -> Option<&FileFingerprint> {
        self.cached
            .files
            .get(&self.inventory.file(id).identity)
            .copied()
    }

    fn leave_set(
        &mut self,
        files: Vec<walk::FileId>,
        size: u64,
        why: NotModelled,
        compared: Compared,
    ) {
        self.unmodelled.push(Unmodelled {
            files,
            size,
            why,
            compared,
        });
    }

    /// Keeps the members of `group` worth going on with, recording the
    /// others with what they are known to have in common: `compared`, or
    /// [`Compared::Extents`] if they all reference the same extents.
    fn keep<T>(
        &mut self,
        group: Vec<T>,
        compared: Compared,
        member: impl Fn(&T) -> Member<'_>,
        size: u64,
        nodatasum: bool,
    ) -> Option<Vec<T>> {
        let (why, compared) = match verdict(group.iter().map(&member), nodatasum) {
            Verdict::Worth => return Some(group),
            Verdict::Single => return None,
            Verdict::AlreadyShared => (NotModelled::AlreadyShared, Compared::Extents),
            Verdict::NoDestination => {
                // Unprivileged, a file that may be a destination by its role
                // may still not be one: its data shows as shared (or
                // preallocated). Shared is the cause only if it is every
                // such file's.
                let mut eligible = (group.iter().map(&member)).filter(|m| m.role == Role::Both);
                let shared = eligible.next().is_some_and(|first| first.layout.shared)
                    && eligible.all(|m| m.layout.shared);
                let why = if shared {
                    NotModelled::Shared
                } else {
                    NotModelled::NoDestination
                };
                (why, compared)
            }
        };
        let files = group.iter().map(|m| member(m).id).collect();
        self.leave_set(files, size, why, compared);
        None
    }

    /// Whole-file classes of a fingerprinted group: equal block hash digest.
    fn nominate(&mut self, scanned: Vec<Scanned>) -> Vec<Vec<Scanned>> {
        let mut classes: BTreeMap<(Compat, Digest), Vec<Scanned>> = BTreeMap::new();
        for s in scanned {
            let key = (s.compat, s.fingerprint.digest);
            classes.entry(key).or_default().push(s);
        }
        // Equal block hashes mean equal content only for a strong csum; weak
        // ones are confirmed later.
        let compared = match self.confirm_key {
            Some(_) => Compared::Unconfirmed,
            None => Compared::Csum,
        };
        (classes.into_values())
            .filter_map(|c| {
                let (size, nodatasum) = (c[0].fingerprint.marker.size, c[0].compat.nodatasum);
                self.keep(c, compared, Scanned::member, size, nodatasum)
            })
            .collect()
    }

    /// Looks again, at the end of the scan, at the files left out as
    /// changed. One that changed again since it was left out, and last
    /// within [`SETTLE`] of now, is still being written (`Busy`). The others
    /// stay `Changed` (a rerun may include them): those that changed only
    /// once, that have been quiet since, or that can't be looked at again
    /// (their diagnostic stands). ctime is the system clock's (multigrain),
    /// and no user can set it, so no wait is needed.
    fn settle_changed(&mut self) {
        if self.cancelled {
            return;
        }
        let Ok(now) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) else {
            return;
        };
        let recent = now.saturating_sub(SETTLE);
        let recent = Timestamp {
            sec: i64::try_from(recent.as_secs()).unwrap_or(i64::MAX),
            nsec: recent.subsec_nanos(),
        };
        for i in 0..self.diagnostics.len() {
            let Diagnostic::File {
                file,
                code: Code::Changed,
                ..
            } = self.diagnostics[i]
            else {
                continue;
            };
            self.hook(Stage::Settle, file);
            if let Some(Some(then)) = self.changed.get(&file)
                && let Ok(Reopen::Opened { stat, .. }) = self.inventory.reopen(file)
                && ContentMarker::of(&stat) != *then
                && stat.ctime >= recent
                && let Diagnostic::File { code, .. } = &mut self.diagnostics[i]
            {
                *code = Code::Busy;
            }
        }
    }

    fn leave_out(&mut self, file: walk::FileId, problem: Problem) {
        if !self.left.insert(file) {
            return;
        }
        let Problem { code, errno } = problem;
        if code == Code::Changed {
            let then = match self.inventory.reopen(file) {
                Ok(Reopen::Opened { stat, .. }) => Some(ContentMarker::of(&stat)),
                _ => None,
            };
            self.changed.insert(file, then);
        }
        if (self.observer).left_out(self.inventory, file, code, errno) {
            self.diagnostics
                .push(Diagnostic::File { file, code, errno });
        }
    }

    /// Surveys a candidate set and groups it by compatibility, keeping the
    /// groups worth fingerprinting.
    fn survey(&mut self, set: Vec<Seen>) -> Vec<Vec<Surveyed>> {
        let mut groups: BTreeMap<Compat, Vec<Surveyed>> = BTreeMap::new();
        for seen in set {
            if self.cancel_now() {
                return Vec::new();
            }
            match self.survey_one(&seen) {
                Ok(s) => {
                    if (self.options.extent)
                        .is_some_and(|x| self.root && s.marker.size >= x.min_size)
                    {
                        self.long_surveys.insert(s.id, partial::LongSurvey::of(&s));
                    }
                    groups.entry(s.compat).or_default().push(s)
                }
                Err(problem) => self.leave_out(seen.id, problem),
            }
            self.observer.progress(Phase::Fingerprint, &self.stats);
        }
        (groups.into_values())
            .filter_map(|g| {
                let (size, nodatasum) = (g[0].marker.size, g[0].compat.nodatasum);
                self.keep(g, Compared::Size, Surveyed::member, size, nodatasum)
            })
            .collect()
    }

    fn survey_one(&mut self, seen: &Seen) -> Result<Surveyed, Problem> {
        self.hook(Stage::Survey, seen.id);
        let (fd, stat) = self.reopen(seen.id)?;
        let fd = fd.as_fd();
        let marker = ContentMarker::of(&stat);
        if (marker, stat.uid) != (seen.marker, seen.uid) {
            return Err(Code::Changed.into());
        }
        let block = self.block();
        let layout = if self.root {
            let identity = self.inventory.file(seen.id).identity;
            let wait = self.waits_for_writes(seen.id);
            Layout::from_items(fd, identity.subvol, identity.ino, block, wait)?
        } else {
            Layout::from_fiemap(fd, block)?
        };
        if amplified(&layout, stat.size, block) {
            return Err(Code::Amplified.into());
        }
        let nodatasum = fingerprint::is_nodatasum(fd, block)?;
        // Unchanged after, too: the layout and flag are the file's as of
        // this marker (a fingerprint that needs no reading rests on that).
        if ContentMarker::of(&sys::statx(fd)?) != marker {
            return Err(Code::Changed.into());
        }
        let unshared = self.root || !(layout.shared || layout.has_prealloc());
        Ok(Surveyed {
            id: seen.id,
            role: seen.role,
            compat: Compat {
                owner: (!self.options.cross_owner).then_some(stat.uid),
                nodatasum,
            },
            marker,
            destination: seen.role == Role::Both && unshared,
            layout,
        })
    }

    /// Fingerprints a surveyed group.
    fn fingerprint(&mut self, group: Vec<Surveyed>) -> Vec<Scanned> {
        let mut by_layout = ByLayout::new();
        let mut scanned = Vec::with_capacity(group.len());
        for s in group {
            if self.cancel_now() {
                return Vec::new();
            }
            let fingerprinted = self.fingerprint_one(&s, &mut by_layout);
            self.observer.progress(Phase::Fingerprint, &self.stats);
            match fingerprinted {
                Ok((fingerprint, from)) => {
                    self.stats.fingerprinted += 1;
                    // A copy laid out like another derives its fingerprint
                    // from that one's every run: not worth a cache record
                    // (snapshots make most files such copies).
                    if from != Source::Layout {
                        self.fingerprints.push((s.id, fingerprint));
                    }
                    if from == Source::Cache {
                        self.hinted.insert(s.id);
                    }
                    scanned.push(Scanned {
                        id: s.id,
                        role: s.role,
                        compat: s.compat,
                        destination: s.destination,
                        fingerprint,
                        layout: s.layout,
                    });
                }
                Err(problem) => self.leave_out(s.id, problem),
            }
        }
        scanned
    }

    /// The fingerprint of `s` and where it came from. The survey read its
    /// layout and `NODATASUM` flag with its marker unchanged before and
    /// after, so a cached fingerprint for this marker, or the digest of a
    /// file laid out the same way, is its fingerprint as of the same content
    /// without opening it again. Otherwise its hashes are read, with its
    /// marker still the survey's until after.
    fn fingerprint_one(
        &mut self,
        s: &Surveyed,
        by_layout: &mut ByLayout,
    ) -> Result<(Fingerprint, Source), Problem> {
        let reuse_key = s.layout.reuse_key(s.compat.nodatasum);
        let hit = (self.cached(s.id).map(|c| c.fingerprint))
            .filter(|hit| (hit.marker, hit.nodatasum) == (s.marker, s.compat.nodatasum));
        let (digest, hinted, from) = if let Some(hit) = hit {
            self.stats.fingerprint_cache_hits += 1;
            (hit.digest, true, Source::Cache)
        } else if let Some(&(digest, hinted)) = reuse_key.and_then(|key| by_layout.get(key)) {
            self.stats.layout_shortcuts += 1;
            (digest, hinted, Source::Layout)
        } else {
            let fd = self.reopen_unchanged(s.id, s.marker)?;
            let fd = fd.as_fd();
            // Discovery reads shouldn't push useful pages out of the cache.
            rustix::fs::fadvise(fd, 0, None, Advice::NoReuse)?;
            let mut sequence = fingerprint::SequenceHasher::new();
            fingerprint::block_hashes(
                fd,
                s.marker.size,
                &s.layout,
                s.compat.nodatasum,
                &self.fs,
                &mut self.stats.fingerprint_bytes_read,
                |hash| sequence.push(&hash),
            )?;
            self.hook(Stage::Fingerprint, s.id);
            if ContentMarker::of(&sys::statx(fd)?) != s.marker {
                return Err(Code::Changed.into());
            }
            (sequence.finish(), false, Source::Read)
        };
        if let Some(key) = reuse_key {
            by_layout.entry(key.to_vec()).or_insert((digest, hinted));
        }
        let fingerprint = Fingerprint {
            marker: s.marker,
            nodatasum: s.compat.nodatasum,
            digest,
        };
        Ok((fingerprint, from))
    }

    /// Splits a nominated class by its members' content. The planner treats
    /// a class as a star around its *hub*, the member with the most written
    /// data (first in walk order on ties): its destinations take data only
    /// from the hub, and the hub, if it may be a destination, from any
    /// member. So only the hub and the possible destinations are read, or
    /// every member if the hub is a possible destination; the rest are left
    /// out of the class unread.
    fn confirm(&mut self, class: Vec<Scanned>) -> Vec<Vec<Scanned>> {
        let Some(key) = self.confirm_key else {
            return vec![class];
        };
        let end = class[0]
            .fingerprint
            .marker
            .size
            .next_multiple_of(self.block());
        let hub = (class.iter())
            .max_by_key(|s| (s.layout.data_bytes(end), std::cmp::Reverse(s.id)))
            .map(|s| (s.id, s.destination))
            .expect("classes are not empty");
        let mut by_content: BTreeMap<Digest, Vec<Scanned>> = BTreeMap::new();
        // Members confirmed so far, by layout.
        let mut by_layout = ByLayout::new();
        for s in class {
            if self.cancel_now() {
                break;
            }
            if !(hub.1 || s.id == hub.0 || s.destination) {
                self.stats.confirm_skipped += 1;
                continue;
            }
            let confirmed = self.confirm_one(&s, &key, &mut by_layout);
            self.observer.progress(Phase::Confirm, &self.stats);
            match confirmed {
                Ok((digest, hinted)) => {
                    if !hinted && self.cached.confirm_key.is_some() {
                        self.confirmed.push((s.id, digest));
                    }
                    by_content.entry(digest).or_default().push(s);
                }
                Err(problem) => self.leave_out(s.id, problem),
            }
        }
        if self.cancelled {
            return Vec::new();
        }
        (by_content.into_values())
            .filter_map(|c| {
                let (size, nodatasum) = (c[0].fingerprint.marker.size, c[0].compat.nodatasum);
                self.keep(c, Compared::Confirmed, Scanned::member, size, nodatasum)
            })
            .collect()
    }

    /// The confirmation digest of `s` and whether it came from a hint:
    /// cached under the cache's key for its fingerprint, or read with its
    /// marker unchanged throughout.
    fn confirm_one(
        &mut self,
        s: &Scanned,
        key: &ConfirmKey,
        by_layout: &mut ByLayout,
    ) -> Result<(Digest, bool), Problem> {
        let reuse_key = s.layout.reuse_key(s.compat.nodatasum);
        self.hook(Stage::Confirm, s.id);
        let marker = s.fingerprint.marker;
        let fd = self.reopen_unchanged(s.id, marker)?;
        let fd = fd.as_fd();
        let hit = (self.cached.confirm_key.as_ref() == Some(key))
            .then(|| self.cached(s.id))
            .flatten()
            .filter(|c| c.fingerprint == s.fingerprint)
            .and_then(|c| c.confirmed);
        let derived = if let Some(digest) = hit {
            self.stats.confirm_cache_hits += 1;
            (digest, true)
        } else if let Some(&derived) = reuse_key.and_then(|k| by_layout.get(k)) {
            self.stats.confirm_shortcuts += 1;
            derived
        } else {
            let read = &mut self.stats.confirm_bytes_read;
            let digest = confirm::content_digest(fd, marker.size, &s.layout, key, read)?;
            if ContentMarker::of(&sys::statx(fd)?) != marker {
                return Err(Code::Changed.into());
            }
            (digest, false)
        };
        if let Some(k) = reuse_key {
            by_layout.entry(k.to_vec()).or_insert(derived);
        }
        Ok(derived)
    }

    /// Opens admitted file `id` again, if its content marker is still
    /// `marker`.
    fn reopen_unchanged(
        &self,
        id: walk::FileId,
        marker: ContentMarker,
    ) -> Result<OwnedFd, Problem> {
        let (fd, stat) = self.reopen(id)?;
        if ContentMarker::of(&stat) != marker {
            return Err(Code::Changed.into());
        }
        Ok(fd)
    }

    /// Opens admitted file `id` again, with its current stat.
    fn reopen(&self, id: walk::FileId) -> Result<(OwnedFd, Stat), Problem> {
        match self.inventory.reopen(id)? {
            Reopen::Opened { fd, stat } => Ok((fd, stat)),
            Reopen::Gone | Reopen::Replaced => Err(Code::Vanished.into()),
        }
    }
}
