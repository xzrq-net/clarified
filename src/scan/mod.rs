//! From a walk to the planner's input, for whole-file and (root mode)
//! extent-level dedupe (docs/design.md "Admission", "Fingerprint", "Nominate",
//! "Cache", and "Plan": census input).
//!
//! [`scan`] runs in stages. What it knows of a file grows only as far as it
//! may lead to a retirement, and files are always visited in the order of their
//! inodes, which is how btrfs stores their metadata; several at a time
//! (`pool.rs`).
//!
//! 1. **Walk.** The names of the regular files in scope ([`crate::walk`]). In
//!    root mode, the filesystem is then synced once, so that inode items are
//!    current, and the extent tree has every allocation written so far (the
//!    census and allocation identities need it).
//! 2. **Admission** (`admit.rs`). Each file's role, size, owner and content
//!    marker ([`ContentMarker`]), and its *survey*: the `NODATASUM` flag and a
//!    digest of where the data is. In root mode the file's items tell all
//!    that, many files at a time. Where they can't be relied on, and in
//!    unprivileged mode, statx tells all but the survey, which takes opening the
//!    file (`survey.rs`). Only files that something may be
//!    found equal to are kept ([`Inventory`]): a whole-file class needs two of
//!    one size (and one owner, unless `--cross-owner`), partial matching (root
//!    mode, unless [`Options::extent`] is `None`) a file at least `min_size`
//!    long.
//!
//!    Of a size's files (`table.rs`), those that reference the same data are
//!    one *content*: never told apart until their layouts are read. A group of
//!    one compatibility ([`Compat`](plan::Compat)) goes on only if it has two
//!    members, one a possible destination, and more than one content. Sets and
//!    groups that stop here unread are reported ([`Unmodelled`]).
//! 3. **Read** (`read.rs`) the block hashes of one file per content, once: for
//!    the digest that whole files are compared by, for partial matching's
//!    sample, or both. A digest or block hashes of the same identity, marker and
//!    `NODATASUM` flag that an earlier run left in the cache ([`Cached`]) are
//!    used instead of reading data.
//! 4. **Nominate** classes: contents of equal digest, and in root mode, equal
//!    ranges of any contents sampled, whatever their sizes (`partial.rs`, with
//!    lookups in `windows.rs`). Whole-file classes stay: they are exact (no
//!    sampling) and have no minimum size. The planner counts retirement per
//!    allocation, so equality stated twice is never counted twice.
//! 5. **Model** (`members.rs`, `model.rs`): the layouts of the classes' members,
//!    with the identity of each allocation; in root mode the census of each
//!    allocation that a class touches and that could be retired; and the cached
//!    rejections that still hold.
//!
//! A file whose marker is no longer the admitted one when it is looked at,
//! before or after, is left out of the run with a diagnostic (but see
//! `Files::open_as_surveyed` for inodes ahead of their items).
//!
//! Equal checksums are taken for equal content, also weak ones (crc32c,
//! xxhash64), and so are cached hints: the kernel compares every byte before
//! it remaps, so a wrong class costs a failed dedupe, never data.

mod admit;
mod allocations;
mod census;
mod files;
mod fingerprint;
mod layout;
mod members;
mod memo;
mod model;
mod partial;
mod pool;
mod read;
mod survey;
mod table;
mod windows;

use std::collections::{HashMap, HashSet};

pub use census::CensusGap;
pub use fingerprint::Digest;
pub use memo::BlockHashes;

use crate::apply::Rejection;
use crate::cache::{FileFingerprint, FileHashes};
use crate::csum::UnsupportedCsumType;
use crate::extent::{self, SamplingPolicy};
use crate::plan;
use crate::sys::{CsumType, Errno};
pub use crate::walk::ContentMarker;
use crate::walk::{self, Event, Found, Identity, Inventory, Listing, Place, Reasons, Scope, Walk};
use admit::{Surveyed, Worth};
use allocations::{Allocations, SeenSince};
use census::References;
use files::Files;
use model::{Draft, ModelFile, Run};
use read::Known;
use table::Table;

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
    pub hook: Option<Hook>,
}

/// See [`Options::hook`]. Gets a file by where the walk came by it.
#[cfg(feature = "vm-tests")]
#[doc(hidden)]
pub type Hook = fn(Stage, &walk::Tree, Place);

/// How extent-level matching runs (docs/design.md "Nominate").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtentOptions {
    /// `--min-size`: the shortest maximal match considered, in bytes. A
    /// positive multiple of the sector size. (Parts of a match may be
    /// planned in shorter pieces.)
    pub min_size: u64,
    /// Index entries this run may use ([`extent::Options::max_entries`]).
    pub max_entries: usize,
}

/// What extent-level matching did ([`Scan::sampling`]).
#[derive(Clone, Debug)]
pub struct SamplingReport {
    /// With the entries that the run could spare the memory for.
    pub options: ExtentOptions,
    /// What was indexed: chosen once the files to match are known.
    pub policy: SamplingPolicy,
    /// Files streamed through the matcher.
    pub files: u64,
    /// Files with exactly another's extents, matched through that one.
    pub mirrors: u64,
    /// The matcher's accounting; `None` if it didn't finish (cancelled, or
    /// `failed`).
    pub coverage: Option<extent::Coverage>,
    /// The matcher refused its input, which is a bug: no extent-level
    /// classes this run.
    pub failed: Option<String>,
    /// Members whose layouts weren't read because their extents would exceed
    /// the memory budget: their files take no part, and coverage is incomplete.
    pub layouts_over_budget: u64,
    /// Classes left out because, with all files that their members stand for,
    /// they would exceed the memory budget: coverage is incomplete.
    pub classes_over_budget: u64,
    /// Classes of equal ranges the matcher found.
    pub classes: u64,
}

impl SamplingReport {
    fn new(options: &extent::Options) -> SamplingReport {
        SamplingReport {
            options: ExtentOptions {
                min_size: options.min_size,
                max_entries: options.max_entries,
            },
            policy: options.policy,
            files: 0,
            mirrors: 0,
            coverage: None,
            failed: None,
            layouts_over_budget: 0,
            classes_over_budget: 0,
            classes: 0,
        }
    }
}

/// Where the test hook is called.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// Before the file is surveyed; in root mode, after the sync, before any
    /// is.
    Survey,
    /// After its hashes are read (not for one whose digest is cached, or that
    /// another file with the same content was read for), before the closing
    /// marker.
    Fingerprint,
    /// Before its layout is read, for a file in some class.
    Layout,
    /// Root mode: once all layouts are read, before their allocations are
    /// identified. Once, with one of the files.
    Identify,
}

/// What a cache supplies to a scan. Hints only: each is used where this
/// run observes the same identity and content marker, and none of them can
/// make the kernel remap unequal bytes.
#[derive(Debug, Default)]
pub struct Cached<'a> {
    /// Earlier fingerprints, indexed by identity without copying the records.
    pub files: HashMap<Identity, &'a FileFingerprint>,
    /// Earlier kernel `DIFFERS` verdicts. Those whose files both still have
    /// the recorded markers keep the planner from pairing the ranges again.
    pub rejections: Vec<Rejection>,
    /// Earlier block hashes that could only be had by reading, by identity:
    /// used where the marker and `NODATASUM` flag are the same.
    pub hashes: HashMap<Identity, &'a FileHashes>,
}

/// What a scan found.
pub struct Scan {
    /// The files that took part; reopens them for apply.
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
    /// What took reading file data to find out: for the cache. Empty without
    /// one.
    pub learned: Learned,
    /// The walk's diagnostics, in order: those the observer returned
    /// ([`Observer::walk_diagnostic`]).
    pub walk_diagnostics: Vec<walk::Diagnostic>,
    pub diagnostics: Vec<Diagnostic>,
    /// Sets of same-size files that the model leaves out, and why.
    pub unmodelled: Vec<Unmodelled>,
    pub stats: Stats,
    /// [`Observer::cancelled`] ended the scan early: the inventory and
    /// diagnostics cover some of the files, and the model is empty.
    pub cancelled: bool,
}

/// What a scan had to read file data for, each file's content once: as block
/// hashes, if partial matching wanted those and they fit in memory, else as a
/// digest. (What stored csums tell is as cheap to get again as from a cache.)
#[derive(Debug, Default)]
pub struct Learned {
    pub fingerprints: Vec<FileFingerprint>,
    pub hashes: Vec<FileHashes>,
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
    /// Equal block hashes.
    Csum,
    /// Only their size (and owner): never compared.
    Size,
}

/// What a scan reports while it runs, and how it is stopped. Called on the
/// thread that called [`scan_with`].
pub trait Observer {
    /// A subvolume the walk entered: each once, before what was found in it, in
    /// walk order.
    fn subvolume(&mut self, _subvolume: &walk::Subvolume) {}
    /// As files are handled in `phase`, with the totals so far. Often:
    /// rate-limit what you do with it.
    fn progress(&mut self, _phase: Phase, _stats: &Stats) {}
    /// Polled often; `true` ends the scan (see [`Scan::cancelled`]), once the
    /// files being read are done.
    fn cancelled(&mut self) -> bool {
        false
    }
    /// Whether the observer wants each entry the walk skipped for its type
    /// told, or just how many there were ([`walk::Skipped::count`]): a tree can
    /// have millions of symlinks.
    fn lists_skipped(&self) -> bool {
        true
    }
    /// An entry the walk skipped for its type: `true` to keep it in
    /// [`Scan::walk_diagnostics`], `false` if the observer dealt with it.
    fn skipped(&mut self, _entry: &walk::Skipped<'_>) -> bool {
        true
    }
    /// A walk diagnostic: in walk order, once the walk is over. Return it for the scan to keep in
    /// [`Scan::walk_diagnostics`], or `None` if the observer dealt with it.
    fn walk_diagnostic(&mut self, diagnostic: walk::Diagnostic) -> Option<walk::Diagnostic> {
        Some(diagnostic)
    }
    /// A file left out ([`Diagnostic::File`]), as it happens: `true` to keep
    /// it in [`Scan::diagnostics`], `false` if the observer dealt with it.
    fn left_out(&mut self, _tree: &walk::Tree, _left: &Left) -> bool {
        true
    }
}

/// The scan's stages, for [`Observer::progress`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// Walking: [`Stats::considered`] grows, by names of files.
    Walk,
    /// Admitting files and surveying them, which may take two passes: one over
    /// all files ([`Stats::considered`] starts over; its [`Pass::bytes_total`]
    /// is 0, as sizes aren't known yet), and one over those that have to be
    /// opened.
    Survey,
    /// Reading their block hashes.
    Fingerprint,
    /// Extent-level: comparing the pairs that the sample nominates (with no
    /// [`Stats::pass`]).
    Match,
    /// Reading the layouts of the files in some class (with sizes of 0 in
    /// [`Stats::pass`]: it takes no longer for larger ones).
    Layout,
    /// Root mode: looking up the allocations that they reference
    /// ([`Stats::allocations`]).
    Identify,
    /// Root mode: asking who references those that could be retired
    /// ([`Stats::allocations`]).
    Census,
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

/// One file's fingerprint: what a cache keeps per identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fingerprint {
    /// The fingerprint holds while the marker does.
    pub marker: ContentMarker,
    pub nodatasum: bool,
    /// The digest of the file's block hash sequence.
    pub digest: Digest,
}

/// How far a pass over a known set of files is.
/// Whatever came of a file, its whole size counts as done.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pass {
    pub files: u64,
    pub files_total: u64,
    pub bytes: u64,
    pub bytes_total: u64,
}

impl Pass {
    /// A pass over items of these sizes.
    fn over(sizes: impl Iterator<Item = u64>) -> Pass {
        sizes.fold(Pass::default(), |pass, size| Pass {
            files_total: pass.files_total + 1,
            bytes_total: pass.bytes_total.saturating_add(size),
            ..pass
        })
    }
}

/// How many allocations of a known set a stage is done with.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tally {
    pub done: u64,
    pub total: u64,
}

impl Tally {
    fn of(total: usize) -> Tally {
        Tally {
            done: 0,
            total: total as u64,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// The pass being made over files, if its extent is known.
    pub pass: Option<Pass>,
    /// The allocations that the stage goes over instead, if it does.
    pub allocations: Option<Tally>,
    /// Files that may take part ([`walk::Role`]), and their total size: what
    /// the scan considered. During the walk, the names of files it came by.
    pub considered: u64,
    pub considered_bytes: u64,
    /// Files whose digest is known, to compare them whole.
    pub fingerprinted: u64,
    /// Of those, files whose digest is that of another with the same extents.
    pub layout_shortcuts: u64,
    /// Bytes read, for a digest, to hash blocks without a usable stored csum.
    pub fingerprint_bytes_read: u64,
    /// Contents whose digest was cached, or came from cached block hashes.
    pub fingerprint_cache_hits: u64,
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
    /// Extent-level: bytes read to hash blocks without a usable stored csum:
    /// for files only sampled, and looking up.
    pub extent_bytes_read: u64,
    /// Extent-level: files only sampled, with block hashes from the cache.
    pub extent_cache_hits: u64,
}

impl Stats {
    /// Counts a file of `size` as done in the current pass.
    fn done(&mut self, size: u64) {
        if let Some(pass) = &mut self.pass {
            pass.files += 1;
            pass.bytes = pass.bytes.saturating_add(size);
            debug_assert!(pass.files <= pass.files_total && pass.bytes <= pass.bytes_total);
        }
    }

    /// Counts `n` allocations as done.
    fn looked_up(&mut self, n: usize) {
        if let Some(tally) = &mut self.allocations {
            tally.done += n as u64;
            debug_assert!(tally.done <= tally.total);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Diagnostic {
    /// A file left out of this run's candidates.
    File(Left),
    /// An allocation that could otherwise be retired has no usable census.
    Census {
        alloc: AllocIdentity,
        gap: CensusGap,
    },
    /// Root mode: syncing the filesystem before the census failed, so data
    /// written before the scan may be missing from it.
    Sync { errno: Errno },
}

/// A file left out, as far as it is known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Left {
    /// Where the walk came by it.
    pub place: Place,
    pub identity: Option<Identity>,
    /// The owner, as the mount it was reached through maps it.
    pub uid: Option<u32>,
    pub code: Code,
    pub errno: Option<Errno>,
}

impl Left {
    fn at(place: Place, Problem { code, errno }: Problem) -> Left {
        Left {
            place,
            identity: None,
            uid: None,
            code,
            errno,
        }
    }

    fn of(found: &Found, problem: Problem) -> Left {
        Left {
            identity: Some(found.identity),
            uid: Some(found.uid),
            ..Left::at(found.place, problem)
        }
    }
}

/// Why a file was left out.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Code {
    /// These rule out that it takes any part ([`Reasons::role`]).
    Ineligible(Reasons),
    /// Deleted since the walk, or (unprivileged) no longer at the path it
    /// was admitted by.
    Vanished,
    /// Its content marker changed during the run: it is in use.
    Changed,
    /// It has an inline extent: dedupe would copy it, not share it.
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

/// Why a scan couldn't run at all.
#[derive(Debug)]
pub enum ScanError {
    /// The filesystem's data csum algorithm isn't one this tool computes.
    UnsupportedCsum(UnsupportedCsumType),
    /// [`ExtentOptions::min_size`] isn't a positive multiple of the sector
    /// size.
    MinSize { min_size: u64, sector_size: u32 },
    /// No thread could be started to walk or to scan files.
    Thread(std::io::Error),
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

/// Fds the scan may hold besides the scope's, once the walk is over: in the
/// stages that look at files, each thread reopens them one at a time, the way
/// the walk opens them. (Those that only look at trees use the scope's.)
pub const TRANSIENT_FDS: usize = crate::THREADS * walk::TRANSIENT_FDS;

/// Walks `scope` (holding at most `fd_budget` fds, see [`Walk::new`]), then
/// fingerprints and nominates classes of equal content (whole
/// files, and in root mode with [`Options::extent`] equal ranges) and
/// models them for the planner. The scan runs the walk itself, so it sees
/// every file there is in scope. Reads credentials from the calling thread,
/// like the walk.
pub fn scan(scope: Scope, fd_budget: usize, options: Options) -> Result<Scan, ScanError> {
    scan_with(scope, fd_budget, options, None, &mut Quiet)
}

/// [`scan`], using `cached` hints, reporting to and cancellable by `observer`.
/// Without a cache (`None`), nothing is kept for one ([`Scan::learned`]).
pub fn scan_with(
    scope: Scope,
    fd_budget: usize,
    options: Options,
    cached: Option<&Cached<'_>>,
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
    let fs = *scope.fs_info();
    if let CsumType::Other(id) = fs.csum_type {
        return Err(ScanError::UnsupportedCsum(UnsupportedCsumType(id)));
    }
    let root = scope.mode().is_root();
    let mut control = Control::new(observer);
    let mut walk = Walk::new(scope, options.policy, fd_budget);
    if !control.observer.lists_skipped() {
        walk = walk.counting_skipped();
    }
    let listing = control.walk(walk)?;
    let worth = Worth {
        cross_owner: options.cross_owner,
        partial_from: extent_options.map(|x| x.min_size),
        all: false,
    };
    let admit::Admitted {
        mut inventory,
        surveys,
        synced,
    } = control.admit(
        listing,
        worth,
        cached,
        #[cfg(feature = "vm-tests")]
        options.hook,
    )?;
    let files = Files {
        inventory: &inventory,
        fs,
        root,
        options,
        partial_from: worth.partial_from,
        cached,
        synced,
        hash_room: files::HashRoom::new(),
        amended: files::Amended::default(),
    };
    let Control {
        observer,
        cancelled,
        walk_diagnostics,
        diagnostics,
        stats,
    } = control;
    let mut scanner = Scanner {
        files: &files,
        observer,
        cancelled,
        diagnostics,
        unmodelled: Vec::new(),
        left: HashSet::new(),
        matcher_problem: None,
        stats,
    };
    let found = scanner.found(surveys, extent_options)?;
    let Scanner {
        mut diagnostics,
        unmodelled,
        stats,
        cancelled,
        ..
    } = scanner;

    let Classes {
        draft,
        members,
        allocations,
        census,
        sampling,
        learned,
    } = found;
    let rejections = cached.map_or(&[][..], |cached| &cached.rejections);
    let built = draft.build(&inventory, &members, rejections, &allocations, census);
    for (alloc, gap) in built.census_gaps {
        diagnostics.push(Diagnostic::Census { alloc, gap });
    }
    for (id, marker) in files.amended.into_markers() {
        inventory.amend(id, marker);
    }
    let stats = Stats {
        census_not_taken: built.census_not_taken,
        pass: None,
        allocations: None,
        ..stats
    };
    Ok(Scan {
        model: built.model,
        files: built.files,
        allocations: built.allocations,
        markers: built.markers,
        sampling,
        inventory,
        learned,
        walk_diagnostics,
        diagnostics,
        unmodelled,
        stats,
        cancelled,
    })
}

/// Test hook: admits all files that `walk` comes by and that may take part,
/// whether or not anything can be found equal to them.
#[cfg(feature = "vm-tests")]
#[doc(hidden)]
pub fn admitted(
    walk: Walk,
) -> Result<(Inventory, Vec<walk::Diagnostic>, Vec<Diagnostic>), ScanError> {
    let mut quiet = Quiet;
    let mut control = Control::new(&mut quiet);
    let listing = control.walk(walk)?;
    let worth = Worth {
        cross_owner: true,
        partial_from: None,
        all: true,
    };
    let admitted = control.admit(listing, worth, None, None)?;
    Ok((
        admitted.inventory,
        control.walk_diagnostics,
        control.diagnostics,
    ))
}

/// The first stages, until there is an [`Inventory`]: what they report to, and
/// what stops them.
struct Control<'a> {
    observer: &'a mut dyn Observer,
    /// Set once the observer cancels.
    cancelled: bool,
    walk_diagnostics: Vec<walk::Diagnostic>,
    diagnostics: Vec<Diagnostic>,
    stats: Stats,
}

impl walk::Monitor for Control<'_> {
    fn cancelled(&mut self) -> bool {
        self.cancel_now()
    }

    fn report(&mut self, diagnostic: walk::Diagnostic) {
        let kept = self.observer.walk_diagnostic(diagnostic);
        self.walk_diagnostics.extend(kept);
    }
}

impl<'a> Control<'a> {
    fn new(observer: &'a mut dyn Observer) -> Control<'a> {
        Control {
            observer,
            cancelled: false,
            walk_diagnostics: Vec::new(),
            diagnostics: Vec::new(),
            stats: Stats::default(),
        }
    }

    /// Polls the observer; once cancelled, stays cancelled.
    fn cancel_now(&mut self) -> bool {
        self.cancelled = self.cancelled || self.observer.cancelled();
        self.cancelled
    }

    fn walk(&mut self, walk: Walk) -> Result<Listing, ScanError> {
        let tick = |files| {
            self.stats.considered = files;
            self.observer.progress(Phase::Walk, &self.stats);
            self.cancel_now()
        };
        let mut listing = walk.run(tick).map_err(ScanError::Thread)?;
        self.stats.considered = listing.names();
        listing.tell(|event| {
            match event {
                Event::Subvolume(subvolume) => self.observer.subvolume(subvolume),
                Event::Diagnostic(d) => walk::Monitor::report(self, d),
                Event::Skipped(skipped) => {
                    if self.observer.skipped(&skipped) {
                        self.walk_diagnostics.push(skipped.diagnostic());
                    }
                }
            }
            self.cancel_now()
        });
        Ok(listing)
    }

    fn leave_out(&mut self, tree: &walk::Tree, left: Left) {
        if self.observer.left_out(tree, &left) {
            self.diagnostics.push(Diagnostic::File(left));
        }
    }
}

/// What the model is built from: nothing if the scan was cancelled, as it would
/// be a partial view.
#[derive(Default)]
struct Classes {
    /// Classes of equal content.
    draft: Draft,
    /// Their members, by id.
    members: Vec<(walk::FileId, ModelFile)>,
    /// Root mode: what the members reference, or did that aren't any longer.
    allocations: Allocations,
    /// Of the [`Draft::retirable`] ones.
    census: Vec<References>,
    /// `None` if not enabled, or not reached.
    sampling: Option<SamplingReport>,
    learned: Learned,
}

struct Scanner<'a> {
    files: &'a Files<'a>,
    observer: &'a mut dyn Observer,
    /// Set once the observer cancels; every stage then stops.
    cancelled: bool,
    unmodelled: Vec<Unmodelled>,
    diagnostics: Vec<Diagnostic>,
    /// Files left out with a diagnostic: each is reported once, and takes
    /// no further part.
    left: HashSet<walk::FileId>,
    /// The first sample that the matcher refused, which is a bug.
    matcher_problem: Option<extent::InvalidInput>,
    stats: Stats,
}

impl Scanner<'_> {
    /// The stages after admission, up to the model.
    fn found(
        &mut self,
        surveys: Vec<Surveyed>,
        extent_options: Option<ExtentOptions>,
    ) -> Result<Classes, ScanError> {
        let mut found = Classes::default();
        if self.cancel_now() {
            return Ok(found);
        }
        let files = self.files;
        let mut table = Table::new(files, &mut self.unmodelled);
        self.survey(&mut table, surveys)?;
        if self.cancelled {
            return Ok(found);
        }
        let contents = table.into_contents(files, &mut self.unmodelled);

        let budget = |x: ExtentOptions| x.max_entries.saturating_mul(extent::BYTES_PER_ENTRY);
        let mut sampling = extent_options.map(|x| {
            let held = files.inventory.bytes() + contents.bytes();
            let max_entries = index_entries(x.max_entries, held);
            self.sampling(&contents, ExtentOptions { max_entries, ..x })
        });
        let hashed = self.read(&contents, sampling.as_mut())?;
        let mut whole = Vec::new();
        let mut partial = Vec::new();
        if !self.cancelled {
            let equal = contents.equal(&hashed.digests);
            whole = contents.whole_files(files, &equal, &mut self.unmodelled);
            if let Some(sampling) = sampling {
                let (runs, report) = self.partial(&contents, &equal, sampling, &hashed.known);
                partial = runs;
                found.sampling = Some(report);
            }
        }
        // Kept if the scan is cancelled, too.
        found.learned = self.learned(hashed);
        if self.cancelled {
            return Ok(found);
        }

        let members = members::members(files, &contents, &whole, &partial);
        drop(contents);
        let budget = extent_options.map_or(0, budget);
        let since = SeenSince::now(files.inventory.scope().fs_fd(), files.fs.generation);
        let (mut members, over_budget) = self.layouts(members, budget)?;
        if self.cancelled {
            return Ok(found);
        }
        let mut allocations = Allocations::default();
        if files.root {
            if let Some((file, _)) = members.first() {
                files.hook(Stage::Identify, *file);
            }
            allocations = self.identify(&mut members, since)?;
            if self.cancelled {
                return Ok(found);
            }
        }
        let member = |id| {
            let at = members.binary_search_by_key(&id, |m| m.0).ok()?;
            Some(&members[at].1)
        };
        let present = |run: &mut Run| {
            run.members.retain(|&(id, _)| member(id).is_some());
            run.members.len() >= 2
        };
        whole.retain_mut(present);
        let mut runs = whole;
        if let Some(report) = &mut found.sampling {
            report.layouts_over_budget = over_budget;
            let mut room = report.options.max_entries;
            for mut run in partial {
                let useful = present(&mut run)
                    && (run.members.iter()).any(|&(id, _)| files.role(id) == plan::Role::Both);
                if !useful {
                    continue;
                }
                for run in partial::unshared(run, &allocations, |id| member(id).expect("present")) {
                    match room.checked_sub(run.members.len()) {
                        Some(left) => {
                            room = left;
                            runs.push(run);
                        }
                        None => report.classes_over_budget += 1,
                    }
                }
            }
        }
        // Files that only had a part in what was cut.
        let mut used: Vec<_> = (runs.iter())
            .flat_map(|run| run.members.iter().map(|m| m.0))
            .collect();
        used.sort_unstable();
        used.dedup();
        members.retain(|(id, _)| used.binary_search(id).is_ok());
        let draft = Draft::new(&members, &runs, &allocations);
        let census = self.census(&allocations, &members, &draft.retirable())?;
        if !self.cancelled {
            found.draft = draft;
            found.members = members;
            found.allocations = allocations;
            found.census = census;
        }
        Ok(found)
    }

    /// What reading took data for, for the cache.
    fn learned(&self, hashed: read::Hashed<'_>) -> Learned {
        if self.files.cached.is_none() {
            return Learned::default();
        }
        let hashes = (hashed.known.into_iter())
            .filter_map(|known| match known? {
                Known::Cached(_) => None,
                Known::Read(file, nodatasum, hashes) => Some(FileHashes {
                    identity: self.files.inventory.file(file).identity,
                    marker: self.files.marker(file),
                    nodatasum,
                    hashes,
                }),
            })
            .collect();
        Learned {
            fingerprints: hashed.costly,
            hashes,
        }
    }

    /// Polls the observer; once cancelled, stays cancelled.
    fn cancel_now(&mut self) -> bool {
        self.cancelled = self.cancelled || self.observer.cancelled();
        self.cancelled
    }

    /// Leaves out the files that several threads came by, in walk order
    /// whatever order that was.
    fn leave_out_all(&mut self, mut files: Vec<(walk::FileId, Problem)>) {
        files.sort_by_key(|&(file, _)| file);
        for (file, problem) in files {
            self.leave_out(file, problem);
        }
    }

    fn leave_out(&mut self, file: walk::FileId, Problem { code, errno }: Problem) {
        if !self.left.insert(file) {
            return;
        }
        let record = self.files.inventory.file(file);
        let left = Left {
            place: record.place(),
            identity: Some(record.identity),
            uid: Some(record.uid),
            code,
            errno,
        };
        if (self.observer).left_out(self.files.inventory.tree(), &left) {
            self.diagnostics.push(Diagnostic::File(left));
        }
    }
}

/// The entries that partial matching's index may have, of the `most` that the
/// memory budget allows: fewer if the run already holds more than that budget
/// again, but at least a quarter, as it can't do with none.
fn index_entries(most: usize, held: usize) -> usize {
    let budget = most.saturating_mul(extent::BYTES_PER_ENTRY);
    let left = budget.saturating_mul(2).saturating_sub(held);
    (left / extent::BYTES_PER_ENTRY).clamp(most.div_ceil(4), most)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_index_gives_way_to_what_the_run_holds() {
        let budget = 1000 * extent::BYTES_PER_ENTRY;
        assert_eq!(index_entries(1000, 0), 1000);
        assert_eq!(index_entries(1000, budget), 1000);
        assert_eq!(index_entries(1000, budget + budget / 2), 500);
        assert_eq!(index_entries(1000, 2 * budget), 250);
        assert_eq!(index_entries(1000, usize::MAX), 250);
        assert_eq!(index_entries(1, usize::MAX), 1);
    }
}
