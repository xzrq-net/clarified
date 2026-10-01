//! From a walk to the planner's input, for whole-file dedupe
//! (docs/design.md "Fingerprint", "Nominate", "Confirm", and "Plan":
//! census input).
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
//!    `NODATASUM` flag. A group of one compatibility ([`Compat`]) goes on
//!    only if it has two members, one a possible destination, and they
//!    don't all reference the same bytes already.
//! 3. **Fingerprint** the survivors' block hashes, ending with the content
//!    marker again: a file whose marker changed since the survey (or since
//!    the walk) is left out of this run, with a diagnostic. A file laid out
//!    exactly like one already fingerprinted reuses its digest, where
//!    `Layout::reuse_key` allows.
//! 4. **Nominate** classes: equal compatibility and block hash digest.
//! 5. **Confirm** classes by reading, if the filesystem's csum is weak
//!    (crc32c, xxhash64): the members the planner could use, split by
//!    content.
//! 6. **Model**: the classes' members, their extents and allocations, and
//!    in root mode the census of each allocation that could be retired.

mod census;
mod confirm;
mod fingerprint;
mod layout;
mod model;

use std::collections::{BTreeMap, HashMap};
use std::os::fd::{AsFd, OwnedFd};

use rustix::fs::Advice;

pub use census::CensusGap;
pub use fingerprint::Digest;

use crate::csum::UnsupportedCsumType;
use crate::plan::{self, Compat, Role};
use crate::sys::{self, CsumType, Errno, FsInfo, Stat, Timestamp};
use crate::walk::{self, Event, Inventory, Reopen, Scope, Walk};
use layout::Layout;

/// The user's opt-ins.
#[derive(Clone, Copy, Debug, Default)]
pub struct Options {
    /// Role opt-ins (`--include-nocow`, `--modify-readonly`).
    pub policy: walk::Policy,
    /// `--cross-owner`: files of different owners may share data.
    pub cross_owner: bool,
    /// Test hook, called at each [`Stage`] of each file.
    #[cfg(feature = "vm-tests")]
    #[doc(hidden)]
    pub hook: Option<fn(Stage, &Inventory, walk::FileId)>,
}

/// Where the test hook is called.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// Before the file is reopened to survey it.
    Survey,
    /// After its layout and hashes are read, before the closing marker.
    Fingerprint,
    /// Before it is reopened to confirm it.
    Confirm,
}

/// What a scan found.
pub struct Scan {
    /// Everything the walk admitted; reopens files for apply.
    pub inventory: Inventory,
    /// The planner's input. Its files are the members of whole-file classes.
    pub model: plan::Model,
    /// Model file `i` is inventory file `files[i]`.
    pub files: Vec<walk::FileId>,
    /// What model allocation `i` is.
    pub allocations: Vec<AllocIdentity>,
    /// How the model's equal runs were established.
    pub evidence: Evidence,
    /// Every file fingerprinted, whether or not it ended up in a class: the
    /// records a cache keeps.
    pub fingerprints: Vec<(walk::FileId, Fingerprint)>,
    /// The walk's diagnostics, in order.
    pub walk_diagnostics: Vec<walk::Diagnostic>,
    pub diagnostics: Vec<Diagnostic>,
    /// Files found equal that the model leaves out, and why.
    pub unmodelled: Vec<Unmodelled>,
    pub stats: Stats,
    /// [`Observer::cancelled`] ended the scan early: the inventory and
    /// diagnostics cover what was reached, and the model is empty.
    pub cancelled: bool,
}

/// Files of equal content (equal extents, or equal block hashes and
/// confirmation) that the model leaves out, since no retirement can come of
/// them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unmodelled {
    /// In walk order.
    pub files: Vec<walk::FileId>,
    /// Each file's size.
    pub size: u64,
    pub why: NotModelled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotModelled {
    /// They all reference the same extents already.
    AlreadyShared,
    /// None of them may be a destination: source-only, or (unprivileged)
    /// showing shared or preallocated extents.
    NoDestination,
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
    /// Allocations without a census because they can't be retired anyway
    /// (referenced by a source-only file or as prealloc).
    pub census_not_taken: u64,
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
        alloc: plan::AllocId,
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
    /// Its content marker changed during the run.
    Changed,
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
            Code::Inline => "inline",
            Code::Unsupported => "unsupported",
            Code::Amplified => "amplified",
            Code::Error => "error",
        }
    }

    pub fn severity(self) -> walk::Severity {
        match self {
            Code::Vanished | Code::Inline => walk::Severity::Info,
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

/// A file's data may cost this many times its disk bytes to read, plus
/// [`AMPLIFICATION_SLACK`]. Compression alone stays under it (at most 128
/// KiB of data per 4 KiB block), and so do bookends.
const AMPLIFICATION_LIMIT: u64 = 64;
const AMPLIFICATION_SLACK: u64 = 64 << 20;

/// Walks `scope` (holding at most `fd_budget` fds, see [`Walk::new`]), then
/// fingerprints, nominates and confirms whole-file classes and models them
/// for the planner. The scan runs the walk itself, so it sees every file the
/// walk admits. Reads credentials from the calling thread, like the walk.
pub fn scan(scope: Scope, fd_budget: usize, options: Options) -> Result<Scan, ScanError> {
    scan_with(scope, fd_budget, options, &mut Quiet)
}

/// [`scan`], reporting to and cancellable by `observer`.
pub fn scan_with(
    scope: Scope,
    fd_budget: usize,
    options: Options,
    observer: &mut dyn Observer,
) -> Result<Scan, ScanError> {
    let mut walk = Walk::new(scope, options.policy, fd_budget);
    let mut walk_diagnostics = Vec::new();
    let mut stats = Stats::default();
    let mut cancelled = false;
    let mut subvolumes = 0;
    // Pass 1: candidate sets by (size, owner unless cross-owner).
    let mut sets: BTreeMap<(u64, Option<u32>), Vec<Seen>> = BTreeMap::new();
    loop {
        if observer.cancelled() {
            cancelled = true;
            break;
        }
        let file = match walk.poll() {
            walk::Poll::Done => break,
            walk::Poll::Pending => None,
            walk::Poll::Ready(Event::Diagnostic(d)) => {
                walk_diagnostics.push(d);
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
            sets.entry((stat.size, owner)).or_default().push(Seen {
                id,
                role,
                uid: stat.uid,
                marker: ContentMarker::of(&stat),
            });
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
    if !cancelled
        && root
        && let Err(errno) = rustix::fs::syncfs(inventory.scope().fs_fd())
    {
        diagnostics.push(Diagnostic::Sync { errno });
    }
    let mut scanner = Scanner {
        inventory: &inventory,
        fs,
        root,
        options,
        observer,
        cancelled,
        confirm_key: confirm::needed(fs.csum_type).then(confirm::Key::random),
        fingerprints: Vec::new(),
        diagnostics,
        unmodelled: Vec::new(),
        stats,
    };
    let mut classes = Vec::new();
    for set in sets.into_values() {
        if scanner.cancelled {
            break;
        }
        if set.len() < 2 || !set.iter().any(|s| s.role == Role::Both) {
            continue;
        }
        for group in scanner.survey(set) {
            let scanned = scanner.fingerprint(group);
            for class in scanner.nominate(scanned) {
                classes.extend(scanner.confirm(class));
            }
        }
    }
    let Scanner {
        fingerprints,
        mut diagnostics,
        unmodelled,
        mut stats,
        confirm_key,
        cancelled,
        ..
    } = scanner;

    let block = u64::from(fs.sectorsize);
    // A cancelled scan models nothing: its classes are a partial view.
    let classes = if cancelled { Vec::new() } else { classes };
    let built = model::build(classes, &inventory, block);
    diagnostics.extend(built.diagnostics);
    stats.census_not_taken = built.census_not_taken;
    Ok(Scan {
        model: built.model,
        files: built.files,
        allocations: built.allocations,
        evidence: match confirm_key {
            Some(_) => Evidence::Confirmed,
            None => Evidence::Csum,
        },
        inventory,
        fingerprints,
        walk_diagnostics,
        diagnostics,
        unmodelled,
        stats,
        cancelled,
    })
}

/// An admitted file that may take part, as the walk saw it.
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

impl Scanned {
    fn member(&self) -> (walk::FileId, bool, &Layout) {
        (self.id, self.destination, &self.layout)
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

fn verdict<'a>(members: impl IntoIterator<Item = (bool, &'a Layout)>, nodatasum: bool) -> Verdict {
    let mut count = 0;
    let mut destination = false;
    let mut keys = Vec::new();
    for (is_destination, layout) in members {
        count += 1;
        destination |= is_destination;
        keys.push(layout.sharing_key(nodatasum));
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
    unmodelled: Vec<Unmodelled>,
    /// Present when the csum is weak: classes are confirmed by reading.
    confirm_key: Option<confirm::Key>,
    fingerprints: Vec<(walk::FileId, Fingerprint)>,
    diagnostics: Vec<Diagnostic>,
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

    /// Polls the observer before a file; once cancelled, stays cancelled.
    fn cancel_now(&mut self) -> bool {
        self.cancelled = self.cancelled || self.observer.cancelled();
        self.cancelled
    }

    /// Keeps the members of `group` worth going on with, recording equal
    /// ones left out. `equal` says whether the members are known to be
    /// equal (fingerprinted); before that, only identical extents tell.
    fn keep<T>(
        &mut self,
        group: Vec<T>,
        equal: bool,
        member: impl Fn(&T) -> (walk::FileId, bool, &Layout),
        size: u64,
        nodatasum: bool,
    ) -> Option<Vec<T>> {
        let why = match verdict(group.iter().map(|m| (member(m).1, member(m).2)), nodatasum) {
            Verdict::Worth => return Some(group),
            Verdict::Single => return None,
            Verdict::AlreadyShared => NotModelled::AlreadyShared,
            Verdict::NoDestination if equal => NotModelled::NoDestination,
            Verdict::NoDestination => return None,
        };
        self.unmodelled.push(Unmodelled {
            files: group.iter().map(|m| member(m).0).collect(),
            size,
            why,
        });
        None
    }

    /// Whole-file classes of a fingerprinted group: equal block hash digest.
    fn nominate(&mut self, scanned: Vec<Scanned>) -> Vec<Vec<Scanned>> {
        let mut classes: BTreeMap<(Compat, Digest), Vec<Scanned>> = BTreeMap::new();
        for s in scanned {
            let key = (s.compat, s.fingerprint.digest);
            classes.entry(key).or_default().push(s);
        }
        (classes.into_values())
            .filter_map(|c| {
                let (size, nodatasum) = (c[0].fingerprint.marker.size, c[0].compat.nodatasum);
                // Equal block hashes mean equal content only for a strong
                // csum; weak ones are confirmed first.
                let equal = self.confirm_key.is_none();
                self.keep(c, equal, Scanned::member, size, nodatasum)
            })
            .collect()
    }

    fn leave_out(&mut self, file: walk::FileId, problem: Problem) {
        let Problem { code, errno } = problem;
        self.diagnostics
            .push(Diagnostic::File { file, code, errno });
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
                Ok(s) => groups.entry(s.compat).or_default().push(s),
                Err(problem) => self.leave_out(seen.id, problem),
            }
            self.observer.progress(Phase::Fingerprint, &self.stats);
        }
        (groups.into_values())
            .filter_map(|g| {
                let (size, nodatasum) = (g[0].marker.size, g[0].compat.nodatasum);
                self.keep(
                    g,
                    false,
                    |s| (s.id, s.destination, &s.layout),
                    size,
                    nodatasum,
                )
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
            Layout::from_items(fd, identity.subvol, identity.ino, block)?
        } else {
            Layout::from_fiemap(fd, block)?
        };
        let end = stat.size.next_multiple_of(block);
        let data = layout.data_bytes(end);
        let disk = layout.data_disk_bytes(end);
        if data
            > disk
                .saturating_mul(AMPLIFICATION_LIMIT)
                .saturating_add(AMPLIFICATION_SLACK)
        {
            return Err(Code::Amplified.into());
        }
        let nodatasum = fingerprint::is_nodatasum(fd, block)?;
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
        let mut by_layout: HashMap<Vec<layout::Extent>, Digest> = HashMap::new();
        let mut scanned = Vec::with_capacity(group.len());
        for s in group {
            if self.cancel_now() {
                return Vec::new();
            }
            let fingerprinted = self.fingerprint_one(&s, &mut by_layout);
            self.observer.progress(Phase::Fingerprint, &self.stats);
            match fingerprinted {
                Ok(fingerprint) => {
                    self.stats.fingerprinted += 1;
                    self.fingerprints.push((s.id, fingerprint));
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

    /// The fingerprint of `s`, whose marker must not have changed since the
    /// survey (which read its layout) until after its hashes are read.
    fn fingerprint_one(
        &mut self,
        s: &Surveyed,
        by_layout: &mut HashMap<Vec<layout::Extent>, Digest>,
    ) -> Result<Fingerprint, Problem> {
        let fd = self.reopen_unchanged(s.id, s.marker)?;
        let fd = fd.as_fd();
        // Discovery reads shouldn't push useful pages out of the cache.
        rustix::fs::fadvise(fd, 0, None, Advice::NoReuse)?;
        let reuse_key = s.layout.reuse_key(s.compat.nodatasum);
        let digest = match reuse_key.and_then(|key| by_layout.get(key)) {
            Some(&digest) => {
                self.stats.layout_shortcuts += 1;
                digest
            }
            None => {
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
                sequence.finish()
            }
        };
        self.hook(Stage::Fingerprint, s.id);
        if ContentMarker::of(&sys::statx(fd)?) != s.marker {
            return Err(Code::Changed.into());
        }
        if let Some(key) = reuse_key {
            by_layout.entry(key.to_vec()).or_insert(digest);
        }
        Ok(Fingerprint {
            marker: s.marker,
            nodatasum: s.compat.nodatasum,
            digest,
        })
    }

    /// Splits a nominated class by its members' content, if the csum is
    /// weak. The planner treats a class as a star around its *hub*, the
    /// member with the most written data (first in walk order on ties): its
    /// destinations take data only from the hub, and the hub, if it may be a
    /// destination, from any member. So only the hub and the possible
    /// destinations are read, or every member if the hub is a possible
    /// destination; the rest are left out of the class unread.
    fn confirm(&mut self, class: Vec<Scanned>) -> Vec<Vec<Scanned>> {
        let Some(key) = self.confirm_key.take() else {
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
        let mut by_layout: HashMap<Vec<layout::Extent>, Digest> = HashMap::new();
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
                Ok(digest) => by_content.entry(digest).or_default().push(s),
                Err(problem) => self.leave_out(s.id, problem),
            }
        }
        self.confirm_key = Some(key);
        if self.cancelled {
            return Vec::new();
        }
        (by_content.into_values())
            .filter_map(|c| {
                let (size, nodatasum) = (c[0].fingerprint.marker.size, c[0].compat.nodatasum);
                self.keep(c, true, Scanned::member, size, nodatasum)
            })
            .collect()
    }

    fn confirm_one(
        &mut self,
        s: &Scanned,
        key: &confirm::Key,
        by_layout: &mut HashMap<Vec<layout::Extent>, Digest>,
    ) -> Result<Digest, Problem> {
        self.hook(Stage::Confirm, s.id);
        let marker = s.fingerprint.marker;
        let fd = self.reopen_unchanged(s.id, marker)?;
        let fd = fd.as_fd();
        let reuse_key = s.layout.reuse_key(s.compat.nodatasum);
        if let Some(&digest) = reuse_key.and_then(|k| by_layout.get(k)) {
            self.stats.confirm_shortcuts += 1;
            return Ok(digest);
        }
        let read = &mut self.stats.confirm_bytes_read;
        let digest = confirm::content_digest(fd, marker.size, &s.layout, key, read)?;
        if ContentMarker::of(&sys::statx(fd)?) != marker {
            return Err(Code::Changed.into());
        }
        if let Some(k) = reuse_key {
            by_layout.insert(k.to_vec(), digest);
        }
        Ok(digest)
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
