//! From a walk to the planner's input, for whole-file dedupe
//! (docs/design.md "Fingerprint", "Nominate", "Confirm", and "Plan":
//! census input).
//!
//! [`scan`] runs in passes, opening one file at a time:
//!
//! 1. **Walk.** Each admitted file that may take part is noted with its size
//!    and owner. Nothing is read: a whole-file class needs two files of one
//!    size (and one owner, unless `--cross-owner`), one of them a possible
//!    destination, so most files go no further.
//! 2. **Fingerprint** each file of such a *candidate set*, reopened through
//!    the inventory, between two observations of its content marker
//!    ([`ContentMarker`]): its extent layout, then its block hashes. A file
//!    whose marker changed (or that changed since the walk) is left out of
//!    this run, with a diagnostic. In root mode, a file with data csums laid
//!    out exactly like one already fingerprinted references the same bytes,
//!    so it reuses that digest (see `reuse_key`).
//! 3. **Nominate** classes: equal [`Compat`] and equal block hash digest,
//!    at least two members, one of them a possible destination.
//! 4. **Confirm** each class by reading, if the filesystem's csum is weak,
//!    splitting it by content.
//! 5. **Model**: the classes' members, their extents and allocations, and
//!    in root mode the census of each allocation that could be retired.

mod census;
mod confirm;
mod fingerprint;
mod layout;
mod model;

use std::collections::{BTreeMap, HashMap};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::fs::Advice;

pub use fingerprint::Digest;

use crate::csum::UnsupportedCsumType;
use crate::plan::{self, Compat, Role};
use crate::sys::uapi::BTRFS_INODE_ITEM_KEY;
use crate::sys::{self, CsumType, Errno, InodeItem, Key, Stat, Timestamp, Tree};
use crate::walk::{self, Event, Inventory, Reopen, Scope, Walk};
use layout::Layout;

/// The user's opt-ins.
#[derive(Clone, Copy, Debug, Default)]
pub struct Options {
    /// Role opt-ins (`--include-nocow`, `--modify-readonly`).
    pub policy: walk::Policy,
    /// `--cross-owner`: files of different owners may share data.
    pub cross_owner: bool,
    /// Test hook: called for each file fingerprinted, after its layout and
    /// hashes are read and before the closing content marker.
    #[cfg(feature = "vm-tests")]
    #[doc(hidden)]
    pub in_bracket: Option<fn(&Inventory, walk::FileId)>,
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
    pub stats: Stats,
}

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
/// write after an observed ctime a new ctime (docs/design.md "Kernel facts").
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ContentMarker {
    pub size: u64,
    pub mtime: Timestamp,
    pub ctime: Timestamp,
    /// Root mode: the inode item's transid, read through tree search, so it
    /// may lag the inode until btrfs flushes delayed inode updates
    /// ([`sys::InodeItem`]).
    pub transid: Option<u64>,
}

/// One file's fingerprint: what a cache keeps per identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fingerprint {
    /// Taken after reading; the fingerprint holds while the marker does.
    pub marker: ContentMarker,
    pub nodatasum: bool,
    /// The digest of the file's block hash sequence.
    pub digest: Digest,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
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
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Diagnostic {
    /// A file left out of this run's candidates.
    File {
        file: walk::FileId,
        code: Code,
        errno: Option<Errno>,
    },
    /// An allocation whose census failed: it is not retired.
    Census { alloc: plan::AllocId, errno: Errno },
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
            Code::Error => "error",
        }
    }

    pub fn severity(self) -> walk::Severity {
        match self {
            Code::Vanished | Code::Inline => walk::Severity::Info,
            Code::Changed | Code::Unsupported | Code::Error => walk::Severity::Warning,
        }
    }
}

/// Why a scan couldn't run at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanError {
    /// The filesystem's data csum algorithm isn't one this tool computes.
    UnsupportedCsum(UnsupportedCsumType),
}

/// Why one file was left out; becomes a [`Diagnostic`].
#[derive(Clone, Copy, Debug)]
enum Problem {
    Vanished,
    Changed,
    Inline,
    Unsupported,
    Io(Errno),
}

impl From<Errno> for Problem {
    fn from(errno: Errno) -> Problem {
        Problem::Io(errno)
    }
}

/// Walks `scope` (holding at most `fd_budget` fds, see [`Walk::new`]), then
/// fingerprints, nominates and confirms whole-file classes and models them
/// for the planner. The scan runs the walk itself, so it sees every file the
/// walk admits. Reads credentials from the calling thread, like the walk.
pub fn scan(scope: Scope, fd_budget: usize, options: Options) -> Result<Scan, ScanError> {
    let mut walk = Walk::new(scope, options.policy, fd_budget);
    let mut walk_diagnostics = Vec::new();
    // Pass 1: candidate sets by (size, owner unless cross-owner).
    let mut sets: BTreeMap<(u64, Option<u32>), Vec<Seen>> = BTreeMap::new();
    while let Some(event) = walk.next() {
        let file = match event {
            Event::Diagnostic(d) => {
                walk_diagnostics.push(d);
                continue;
            }
            Event::File(file) => file,
        };
        let role = match file.record.role {
            walk::Role::Neither => continue,
            walk::Role::SourceOnly => Role::SourceOnly,
            walk::Role::SourceAndDestination => Role::Both,
        };
        let stat = file.stat;
        if stat.size == 0 {
            continue;
        }
        let owner = (!options.cross_owner).then_some(stat.uid);
        sets.entry((stat.size, owner)).or_default().push(Seen {
            id: file.id,
            role,
            uid: stat.uid,
            size: stat.size,
            mtime: stat.mtime,
            ctime: stat.ctime,
        });
    }
    let inventory = walk.into_inventory();

    let fs = *inventory.scope().fs_info();
    if let CsumType::Other(id) = fs.csum_type {
        return Err(ScanError::UnsupportedCsum(UnsupportedCsumType(id)));
    }
    let confirm_key = confirm::needed(fs.csum_type).then(confirm::Key::random);
    let mut scanner = Scanner {
        inventory: &inventory,
        block: u64::from(fs.sectorsize),
        csum_type: fs.csum_type,
        options,
        fingerprints: Vec::new(),
        diagnostics: Vec::new(),
        stats: Stats::default(),
    };
    let mut classes = Vec::new();
    for set in sets.into_values() {
        if !viable(&set, |s| s.role) {
            continue;
        }
        let scanned = scanner.fingerprint_set(&set);
        for class in nominate(scanned) {
            match &confirm_key {
                Some(key) => classes.extend(scanner.confirm(class, key)),
                None => classes.push(class),
            }
        }
    }
    let Scanner {
        fingerprints,
        mut diagnostics,
        stats,
        ..
    } = scanner;

    let built = model::build(classes, &inventory, u64::from(fs.sectorsize));
    diagnostics.extend(built.diagnostics);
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
        stats,
    })
}

/// An admitted file that may take part, as the walk saw it.
struct Seen {
    id: walk::FileId,
    role: Role,
    uid: u32,
    size: u64,
    mtime: Timestamp,
    ctime: Timestamp,
}

impl Seen {
    fn unchanged(&self, stat: &Stat) -> bool {
        (self.size, self.uid, self.mtime, self.ctime)
            == (stat.size, stat.uid, stat.mtime, stat.ctime)
    }
}

/// A fingerprinted file.
struct Scanned {
    id: walk::FileId,
    role: Role,
    compat: Compat,
    fingerprint: Fingerprint,
    layout: Layout,
}

/// The key under which a file's digest or confirmation may be reused for an
/// identically laid out file: root mode only, and only for data with csums,
/// whose bytes are fixed while referenced ([`Layout::shortcut_key`]).
/// Unprivileged layouts can't identify bytes over time, and `NODATASUM`
/// data may be overwritten in place.
fn reuse_key(layout: &Layout, nodatasum: bool) -> Option<&[layout::Extent]> {
    if nodatasum {
        None
    } else {
        layout.shortcut_key()
    }
}

/// Whether a candidate set or class can lead to a dedupe: two members, one
/// of which may be a destination.
fn viable<T>(members: &[T], role: impl Fn(&T) -> Role) -> bool {
    members.len() >= 2 && members.iter().any(|m| role(m) == Role::Both)
}

/// Whole-file classes of one candidate set: equal compatibility and equal
/// block hash digest.
fn nominate(scanned: Vec<Scanned>) -> Vec<Vec<Scanned>> {
    let mut classes: BTreeMap<(Compat, Digest), Vec<Scanned>> = BTreeMap::new();
    for s in scanned {
        let key = (s.compat, s.fingerprint.digest);
        classes.entry(key).or_default().push(s);
    }
    let classes = classes.into_values();
    classes.filter(|c| viable(c, |s| s.role)).collect()
}

struct Scanner<'a> {
    inventory: &'a Inventory,
    block: u64,
    csum_type: CsumType,
    options: Options,
    fingerprints: Vec<(walk::FileId, Fingerprint)>,
    diagnostics: Vec<Diagnostic>,
    stats: Stats,
}

impl Scanner<'_> {
    fn leave_out(&mut self, file: walk::FileId, problem: Problem) {
        let (code, errno) = match problem {
            Problem::Vanished => (Code::Vanished, None),
            Problem::Changed => (Code::Changed, None),
            Problem::Inline => (Code::Inline, None),
            Problem::Unsupported => (Code::Unsupported, None),
            Problem::Io(errno) => (Code::Error, Some(errno)),
        };
        self.diagnostics
            .push(Diagnostic::File { file, code, errno });
    }

    fn fingerprint_set(&mut self, set: &[Seen]) -> Vec<Scanned> {
        // Layouts fingerprinted so far in this set (only files of one size
        // can share a layout's digest anyway).
        let mut by_layout: HashMap<Vec<layout::Extent>, Digest> = HashMap::new();
        let mut scanned = Vec::with_capacity(set.len());
        for seen in set {
            match self.fingerprint(seen, &mut by_layout) {
                Ok(s) => scanned.push(s),
                Err(problem) => self.leave_out(seen.id, problem),
            }
        }
        scanned
    }

    fn fingerprint(
        &mut self,
        seen: &Seen,
        by_layout: &mut HashMap<Vec<layout::Extent>, Digest>,
    ) -> Result<Scanned, Problem> {
        let (fd, stat) = self.reopen(seen.id)?;
        let fd = fd.as_fd();
        if !seen.unchanged(&stat) {
            return Err(Problem::Changed);
        }
        let before = self.marker(fd, &stat, seen.id)?;
        // Discovery reads shouldn't push useful pages out of the cache.
        rustix::fs::fadvise(fd, 0, None, Advice::NoReuse)?;

        let identity = self.inventory.file(seen.id).identity;
        let layout = if self.inventory.scope().mode().is_root() {
            Layout::from_items(fd, identity.subvol, identity.ino, self.block)?
        } else {
            Layout::from_fiemap(fd, self.block)?
        };
        // Only digests of files with data csums are kept, and only reused
        // for one.
        let reusable = match layout.shortcut_key().and_then(|key| by_layout.get(key)) {
            Some(&digest) if !fingerprint::is_nodatasum(fd, self.block)? => Some(digest),
            _ => None,
        };
        let (digest, nodatasum) = match reusable {
            Some(digest) => {
                self.stats.layout_shortcuts += 1;
                (digest, false)
            }
            None => {
                let mut sequence = fingerprint::SequenceHasher::new();
                let nodatasum = fingerprint::block_hashes(
                    fd,
                    stat.size,
                    &layout,
                    self.block,
                    self.csum_type,
                    &mut self.stats.fingerprint_bytes_read,
                    |hash| sequence.push(&hash),
                )?;
                (sequence.finish(), nodatasum)
            }
        };
        #[cfg(feature = "vm-tests")]
        if let Some(hook) = self.options.in_bracket {
            hook(self.inventory, seen.id);
        }
        let after = self.marker(fd, &sys::statx(fd)?, seen.id)?;
        if after != before {
            return Err(Problem::Changed);
        }

        if let Some(key) = reuse_key(&layout, nodatasum) {
            by_layout.entry(key.to_vec()).or_insert(digest);
        }
        let fingerprint = Fingerprint {
            marker: after,
            nodatasum,
            digest,
        };
        self.stats.fingerprinted += 1;
        self.fingerprints.push((seen.id, fingerprint));
        Ok(Scanned {
            id: seen.id,
            role: seen.role,
            compat: Compat {
                owner: (!self.options.cross_owner).then_some(stat.uid),
                nodatasum,
            },
            fingerprint,
            layout,
        })
    }

    /// Splits a nominated class by the members' content.
    fn confirm(&mut self, class: Vec<Scanned>, key: &confirm::Key) -> Vec<Vec<Scanned>> {
        let mut by_content: BTreeMap<Digest, Vec<Scanned>> = BTreeMap::new();
        // Members confirmed so far, by layout: an identically laid out
        // member references the same bytes, so it needn't be read again.
        let mut by_layout: HashMap<Vec<layout::Extent>, Digest> = HashMap::new();
        for s in class {
            match self.confirm_one(&s, key, &mut by_layout) {
                Ok(digest) => by_content.entry(digest).or_default().push(s),
                Err(problem) => self.leave_out(s.id, problem),
            }
        }
        let classes = by_content.into_values();
        classes.filter(|c| viable(c, |s| s.role)).collect()
    }

    fn confirm_one(
        &mut self,
        s: &Scanned,
        key: &confirm::Key,
        by_layout: &mut HashMap<Vec<layout::Extent>, Digest>,
    ) -> Result<Digest, Problem> {
        let (fd, stat) = self.reopen(s.id)?;
        let fd = fd.as_fd();
        let fingerprinted = s.fingerprint.marker;
        if self.marker(fd, &stat, s.id)? != fingerprinted {
            return Err(Problem::Changed);
        }
        let layout_key = reuse_key(&s.layout, s.compat.nodatasum);
        if let Some(&digest) = layout_key.and_then(|k| by_layout.get(k)) {
            self.stats.confirm_shortcuts += 1;
            return Ok(digest);
        }
        let size = fingerprinted.size;
        let digest =
            confirm::content_digest(fd, size, &s.layout, key, &mut self.stats.confirm_bytes_read)?;
        if self.marker(fd, &sys::statx(fd)?, s.id)? != fingerprinted {
            return Err(Problem::Changed);
        }
        if let Some(k) = layout_key {
            by_layout.insert(k.to_vec(), digest);
        }
        Ok(digest)
    }

    /// Opens admitted file `id` again, with its current stat.
    fn reopen(&self, id: walk::FileId) -> Result<(OwnedFd, Stat), Problem> {
        match self.inventory.reopen(id)? {
            Reopen::Opened { fd, stat } => Ok((fd, stat)),
            Reopen::Gone | Reopen::Replaced => Err(Problem::Vanished),
        }
    }

    /// The content marker of file `id`, open as `fd`, whose stat is `stat`.
    fn marker(
        &self,
        fd: BorrowedFd<'_>,
        stat: &Stat,
        id: walk::FileId,
    ) -> Result<ContentMarker, Problem> {
        let transid = if self.inventory.scope().mode().is_root() {
            let identity = self.inventory.file(id).identity;
            Some(inode_transid(fd, identity.subvol, identity.ino)?)
        } else {
            None
        };
        Ok(ContentMarker {
            size: stat.size,
            mtime: stat.mtime,
            ctime: stat.ctime,
            transid,
        })
    }
}

/// The transid of inode `ino`'s item in subvolume `subvol` (root only).
fn inode_transid(fd: BorrowedFd<'_>, subvol: u64, ino: u64) -> Result<u64, Problem> {
    let key = Key {
        objectid: ino,
        item_type: BTRFS_INODE_ITEM_KEY,
        offset: 0,
    };
    let mut search = sys::tree_search(fd, Tree::Id(subvol), key, key);
    // We hold the inode open, so its item exists unless it was deleted.
    let item = search.next()?.ok_or(Problem::Vanished)?;
    let item = InodeItem::parse(item.data).ok_or(Problem::Unsupported)?;
    Ok(item.transid)
}
