//! The safe walker: admission, classification and identity
//! (docs/design.md "Walk", "Scope").
//!
//! Every directory entry is handled in three steps:
//!
//! 1. **Pin** it with `openat2(parent, name, O_PATH | O_NOFOLLOW)` and
//!    `RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV`. An
//!    `O_PATH` open runs no open handler (fs/open.c `do_dentry_open`), so
//!    FIFOs, devices and sockets are never opened, and a symlink is pinned as
//!    itself. Anything mounted on the entry (a mount point, a bind-mounted
//!    file or directory) fails with `EXDEV` (`traverse_mounts`). No
//!    automount fires either: btrfs dentries are never automount points, an
//!    automount point is itself a mount on some other filesystem (`EXDEV`),
//!    and `follow_automount` returns `EXDEV` under `RESOLVE_NO_XDEV`
//!    (fs/namei.c:1559) or `EISDIR` for an `O_PATH` final component that is
//!    already populated (fs/namei.c:1553).
//! 2. **Classify** the pin with statx: the type and the attributes. The
//!    unique mount id equals the root's by induction (each pin is resolved
//!    with `RESOLVE_NO_XDEV` from a directory on the root's mount), which is
//!    asserted rather than checked.
//! 3. Only then **open** it: directories as `"."` from the pin with
//!    `O_DIRECTORY`; regular files through `/proc/thread-self/fd/N`
//!    ([`sys::Pin::open`], which refuses other types) with
//!    `O_RDONLY | O_NONBLOCK` (no stall on a write lease) and `O_NOATIME`
//!    when we own the file. Nothing else is opened. Classification completes
//!    on the open file (NOCOW), because ioctls refuse `O_PATH` fds.
//!
//! The type a directory lists an entry with saves work where it can't let
//! anything through: a listed symlink isn't pinned at all, and a listed
//! directory only once, to enter it.
//!
//! The walk is iterative and depth-first, holding one directory fd per level
//! within an fd budget; deeper directories are skipped with a diagnostic. A
//! directory is walked at most once, however it is moved around meanwhile.
//! The walk yields each admitted file once; [`Inventory::reopen`] opens it
//! again.
//!
//! All of the above is done by looking (`look.rs`), and with
//! [`Walk::reading_ahead`] threads look at what the walk will come to next
//! (`ahead.rs`): the rest of a directory, and the directories after the one
//! it is in. What a look finds is taken in the walk's order, and only the walk
//! decides on it, so the inventory is the same as without the threads.
//!
//! Left to later stages, which see the extents: inline files and
//! `NODATASUM` without NOCOW (both visible only through `GET_CSUMS` or tree
//! search); pair rules (same owner, matching `NODATASUM`), which use
//! [`FileRecord::uid`] and the `Nocow` reason.

mod ahead;
mod classify;
mod diag;
mod inventory;
mod look;
mod scope;
mod swaps;

use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::CString;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::Arc;

use rustix::fs::{FileType, OFlags, ResolveFlags};

pub use classify::{Policy, Reason, Reasons, Role};
pub use diag::{Code, Diagnostic, Severity};
pub use inventory::{ContentMarker, FileId, FileRecord, Identity, Inventory, Reopen, Subvolume};
pub use scope::{Root, Scope, ScopeError};

use crate::sys::uapi::BTRFS_EMPTY_SUBVOL_DIR_OBJECTID;
use crate::sys::{self, Errno, Pin, Stat};
use ahead::{Ahead, Later};
use inventory::{DirId, NewFile};
use look::{Dir, Entered, Entry, FileLook, Look, Opened, Rules};

/// `(subvol, ino)`: an inode of the scope's filesystem.
type InodeKey = (u64, u64);

/// Fds the walk may hold besides the scope's and its directory stack: an
/// entry's pin, the file or directory opened from it, and the thread's
/// `/proc/thread-self/fd`.
pub const TRANSIENT_FDS: usize = 3;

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

/// What a thread of [`Walk::reading_ahead`] is to look at ahead of the walk,
/// at most, per directory the walk is in: directories to enter next, and
/// further listings of the directory itself.
const DIRS_AHEAD: usize = 8;
const LISTINGS_AHEAD: usize = 4;
/// Directories entered ahead at once, in all: each holds an fd.
const MAX_DIRS_AHEAD: usize = 256;

/// One step of the walk.
pub enum Event<'a> {
    /// A newly admitted regular file (each identity once).
    File(Admitted<'a>),
    /// An entry skipped for its type alone, as expected of any tree.
    Skipped(Skipped<'a>),
    Diagnostic(Diagnostic),
}

pub struct Admitted<'a> {
    pub id: FileId,
    pub record: &'a FileRecord,
    inventory: &'a Inventory,
}

impl Admitted<'_> {
    pub fn path(&self) -> Vec<u8> {
        self.inventory.path(self.id)
    }
}

/// An entry of a type the walk never opens. There can be millions, so its
/// path is only made on demand.
pub struct Skipped<'a> {
    pub code: Code,
    /// The path of its directory.
    dir: &'a [u8],
    name: CString,
}

impl Skipped<'_> {
    pub fn diagnostic(&self) -> Diagnostic {
        Diagnostic {
            code: self.code,
            path: join(self.dir, self.name.to_bytes()),
            errno: None,
            owner: None,
        }
    }
}

/// The path of `name` in directory `dir`; `dir` itself for an empty name.
fn join(dir: &[u8], name: &[u8]) -> Vec<u8> {
    let mut path = dir.to_vec();
    if !name.is_empty() {
        if !path.ends_with(b"/") {
            path.push(b'/');
        }
        path.extend_from_slice(name);
    }
    path
}

/// A directory the walk is in.
struct Frame {
    dir: Dir,
    id: DirId,
    /// Length of [`Walk::path`] before this directory's name was appended.
    parent_path_len: usize,
    /// Listed, and next to visit.
    entries: VecDeque<Listed>,
    /// How many of `entries` have been considered for entering ahead.
    considered: usize,
    /// Directories among `entries` being entered ahead.
    dirs_ahead: usize,
    /// The listings after `entries`, being looked at.
    listings: VecDeque<Later<Vec<Entry>>>,
    /// How listing the directory ended, once it has.
    end: Option<sys::Result<()>>,
}

/// An entry to visit.
struct Listed {
    entry: Entry,
    entered: Option<Later<Entered>>,
}

impl Frame {
    fn new(dir: Dir, id: DirId, parent_path_len: usize) -> Frame {
        Frame {
            dir,
            id,
            parent_path_len,
            entries: VecDeque::new(),
            considered: 0,
            dirs_ahead: 0,
            listings: VecDeque::new(),
            end: None,
        }
    }

    /// The next entries the directory lists, or `None` at its end.
    fn list(&mut self) -> Option<Vec<Entry>> {
        if self.end.is_some() {
            return None;
        }
        let listed = look::list(self.dir.fd.as_fd());
        self.listed(listed)
    }

    fn listed(&mut self, listed: sys::Result<Option<Vec<Entry>>>) -> Option<Vec<Entry>> {
        match listed {
            Ok(Some(entries)) => return Some(entries),
            Ok(None) => self.end = Some(Ok(())),
            Err(errno) => self.end = Some(Err(errno)),
        }
        None
    }

    fn push(&mut self, entries: Vec<Entry>) {
        let listed = |entry| Listed {
            entry,
            entered: None,
        };
        self.entries.extend(entries.into_iter().map(listed));
    }
}

/// What [`Walk::poll`] found.
pub enum Poll<'a> {
    Ready(Event<'a>),
    /// A step that produced no event; poll again.
    Pending,
    /// The walk is over.
    Done,
}

/// What one step produced.
enum Step {
    /// A file was admitted.
    File(FileId),
    /// An entry of the directory on top of the stack was skipped.
    Skipped(Code, CString),
    Diagnostic(Diagnostic),
    /// Nothing to tell.
    Continue,
    /// The walk is over.
    Done,
}

/// The walk over a [`Scope`]: call [`Walk::next`] until `None`, then take
/// the [`Inventory`].
pub struct Walk {
    inventory: Inventory,
    rules: Arc<Rules>,
    ahead: Option<Ahead>,
    /// Directories that may be, and are, entered ahead at once.
    max_dirs_ahead: usize,
    dirs_ahead: usize,
    /// Directory fds the stack may hold.
    max_depth: usize,
    /// Directories entered so far.
    visited: HashSet<InodeKey>,
    readonly_subvols: HashMap<u64, bool>,
    /// The root being walked, and the next one to start.
    root: usize,
    next_root: usize,
    stack: Vec<Frame>,
    /// Display path of the directory on top of the stack.
    path: Vec<u8>,
    pending: VecDeque<Diagnostic>,
    finished: bool,
}

impl Walk {
    /// A walk holding at most `fd_budget` fds at once, counting the scope's
    /// ([`Scope::held_fds`]) and [`TRANSIENT_FDS`]; the rest bound the depth.
    /// See [`default_fd_budget`].
    ///
    /// The walk reads credentials from the calling thread, so drive it from
    /// one thread.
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
        let mut pending = VecDeque::new();
        let mut failed = |path: &str, errno| {
            pending.push_back(Diagnostic {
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
            inventory: Inventory::new(scope, policy),
            rules: Arc::new(rules),
            ahead: None,
            max_dirs_ahead: 0,
            dirs_ahead: 0,
            max_depth: fd_budget - reserved,
            visited: HashSet::new(),
            readonly_subvols: HashMap::new(),
            root: 0,
            next_root: 0,
            stack: Vec::new(),
            path: Vec::new(),
            pending,
            finished: false,
        }
    }

    /// Lets threads look ahead of the walk, with up to half of its fds, which
    /// then don't bound the depth. Without enough fds, or threads, the walk
    /// stays as it is.
    ///
    /// An entry can then be looked at a while before the walk comes to it, as
    /// files are anyway before the scan reads them.
    pub fn reading_ahead(mut self) -> Walk {
        let workers = ahead::THREADS * TRANSIENT_FDS;
        let dirs = (self.max_depth / 2).saturating_sub(workers);
        if dirs >= DIRS_AHEAD {
            self.ahead = Ahead::new(Arc::clone(&self.rules));
        }
        if self.ahead.is_some() {
            self.max_dirs_ahead = dirs.min(MAX_DIRS_AHEAD);
            self.max_depth -= workers + self.max_dirs_ahead;
        }
        self
    }

    /// Test hook: admits at most `files` files (and enters as many
    /// directories), as if ids ran out.
    #[cfg(feature = "vm-tests")]
    #[doc(hidden)]
    pub fn limited(mut self, files: usize) -> Walk {
        self.inventory.limit(files);
        self
    }

    /// The subvolumes entered so far, in order.
    pub fn subvolumes(&self) -> &[Subvolume] {
        self.inventory.subvolumes()
    }

    /// The inventory so far. After `next` returns `None`, it is complete.
    pub fn into_inventory(self) -> Inventory {
        let Walk {
            mut inventory,
            ahead,
            visited,
            ..
        } = self;
        drop((ahead, visited));
        inventory.seal();
        inventory
    }

    #[allow(clippy::should_implement_trait)] // lending: events borrow the walk
    pub fn next(&mut self) -> Option<Event<'_>> {
        let step = loop {
            match self.step() {
                Step::Continue => continue,
                step => break step,
            }
        };
        match self.event(step) {
            Poll::Ready(event) => Some(event),
            Poll::Pending | Poll::Done => None,
        }
    }

    /// One step of [`Walk::next`]: an event, [`Poll::Pending`] after a step
    /// that produced none (a directory entered or left, a hardlink seen
    /// again), or [`Poll::Done`]. Each call does a bounded amount of work,
    /// however large a tree without files is, so a caller can check for
    /// cancellation in between.
    pub fn poll(&mut self) -> Poll<'_> {
        let step = self.step();
        self.event(step)
    }

    fn event(&self, step: Step) -> Poll<'_> {
        Poll::Ready(match step {
            Step::File(id) => Event::File(Admitted {
                id,
                record: self.inventory.file(id),
                inventory: &self.inventory,
            }),
            Step::Skipped(code, name) => Event::Skipped(Skipped {
                code,
                dir: &self.path,
                name,
            }),
            Step::Diagnostic(diagnostic) => Event::Diagnostic(diagnostic),
            Step::Continue => return Poll::Pending,
            Step::Done => return Poll::Done,
        })
    }

    /// Visits the next entry, or starts the next root, or finishes.
    /// Diagnostics go to `pending`, which is emptied first.
    fn step(&mut self) -> Step {
        if let Some(diagnostic) = self.pending.pop_front() {
            return Step::Diagnostic(diagnostic);
        }
        if self.finished {
            return Step::Done;
        }
        let ended = self.stack.is_empty() && self.next_root == self.inventory.scope().roots().len();
        if !ended && self.inventory.is_full() {
            // The rest goes unseen: excludes, too, may be there.
            self.diagnose(Code::Error, self.path.clone(), Some(Errno::OVERFLOW));
            self.stack.clear();
            self.finished = true;
            return Step::Continue;
        }
        if let Some(frame) = self.stack.last_mut() {
            return match frame.entries.pop_front() {
                Some(listed) => {
                    frame.considered = frame.considered.saturating_sub(1);
                    self.visit(listed)
                }
                None => {
                    self.next_entries();
                    Step::Continue
                }
            };
        }
        if !ended {
            self.root = self.next_root;
            self.next_root += 1;
            return self.start_root();
        }
        self.finished = true;
        for exclude in &self.inventory.scope().excludes {
            if !exclude.reached {
                self.pending.push_back(Diagnostic {
                    code: Code::ExcludeUnreached,
                    path: exclude.path.clone(),
                    errno: None,
                    owner: None,
                });
            }
        }
        Step::Continue
    }

    /// Gets the next entries of the directory on top of the stack, or leaves
    /// it at its end.
    fn next_entries(&mut self) {
        let frame = self.stack.last_mut().expect("inside a directory");
        let next = match frame.listings.pop_front() {
            Some(looked_at) => Some(looked_at.get(&self.rules)),
            None => frame.list(),
        };
        match next {
            Some(entries) => {
                frame.push(entries);
                self.look_ahead();
            }
            None => {
                if let Some(Err(errno)) = frame.end {
                    self.diagnose(Code::Error, self.path.clone(), Some(errno));
                }
                self.pop();
            }
        }
    }

    /// Has threads look at what comes next in the directory on top of the
    /// stack.
    fn look_ahead(&mut self) {
        let Some(ahead) = &self.ahead else { return };
        let too_deep = self.stack.len() >= self.max_depth;
        let frame = self.stack.last_mut().expect("inside a directory");
        while frame.listings.len() < LISTINGS_AHEAD
            && let Some(mut entries) = frame.list()
        {
            let dir = frame.dir.clone();
            frame.listings.push_back(ahead.submit(move |rules| {
                rules.look_at_all(&dir, &mut entries);
                entries
            }));
        }
        let mut dirs = Vec::new();
        while !too_deep
            && frame.dirs_ahead + dirs.len() < DIRS_AHEAD
            && self.dirs_ahead + dirs.len() < self.max_dirs_ahead
            && let Some(next) = frame.entries.get(frame.considered)
        {
            if next.entry.listed == FileType::Directory {
                dirs.push(frame.considered);
            }
            frame.considered += 1;
        }
        frame.dirs_ahead += dirs.len();
        self.dirs_ahead += dirs.len();
        // The first is needed first, so it is queued last.
        for i in dirs.into_iter().rev() {
            let listed = &mut frame.entries[i];
            let (dir, name) = (frame.dir.clone(), listed.entry.name.clone());
            listed.entered = Some(ahead.submit(move |rules| rules.enter_ahead(&dir, &name)));
        }
    }

    fn pop(&mut self) {
        let frame = self.stack.pop().expect("a frame to pop");
        self.path.truncate(frame.parent_path_len);
    }

    fn diagnose(&mut self, code: Code, path: Vec<u8>, errno: Option<Errno>) {
        self.pending.push_back(Diagnostic {
            code,
            path,
            errno,
            owner: None,
        });
    }

    fn start_root(&mut self) -> Step {
        let root = &self.inventory.scope().roots()[self.root];
        self.path = root.path().to_vec();
        // Statted afresh: time has passed since the scope was resolved.
        let pin = match rustix::io::dup(&root.fd).and_then(Pin::new) {
            Ok(pin) => pin,
            Err(errno) => {
                self.diagnose(Code::Error, self.path.clone(), Some(errno));
                return Step::Continue;
            }
        };
        let stat = *pin.stat();
        let subvol = stat.subvol.expect("resolved roots have subvolume ids");
        self.note_subvol(subvol, pin.as_fd());
        if stat.file_type == FileType::Directory {
            let opened = look::open_dir(pin.as_fd()).map(|fd| Opened {
                dir: Dir {
                    fd: Arc::new(fd),
                    mnt_id: stat.mnt_id,
                },
                first: None,
            });
            self.enter_dir(opened, &stat, subvol, None, b"", 0);
            return Step::Continue;
        }
        let file = match self.rules.look_at_file(&pin) {
            Ok(file) => file,
            Err(errno) => {
                self.diagnose(Code::Error, self.path.clone(), Some(errno));
                return Step::Continue;
            }
        };
        let dir = self.inventory.push_dir(None, self.root, b"");
        self.visit_file(file, dir, b"")
    }

    /// Visits an entry of the directory on top of the stack.
    fn visit(&mut self, Listed { entry, entered }: Listed) -> Step {
        let frame = self.stack.last_mut().expect("inside a directory");
        let (dir, dir_id) = (frame.dir.clone(), frame.id);
        let name = entry.name.as_c_str();
        let mut look = match entry.look {
            Some(look) => look,
            None => self.rules.look(&dir, name, entry.listed),
        };
        if let Look::Dir = look {
            let entered = match entered {
                Some(entered) => {
                    frame.dirs_ahead -= 1;
                    self.dirs_ahead -= 1;
                    self.look_ahead();
                    entered.get(&self.rules)
                }
                None => {
                    let open = self.stack.len() < self.max_depth;
                    self.rules.enter(&dir, name, open)
                }
            };
            look = match entered {
                Entered::Dir { stat, opened } => {
                    self.visit_dir(&stat, opened, dir_id, name.to_bytes());
                    return Step::Continue;
                }
                Entered::Other(look) => look,
            };
        }
        match look {
            Look::File(file) => self.visit_file(file, dir_id, name.to_bytes()),
            Look::Skip(code) => Step::Skipped(code, entry.name),
            Look::Failed(code, errno) => {
                self.diagnose(code, join(&self.path, name.to_bytes()), Some(errno));
                Step::Continue
            }
            // Listed as something else, replaced by a directory before the
            // look and again before it could be entered.
            Look::Dir => {
                self.diagnose(Code::Vanished, join(&self.path, name.to_bytes()), None);
                Step::Continue
            }
        }
    }

    fn visit_dir(
        &mut self,
        stat: &Stat,
        opened: Option<sys::Result<Opened>>,
        parent: DirId,
        name: &[u8],
    ) {
        let path = join(&self.path, name);
        let Some(subvol) = stat.subvol else {
            // The empty stand-in btrfs shows for a nested subvolume with no
            // ref from this one, as in a snapshot of its parent. Its inode
            // ops lack getattr, so statx reports no subvolume
            // (`new_simple_dir`, fs/btrfs/inode.c:6010-6036). Nothing to walk.
            if stat.ino != BTRFS_EMPTY_SUBVOL_DIR_OBJECTID {
                self.diagnose(Code::Error, path, None);
            }
            return;
        };
        let key = (subvol, stat.ino);
        if self.rules.excluded.contains(&key) {
            self.inventory.scope_mut().reached(key);
            self.diagnose(Code::Excluded, path, None);
            return;
        }
        if self.rules.root_dirs.contains(&key) {
            self.diagnose(Code::NestedRoot, path, None);
            return;
        }
        if self.visited.contains(&key) {
            self.diagnose(Code::Revisited, path, None);
            return;
        }
        let Some(opened) = opened else {
            self.diagnose(Code::TooDeep, path, None);
            return;
        };
        let parent_path_len = self.path.len();
        self.path = path;
        self.enter_dir(opened, stat, subvol, Some(parent), name, parent_path_len);
    }

    /// Pushes a directory that was opened; `self.path` is already its path,
    /// and is restored to `parent_path_len` if it couldn't be.
    fn enter_dir(
        &mut self,
        opened: sys::Result<Opened>,
        stat: &Stat,
        subvol: u64,
        parent: Option<DirId>,
        name: &[u8],
        parent_path_len: usize,
    ) {
        let Opened { dir, first } = match opened {
            Ok(opened) => opened,
            Err(errno) => {
                // Includes a directory we may list but not search.
                let code = match errno {
                    Errno::ACCESS | Errno::PERM => Code::PermissionDenied,
                    _ => Code::Error,
                };
                self.pending.push_back(Diagnostic {
                    code,
                    path: self.path.clone(),
                    errno: Some(errno),
                    owner: Some(stat.uid),
                });
                self.path.truncate(parent_path_len);
                return;
            }
        };
        self.visited.insert((subvol, stat.ino));
        self.note_subvol(subvol, dir.fd.as_fd());
        let id = self.inventory.push_dir(parent, self.root, name);
        let mut frame = Frame::new(dir, id, parent_path_len);
        if let Some(entries) = first.and_then(|first| frame.listed(first)) {
            frame.push(entries);
        }
        self.stack.push(frame);
        self.look_ahead();
    }

    /// Learns whether `subvol` is read-only, from `fd` inside it, unless
    /// known. Every file's subvolume is noted before the file is visited:
    /// it is its directory's (or, for a file root, noted by `start_root`).
    fn note_subvol(&mut self, subvol: u64, fd: BorrowedFd<'_>) {
        if self.readonly_subvols.contains_key(&subvol) {
            return;
        }
        let readonly = match sys::subvol_info(fd) {
            Ok(info) => {
                assert_eq!(info.tree_id, subvol, "GET_SUBVOL_INFO vs statx");
                Some(info.readonly())
            }
            Err(errno) => {
                self.diagnose(Code::Error, self.path.clone(), Some(errno));
                None
            }
        };
        self.inventory.push_subvolume(Subvolume {
            id: subvol,
            path: self.path.clone(),
            readonly,
            readonly_mount: self.inventory.scope().roots()[self.root].readonly_mount(),
        });
        // Fail closed: unknown counts as read-only.
        self.readonly_subvols
            .insert(subvol, readonly.unwrap_or(true));
    }

    /// Admits a regular file of directory `dir`, unless it was admitted
    /// already (a hardlink).
    fn visit_file(&mut self, file: FileLook, dir: DirId, name: &[u8]) -> Step {
        let FileLook {
            stat,
            identity,
            mut reasons,
            not_writable,
            errors,
        } = file;
        // A hardlink reached again. (The same `(subvol, ino)` with another
        // generation would mean the first inode was deleted and its number
        // reused mid-walk; the newer one then goes unadmitted, which only
        // misses an opportunity.)
        if self.inventory.contains(identity) {
            return Step::Continue;
        }
        if reasons.contains(Reason::Excluded) {
            let key = (identity.subvol, identity.ino);
            self.inventory.scope_mut().reached(key);
        }
        if self.inventory.scope().roots()[self.root].readonly_mount() {
            reasons.insert(Reason::ReadonlyMount);
        }
        if self.readonly_subvols[&identity.subvol] {
            reasons.insert(Reason::ReadonlySubvolume);
        }
        for errno in errors {
            self.diagnose(Code::Error, join(&self.path, name), Some(errno));
        }
        let policy = self.rules.policy;
        if let Some(errno) = not_writable
            && reasons.role(policy) == Role::SourceAndDestination
        {
            reasons.insert(Reason::NotWritable);
            if !matches!(errno, Errno::ACCESS | Errno::PERM | Errno::ROFS) {
                self.diagnose(Code::Error, join(&self.path, name), Some(errno));
            }
        }
        let file = NewFile {
            identity,
            uid: stat.uid,
            marker: ContentMarker::of(&stat),
            reasons,
            role: reasons.role(policy),
        };
        Step::File(self.inventory.push_file(file, dir, name))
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
