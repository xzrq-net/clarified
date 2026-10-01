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
//!    ([`sys::reopen`], which refuses other types) with
//!    `O_RDONLY | O_NONBLOCK` (no stall on a write lease) and `O_NOATIME`
//!    when we own the file. Nothing else is opened. Classification completes
//!    on the open file (NOCOW), because ioctls refuse `O_PATH` fds.
//!
//! The walk is iterative and depth-first, holding one directory fd per level
//! within an fd budget; deeper directories are skipped with a diagnostic. A
//! directory is walked at most once, however it is moved around meanwhile.
//! The walk yields each admitted file once, open for reading only until the
//! next step, so later stages can stream millions of files without holding
//! them open; [`Inventory::reopen`] opens them again for apply.
//!
//! Left to later stages, which see the extents: inline files and
//! `NODATASUM` without NOCOW (both visible only through `GET_CSUMS` or tree
//! search); pair rules (same owner, matching `NODATASUM`), which use
//! [`FileRecord::uid`] and the `Nocow` reason.

mod classify;
mod diag;
mod filesystem;
mod inventory;
mod readonly;
mod scope;
mod swaps;

use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::CString;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::fs::{Dir, FileType, IFlags, OFlags, ResolveFlags, StatxAttributes};

pub use classify::{Policy, Reason, Reasons, Role};
pub use diag::{Code, Diagnostic, Severity};
pub use inventory::{FileId, FileRecord, Identity, Inventory, Reopen, Subvolume};
pub use readonly::ReadonlyMounts;
pub use scope::{Filesystem, Root, Scope, ScopeError};

use crate::cache::CacheFile;
use crate::sys::uapi::{BTRFS_EMPTY_SUBVOL_DIR_OBJECTID, BTRFS_FIRST_FREE_OBJECTID};
use crate::sys::{self, Errno, Stat};
use inventory::{DirId, btrfs_fid};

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

/// Opens the directory `pin` refers to: `"."` from the pin is the same
/// inode, with no name looked up. Needs search permission on it.
fn open_dir(pin: BorrowedFd<'_>) -> sys::Result<OwnedFd> {
    with_noatime(|noatime| {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | noatime;
        sys::openat2(pin, ".", flags, STRICT)
    })
}

/// Opens the regular file `pin` refers to for reading.
fn open_file(pin: BorrowedFd<'_>) -> sys::Result<OwnedFd> {
    with_noatime(|noatime| sys::reopen(pin, OFlags::RDONLY | OFlags::NONBLOCK | noatime))
}

/// Opens with `O_NOATIME`, or without it if refused: it needs ownership or
/// `CAP_FOWNER` (`EPERM` otherwise; `may_open`, fs/namei.c). Always tried,
/// since a process may hold `CAP_FOWNER` in either mode.
fn with_noatime(open: impl Fn(OFlags) -> sys::Result<OwnedFd>) -> sys::Result<OwnedFd> {
    match open(OFlags::NOATIME) {
        Err(Errno::PERM) => open(OFlags::empty()),
        fd => fd,
    }
}

/// One step of the walk.
pub enum Event<'a> {
    /// A newly admitted regular file (each identity once).
    File(Admitted<'a>),
    Diagnostic(Diagnostic),
}

pub struct Admitted<'a> {
    pub id: FileId,
    pub record: &'a FileRecord,
    /// statx of the pin, taken before opening.
    pub stat: &'a Stat,
    /// Open read-only until the next [`Walk::next`], exactly when the role
    /// isn't [`Role::Neither`]. Its `O_NONBLOCK` only kept the open from
    /// waiting on a lease break; reads of a regular file block as usual.
    pub fd: Option<BorrowedFd<'a>>,
    inventory: &'a Inventory,
}

impl Admitted<'_> {
    pub fn path(&self) -> Vec<u8> {
        self.inventory.path(self.id)
    }
}

struct Frame {
    dir: Dir,
    id: DirId,
    /// Length of [`Walk::path`] before this directory's name was appended.
    parent_path_len: usize,
    /// At or under the root of a read-only mount elsewhere.
    readonly_elsewhere: bool,
}

/// What [`Walk::poll`] found.
pub enum Poll<'a> {
    Ready(Event<'a>),
    /// A step that produced no event; poll again.
    Pending,
    /// The walk is over.
    Done,
}

/// What [`Walk::advance`] produced, before borrowing it out as an event.
enum Advanced {
    File(FileId),
    Diagnostic(Diagnostic),
    Nothing,
    Done,
}

/// What one internal step produced.
enum Step {
    /// A file was admitted.
    File(FileId),
    /// Progress without a file (diagnostics may be pending).
    Continue,
    /// The walk is over.
    Done,
}

/// The walk over a [`Scope`]: call [`Walk::next`] until `None`, then take
/// the [`Inventory`].
pub struct Walk {
    inventory: Inventory,
    policy: Policy,
    /// Directory fds the stack may hold.
    max_depth: usize,
    euid: u32,
    /// What statx reports for an owner it can't map ([`Reason::UnknownOwner`]).
    overflow_uid: u32,
    swapfiles: HashSet<InodeKey>,
    /// The run's own cache and lock files on this filesystem.
    own_files: HashSet<InodeKey>,
    /// Directory roots, which are walked once, as roots.
    root_dirs: HashSet<InodeKey>,
    /// Directories entered so far.
    visited: HashSet<InodeKey>,
    readonly_subvols: HashMap<u64, bool>,
    /// Subvolumes whose root directory the walk reached, entered or not
    /// (excluded, too deep, ...): each is accounted for by then.
    reached_subvols: HashSet<u64>,
    /// The root being walked, and the next one to start.
    root: usize,
    next_root: usize,
    stack: Vec<Frame>,
    /// Display path of the directory on top of the stack.
    path: Vec<u8>,
    pending: VecDeque<Diagnostic>,
    /// The file last yielded: its fd stays open until the next step.
    current: Option<(Option<OwnedFd>, Stat)>,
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
        Walk::reserving(scope, policy, fd_budget, &[])
    }

    /// [`Walk::new`], classifying `own_files` (the run's cache and lock
    /// files, [`crate::cache::Cache::files`]) as neither source nor
    /// destination ([`Reason::Cache`]). They are matched by superblock,
    /// then `(subvol, ino)`, so bind mounts and hardlinks can't hide them.
    pub fn reserving(
        mut scope: Scope,
        policy: Policy,
        fd_budget: usize,
        own_files: &[CacheFile],
    ) -> Walk {
        let reserved = scope.held_fds() + TRANSIENT_FDS;
        assert!(
            fd_budget > reserved,
            "fd budget {fd_budget} leaves no directory fd ({reserved} reserved)"
        );
        let mut pending: VecDeque<Diagnostic> = std::mem::take(&mut scope.skipped).into();
        let swapfiles = match swaps::active_swapfiles(scope.superblock) {
            Ok(swapfiles) => {
                for (path, errno) in swapfiles.unexamined {
                    pending.push_back(Diagnostic {
                        code: Code::Error,
                        path,
                        errno: Some(errno),
                        owner: None,
                    });
                }
                swapfiles.keys
            }
            Err(errno) => {
                pending.push_back(Diagnostic {
                    code: Code::Error,
                    path: b"/proc/swaps".to_vec(),
                    errno: Some(errno),
                    owner: None,
                });
                HashSet::new()
            }
        };
        let overflow_uid = overflow_uid().unwrap_or_else(|errno| {
            pending.push_back(Diagnostic {
                code: Code::Error,
                path: OVERFLOW_UID.as_bytes().to_vec(),
                errno: Some(errno),
                owner: None,
            });
            DEFAULT_OVERFLOW_UID
        });
        let own_files = (own_files.iter())
            .filter(|f| f.superblock == scope.superblock)
            .filter_map(|f| Some((f.subvol?, f.ino)))
            .collect();
        let root_dirs = scope
            .roots()
            .iter()
            .filter(|r| r.is_dir())
            .map(|r| r.key())
            .collect();
        Walk {
            inventory: Inventory::new(scope, policy),
            policy,
            max_depth: fd_budget - reserved,
            euid: geteuid(),
            overflow_uid,
            swapfiles,
            own_files,
            root_dirs,
            visited: HashSet::new(),
            readonly_subvols: HashMap::new(),
            reached_subvols: HashSet::new(),
            root: 0,
            next_root: 0,
            stack: Vec::new(),
            path: Vec::new(),
            pending,
            current: None,
            finished: false,
        }
    }

    /// The subvolumes entered so far, in order.
    pub fn subvolumes(&self) -> &[Subvolume] {
        self.inventory.subvolumes()
    }

    /// The inventory so far. After `next` returns `None`, it is complete.
    pub fn into_inventory(mut self) -> Inventory {
        self.inventory.seal();
        self.inventory
    }

    #[allow(clippy::should_implement_trait)] // lending: events borrow the walk
    pub fn next(&mut self) -> Option<Event<'_>> {
        self.current = None;
        let advanced = loop {
            match self.advance() {
                Advanced::Nothing => continue,
                advanced => break advanced,
            }
        };
        self.event(advanced)
    }

    /// One step of [`Walk::next`]: an event, [`Poll::Pending`] after a step
    /// that produced none (a directory entered or left, a hardlink seen
    /// again), or [`Poll::Done`]. Each call does a bounded amount of work,
    /// however large a tree without files is, so a caller can check for
    /// cancellation in between.
    pub fn poll(&mut self) -> Poll<'_> {
        self.current = None;
        match self.advance() {
            Advanced::Nothing => Poll::Pending,
            advanced => self.event(advanced).map_or(Poll::Done, Poll::Ready),
        }
    }

    fn advance(&mut self) -> Advanced {
        if let Some(diagnostic) = self.pending.pop_front() {
            return Advanced::Diagnostic(diagnostic);
        }
        match self.step() {
            Step::File(id) => Advanced::File(id),
            Step::Continue => Advanced::Nothing,
            Step::Done => Advanced::Done,
        }
    }

    /// The event for what [`Walk::advance`] produced; `None` when done.
    fn event(&self, advanced: Advanced) -> Option<Event<'_>> {
        match advanced {
            Advanced::Diagnostic(diagnostic) => Some(Event::Diagnostic(diagnostic)),
            Advanced::File(id) => {
                let (fd, stat) = self.current.as_ref().expect("set with the file");
                Some(Event::File(Admitted {
                    id,
                    record: self.inventory.file(id),
                    stat,
                    fd: fd.as_ref().map(|fd| fd.as_fd()),
                    inventory: &self.inventory,
                }))
            }
            Advanced::Done => None,
            Advanced::Nothing => unreachable!("callers skip empty steps"),
        }
    }

    /// Visits the next entry, or starts the next root, or finishes.
    /// Diagnostics go to `pending`.
    fn step(&mut self) -> Step {
        if let Some(frame) = self.stack.last_mut() {
            let name = match frame.dir.read() {
                None => {
                    self.pop();
                    return Step::Continue;
                }
                Some(Err(errno)) => {
                    self.diagnose(Code::Error, self.path.clone(), Some(errno));
                    self.pop();
                    return Step::Continue;
                }
                Some(Ok(entry)) => entry.file_name().to_owned(),
            };
            if matches!(name.as_bytes(), b"." | b"..") {
                return Step::Continue;
            }
            return self.visit_entry(name);
        }
        if self.next_root < self.inventory.scope().roots().len() {
            self.root = self.next_root;
            self.next_root += 1;
            return self.start_root();
        }
        if !self.finished {
            self.finished = true;
            self.report_unreached_subvolumes();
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
            return Step::Continue;
        }
        Step::Done
    }

    /// `--filesystem`: once the walk is over, reports each subvolume that
    /// was live when the scope was resolved but whose root directory the
    /// walk didn't reach. The root tree is read again: one deleted since is
    /// `vanished`; one whose links put it at or under an `--exclude`d
    /// directory is `excluded`; any other is `unreached_subvolume`, a
    /// coverage warning (not linked from the top level, or under a
    /// directory the walk skipped). The links may be torn by concurrent
    /// renames (see [`filesystem`]), which only changes the report.
    fn report_unreached_subvolumes(&mut self) {
        let scope = self.inventory.scope();
        let Some(fs) = scope.filesystem() else {
            return;
        };
        let unreached: Vec<u64> = (fs.live.iter())
            .filter(|id| !self.reached_subvols.contains(id))
            .copied()
            .collect();
        if unreached.is_empty() {
            return;
        }
        let mut found = Vec::new();
        match filesystem::Listing::read(scope.fs_fd()) {
            Err(errno) => {
                for id in unreached {
                    found.push((Code::Error, filesystem::unlocated_path(id), Some(errno)));
                }
            }
            Ok(mut listing) => {
                for id in unreached {
                    let unlocated = filesystem::unlocated_path(id);
                    if !listing.live.contains(&id) {
                        found.push((Code::Vanished, unlocated, None));
                        continue;
                    }
                    found.push(match listing.locate(id) {
                        Ok(located) => {
                            let excluded = (scope.excludes.iter())
                                .any(|e| e.key.is_some_and(|key| located.ancestors.contains(&key)));
                            let code = if excluded {
                                Code::Excluded
                            } else {
                                Code::UnreachedSubvolume
                            };
                            (code, located.path, None)
                        }
                        Err(filesystem::Unlocated::Unlinked) => {
                            (Code::UnreachedSubvolume, unlocated, None)
                        }
                        Err(filesystem::Unlocated::Error(errno)) => {
                            (Code::Error, unlocated, Some(errno))
                        }
                    });
                }
            }
        }
        for (code, path, errno) in found {
            self.diagnose(code, path, errno);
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

    /// The display path of `name` in the current directory.
    fn path_of(&self, name: &[u8]) -> Vec<u8> {
        let mut path = self.path.clone();
        if !name.is_empty() {
            if !path.ends_with(b"/") {
                path.push(b'/');
            }
            path.extend_from_slice(name);
        }
        path
    }

    fn start_root(&mut self) -> Step {
        let root = &self.inventory.scope().roots()[self.root];
        self.path = root.path().to_vec();
        // Statted afresh: time has passed since the scope was resolved.
        let pinned = rustix::io::dup(&root.fd).and_then(|fd| Ok((sys::statx(fd.as_fd())?, fd)));
        let (stat, fd) = match pinned {
            Ok(pinned) => pinned,
            Err(errno) => {
                self.diagnose(Code::Error, self.path.clone(), Some(errno));
                return Step::Continue;
            }
        };
        let subvol = stat.subvol.expect("resolved roots have subvolume ids");
        let readonly_elsewhere = root.readonly_elsewhere || self.readonly_mount_root(root.key());
        self.note_subvol(subvol, fd.as_fd(), readonly_elsewhere);
        if stat.file_type == FileType::Directory {
            self.enter_dir(fd, &stat, subvol, None, b"", 0, readonly_elsewhere);
            Step::Continue
        } else {
            let dir_id = self.inventory.push_dir(None, self.root, b"");
            self.visit_file(fd, stat, dir_id, b"", readonly_elsewhere)
        }
    }

    fn visit_entry(&mut self, name: CString) -> Step {
        let name = name.as_c_str();
        let parent = self.stack.last().expect("inside a directory");
        let parent_id = parent.id;
        let readonly_elsewhere = parent.readonly_elsewhere;
        let parent_fd = parent.dir.fd().expect("Dir::fd can't fail");
        let pinned = sys::openat2(parent_fd, name, PIN, STRICT);
        let name = name.to_bytes();
        let pin = match pinned {
            Ok(pin) => pin,
            Err(errno) => {
                let code = match errno {
                    Errno::NOENT => Code::Vanished,
                    Errno::XDEV => Code::MountPoint,
                    Errno::ACCESS | Errno::PERM => Code::PermissionDenied,
                    _ => Code::Error,
                };
                self.diagnose(code, self.path_of(name), Some(errno));
                return Step::Continue;
            }
        };
        let stat = match sys::statx(pin.as_fd()) {
            Ok(stat) => stat,
            Err(errno) => {
                self.diagnose(Code::Error, self.path_of(name), Some(errno));
                return Step::Continue;
            }
        };
        let root_mnt_id = self.inventory.scope().roots()[self.root].mnt_id();
        assert_eq!(stat.mnt_id, root_mnt_id, "RESOLVE_NO_XDEV left the mount");
        let code = match stat.file_type {
            FileType::RegularFile => {
                return self.visit_file(pin, stat, parent_id, name, readonly_elsewhere);
            }
            FileType::Directory => {
                self.visit_dir(pin, &stat, parent_id, name, readonly_elsewhere);
                return Step::Continue;
            }
            FileType::Symlink => Code::Symlink,
            FileType::Fifo => Code::Fifo,
            FileType::CharacterDevice => Code::CharDevice,
            FileType::BlockDevice => Code::BlockDevice,
            FileType::Socket => Code::Socket,
            FileType::Unknown => Code::UnknownType,
        };
        self.diagnose(code, self.path_of(name), None);
        Step::Continue
    }

    /// `readonly_elsewhere`: the parent's [`Frame::readonly_elsewhere`].
    fn visit_dir(
        &mut self,
        pin: OwnedFd,
        stat: &Stat,
        parent: DirId,
        name: &[u8],
        readonly_elsewhere: bool,
    ) {
        let path = self.path_of(name);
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
        if stat.ino == BTRFS_FIRST_FREE_OBJECTID {
            self.reached_subvols.insert(subvol);
        }
        if let Some(exclude) = self.inventory.scope_mut().exclude_mut(key) {
            exclude.reached = true;
            self.diagnose(Code::Excluded, path, None);
            return;
        }
        if self.root_dirs.contains(&key) {
            self.diagnose(Code::NestedRoot, path, None);
            return;
        }
        if self.visited.contains(&key) {
            self.diagnose(Code::Revisited, path, None);
            return;
        }
        if self.stack.len() >= self.max_depth {
            self.diagnose(Code::TooDeep, path, None);
            return;
        }
        let readonly_elsewhere = readonly_elsewhere || self.readonly_mount_root(key);
        let parent_path_len = self.path.len();
        self.path = path;
        let parent = Some(parent);
        self.enter_dir(
            pin,
            stat,
            subvol,
            parent,
            name,
            parent_path_len,
            readonly_elsewhere,
        );
    }

    /// Opens the pinned directory and pushes it; `self.path` is already its
    /// path, and is restored to `parent_path_len` if it can't be entered.
    #[allow(clippy::too_many_arguments)]
    fn enter_dir(
        &mut self,
        pin: OwnedFd,
        stat: &Stat,
        subvol: u64,
        parent: Option<DirId>,
        name: &[u8],
        parent_path_len: usize,
        readonly_elsewhere: bool,
    ) {
        let fd = match open_dir(pin.as_fd()) {
            Ok(fd) => fd,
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
        self.note_subvol(subvol, fd.as_fd(), readonly_elsewhere);
        let dir = Dir::new(fd).expect("Dir::new only takes ownership");
        let id = self.inventory.push_dir(parent, self.root, name);
        self.stack.push(Frame {
            dir,
            id,
            parent_path_len,
            readonly_elsewhere,
        });
    }

    /// Whether `key` is the root of a read-only mount other than the one
    /// the walk goes through ([`ReadonlyMounts::root_elsewhere`]).
    fn readonly_mount_root(&self, key: InodeKey) -> bool {
        let scope = self.inventory.scope();
        let via = scope.roots()[self.root].mnt_id();
        scope.readonly_mounts().root_elsewhere(key, via)
    }

    /// Learns whether `subvol` is read-only, from `fd` inside it, unless
    /// known. Every file's subvolume is noted before the file is visited:
    /// it is its directory's (or, for a file root, noted by `start_root`).
    /// `readonly_elsewhere`: `fd` is at or under the root of a read-only
    /// mount elsewhere, as reported for the subvolume.
    fn note_subvol(&mut self, subvol: u64, fd: BorrowedFd<'_>, readonly_elsewhere: bool) {
        self.reached_subvols.insert(subvol);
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
            readonly_mount_elsewhere: readonly_elsewhere,
        });
        // Fail closed: unknown counts as read-only.
        self.readonly_subvols
            .insert(subvol, readonly.unwrap_or(true));
    }

    /// Admits and classifies a regular file, unless it was admitted already
    /// (a hardlink) or can't be identified. `readonly_elsewhere`: its
    /// directory's [`Frame::readonly_elsewhere`] (or a file root's).
    fn visit_file(
        &mut self,
        pin: OwnedFd,
        stat: Stat,
        dir: DirId,
        name: &[u8],
        readonly_elsewhere: bool,
    ) -> Step {
        let fid = match sys::name_to_handle(pin.as_fd()) {
            Ok(handle) => btrfs_fid(&handle),
            Err(errno) => {
                self.diagnose(Code::Error, self.path_of(name), Some(errno));
                return Step::Continue;
            }
        };
        assert_eq!(
            (Some(fid.root), fid.ino),
            (stat.subvol, stat.ino),
            "file handle and statx disagree"
        );
        let identity = Identity {
            subvol: fid.root,
            ino: fid.ino,
            generation: fid.generation,
        };
        // A hardlink reached again. (The same `(subvol, ino)` with another
        // generation would mean the first inode was deleted and its number
        // reused mid-walk; the newer one then goes unadmitted, which only
        // misses an opportunity.)
        if self.inventory.contains(identity) {
            return Step::Continue;
        }

        let mut reasons = Reasons::default();
        let key = (identity.subvol, identity.ino);
        if let Some(exclude) = self.inventory.scope_mut().exclude_mut(key) {
            exclude.reached = true;
            reasons.insert(Reason::Excluded);
        }
        if self.swapfiles.contains(&key) {
            reasons.insert(Reason::Swapfile);
        }
        if stat.uid == self.overflow_uid {
            reasons.insert(Reason::UnknownOwner);
        }
        if self.own_files.contains(&key) {
            reasons.insert(Reason::Cache);
        }
        let attribute_reasons = [
            (StatxAttributes::IMMUTABLE, Reason::Immutable),
            (StatxAttributes::APPEND, Reason::AppendOnly),
            (StatxAttributes::VERITY, Reason::Verity),
        ];
        for (attribute, reason) in attribute_reasons {
            if stat.attributes.contains(attribute) {
                reasons.insert(reason);
            }
        }
        if self.inventory.scope().roots()[self.root].readonly_mount() {
            reasons.insert(Reason::ReadonlyMount);
        }
        if self.readonly_subvols[&identity.subvol] {
            reasons.insert(Reason::ReadonlySubvolume);
        }
        // A file can be a mount's root too (a bind-mounted file).
        if readonly_elsewhere || self.readonly_mount_root(key) {
            reasons.insert(Reason::ReadonlyMountElsewhere);
        }

        // Open only files that could take part.
        let mut fd = None;
        if reasons.role(self.policy) > Role::Neither {
            match open_file(pin.as_fd()) {
                Ok(opened) => fd = Some(opened),
                Err(errno) => {
                    reasons.insert(Reason::Unreadable);
                    if !matches!(errno, Errno::ACCESS | Errno::PERM) {
                        self.diagnose(Code::Error, self.path_of(name), Some(errno));
                    }
                }
            }
        }
        if let Some(fd) = &fd {
            match sys::inode_flags(fd.as_fd()) {
                Ok(flags) if flags.contains(IFlags::NOCOW) => reasons.insert(Reason::Nocow),
                Ok(_) => {}
                Err(errno) => {
                    reasons.insert(Reason::Unclassified);
                    self.diagnose(Code::Error, self.path_of(name), Some(errno));
                }
            }
        }
        let unprivileged = !self.inventory.scope().mode().is_root();
        if unprivileged
            && stat.uid != self.euid
            && reasons.role(self.policy) == Role::SourceAndDestination
        {
            match sys::write_access(pin.as_fd()) {
                Ok(()) => {}
                Err(Errno::ACCESS | Errno::PERM | Errno::ROFS) => {
                    reasons.insert(Reason::NotWritable)
                }
                Err(errno) => {
                    reasons.insert(Reason::NotWritable);
                    self.diagnose(Code::Error, self.path_of(name), Some(errno));
                }
            }
        }

        let role = reasons.role(self.policy);
        if role == Role::Neither {
            fd = None;
        }
        let id = self
            .inventory
            .push_file(identity, stat.uid, reasons, role, dir, name);
        self.current = Some((fd, stat));
        Step::File(id)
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

fn geteuid() -> u32 {
    // SAFETY: geteuid has no preconditions. It reads the calling thread's
    // credentials, which can differ between threads (raw setresuid).
    unsafe { libc::geteuid() }
}
