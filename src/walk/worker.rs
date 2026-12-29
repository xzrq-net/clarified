//! One thread of a walk: it goes depth-first through directories, and gives
//! some of what is ahead of it to threads that have nothing to do (`crew.rs`).
//! What it takes down is numbered as it comes, and put in walk order at the end
//! (`assemble.rs`).

use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::{CStr, CString};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use rustix::fs::{FileType, RawDir};

use super::classify::{Facts, Rules};
use super::crew::{Crew, Share, Slot, lock};
use super::diag::{Code, Severity};
use super::inventory::{ContentMarker, Found};
use super::listing::{Files, Link};
use super::look::{self, Dir, FileLook, Look};
use super::notes::{At, Problem, Skip};
use super::scope::Scope;
use super::tree::{DirId, Name, Place};
use super::{Errno, InodeKey};
use crate::sys::uapi::BTRFS_EMPTY_SUBVOL_DIR_OBJECTID;
use crate::sys::{self, Pin, Stat};

/// Bytes of entries listed at a time: some hundreds.
const LIST: usize = 16 << 10;

/// What the threads of a walk share.
pub(super) struct Shared<'a, 'f> {
    pub scope: &'a Scope,
    pub rules: &'a Rules,
    /// [`super::Walk::counting_skipped`].
    pub count_skipped: bool,
    pub crew: &'a Crew<'f, Job<'f>>,
    /// Directories on the way to one, itself included, that may be open.
    pub max_depth: usize,
    /// Names of files, and directories, that there may be: ids have 32 bits.
    pub limit: usize,
    /// How many there are.
    pub files: AtomicUsize,
    pub dirs: AtomicUsize,
    /// The limit was hit.
    pub full: AtomicBool,
    /// Directories entered.
    pub visited: Mutex<HashSet<InodeKey>>,
    pub subvolumes: Mutex<HashMap<u64, Arc<Subvol>>>,
    /// [`super::Walk::hooked`].
    #[cfg(feature = "vm-tests")]
    pub hook: Option<&'a super::ListedHook>,
}

impl Shared<'_, '_> {
    /// The subvolume `id`, which `fd` is in.
    fn subvol(&self, id: u64, fd: BorrowedFd<'_>) -> Arc<Subvol> {
        let subvol = {
            let mut subvolumes = lock(&self.subvolumes);
            let index = subvolumes.len() as u32;
            let new = || {
                Arc::new(Subvol {
                    index,
                    id,
                    readonly: OnceLock::new(),
                })
            };
            Arc::clone(subvolumes.entry(id).or_insert_with(new))
        };
        subvol.readonly.get_or_init(|| {
            let info = sys::subvol_info(fd)?;
            assert_eq!(info.tree_id, id, "GET_SUBVOL_INFO vs statx");
            Ok(info.readonly())
        });
        subvol
    }
}

/// Counts up to `n` more in `count`, as far as the `limit` lets it: returns the
/// first of them, and how many.
fn claim(count: &AtomicUsize, n: usize, limit: usize) -> (usize, usize) {
    let most = |count: usize| count.saturating_add(n).min(limit);
    let first = count.update(Ordering::Relaxed, Ordering::Relaxed, most);
    (first, most(first) - first)
}

/// A subvolume, for the files in it.
pub(super) struct Subvol {
    /// In the order they were come by.
    pub index: u32,
    pub id: u64,
    /// Whether it is read-only: asked by the first thread to enter it.
    pub readonly: OnceLock<sys::Result<bool>>,
}

impl Subvol {
    /// Fails closed: unknown counts as read-only.
    fn is_readonly(&self) -> bool {
        !matches!(self.readonly.get(), Some(Ok(false)))
    }
}

pub(super) enum Job<'f> {
    /// By its position in the scope.
    Root(usize),
    Frame(Frame<'f>),
}

/// An open directory.
struct Opened<'f> {
    dir: Dir,
    id: DirId,
    /// 1 for a root.
    depth: usize,
    root: u32,
    subvol: Arc<Subvol>,
    /// Declared after `dir`, which is closed first.
    _slot: Slot<'f>,
}

/// Entries of a directory to look at, all or some of them.
pub(super) struct Frame<'f> {
    opened: Arc<Opened<'f>>,
    ahead: Ahead,
}

#[derive(Default)]
struct Ahead {
    /// Their names, each with a NUL. (The first ones may be of entries that are
    /// done.)
    names: Vec<u8>,
    entries: VecDeque<Entry>,
}

/// An entry that the listing alone doesn't settle.
#[derive(Clone, Copy)]
struct Entry {
    /// Its position in the directory.
    number: u32,
    /// Where its name starts in [`Ahead::names`].
    name: usize,
    /// The name again, as it was stored when it was listed
    /// ([`Output::names`]).
    stored: Name,
}

impl Ahead {
    fn push(&mut self, name: &CStr, number: u32, stored: Name) {
        self.entries.push_back(Entry {
            number,
            name: self.names.len(),
            stored,
        });
        self.names.extend_from_slice(name.to_bytes_with_nul());
    }

    fn pop(&mut self) -> Option<(Entry, CString)> {
        let entry = self.entries.pop_front()?;
        let end = (self.entries.front()).map_or(self.names.len(), |next| next.name);
        let name = self.names[entry.name..end].to_vec();
        let name = CString::from_vec_with_nul(name).expect("stored with its NUL");
        Some((entry, name))
    }

    /// Splits off the later half.
    fn split(&mut self) -> Ahead {
        let mut entries = self.entries.split_off(self.entries.len() / 2);
        let Some(first) = entries.front().map(|e| e.name) else {
            return Ahead::default();
        };
        entries.iter_mut().for_each(|e| e.name -= first);
        Ahead {
            names: self.names.split_off(first),
            entries,
        }
    }
}

/// A directory taken down.
pub(super) struct DirRecord {
    pub id: DirId,
    pub parent: Option<DirId>,
    /// Its position in `parent`, or that of its root in the scope.
    pub number: u32,
    pub root: u32,
    /// [`Subvol::index`].
    pub subvol: u32,
    /// In the arena that has the names in `parent`.
    pub name: Name,
    pub ino: u64,
}

/// What a thread took down.
pub(super) struct Output {
    /// The names in the directories that this thread listed, in the order it
    /// did: so [`Place`]s in one directory are ordered as it lists them, whoever
    /// looks at the entries.
    pub names: Vec<u8>,
    pub dirs: Vec<DirRecord>,
    pub files: Files,
    pub problems: Vec<Problem>,
    pub skipped: Vec<Skip>,
    pub skipped_names: Vec<u8>,
    /// Excluded directories come by.
    pub excluded: Vec<InodeKey>,
}

pub(super) struct Worker<'a, 'f> {
    shared: &'a Shared<'a, 'f>,
    share: Share<'f>,
    /// Each has entries ahead.
    stack: Vec<Frame<'f>>,
    out: Output,
}

/// Where an entry is, that is being looked at.
struct Here<'x> {
    dir: DirId,
    root: u32,
    subvol: &'x Subvol,
    number: u32,
}

impl Here<'_> {
    fn at(&self) -> At {
        At {
            dir: self.dir,
            entry: self.number,
        }
    }

    fn link(&self, name: Name, ino: u64) -> Link {
        Link {
            ino,
            name,
            dir: self.dir,
            subvol: self.subvol.index,
        }
    }
}

impl Opened<'_> {
    fn entry(&self, number: u32) -> Here<'_> {
        Here {
            dir: self.id,
            root: self.root,
            subvol: &self.subvol,
            number,
        }
    }
}

impl<'a, 'f> Worker<'a, 'f> {
    pub fn new(shared: &'a Shared<'a, 'f>, share: Share<'f>) -> Self {
        Worker {
            shared,
            share,
            stack: Vec::new(),
            out: Output {
                names: Vec::new(),
                dirs: Vec::new(),
                files: if shared.rules.unprivileged {
                    Files::Found(Vec::new())
                } else {
                    Files::Links(Vec::new())
                },
                problems: Vec::new(),
                skipped: Vec::new(),
                skipped_names: Vec::new(),
                excluded: Vec::new(),
            },
        }
    }

    pub fn run(mut self) -> Output {
        while let Some(job) = self.shared.crew.next(&mut self.share) {
            match job {
                Job::Root(root) => self.start_root(root),
                Job::Frame(frame) => self.stack.push(frame),
            }
            while !self.stack.is_empty() {
                if self.shared.crew.is_stopped() {
                    self.stack.clear();
                    break;
                }
                if self.shared.crew.wants() {
                    self.give();
                }
                self.step();
            }
        }
        self.out
    }

    /// Gives away what is furthest ahead: the entries left in the directory
    /// furthest up, which likely lead to more than those below; or half of
    /// those that are left, if it is the only one.
    fn give(&mut self) {
        let frame = if self.stack.len() > 1 {
            self.stack.remove(0)
        } else {
            let only = &mut self.stack[0];
            if only.ahead.entries.len() < 2 {
                return;
            }
            Frame {
                opened: Arc::clone(&only.opened),
                ahead: only.ahead.split(),
            }
        };
        self.shared.crew.give(Job::Frame(frame));
    }

    /// Looks at the next entry.
    fn step(&mut self) {
        let frame = self.stack.last_mut().expect("checked by the caller");
        let (entry, name) = frame.ahead.pop().expect("a frame has entries");
        let opened = if frame.ahead.entries.is_empty() {
            // Its fd isn't needed any longer than for this one.
            self.stack.pop().expect("the same").opened
        } else {
            Arc::clone(&frame.opened)
        };
        let here = opened.entry(entry.number);
        match opened.dir.pin(&name) {
            Ok(pin) if pin.stat().file_type == FileType::Directory => {
                self.enter(&opened, here.at(), pin, name.to_bytes(), entry.stored);
            }
            Ok(pin) => {
                let look = self.shared.rules.look_at(&pin);
                self.take(&here, look, name.to_bytes(), entry.stored);
            }
            Err((code, errno)) => self.note(here.at(), code, name.to_bytes(), Some(errno)),
        }
    }

    fn note(&mut self, at: At, code: Code, name: &[u8], errno: Option<Errno>) {
        self.out.problems.push(Problem {
            at,
            code,
            name: name.to_vec(),
            errno,
            owner: None,
            file: None,
        });
    }

    fn skip(&mut self, at: At, code: Code, name: &[u8]) {
        if self.shared.count_skipped
            && code.severity() == Severity::Info
            && let Some(known) = self.out.skipped.iter_mut().find(|s| s.code == code)
        {
            known.count += 1;
            return;
        }
        let name = Name::store(&mut self.out.skipped_names, name);
        self.out.skipped.push(Skip {
            at,
            name,
            code,
            count: 1,
        });
    }

    /// Takes down what an entry turned out to be, other than a directory.
    fn take(&mut self, here: &Here<'_>, look: Look, name: &[u8], stored: Name) {
        match look {
            Look::Link(_) | Look::File(_) if !self.claim_file(here.dir) => {}
            Look::Link(ino) => self.out.files.links().push(here.link(stored, ino)),
            Look::File(file) => self.take_file(here, file, name, stored),
            Look::Skip(code) => self.skip(here.at(), code, name),
            Look::Failed(code, errno) => self.note(here.at(), code, name, Some(errno)),
            Look::Dir => unreachable!("directories are entered"),
        }
    }

    /// Unprivileged: takes down a regular file.
    fn take_file(&mut self, here: &Here<'_>, file: FileLook, name: &[u8], stored: Name) {
        let FileLook {
            stat,
            identity,
            attributes,
            denied,
            error,
        } = file;
        let (scope, policy) = (self.shared.scope, self.shared.rules.policy);
        let key = (identity.subvol, identity.ino);
        let mut reasons = self.shared.rules.reasons(&Facts {
            key,
            uid: stat.uid,
            attributes,
            readonly_subvolume: here.subvol.is_readonly(),
            readonly_mount: scope.roots()[here.root as usize].readonly_mount(),
        });
        // What the rest rules out already isn't also denied.
        if let Some(denied) = denied
            && denied.limit(policy) < reasons.role(policy)
        {
            reasons.insert(denied);
            if let Some(errno) = error {
                self.out.problems.push(Problem {
                    at: here.at(),
                    code: Code::Error,
                    name: name.to_vec(),
                    errno: Some(errno),
                    owner: None,
                    file: Some(key),
                });
            }
        }
        let place = Place {
            dir: here.dir,
            name: stored,
        };
        let marker = ContentMarker::of(&stat);
        let found = Found::new(identity, stat.uid, reasons, marker, place);
        self.out.files.found().push(found);
    }

    fn start_root(&mut self, index: usize) {
        let root = &self.shared.scope.roots()[index];
        // Statted afresh: time has passed since the scope was resolved.
        let pin = rustix::io::dup(&root.fd).and_then(Pin::new);
        // As it was resolved, if not: for its path, and place in the order.
        let stat = pin.as_ref().map_or(root.stat, |pin| *pin.stat());
        let subvol = stat.subvol.expect("resolved roots have subvolume ids");
        let subvol = self.shared.subvol(subvol, root.fd.as_fd());
        let no_name = Name::store(&mut self.out.names, b"");
        let number = u32::try_from(index).expect("fewer PATHs than fds");
        let Some(id) = self.push_dir(None, number, number, &subvol, stat.ino, no_name) else {
            return;
        };
        let pin = match pin {
            Ok(pin) => pin,
            Err(errno) => return self.note(At::end(id), Code::Error, b"", Some(errno)),
        };
        if stat.file_type != FileType::Directory {
            // It has a directory to itself, with its path and no name.
            let here = Here {
                dir: id,
                root: number,
                subvol: &subvol,
                number: 0,
            };
            let look = self.shared.rules.look_at(&pin);
            return self.take(&here, look, b"", no_name);
        }
        lock(&self.shared.visited).insert((subvol.id, stat.ino));
        let Some(slot) = self.share.open() else {
            return;
        };
        match look::open_dir(pin.as_fd()) {
            Ok(fd) => self.list(Opened {
                dir: Dir {
                    fd,
                    mnt_id: stat.mnt_id,
                },
                id,
                depth: 1,
                root: number,
                subvol,
                _slot: slot,
            }),
            Err(errno) => self.not_opened(At::end(id), b"", errno, &stat),
        }
    }

    /// Goes into the directory `pin`, entry `name` of `parent`, unless there is
    /// something against it.
    fn enter(&mut self, parent: &Opened<'f>, at: At, pin: Pin, name: &[u8], stored: Name) {
        let shared = self.shared;
        let stat = *pin.stat();
        let Some(subvol) = stat.subvol else {
            // The empty stand-in btrfs shows for a nested subvolume with no
            // ref from this one, as in a snapshot of its parent. Its inode
            // ops lack getattr, so statx reports no subvolume
            // (`new_simple_dir`, fs/btrfs/inode.c:6010-6036). Nothing to walk.
            if stat.ino != BTRFS_EMPTY_SUBVOL_DIR_OBJECTID {
                self.note(at, Code::Error, name, None);
            }
            return;
        };
        let key = (subvol, stat.ino);
        if shared.rules.excluded.contains(&key) {
            self.out.excluded.push(key);
            return self.note(at, Code::Excluded, name, None);
        }
        if shared.rules.root_dirs.contains(&key) {
            return self.note(at, Code::NestedRoot, name, None);
        }
        let too_deep = parent.depth == shared.max_depth;
        // Whoever else comes by it leaves it to this thread from here on.
        let first = {
            let mut visited = lock(&shared.visited);
            !visited.contains(&key) && (too_deep || visited.insert(key))
        };
        if !first {
            return self.note(at, Code::Revisited, name, None);
        }
        if too_deep {
            return self.note(at, Code::TooDeep, name, None);
        }
        let Some(slot) = self.share.open() else {
            return;
        };
        let fd = match look::open_dir(pin.as_fd()) {
            Ok(fd) => fd,
            Err(errno) => return self.not_opened(at, name, errno, &stat),
        };
        drop(pin);
        let subvol = if subvol == parent.subvol.id {
            Arc::clone(&parent.subvol)
        } else {
            shared.subvol(subvol, fd.as_fd())
        };
        let id = self.push_dir(
            Some(parent.id),
            at.entry,
            parent.root,
            &subvol,
            stat.ino,
            stored,
        );
        let Some(id) = id else {
            return;
        };
        self.list(Opened {
            dir: Dir {
                fd,
                mnt_id: parent.dir.mnt_id,
            },
            id,
            depth: parent.depth + 1,
            root: parent.root,
            subvol,
            _slot: slot,
        });
    }

    fn not_opened(&mut self, at: At, name: &[u8], errno: Errno, stat: &Stat) {
        // Includes a directory we may list but not search.
        let code = match errno {
            Errno::ACCESS | Errno::PERM => Code::PermissionDenied,
            _ => Code::Error,
        };
        self.out.problems.push(Problem {
            at,
            code,
            name: name.to_vec(),
            errno: Some(errno),
            owner: Some(stat.uid),
            file: None,
        });
    }

    /// Takes down a directory; `None` if there is no room for another.
    fn push_dir(
        &mut self,
        parent: Option<DirId>,
        number: u32,
        root: u32,
        subvol: &Subvol,
        ino: u64,
        name: Name,
    ) -> Option<DirId> {
        let (id, granted) = claim(&self.shared.dirs, 1, self.shared.limit);
        if granted == 0 {
            self.is_full(parent);
            return None;
        }
        let id = DirId(id as u32);
        self.out.dirs.push(DirRecord {
            id,
            parent,
            number,
            root,
            subvol: subvol.index,
            name,
            ino,
        });
        Some(id)
    }

    /// Whether there is room for another file, in `dir`.
    fn claim_file(&mut self, dir: DirId) -> bool {
        let (_, granted) = claim(&self.shared.files, 1, self.shared.limit);
        if granted == 0 {
            self.is_full(Some(dir));
        }
        granted == 1
    }

    /// There was no room for something in `dir`: ends the walk. The rest goes
    /// unseen.
    fn is_full(&mut self, dir: Option<DirId>) {
        if !self.shared.full.swap(true, Ordering::Relaxed) {
            let at = At::end(dir.unwrap_or(DirId(0)));
            self.note(at, Code::Error, b"", Some(Errno::OVERFLOW));
        }
        self.shared.crew.stop();
    }

    /// Lists a directory to its end. That settles all but the entries it puts
    /// on the stack.
    fn list(&mut self, opened: Opened<'f>) {
        let opened = Arc::new(opened);
        let mut ahead = Ahead::default();
        let mut buf = [MaybeUninit::uninit(); LIST];
        let mut entries = RawDir::new(opened.dir.fd.as_fd(), &mut buf);
        let mut number = 0;
        let mut links = self.link_count();
        while let Some(entry) = entries.next() {
            let entry = match entry {
                Ok(entry) => entry,
                Err(errno) => {
                    self.note(At::end(opened.id), Code::Error, b"", Some(errno));
                    break;
                }
            };
            let name = entry.file_name();
            if !matches!(name.to_bytes(), b"." | b"..") {
                let here = opened.entry(number);
                self.take_listed(&here, name, entry.file_type(), entry.ino(), &mut ahead);
                number = (number + 1).min(u32::MAX - 1);
            }
            // Another system call would fill the buffer again.
            if entries.is_buffer_empty() {
                self.claim_links(links, opened.id);
                links = self.link_count();
                if self.shared.crew.is_stopped() {
                    return;
                }
                if ahead.entries.len() > 1 && self.shared.crew.wants() {
                    self.shared.crew.give(Job::Frame(Frame {
                        opened: Arc::clone(&opened),
                        ahead: ahead.split(),
                    }));
                }
            }
        }
        #[cfg(feature = "vm-tests")]
        if let Some(hook) = self.shared.hook {
            hook(&sys::fd_path(opened.dir.fd.as_fd()).expect("an open directory has a path"));
        }
        if !ahead.entries.is_empty() {
            self.stack.push(Frame { opened, ahead });
        }
    }

    /// Takes down an entry as far as the listing says what it is; the others
    /// are `ahead`.
    fn take_listed(
        &mut self,
        here: &Here<'_>,
        name: &CStr,
        listed: FileType,
        ino: u64,
        ahead: &mut Ahead,
    ) {
        let bytes = name.to_bytes();
        match listed {
            FileType::RegularFile if !self.shared.rules.unprivileged => {
                let name = Name::store(&mut self.out.names, bytes);
                self.out.files.links().push(here.link(name, ino));
            }
            FileType::RegularFile | FileType::Directory | FileType::Unknown => {
                let stored = Name::store(&mut self.out.names, bytes);
                ahead.push(name, here.number, stored);
            }
            other => match self.shared.rules.look_at_type(other) {
                Look::Skip(code) => self.skip(here.at(), code, bytes),
                _ => unreachable!("neither a file nor a directory"),
            },
        }
    }

    /// Root mode: how many names of files this thread has.
    fn link_count(&self) -> usize {
        match &self.out.files {
            Files::Links(links) => links.len(),
            Files::Found(_) => 0,
        }
    }

    /// Claims room for the names since the `first`, all in `dir`: at once, as
    /// all threads count together.
    fn claim_links(&mut self, first: usize, dir: DirId) {
        let new = self.link_count() - first;
        if new == 0 {
            return;
        }
        let (_, granted) = claim(&self.shared.files, new, self.shared.limit);
        if granted < new {
            self.out.files.links().truncate(first + granted);
            self.is_full(Some(dir));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_ahead_can_be_split() {
        let mut ahead = Ahead::default();
        let names: Vec<CString> = (0..7)
            .map(|i| CString::new(vec![b'a' + i; usize::from(i) + 1]).unwrap())
            .collect();
        for (i, name) in (0..).zip(&names) {
            ahead.push(name, i, Name::store(&mut Vec::new(), b""));
        }
        assert_eq!(ahead.pop().unwrap().1, names[0]);
        let later = ahead.split();
        let mut found = Vec::new();
        for mut part in [ahead, later] {
            assert_eq!(part.entries.len(), 3);
            while let Some((entry, name)) = part.pop() {
                assert_eq!(name, names[entry.number as usize]);
                found.push(entry.number);
            }
        }
        assert_eq!(found, [1, 2, 3, 4, 5, 6]);
        assert!(Ahead::default().split().entries.is_empty());
    }

    #[test]
    fn claims_stop_at_the_limit() {
        let count = AtomicUsize::new(0);
        assert_eq!(claim(&count, 3, 5), (0, 3));
        assert_eq!(claim(&count, 3, 5), (3, 2));
        assert_eq!(claim(&count, 1, 5), (5, 0));
        assert_eq!(count.into_inner(), 5);
    }
}
