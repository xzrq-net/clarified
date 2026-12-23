//! Looking at directory entries: what each is and what limits its role
//! (steps 1 to 3 of [`super`]'s docs). What comes of it (listing it,
//! descending, hardlinks) is for the walk to decide: a look changes nothing,
//! so entries can be looked at in any order and from any thread.

use std::ffi::{CStr, CString};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::Arc;

use rustix::fs::{FileType, OFlags, RawDir};

use super::classify::{Attributes, Facts, Reason, Role, Rules};
use super::diag::Code;
use super::tree::identify;
use super::{Identity, PIN, STRICT, with_noatime};
use crate::sys::{self, Errno, Pin, Stat};

/// Where a name is looked up: a directory, and the mount it is on.
#[derive(Clone)]
pub(super) struct Dir {
    pub fd: Arc<OwnedFd>,
    pub mnt_id: u64,
}

/// What an entry is.
pub(super) enum Look {
    /// It couldn't be pinned or examined.
    Failed(Code, Errno),
    /// Of a type the tool never opens.
    Skip(Code),
    /// [`Rules::enter`] says more.
    Dir,
    /// Root mode: a regular file, by its inode number. Whether something is
    /// mounted on it is for `listing.rs` to find out, and what it is, for its
    /// inode item to say.
    Link(u64),
    /// Unprivileged: a regular file.
    File(FileLook),
}

/// What a regular file is, and what the user may not do with it.
pub(super) struct FileLook {
    pub stat: Stat,
    pub identity: Identity,
    pub attributes: Attributes,
    /// [`Reason::Unreadable`] or [`Reason::NotWritable`]. Not asked for where
    /// the file itself rules it out.
    pub denied: Option<Reason>,
    /// A failure to report.
    pub error: Option<Errno>,
}

/// What entering a directory comes to.
pub(super) enum Entered {
    Dir {
        stat: Stat,
        /// `None` if it isn't one to open: excluded, a root, or without a
        /// subvolume; or if not asked to.
        opened: Option<sys::Result<Opened>>,
    },
    /// It isn't a directory, or not any more.
    Other(Look),
}

pub(super) struct Opened {
    pub dir: Dir,
    /// Its first entries, if read ahead.
    pub first: Option<sys::Result<Option<Vec<Entry>>>>,
}

/// An entry as its directory lists it, and what was found out ahead of time.
pub(super) struct Entry {
    pub name: CString,
    pub listed: FileType,
    pub ino: u64,
    pub look: Option<Look>,
}

/// Bytes of entries listed at a time: some hundreds.
const LIST: usize = 16 << 10;

/// The next entries of `dir` (`.` and `..` aside), from its fd's position;
/// `None` at the end.
pub(super) fn list(dir: BorrowedFd<'_>) -> sys::Result<Option<Vec<Entry>>> {
    let mut buf = [MaybeUninit::uninit(); LIST];
    let mut listed = Vec::new();
    let mut entries = RawDir::new(dir, &mut buf);
    while let Some(entry) = entries.next() {
        let entry = entry?;
        if !matches!(entry.file_name().to_bytes(), b"." | b"..") {
            listed.push(Entry {
                name: entry.file_name().to_owned(),
                listed: entry.file_type(),
                ino: entry.ino(),
                look: None,
            });
        }
        // Another system call would fill the buffer again.
        if entries.is_buffer_empty() && !listed.is_empty() {
            return Ok(Some(listed));
        }
    }
    Ok(None)
}

/// Opens the directory `pin` refers to: `"."` from the pin is the same
/// inode, with no name looked up. Needs search permission on it.
pub(super) fn open_dir(pin: BorrowedFd<'_>) -> sys::Result<OwnedFd> {
    with_noatime(|noatime| {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | noatime;
        sys::openat2(pin, ".", flags, STRICT)
    })
}

/// Opens the regular file `pin` holds for reading.
pub(super) fn open_file(pin: &Pin) -> sys::Result<OwnedFd> {
    with_noatime(|noatime| pin.open(OFlags::RDONLY | OFlags::NONBLOCK | noatime))
}

impl Dir {
    /// Pins entry `name`.
    pub fn pin(&self, name: &CStr) -> Result<Pin, (Code, Errno)> {
        let fd = sys::openat2(self.fd.as_fd(), name, PIN, STRICT).map_err(|errno| {
            let code = match errno {
                Errno::NOENT => Code::Vanished,
                Errno::XDEV => Code::MountPoint,
                Errno::ACCESS | Errno::PERM => Code::PermissionDenied,
                _ => Code::Error,
            };
            (code, errno)
        })?;
        let pin = Pin::new(fd).map_err(|errno| (Code::Error, errno))?;
        assert_eq!(
            pin.stat().mnt_id,
            self.mnt_id,
            "RESOLVE_NO_XDEV left the mount"
        );
        Ok(pin)
    }
}

impl Rules {
    /// Looks at entry `entry` of `dir`.
    ///
    /// The listing settles the types that are skipped, saving a pin, whatever
    /// became of the entry since or is mounted on it. A directory is pinned to
    /// enter it. In root mode, that leaves nothing to look at.
    pub(super) fn look(&self, dir: &Dir, entry: &Entry) -> Look {
        match entry.listed {
            FileType::RegularFile if !self.unprivileged => return Look::Link(entry.ino),
            FileType::RegularFile | FileType::Unknown => {}
            listed => return self.look_at_type(listed),
        }
        match dir.pin(&entry.name) {
            Ok(pin) => self.look_at(&pin),
            Err((code, errno)) => Look::Failed(code, errno),
        }
    }

    pub(super) fn look_at(&self, pin: &Pin) -> Look {
        match pin.stat().file_type {
            FileType::RegularFile if !self.unprivileged => Look::Link(pin.stat().ino),
            FileType::RegularFile => match self.look_at_file(pin) {
                Ok(file) => Look::File(file),
                Err(errno) => Look::Failed(Code::Error, errno),
            },
            other => self.look_at_type(other),
        }
    }

    /// Of all but regular files, the type says enough.
    fn look_at_type(&self, file_type: FileType) -> Look {
        match file_type {
            FileType::Directory => Look::Dir,
            FileType::Symlink => Look::Skip(Code::Symlink),
            FileType::Fifo => Look::Skip(Code::Fifo),
            FileType::CharacterDevice => Look::Skip(Code::CharDevice),
            FileType::BlockDevice => Look::Skip(Code::BlockDevice),
            FileType::Socket => Look::Skip(Code::Socket),
            FileType::RegularFile | FileType::Unknown => Look::Skip(Code::UnknownType),
        }
    }

    /// Whether looking at entries takes system calls, so that doing it ahead of
    /// time pays.
    pub(super) fn looks_at_files(&self) -> bool {
        self.unprivileged
    }

    /// Looks at all of `entries` of `dir`.
    pub(super) fn look_at_all(&self, dir: &Dir, entries: &mut [Entry]) {
        for e in entries {
            e.look = Some(self.look(dir, e));
        }
    }

    /// Pins entry `name` of `dir`, and opens it if it is a directory that the
    /// walk may enter (and `open`).
    pub(super) fn enter(&self, dir: &Dir, name: &CStr, open: bool) -> Entered {
        let pin = match dir.pin(name) {
            Ok(pin) => pin,
            Err((code, errno)) => return Entered::Other(Look::Failed(code, errno)),
        };
        let stat = *pin.stat();
        if stat.file_type != FileType::Directory {
            return Entered::Other(self.look_at(&pin));
        }
        let enterable = stat.subvol.is_some_and(|subvol| {
            let key = (subvol, stat.ino);
            !self.excluded.contains(&key) && !self.root_dirs.contains(&key)
        });
        let opened = (open && enterable).then(|| {
            Ok(Opened {
                dir: Dir {
                    fd: Arc::new(open_dir(pin.as_fd())?),
                    mnt_id: dir.mnt_id,
                },
                first: None,
            })
        });
        Entered::Dir { stat, opened }
    }

    /// [`Rules::enter`], and a look at the directory's first entries.
    pub(super) fn enter_ahead(&self, dir: &Dir, name: &CStr) -> Entered {
        let mut entered = self.enter(dir, name, true);
        if let Entered::Dir {
            opened: Some(Ok(Opened { dir, first })),
            ..
        } = &mut entered
        {
            let mut listed = list(dir.fd.as_fd());
            if let Ok(Some(entries)) = &mut listed {
                self.look_at_all(dir, entries);
            }
            *first = Some(listed);
        }
        entered
    }

    /// Unprivileged: identifies a pinned regular file, and asks what the user
    /// may do with it. It isn't opened: that would break a write lease, and
    /// most files are never compared.
    fn look_at_file(&self, pin: &Pin) -> sys::Result<FileLook> {
        let stat = *pin.stat();
        let identity = identify(pin)?;
        let attributes = Attributes::of_stat(&stat, None);
        let itself = Facts {
            key: (identity.subvol, identity.ino),
            uid: stat.uid,
            attributes,
            readonly_subvolume: false,
            readonly_mount: false,
        };
        let role = self.reasons(&itself).role(self.policy);
        let (mut denied, mut error) = (None, None);
        if role.is_some() {
            match self.may_read(pin) {
                Ok(true) => {}
                Ok(false) => denied = Some(Reason::Unreadable),
                Err(errno) => (denied, error) = (Some(Reason::Unreadable), Some(errno)),
            }
        }
        if denied.is_none() && role == Some(Role::SourceAndDestination) {
            match self.may_write(pin.as_fd(), stat.uid) {
                Ok(true) => {}
                Ok(false) => denied = Some(Reason::NotWritable),
                Err(errno) => (denied, error) = (Some(Reason::NotWritable), Some(errno)),
            }
        }
        Ok(FileLook {
            stat,
            identity,
            attributes,
            denied,
            error,
        })
    }

    /// Whether the user may read the file `pin` holds, as far as its mode and
    /// ACL say.
    fn may_read(&self, pin: &Pin) -> sys::Result<bool> {
        // The owner's bits are all that counts for the owner (`acl_permission_check`,
        // fs/namei.c), and most files are the user's.
        let stat = pin.stat();
        if stat.uid == self.euid && stat.mode & 0o400 != 0 {
            return Ok(true);
        }
        match sys::read_access(pin.as_fd()) {
            Ok(()) => Ok(true),
            Err(Errno::ACCESS | Errno::PERM) => Ok(false),
            Err(errno) => Err(errno),
        }
    }

    /// Whether the kernel lets the user dedupe into the file `fd` refers to,
    /// of owner `uid`, which takes owning it or write access
    /// (`may_dedupe_file`, fs/remap_range.c:416). Always so in root mode.
    pub(crate) fn may_write(&self, fd: BorrowedFd<'_>, uid: u32) -> sys::Result<bool> {
        if !self.unprivileged || uid == self.euid {
            return Ok(true);
        }
        match sys::write_access(fd) {
            Ok(()) => Ok(true),
            Err(Errno::ACCESS | Errno::PERM | Errno::ROFS) => Ok(false),
            Err(errno) => Err(errno),
        }
    }
}
