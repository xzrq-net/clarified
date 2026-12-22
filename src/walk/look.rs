//! Looking at directory entries: what each is and what limits its role
//! (steps 1 to 3 of [`super`]'s docs). What comes of it (admission,
//! descending, hardlinks) is for the walk to decide: a look changes nothing,
//! so entries can be looked at in any order and from any thread.

use std::collections::HashSet;
use std::ffi::{CStr, CString};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::Arc;

use rustix::fs::{FileType, IFlags, OFlags, RawDir, StatxAttributes};

use super::classify::{Policy, Reason, Reasons, Role};
use super::diag::Code;
use super::inventory::{Identity, btrfs_fid};
use super::{InodeKey, PIN, STRICT, with_noatime};
use crate::sys::{self, Errno, Pin, Stat};

/// What entries are looked at by: the same for the whole walk.
#[derive(Default)]
pub(super) struct Rules {
    pub policy: Policy,
    pub unprivileged: bool,
    pub euid: u32,
    /// The uid of [`Reason::UnknownOwner`], if there can be unmapped owners.
    pub unmapped_uid: Option<u32>,
    pub swapfiles: HashSet<InodeKey>,
    pub excluded: HashSet<InodeKey>,
    /// Directory roots, which are walked once, as roots.
    pub root_dirs: HashSet<InodeKey>,
}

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
    File(FileLook),
}

/// What a regular file is, and what limits its role by itself (its subvolume
/// or mount being read-only is known of its directory).
pub(super) struct FileLook {
    pub stat: Stat,
    pub identity: Identity,
    pub reasons: Reasons,
    /// Unprivileged, if `reasons` don't limit the role: the error that says
    /// the user may not write the file.
    pub not_writable: Option<Errno>,
    /// Failures to report.
    pub errors: Vec<Errno>,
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
    fn pin(&self, name: &CStr) -> Result<Pin, (Code, Errno)> {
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
    /// Looks at entry `name` of `dir`, which lists it as a `listed`.
    ///
    /// The listing settles two types, saving a pin: a symlink is skipped
    /// whatever became of it since, and a directory is pinned to enter it.
    /// (Should something be mounted on a symlink, which takes a magic link to
    /// do, that is skipped as well.)
    pub fn look(&self, dir: &Dir, name: &CStr, listed: FileType) -> Look {
        match listed {
            FileType::Symlink => return Look::Skip(Code::Symlink),
            FileType::Directory => return Look::Dir,
            _ => {}
        }
        match dir.pin(name) {
            Ok(pin) => self.look_at(&pin),
            Err((code, errno)) => Look::Failed(code, errno),
        }
    }

    fn look_at(&self, pin: &Pin) -> Look {
        match pin.stat().file_type {
            FileType::RegularFile => match self.look_at_file(pin) {
                Ok(file) => Look::File(file),
                Err(errno) => Look::Failed(Code::Error, errno),
            },
            FileType::Directory => Look::Dir,
            FileType::Symlink => Look::Skip(Code::Symlink),
            FileType::Fifo => Look::Skip(Code::Fifo),
            FileType::CharacterDevice => Look::Skip(Code::CharDevice),
            FileType::BlockDevice => Look::Skip(Code::BlockDevice),
            FileType::Socket => Look::Skip(Code::Socket),
            FileType::Unknown => Look::Skip(Code::UnknownType),
        }
    }

    /// Looks at all of `entries` of `dir`.
    pub fn look_at_all(&self, dir: &Dir, entries: &mut [Entry]) {
        for e in entries {
            e.look = Some(self.look(dir, &e.name, e.listed));
        }
    }

    /// Pins entry `name` of `dir`, and opens it if it is a directory that the
    /// walk may enter (and `open`).
    pub fn enter(&self, dir: &Dir, name: &CStr, open: bool) -> Entered {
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
    pub fn enter_ahead(&self, dir: &Dir, name: &CStr) -> Entered {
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

    /// Identifies and classifies a pinned regular file, opening it only if it
    /// could take part.
    pub fn look_at_file(&self, pin: &Pin) -> sys::Result<FileLook> {
        let stat = *pin.stat();
        let fid = btrfs_fid(&sys::name_to_handle(pin.as_fd())?);
        assert_eq!(
            (Some(fid.root), fid.ino),
            (stat.subvol, stat.ino),
            "file handle and statx disagree"
        );
        let key = (fid.root, fid.ino);
        let has = |attribute| stat.attributes.contains(attribute);
        let mut reasons: Reasons = [
            (self.excluded.contains(&key), Reason::Excluded),
            (self.swapfiles.contains(&key), Reason::Swapfile),
            (self.unmapped_uid == Some(stat.uid), Reason::UnknownOwner),
            (has(StatxAttributes::IMMUTABLE), Reason::Immutable),
            (has(StatxAttributes::APPEND), Reason::AppendOnly),
            (has(StatxAttributes::VERITY), Reason::Verity),
        ]
        .into_iter()
        .filter_map(|(holds, reason)| holds.then_some(reason))
        .collect();
        let mut errors = Vec::new();
        // NOCOW is the one fact that takes an open file: neither statx nor
        // file_getattr(2) reports it.
        if reasons.role(self.policy) > Role::Neither {
            match open_file(pin) {
                Ok(fd) => match sys::inode_flags(fd.as_fd()) {
                    Ok(flags) if flags.contains(IFlags::NOCOW) => reasons.insert(Reason::Nocow),
                    Ok(_) => {}
                    Err(errno) => {
                        reasons.insert(Reason::Unclassified);
                        errors.push(errno);
                    }
                },
                Err(errno) => {
                    reasons.insert(Reason::Unreadable);
                    if !matches!(errno, Errno::ACCESS | Errno::PERM) {
                        errors.push(errno);
                    }
                }
            }
        }
        let may_be_refused = self.unprivileged
            && stat.uid != self.euid
            && reasons.role(self.policy) == Role::SourceAndDestination;
        let not_writable = may_be_refused
            .then(|| sys::write_access(pin.as_fd()).err())
            .flatten();
        Ok(FileLook {
            stat,
            identity: Identity {
                subvol: fid.root,
                ino: fid.ino,
                generation: fid.generation,
            },
            reasons,
            not_writable,
            errors,
        })
    }
}
