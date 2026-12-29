//! Looking at directory entries: what each is and what limits its role
//! (steps 1 to 3 of [`super`]'s docs). What comes of it (listing it,
//! descending) is for the walk to decide (`worker.rs`).

use std::ffi::CStr;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::fs::{FileType, OFlags};

use super::classify::{Attributes, Facts, Reason, Role, Rules};
use super::diag::Code;
use super::tree::identify;
use super::{Identity, PIN, STRICT, with_noatime};
use crate::sys::{self, Errno, Pin, Stat};

/// Where a name is looked up: a directory, and the mount it is on.
pub(super) struct Dir {
    pub fd: OwnedFd,
    pub mnt_id: u64,
}

/// What an entry is.
pub(super) enum Look {
    /// It couldn't be pinned or examined.
    Failed(Code, Errno),
    /// Of a type the tool never opens.
    Skip(Code),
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

    /// Of all but regular files, the type says enough: also the one that an entry
    /// is listed with, which saves a pin, whatever became of the entry since or is
    /// mounted on it.
    pub(super) fn look_at_type(&self, file_type: FileType) -> Look {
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
