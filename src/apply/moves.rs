//! Whether the filesystem may have moved extents (docs/design.md "Verify").
//!
//! Balance, device removal, shrinking and automatic reclaim write extents anew at other
//! addresses. At its old one, an extent that was moved can't be told from one that was
//! freed.

use std::cell::Cell;
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
use std::path::PathBuf;

use rustix::event::{PollFd, PollFlags, Timespec, poll};

use crate::sys::FsInfo;

/// Watches what btrfs calls exclusive operations: of those that move extents, there is
/// one at a time. (Others count as well, such as a paused balance, which may resume.)
pub(super) struct Moves {
    path: PathBuf,
    /// Read when the watch began, and never again: `None` if an operation was running, or
    /// that couldn't be told.
    idle: Option<File>,
    moved: Cell<bool>,
}

impl Moves {
    pub fn watch(fs: &FsInfo) -> Moves {
        let state = PathBuf::from("/sys/fs/btrfs").join(fs.uuid());
        let path = state.join("exclusive_operation");
        Moves {
            idle: open_idle(&path).ok(),
            moved: Cell::new(false),
            path,
        }
    }

    /// Whether anything may have been moved since the watch began. Once it may have, it
    /// stays so.
    ///
    /// (btrfs tells of the end of an operation right after it has ended, and not at once:
    /// a look between the two misses it.)
    pub fn any(&self) -> bool {
        // The end of an operation is an event for those who read the file before it. So
        // see first that none is running: one that ends after that is an event.
        let quiet = !self.moved.get()
            && open_idle(&self.path).is_ok()
            && self.idle.as_ref().is_some_and(|file| !ended(file));
        self.moved.set(!quiet);
        !quiet
    }
}

/// The file, which has been read, if it says that there is no operation.
fn open_idle(path: &PathBuf) -> io::Result<File> {
    let file = File::open(path)?;
    let mut text = [0; 64];
    let read = file.read_at(&mut text, 0)?;
    match text[..read].trim_ascii() {
        b"none" => Ok(file),
        _ => Err(io::ErrorKind::ResourceBusy.into()),
    }
}

/// Whether an operation has ended since `file` was read (`btrfs_exclop_finish`,
/// fs/btrfs/fs.c; `kernfs_generic_poll`, fs/kernfs/file.c). If it can't be told, yes.
fn ended(file: &File) -> bool {
    let mut fds = [PollFd::new(file, PollFlags::PRI)];
    let ready = poll(&mut fds, Some(&Timespec::default()));
    ready.is_err() || fds[0].revents().contains(PollFlags::PRI)
}
