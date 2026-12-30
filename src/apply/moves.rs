//! Whether the filesystem may have moved extents (docs/design.md "Verify").
//!
//! Balance, device removal, shrinking and automatic reclaim write extents anew at other
//! addresses. At its old one, an extent that was moved can't be told from one that was
//! freed.

use std::cell::{Cell, RefCell};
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
    /// Open since a look at which no operation was running.
    idle: RefCell<Option<File>>,
    count: Cell<u64>,
}

impl Moves {
    pub fn watch(fs: &FsInfo) -> Moves {
        let state = PathBuf::from("/sys/fs/btrfs").join(fs.uuid());
        Moves {
            path: state.join("exclusive_operation"),
            idle: RefCell::new(None),
            count: Cell::new(0),
        }
    }

    /// A number that is the same as at an earlier look only if nothing can have been
    /// moved from then until now. If sysfs doesn't tell, it never is.
    ///
    /// (btrfs tells of the end of an operation right after it has ended, and not at once:
    /// a look between the two misses it.)
    pub fn look(&self) -> u64 {
        let mut idle = self.idle.borrow_mut();
        // The end of an operation is an event for those who read the file before it. So
        // read the new one first: it has what comes after the old one was asked.
        let now = self.open_idle();
        let quiet = now.is_ok() && idle.as_ref().is_some_and(|file| !ended(file));
        if !quiet {
            self.count.set(self.count.get() + 1);
            *idle = now.ok();
        }
        self.count.get()
    }

    /// The file, which has been read, if it says that there is no operation.
    fn open_idle(&self) -> io::Result<File> {
        let file = File::open(&self.path)?;
        let mut text = [0; 64];
        let read = file.read_at(&mut text, 0)?;
        match text[..read].trim_ascii() {
            b"none" => Ok(file),
            _ => Err(io::ErrorKind::ResourceBusy.into()),
        }
    }
}

/// Whether an operation has ended since `file` was read (`btrfs_exclop_finish`,
/// fs/btrfs/fs.c; `kernfs_generic_poll`, fs/kernfs/file.c). If it can't be told, yes.
fn ended(file: &File) -> bool {
    let mut fds = [PollFd::new(file, PollFlags::PRI)];
    let ready = poll(&mut fds, Some(&Timespec::default()));
    ready.is_err() || fds[0].revents().contains(PollFlags::PRI)
}
