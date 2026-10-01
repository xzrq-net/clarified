//! Safe wrappers over the syscalls and ioctls the tool relies on.
//!
//! Conventions shared by every wrapper:
//!
//! - **Errors** are the kernel's errno, unchanged ([`Errno`]). In particular
//!   `Errno::NOTTY` means the kernel or filesystem doesn't implement the
//!   ioctl, so callers can probe for features. `EINTR` is returned, not
//!   retried; the resumable iterators can simply be advanced again.
//! - **Per-item status** that the kernel reports alongside a successful call
//!   (dedupe status per destination, truncated backref census) is part of the
//!   `Ok` value, in types that can't be mistaken for success.
//! - **Caller bugs** (unaligned GET_CSUMS ranges, too many dedupe
//!   destinations, ...) panic before the syscall, like out-of-bounds indexing.
//! - **Kernel replies that break the documented structure** (entries outside
//!   the requested range, lengths past the buffer) panic: our model of the ABI
//!   would be wrong, and the data can't be vouched for.
//! - ioctls need a real open file description: `O_PATH` fds fail with
//!   `EBADF` (`fdget` skips them, fs/ioctl.c). statx and the handle calls
//!   accept them.
//! - Opens are read-only by construction: `openat2`, `reopen` and
//!   `open_by_handle` refuse write access, `O_TRUNC`, `O_CREAT` and
//!   `O_TMPFILE`.
//! - No policy: no chunking, retries or classification beyond what is needed
//!   to make a call correct and its output complete.

mod csums;
mod dedupe;
mod fiemap;
mod file;
mod fs_info;
mod logical_ino;
mod mount;
mod subvol;
mod tree_search;
pub mod uapi;

use std::ffi::c_void;
use std::marker::PhantomData;
use std::mem::{align_of, size_of};
use std::os::fd::{AsRawFd, BorrowedFd};

pub use rustix::io::{Errno, Result};
use rustix::ioctl::Opcode;

pub use csums::{
    CsumRange, CsumRangeKind, GetCsums, get_csums, get_csums_supported, get_csums_with_buffer,
};
pub use dedupe::{DedupeDest, DedupeStatus, MAX_DEDUPE_DESTS, MAX_DEDUPE_LEN, dedupe_range};
pub use fiemap::{FiemapExtent, FiemapFlags, fiemap, sync_extents};
pub use file::{
    BtrfsFid, FileHandle, Stat, Timestamp, fd_path, inode_flags, name_to_handle, open_by_handle,
    openat2, read_procfs, reopen, statx, write_access,
};
pub use fs_info::{CsumType, FsInfo, fs_info};
pub use logical_ino::{ExtentRef, LogicalIno, logical_ino_v2};
pub use mount::{MountInfo, Superblock, clone_mount, list_mounts, mount_info, superblock};
pub use subvol::{InoLookup, SubvolInfo, ino_lookup, subvol_info};
pub use tree_search::{
    ExtentItem, ExtentPtr, FileExtentItem, FileExtentKind, Key, RootItem, RootRef, SearchItem,
    TreeSearch, parse_inode_refs, tree_search,
};

/// Which btrfs tree an ioctl addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tree {
    /// The subvolume containing the fd the ioctl is issued on (the kernel's
    /// `tree_id == 0` convention).
    OfFd,
    /// A tree by id, e.g. a subvolume id. Must not be 0.
    Id(u64),
}

impl Tree {
    fn raw(self) -> u64 {
        match self {
            Tree::OfFd => 0,
            Tree::Id(id) => {
                assert!(id != 0, "Tree::Id(0) is ambiguous; use Tree::OfFd");
                id
            }
        }
    }
}

/// `ioctl(fd, opcode, arg)`, with the errno on failure.
///
/// # Safety
///
/// `arg` must point to memory laid out as `opcode` expects and valid for the
/// kernel to read and write for the duration of the call.
unsafe fn ioctl(fd: BorrowedFd<'_>, opcode: Opcode, arg: *mut c_void) -> Result<()> {
    // SAFETY: forwarded to the caller.
    let ret = unsafe { libc::ioctl(fd.as_raw_fd(), opcode as libc::Ioctl, arg) };
    if ret < 0 { Err(last_errno()) } else { Ok(()) }
}

fn last_errno() -> Errno {
    let err = std::io::Error::last_os_error();
    Errno::from_io_error(&err).expect("a failed syscall sets errno")
}

/// A kernel argument made of a fixed header followed by a variable-length
/// payload in one allocation, such as `struct fiemap` and its `fm_extents[]`.
///
/// The storage is zero-initialized and 8-byte aligned, so the header and any
/// payload items placed at 8-byte multiples can be accessed in place.
struct HeaderBuf<H: uapi::Pod> {
    words: Vec<u64>,
    payload_len: usize,
    _header: PhantomData<H>,
}

impl<H: uapi::Pod> HeaderBuf<H> {
    const HEADER_LEN: usize = size_of::<H>();

    fn new(header: H, payload_len: usize) -> Self {
        const { assert!(align_of::<H>() <= align_of::<u64>()) };
        let total_len = Self::HEADER_LEN + payload_len;
        let mut buf = Self {
            words: vec![0; total_len.div_ceil(8)],
            payload_len,
            _header: PhantomData,
        };
        *buf.header_mut() = header;
        buf
    }

    fn header(&self) -> &H {
        // SAFETY: the storage starts with at least HEADER_LEN initialized
        // bytes, is aligned for H (asserted in new), and H is valid for every
        // bit pattern (Pod).
        unsafe { &*self.words.as_ptr().cast::<H>() }
    }

    fn header_mut(&mut self) -> &mut H {
        // SAFETY: as in header(), and &mut self guarantees exclusivity.
        unsafe { &mut *self.words.as_mut_ptr().cast::<H>() }
    }

    fn payload(&self) -> &[u8] {
        // SAFETY: the payload_len bytes after the header are inside the
        // allocation and initialized (zeroed in new, or written by the kernel).
        unsafe {
            let start = self.words.as_ptr().cast::<u8>().add(Self::HEADER_LEN);
            std::slice::from_raw_parts(start, self.payload_len)
        }
    }

    /// The payload viewed as `count` items of `T`.
    fn payload_items<T: uapi::Pod>(&self, count: usize) -> &[T] {
        assert!(Self::HEADER_LEN.is_multiple_of(align_of::<T>()));
        let len = count.checked_mul(size_of::<T>());
        assert!(len.is_some_and(|len| len <= self.payload_len));
        // SAFETY: in bounds and initialized (checked above, see payload());
        // aligned because the storage is 8-aligned, align_of::<T>() divides
        // HEADER_LEN, and T's alignment is at most 8 (Pod structs hold
        // integers only); T is valid for every bit pattern.
        unsafe {
            let start = self.payload().as_ptr().cast::<T>();
            std::slice::from_raw_parts(start, count)
        }
    }

    fn payload_items_mut<T: uapi::Pod>(&mut self, count: usize) -> &mut [T] {
        assert!(Self::HEADER_LEN.is_multiple_of(align_of::<T>()));
        let len = count.checked_mul(size_of::<T>());
        assert!(len.is_some_and(|len| len <= self.payload_len));
        // SAFETY: as in payload_items(), and &mut self guarantees exclusivity.
        unsafe {
            let start = self.words.as_mut_ptr().cast::<u8>().add(Self::HEADER_LEN);
            std::slice::from_raw_parts_mut(start.cast::<T>(), count)
        }
    }

    /// The whole buffer, for the ioctl argument.
    fn as_mut_ptr(&mut self) -> *mut c_void {
        self.words.as_mut_ptr().cast()
    }
}
