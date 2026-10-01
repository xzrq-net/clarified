//! Opening and identifying files: statx, openat2, file handles, inode flags.

use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

use rustix::fs::{AtFlags, FileType, IFlags, OFlags, ResolveFlags, StatxAttributes, StatxFlags};

use super::uapi::{self, Pod};
use super::{Errno, Result, last_errno};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp {
    pub sec: i64,
    pub nsec: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stat {
    pub file_type: FileType,
    /// Permission bits, including setuid/setgid/sticky.
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u32,
    pub ino: u64,
    pub size: u64,
    pub mtime: Timestamp,
    pub ctime: Timestamp,
    /// The unique (never reused) id of the mount `fd` was reached through,
    /// as also returned by [`name_to_handle`].
    pub mnt_id: u64,
    /// The btrfs subvolume id; `None` on filesystems without subvolumes.
    pub subvol: Option<u64>,
    pub attributes: StatxAttributes,
    /// Which `attributes` bits the filesystem reports at all. btrfs sets
    /// `VERITY` without listing it here (fs/btrfs/inode.c:8249-8254).
    pub attributes_mask: StatxAttributes,
}

/// `statx` of the file `fd` refers to (`AT_EMPTY_PATH`), so no path is
/// resolved. Works on `O_PATH` fds.
///
/// Requesting mtime and ctime marks the ctime as observed, so on multigrain
/// filesystems like btrfs the next change gets a distinct ctime
/// (`fill_mg_cmtime`, fs/stat.c:45-60).
///
/// `Errno::OPNOTSUPP` if the kernel omits a field `Stat` requires (a
/// filesystem overriding the basic stats, or a kernel before 6.8 without
/// unique mount ids).
pub fn statx(fd: BorrowedFd<'_>) -> Result<Stat> {
    let required = StatxFlags::TYPE
        | StatxFlags::MODE
        | StatxFlags::NLINK
        | StatxFlags::UID
        | StatxFlags::GID
        | StatxFlags::INO
        | StatxFlags::SIZE
        | StatxFlags::MTIME
        | StatxFlags::CTIME
        | StatxFlags::from_bits_retain(uapi::STATX_MNT_ID_UNIQUE);
    let subvol_bit = StatxFlags::from_bits_retain(uapi::STATX_SUBVOL);
    let st = rustix::fs::statx(fd, c"", AtFlags::EMPTY_PATH, required | subvol_bit)?;

    let got = StatxFlags::from_bits_retain(st.stx_mask);
    if !got.contains(required) {
        return Err(Errno::OPNOTSUPP);
    }
    let timestamp = |t: rustix::fs::StatxTimestamp| Timestamp {
        sec: t.tv_sec,
        nsec: t.tv_nsec,
    };
    Ok(Stat {
        file_type: FileType::from_raw_mode(st.stx_mode.into()),
        mode: st.stx_mode & 0o7777,
        uid: st.stx_uid,
        gid: st.stx_gid,
        nlink: st.stx_nlink,
        ino: st.stx_ino,
        size: st.stx_size,
        mtime: timestamp(st.stx_mtime),
        ctime: timestamp(st.stx_ctime),
        mnt_id: st.stx_mnt_id,
        subvol: got.contains(subvol_bit).then_some(st.stx_subvol),
        attributes: st.stx_attributes,
        attributes_mask: st.stx_attributes_mask,
    })
}

/// Open flags the wrappers accept. Opens are read-only by construction, so no
/// fd this crate hands out can write file data (P1): the tool never needs one,
/// since FIDEDUPERANGE accepts the owner, a writable inode or
/// `CAP_SYS_ADMIN` without `FMODE_WRITE` (`may_dedupe_file`,
/// fs/remap_range.c:416). `O_RDONLY` is 0, so `O_WRONLY`/`O_RDWR` fall
/// outside this set, as do `O_TRUNC` (which truncates even with `O_RDONLY`),
/// `O_CREAT` and `O_TMPFILE`.
const READ_ONLY_OPEN_FLAGS: OFlags = OFlags::PATH
    .union(OFlags::NOFOLLOW)
    .union(OFlags::DIRECTORY)
    .union(OFlags::NONBLOCK)
    .union(OFlags::NOATIME)
    .union(OFlags::NOCTTY)
    .union(OFlags::CLOEXEC);

/// `flags | O_CLOEXEC`, after checking they only read.
fn read_only_open(flags: OFlags) -> OFlags {
    let refused = flags.difference(READ_ONLY_OPEN_FLAGS);
    assert!(
        refused.is_empty(),
        "opens are read-only; refusing flags {refused:?}"
    );
    flags | OFlags::CLOEXEC
}

/// `openat2(dir, path, flags | O_CLOEXEC, mode 0, resolve)`.
///
/// The `RESOLVE_*` flags (`include/uapi/linux/openat2.h`) restrict the whole
/// resolution: `NO_SYMLINKS` fails with `ELOOP` on any symlink on the way, and
/// `NO_XDEV` with `EXDEV` on any mount crossing. One exception: with
/// `O_PATH | O_NOFOLLOW`, a symlink as the *last* component is opened itself
/// rather than refused, which is what pinning a directory entry needs.
///
/// # Panics
///
/// If `flags` include anything beyond a read-only open or an `O_PATH` pin
/// (`O_WRONLY`, `O_RDWR`, `O_TRUNC`, `O_CREAT`, `O_TMPFILE`, ...). Accepted:
/// `O_RDONLY` with `O_PATH`, `O_NOFOLLOW`, `O_DIRECTORY`, `O_NONBLOCK`,
/// `O_NOATIME`, `O_NOCTTY`, `O_CLOEXEC`.
pub fn openat2(
    dir: BorrowedFd<'_>,
    path: impl rustix::path::Arg,
    flags: OFlags,
    resolve: ResolveFlags,
) -> Result<OwnedFd> {
    let flags = read_only_open(flags);
    rustix::fs::openat2(dir, path, flags, rustix::fs::Mode::empty(), resolve)
}

/// The inode flags (`FS_IOC_GETFLAGS`): `IMMUTABLE`, `APPEND`, `NOCOW`, ...
///
/// btrfs reports `NOCOW` (`BTRFS_INODE_NODATACOW`) but has no flag for
/// `NODATASUM` without NOCOW, which files created under `-o nodatasum` have
/// (fs/btrfs/ioctl.c:161-190); GET_CSUMS reports that as `NoDataSum`.
pub fn inode_flags(fd: BorrowedFd<'_>) -> Result<IFlags> {
    rustix::fs::ioctl_getflags(fd)
}

/// A file handle (`struct file_handle`) and the mount it was taken through.
/// Handles are only meaningful to the filesystem that issued them, so
/// [`open_by_handle`] insists on that same mount.
#[derive(Clone, Copy)]
pub struct FileHandle {
    raw: uapi::FileHandle,
    mnt_id: u64,
}

impl std::fmt::Debug for FileHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileHandle")
            .field("mnt_id", &self.mnt_id)
            .field("handle_type", &self.raw.handle_type)
            .field("bytes", &self.bytes())
            .finish()
    }
}

impl PartialEq for FileHandle {
    fn eq(&self, other: &Self) -> bool {
        self.mnt_id == other.mnt_id
            && self.raw.handle_type == other.raw.handle_type
            && self.bytes() == other.bytes()
    }
}
impl Eq for FileHandle {}

/// What a btrfs handle without a parent encodes (`btrfs_encode_fh`,
/// fs/btrfs/export.c:17-62).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BtrfsFid {
    pub root: u64,
    pub ino: u64,
    /// The inode generation (`i_generation`), which tells apart inodes that
    /// reuse a number.
    pub generation: u32,
}

impl FileHandle {
    /// The unique id of the mount the handle was taken through; the same id
    /// as [`Stat::mnt_id`].
    pub fn mnt_id(&self) -> u64 {
        self.mnt_id
    }

    pub fn handle_type(&self) -> i32 {
        self.raw.handle_type
    }

    pub fn bytes(&self) -> &[u8] {
        &self.raw.f_handle[..self.raw.handle_bytes as usize]
    }

    /// Decodes a btrfs handle. `None` for other handle types.
    pub fn btrfs_fid(&self) -> Option<BtrfsFid> {
        if self.raw.handle_type != uapi::FILEID_BTRFS_WITHOUT_PARENT {
            return None;
        }
        // struct btrfs_fid is packed: u64 objectid, u64 root_objectid, u32 gen
        // (fs/btrfs/export.h:14-23), in host byte order.
        let b = self.bytes();
        let fid = BtrfsFid {
            ino: u64::from_ne_bytes(b.get(0..8)?.try_into().ok()?),
            root: u64::from_ne_bytes(b.get(8..16)?.try_into().ok()?),
            generation: u32::from_ne_bytes(b.get(16..20)?.try_into().ok()?),
        };
        Some(fid)
    }
}

/// `name_to_handle_at(fd, "", AT_EMPTY_PATH | AT_HANDLE_MNT_ID_UNIQUE)`:
/// a handle for the file `fd` refers to. Unprivileged; works on `O_PATH` fds.
pub fn name_to_handle(fd: BorrowedFd<'_>) -> Result<FileHandle> {
    let mut raw = uapi::FileHandle::zeroed();
    raw.handle_bytes = uapi::MAX_HANDLE_SZ as u32;
    let mut mount_id: u64 = 0;
    let flags = libc::AT_EMPTY_PATH | uapi::AT_HANDLE_MNT_ID_UNIQUE;
    // No libc wrapper: glibc's prototype has an `int *` mount id.
    // SAFETY: raw has room for handle_bytes bytes of handle; with
    // AT_HANDLE_MNT_ID_UNIQUE the kernel writes a u64 mount id
    // (fs/fhandle.c:96-99). The path is a valid NUL-terminated string.
    // Integers are widened to long, the type syscall(2) reads.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_name_to_handle_at,
            libc::c_long::from(fd.as_raw_fd()),
            c"".as_ptr(),
            &raw mut raw,
            &raw mut mount_id,
            libc::c_long::from(flags),
        )
    };
    if ret < 0 {
        return Err(last_errno());
    }
    // MAX_HANDLE_SZ fits every handle, so EOVERFLOW (fhandle.c:66-77) can't
    // occur, and a success reports at most what was offered.
    assert!(raw.handle_bytes as usize <= uapi::MAX_HANDLE_SZ);
    Ok(FileHandle {
        raw,
        mnt_id: mount_id,
    })
}

/// `open_by_handle_at(mount_fd, handle, flags | O_CLOEXEC)`. `mount_fd` is
/// any fd on the mount the handle was taken through. A btrfs handle names its
/// subvolume itself, so the file needn't be in `mount_fd`'s subvolume.
///
/// Needs `CAP_DAC_READ_SEARCH` (`EPERM` otherwise; `may_decode_fh`,
/// fs/fhandle.c:301-346). Without it in the initial user namespace, the
/// kernel still opens *directories* (`O_DIRECTORY` required) for a caller
/// with `CAP_DAC_READ_SEARCH` in its own namespace plus `CAP_SYS_ADMIN` over
/// the filesystem's user namespace or the mount (fhandle.c:330-346).
/// `ESTALE` if the inode is gone or its generation changed.
///
/// # Panics
///
/// If `mount_fd` is on a different mount than the handle came from: another
/// filesystem would decode the handle as one of its own files. If `flags`
/// aren't read-only, as for [`openat2`].
pub fn open_by_handle(
    mount_fd: BorrowedFd<'_>,
    handle: &FileHandle,
    flags: OFlags,
) -> Result<OwnedFd> {
    let mount_fd_mnt_id = statx(mount_fd)?.mnt_id;
    assert_eq!(
        mount_fd_mnt_id, handle.mnt_id,
        "open_by_handle: mount_fd is not on the handle's mount"
    );
    let flags = read_only_open(flags).bits() as libc::c_int;
    let mut raw = handle.raw;
    // SAFETY: raw is a complete struct file_handle with handle_bytes valid
    // bytes; the kernel only reads it.
    let fd = unsafe { libc::open_by_handle_at(mount_fd.as_raw_fd(), (&raw mut raw).cast(), flags) };
    if fd < 0 {
        return Err(last_errno());
    }
    // SAFETY: the kernel returned a new fd that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_only_open_flags() {
        let accepted = [
            OFlags::RDONLY,
            OFlags::PATH | OFlags::NOFOLLOW,
            OFlags::RDONLY | OFlags::DIRECTORY,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOATIME,
        ];
        for flags in accepted {
            assert_eq!(read_only_open(flags), flags | OFlags::CLOEXEC);
        }
        let refused = [
            OFlags::WRONLY,
            OFlags::RDWR,
            OFlags::RDONLY | OFlags::TRUNC,
            OFlags::RDONLY | OFlags::CREATE,
            OFlags::RDONLY | OFlags::APPEND,
            OFlags::TMPFILE,
            OFlags::PATH | OFlags::WRONLY,
        ];
        for flags in refused {
            let result = std::panic::catch_unwind(|| read_only_open(flags));
            assert!(result.is_err(), "{flags:?} accepted");
        }
    }
}
