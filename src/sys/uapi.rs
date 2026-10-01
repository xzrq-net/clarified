//! Raw kernel ABI: struct layouts, constants and ioctl numbers.
//!
//! Each struct mirrors a uapi header in linux 7.2.5 (cited per item) and is
//! checked at compile time for size and field offsets. Nothing here is unsafe
//! to construct; the safe wrappers in the sibling modules are the only callers
//! of the ioctls. The structs are public so tests can probe kernel behaviour
//! below the wrappers.

use std::mem::{offset_of, size_of};

use rustix::ioctl::{Opcode, opcode};

/// Marker for kernel ABI structs that may be filled in by the kernel.
///
/// # Safety
///
/// Implementors are `#[repr(C)]`, contain only integers and arrays of
/// integers, and are valid for every bit pattern.
pub(crate) unsafe trait Pod: Copy {
    fn zeroed() -> Self {
        // SAFETY: valid for every bit pattern, per the trait contract.
        unsafe { std::mem::zeroed() }
    }
}

/// Asserts a struct's size and field offsets against the C header.
macro_rules! layout {
    ($t:ty, size $size:expr $(, $field:ident @ $off:expr)* $(,)?) => {
        const _: () = assert!(size_of::<$t>() == $size);
        $(const _: () = assert!(offset_of!($t, $field) == $off);)*
        // SAFETY: the struct is #[repr(C)] and made of integers only.
        unsafe impl Pod for $t {}
    };
}

const BTRFS_IOCTL_MAGIC: u8 = 0x94;

// ---------------------------------------------------------------------------
// FIDEDUPERANGE (include/uapi/linux/fs.h:167-189, :321)

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct FileDedupeRangeInfo {
    pub dest_fd: i64,
    pub dest_offset: u64,
    pub bytes_deduped: u64,
    pub status: i32,
    pub reserved: u32,
}
layout!(FileDedupeRangeInfo, size 32,
    dest_fd @ 0, dest_offset @ 8, bytes_deduped @ 16, status @ 24, reserved @ 28);

/// Header of the FIDEDUPERANGE argument; `dest_count` infos follow it.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct FileDedupeRange {
    pub src_offset: u64,
    pub src_length: u64,
    pub dest_count: u16,
    pub reserved1: u16,
    pub reserved2: u32,
}
layout!(FileDedupeRange, size 24,
    src_offset @ 0, src_length @ 8, dest_count @ 16, reserved1 @ 18, reserved2 @ 20);

pub const FILE_DEDUPE_RANGE_SAME: i32 = 0;
pub const FILE_DEDUPE_RANGE_DIFFERS: i32 = 1;
pub const FIDEDUPERANGE: Opcode = opcode::read_write::<FileDedupeRange>(0x94, 54);

// ---------------------------------------------------------------------------
// FS_IOC_FIEMAP (include/uapi/linux/fiemap.h, include/uapi/linux/fs.h:329)

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct FiemapExtent {
    pub fe_logical: u64,
    pub fe_physical: u64,
    pub fe_length: u64,
    pub fe_reserved64: [u64; 2],
    pub fe_flags: u32,
    pub fe_reserved: [u32; 3],
}
layout!(FiemapExtent, size 56,
    fe_logical @ 0, fe_physical @ 8, fe_length @ 16, fe_flags @ 40);

/// Header of the FIEMAP argument; `fm_extent_count` extents follow it.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Fiemap {
    pub fm_start: u64,
    pub fm_length: u64,
    pub fm_flags: u32,
    pub fm_mapped_extents: u32,
    pub fm_extent_count: u32,
    pub fm_reserved: u32,
}
layout!(Fiemap, size 32,
    fm_start @ 0, fm_length @ 8, fm_flags @ 16, fm_mapped_extents @ 20,
    fm_extent_count @ 24);

pub const FIEMAP_MAX_OFFSET: u64 = u64::MAX;
pub const FIEMAP_FLAG_SYNC: u32 = 0x1;
/// `fs/ioctl.c:31`: larger `fm_extent_count` is refused with `EINVAL`.
pub const FIEMAP_MAX_EXTENTS: u32 = u32::MAX / size_of::<FiemapExtent>() as u32;
pub const FS_IOC_FIEMAP: Opcode = opcode::read_write::<Fiemap>(b'f', 11);

// ---------------------------------------------------------------------------
// BTRFS_IOC_FS_INFO (include/uapi/linux/btrfs.h:268-290, :1200)

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct BtrfsIoctlFsInfoArgs {
    pub max_id: u64,
    pub num_devices: u64,
    pub fsid: [u8; 16],
    pub nodesize: u32,
    pub sectorsize: u32,
    pub clone_alignment: u32,
    pub csum_type: u16,
    pub csum_size: u16,
    pub flags: u64,
    pub generation: u64,
    pub metadata_uuid: [u8; 16],
    pub reserved: [u8; 944],
}
layout!(BtrfsIoctlFsInfoArgs, size 1024,
    max_id @ 0, num_devices @ 8, fsid @ 16, nodesize @ 32, sectorsize @ 36,
    clone_alignment @ 40, csum_type @ 44, csum_size @ 46, flags @ 48,
    generation @ 56, metadata_uuid @ 64, reserved @ 80);

pub const BTRFS_FS_INFO_FLAG_CSUM_INFO: u64 = 1 << 0;
pub const BTRFS_FS_INFO_FLAG_GENERATION: u64 = 1 << 1;
pub const BTRFS_FS_INFO_FLAG_METADATA_UUID: u64 = 1 << 2;
pub const BTRFS_IOC_FS_INFO: Opcode = opcode::read::<BtrfsIoctlFsInfoArgs>(BTRFS_IOCTL_MAGIC, 31);

// include/uapi/linux/btrfs_tree.h:387-390
pub const BTRFS_CSUM_TYPE_CRC32: u16 = 0;
pub const BTRFS_CSUM_TYPE_XXHASH: u16 = 1;
pub const BTRFS_CSUM_TYPE_SHA256: u16 = 2;
pub const BTRFS_CSUM_TYPE_BLAKE2: u16 = 3;

// ---------------------------------------------------------------------------
// BTRFS_IOC_GET_CSUMS (include/uapi/linux/btrfs.h:1103-1133, :1261)

/// Header of the GET_CSUMS argument; entries and csum bytes follow it.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct BtrfsIoctlGetCsumsArgs {
    pub offset: u64,
    pub length: u64,
    pub buf_size: u64,
    pub flags: u64,
}
layout!(BtrfsIoctlGetCsumsArgs, size 32, offset @ 0, length @ 8, buf_size @ 16, flags @ 24);

/// One range in the GET_CSUMS output buffer. Entries are packed back to back
/// with csum bytes between them, so they are not necessarily aligned: read
/// them with [`BtrfsIoctlGetCsumsEntry::parse`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct BtrfsIoctlGetCsumsEntry {
    pub offset: u64,
    pub length: u64,
    pub type_: u32,
    pub reserved: u32,
}
layout!(BtrfsIoctlGetCsumsEntry, size 24, offset @ 0, length @ 8, type_ @ 16, reserved @ 20);

impl BtrfsIoctlGetCsumsEntry {
    pub const SIZE: usize = size_of::<Self>();

    /// Reads an entry from the first [`Self::SIZE`] bytes of `bytes`.
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let b = bytes.get(..Self::SIZE)?;
        Some(Self {
            offset: u64::from_ne_bytes(b[0..8].try_into().unwrap()),
            length: u64::from_ne_bytes(b[8..16].try_into().unwrap()),
            type_: u32::from_ne_bytes(b[16..20].try_into().unwrap()),
            reserved: u32::from_ne_bytes(b[20..24].try_into().unwrap()),
        })
    }
}

pub const BTRFS_GET_CSUMS_HAS_CSUMS: u32 = 1 << 0;
pub const BTRFS_GET_CSUMS_ZEROED: u32 = 1 << 1;
pub const BTRFS_GET_CSUMS_NODATASUM: u32 = 1 << 2;
pub const BTRFS_GET_CSUMS_COMPRESSED: u32 = 1 << 3;
pub const BTRFS_GET_CSUMS_ENCRYPTED: u32 = 1 << 4;
pub const BTRFS_GET_CSUMS_INLINE: u32 = 1 << 5;
/// `fs/btrfs/ioctl.c:5158`: the kernel uses at most this much of the buffer.
pub const GET_CSUMS_BUF_MAX: u64 = 16 << 20;
pub const BTRFS_IOC_GET_CSUMS: Opcode =
    opcode::read_write::<BtrfsIoctlGetCsumsArgs>(BTRFS_IOCTL_MAGIC, 66);

// ---------------------------------------------------------------------------
// BTRFS_IOC_TREE_SEARCH_V2 (include/uapi/linux/btrfs.h:514-602, :1178)

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct BtrfsIoctlSearchKey {
    pub tree_id: u64,
    pub min_objectid: u64,
    pub max_objectid: u64,
    pub min_offset: u64,
    pub max_offset: u64,
    pub min_transid: u64,
    pub max_transid: u64,
    pub min_type: u32,
    pub max_type: u32,
    pub nr_items: u32,
    pub unused: u32,
    pub unused1: u64,
    pub unused2: u64,
    pub unused3: u64,
    pub unused4: u64,
}
layout!(BtrfsIoctlSearchKey, size 104,
    tree_id @ 0, min_objectid @ 8, max_objectid @ 16, min_offset @ 24,
    max_offset @ 32, min_transid @ 40, max_transid @ 48, min_type @ 56,
    max_type @ 60, nr_items @ 64);

/// Precedes each item in the TREE_SEARCH output buffer. Like GET_CSUMS
/// entries, headers are unaligned in the buffer: use [`Self::parse`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct BtrfsIoctlSearchHeader {
    pub transid: u64,
    pub objectid: u64,
    pub offset: u64,
    pub type_: u32,
    pub len: u32,
}
layout!(BtrfsIoctlSearchHeader, size 32,
    transid @ 0, objectid @ 8, offset @ 16, type_ @ 24, len @ 28);

impl BtrfsIoctlSearchHeader {
    pub const SIZE: usize = size_of::<Self>();

    /// Reads a header from the first [`Self::SIZE`] bytes of `bytes`.
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let b = bytes.get(..Self::SIZE)?;
        Some(Self {
            transid: u64::from_ne_bytes(b[0..8].try_into().unwrap()),
            objectid: u64::from_ne_bytes(b[8..16].try_into().unwrap()),
            offset: u64::from_ne_bytes(b[16..24].try_into().unwrap()),
            type_: u32::from_ne_bytes(b[24..28].try_into().unwrap()),
            len: u32::from_ne_bytes(b[28..32].try_into().unwrap()),
        })
    }
}

/// Header of the TREE_SEARCH_V2 argument; `buf_size` bytes of results follow.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct BtrfsIoctlSearchArgsV2 {
    pub key: BtrfsIoctlSearchKey,
    pub buf_size: u64,
}
layout!(BtrfsIoctlSearchArgsV2, size 112, key @ 0, buf_size @ 104);

pub const BTRFS_IOC_TREE_SEARCH_V2: Opcode =
    opcode::read_write::<BtrfsIoctlSearchArgsV2>(BTRFS_IOCTL_MAGIC, 17);

// ---------------------------------------------------------------------------
// BTRFS_IOC_LOGICAL_INO_V2 (include/uapi/linux/btrfs.h:704-733, :1245)

/// Header of the output buffer of LOGICAL_INO; `elem_cnt` u64 values follow.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct BtrfsDataContainer {
    pub bytes_left: u32,
    pub bytes_missing: u32,
    pub elem_cnt: u32,
    pub elem_missed: u32,
}
layout!(BtrfsDataContainer, size 16,
    bytes_left @ 0, bytes_missing @ 4, elem_cnt @ 8, elem_missed @ 12);

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct BtrfsIoctlLogicalInoArgs {
    pub logical: u64,
    pub size: u64,
    pub reserved: [u64; 3],
    pub flags: u64,
    /// User pointer to a [`BtrfsDataContainer`] of `size` bytes.
    pub inodes: u64,
}
layout!(BtrfsIoctlLogicalInoArgs, size 56,
    logical @ 0, size @ 8, reserved @ 16, flags @ 40, inodes @ 48);

pub const BTRFS_LOGICAL_INO_ARGS_IGNORE_OFFSET: u64 = 1 << 0;
/// `fs/btrfs/ioctl.c:3304`: V2 output is capped at this many bytes.
pub const LOGICAL_INO_V2_SIZE_MAX: u64 = 16 << 20;
pub const BTRFS_IOC_LOGICAL_INO_V2: Opcode =
    opcode::read_write::<BtrfsIoctlLogicalInoArgs>(BTRFS_IOCTL_MAGIC, 59);

// ---------------------------------------------------------------------------
// BTRFS_IOC_GET_SUBVOL_INFO (include/uapi/linux/btrfs.h:798-801, :867-920, :1247)

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct BtrfsIoctlTimespec {
    pub sec: u64,
    pub nsec: u32,
}
layout!(BtrfsIoctlTimespec, size 16, sec @ 0, nsec @ 8);

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct BtrfsIoctlGetSubvolInfoArgs {
    pub treeid: u64,
    pub name: [u8; 256],
    pub parent_id: u64,
    pub dirid: u64,
    pub generation: u64,
    pub flags: u64,
    pub uuid: [u8; 16],
    pub parent_uuid: [u8; 16],
    pub received_uuid: [u8; 16],
    pub ctransid: u64,
    pub otransid: u64,
    pub stransid: u64,
    pub rtransid: u64,
    pub ctime: BtrfsIoctlTimespec,
    pub otime: BtrfsIoctlTimespec,
    pub stime: BtrfsIoctlTimespec,
    pub rtime: BtrfsIoctlTimespec,
    pub reserved: [u64; 8],
}
layout!(BtrfsIoctlGetSubvolInfoArgs, size 504,
    treeid @ 0, name @ 8, parent_id @ 264, dirid @ 272, generation @ 280,
    flags @ 288, uuid @ 296, parent_uuid @ 312, received_uuid @ 328,
    ctransid @ 344, otransid @ 352, stransid @ 360, rtransid @ 368,
    ctime @ 376, otime @ 392, stime @ 408, rtime @ 424, reserved @ 440);

/// `include/uapi/linux/btrfs_tree.h:922`, in the root item flags.
pub const BTRFS_ROOT_SUBVOL_RDONLY: u64 = 1 << 0;
pub const BTRFS_IOC_GET_SUBVOL_INFO: Opcode =
    opcode::read::<BtrfsIoctlGetSubvolInfoArgs>(BTRFS_IOCTL_MAGIC, 60);

// ---------------------------------------------------------------------------
// BTRFS_IOC_INO_LOOKUP (include/uapi/linux/btrfs.h:492-497, :1180)

pub const BTRFS_INO_LOOKUP_PATH_MAX: usize = 4080;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct BtrfsIoctlInoLookupArgs {
    pub treeid: u64,
    pub objectid: u64,
    pub name: [u8; BTRFS_INO_LOOKUP_PATH_MAX],
}
layout!(BtrfsIoctlInoLookupArgs, size 4096, treeid @ 0, objectid @ 8, name @ 16);

pub const BTRFS_IOC_INO_LOOKUP: Opcode =
    opcode::read_write::<BtrfsIoctlInoLookupArgs>(BTRFS_IOCTL_MAGIC, 18);

// ---------------------------------------------------------------------------
// name_to_handle_at / open_by_handle_at (include/linux/fs.h:1298,
// include/linux/exportfs.h:15, include/uapi/linux/fcntl.h:186)

pub const MAX_HANDLE_SZ: usize = 128;

/// `struct file_handle` with room for the largest handle.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct FileHandle {
    pub handle_bytes: u32,
    pub handle_type: i32,
    pub f_handle: [u8; MAX_HANDLE_SZ],
}
layout!(FileHandle, size 136, handle_bytes @ 0, handle_type @ 4, f_handle @ 8);

pub const AT_HANDLE_MNT_ID_UNIQUE: i32 = 0x001;

/// `include/linux/exportfs.h:47`, encoded by `btrfs_encode_fh`
/// (`fs/btrfs/export.c:17`) for a handle without a parent.
pub const FILEID_BTRFS_WITHOUT_PARENT: i32 = 0x4d;

// ---------------------------------------------------------------------------
// statmount (include/uapi/linux/mount.h:157-216)

/// `__NR_statmount`. Syscalls added since 5.1 share one number on every
/// architecture but alpha (arch/x86/entry/syscalls/syscall_64.tbl:457).
pub const SYS_STATMOUNT: libc::c_long = 457;
pub const STATMOUNT_SB_BASIC: u64 = 0x1;
pub const STATMOUNT_MNT_BASIC: u64 = 0x2;
pub const STATMOUNT_MNT_POINT: u64 = 0x10;
/// `__NR_listmount` (syscall_64.tbl:458; the same on every architecture
/// but alpha).
pub const SYS_LISTMOUNT: libc::c_long = 458;
/// listmount's "list from the caller's root" parent id
/// (include/uapi/linux/mount.h:237).
pub const LSMT_ROOT: u64 = u64::MAX;
/// `mount_attr` flag: a read-only mount (include/uapi/linux/mount.h:118).
pub const MOUNT_ATTR_RDONLY: u64 = 0x1;
pub const MNT_ID_REQ_SIZE_VER0: u32 = 24;

/// `open_tree(2)` flag (include/uapi/linux/mount.h:64): a detached copy of
/// the mount, without its submounts unless `AT_RECURSIVE` is also given.
pub const OPEN_TREE_CLONE: libc::c_uint = 1;

/// `__NR_open_tree_attr` (arch/x86/entry/syscalls/syscall_64.tbl:467; the
/// same on every architecture but alpha).
pub const SYS_OPEN_TREE_ATTR: libc::c_long = 467;
/// `mount_attr` flag (include/uapi/linux/mount.h:127): an idmapped mount.
pub const MOUNT_ATTR_IDMAP: u64 = 0x0010_0000;

/// `struct mount_attr` (include/uapi/linux/mount.h:133-138), first
/// published version.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct MountAttr {
    pub attr_set: u64,
    pub attr_clr: u64,
    pub propagation: u64,
    pub userns_fd: u64,
}
layout!(MountAttr, size 32, attr_set @ 0, attr_clr @ 8, propagation @ 16, userns_fd @ 24);

/// `struct mnt_id_req`, first published version (24 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct MntIdReq {
    pub size: u32,
    pub mnt_fd: u32,
    pub mnt_id: u64,
    pub param: u64,
}
layout!(MntIdReq, size 24, size @ 0, mnt_fd @ 4, mnt_id @ 8, param @ 16);

/// The head of `struct statmount` (512 bytes in all; strings follow), up to
/// the `STATMOUNT_MNT_POINT` string offset (include/uapi/linux/mount.h:157-176).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct StatmountHead {
    pub size: u32,
    pub mnt_opts: u32,
    pub mask: u64,
    pub sb_dev_major: u32,
    pub sb_dev_minor: u32,
    pub sb_magic: u64,
    pub sb_flags: u32,
    pub fs_type: u32,
    pub mnt_id: u64,
    pub mnt_parent_id: u64,
    pub mnt_id_old: u32,
    pub mnt_parent_id_old: u32,
    pub mnt_attr: u64,
    pub mnt_propagation: u64,
    pub mnt_peer_group: u64,
    pub mnt_master: u64,
    pub propagate_from: u64,
    pub mnt_root: u32,
    /// Offset of the mount point string in `str[]`, which starts at
    /// [`STATMOUNT_SIZE`].
    pub mnt_point: u32,
}
layout!(StatmountHead, size 112,
    size @ 0, mnt_opts @ 4, mask @ 8, sb_dev_major @ 16, sb_dev_minor @ 20, sb_magic @ 24,
    sb_flags @ 32, fs_type @ 36, mnt_id @ 40, mnt_parent_id @ 48, mnt_id_old @ 56,
    mnt_parent_id_old @ 60, mnt_attr @ 64, mnt_propagation @ 72, mnt_peer_group @ 80,
    mnt_master @ 88, propagate_from @ 96, mnt_root @ 104, mnt_point @ 108);
pub const STATMOUNT_SIZE: usize = 512;

// ---------------------------------------------------------------------------
// statx (include/uapi/linux/stat.h)

pub const STATX_MNT_ID_UNIQUE: u32 = 0x4000;
pub const STATX_SUBVOL: u32 = 0x8000;

// ---------------------------------------------------------------------------
// On-disk items returned by TREE_SEARCH (include/uapi/linux/btrfs_tree.h).
// Little-endian and packed; parsed field by field, never transmuted.

/// btrfs's superblock magic (include/uapi/linux/magic.h).
pub const BTRFS_SUPER_MAGIC: u64 = 0x9123_683E;

pub const BTRFS_ROOT_TREE_OBJECTID: u64 = 1;
pub const BTRFS_EXTENT_TREE_OBJECTID: u64 = 2;
pub const BTRFS_FS_TREE_OBJECTID: u64 = 5;
/// The highest id a subvolume (or inode) can have; the special trees above
/// it (reloc trees, the data reloc tree, orphans) are not subvolumes.
pub const BTRFS_LAST_FREE_OBJECTID: u64 = -256i64 as u64;
/// Objectid of orphan items. In the root tree, `(ORPHAN, ORPHAN_ITEM, id)`
/// marks subvolume `id` as deleted and waiting for the cleaner
/// (`btrfs_delete_subvolume`, fs/btrfs/inode.c).
pub const BTRFS_ORPHAN_OBJECTID: u64 = -5i64 as u64;
pub const BTRFS_ORPHAN_ITEM_KEY: u8 = 48;
/// The inode number of the empty directory btrfs shows in place of a nested
/// subvolume it can't resolve (`new_simple_dir`, fs/btrfs/inode.c).
pub const BTRFS_EMPTY_SUBVOL_DIR_OBJECTID: u64 = 2;
pub const BTRFS_FIRST_FREE_OBJECTID: u64 = 256;
pub const BTRFS_INODE_ITEM_KEY: u8 = 1;
/// `(inode, INODE_REF, parent directory)`: the inode's names in that
/// directory (`struct btrfs_inode_ref` + name, repeated).
pub const BTRFS_INODE_REF_KEY: u8 = 12;
/// In the root tree, `(subvolume, ROOT_ITEM, 0 or creating transid)`:
/// `struct btrfs_root_item`.
pub const BTRFS_ROOT_ITEM_KEY: u8 = 132;
/// In the root tree, `(subvolume, ROOT_BACKREF, parent subvolume)`: where it
/// is linked (`struct btrfs_root_ref` + name).
pub const BTRFS_ROOT_BACKREF_KEY: u8 = 144;
pub const BTRFS_EXTENT_DATA_KEY: u8 = 108;
/// An allocation in the extent tree, keyed `(bytenr, EXTENT_ITEM, num_bytes)`.
pub const BTRFS_EXTENT_ITEM_KEY: u8 = 168;
/// `btrfs_extent_item.flags`: a data allocation (not a tree block).
pub const BTRFS_EXTENT_FLAG_DATA: u64 = 1 << 0;

pub const BTRFS_FILE_EXTENT_INLINE: u8 = 0;
pub const BTRFS_FILE_EXTENT_REG: u8 = 1;
pub const BTRFS_FILE_EXTENT_PREALLOC: u8 = 2;
/// `offsetof(struct btrfs_file_extent_item, disk_bytenr)`: where inline data
/// starts (`btrfs_tree.h:1106-1111`).
pub const BTRFS_FILE_EXTENT_INLINE_DATA_START: usize = 21;
/// `sizeof(struct btrfs_file_extent_item)` (`btrfs_tree.h:1078-1128`, packed).
pub const BTRFS_FILE_EXTENT_ITEM_SIZE: usize = 53;
/// `sizeof(struct btrfs_inode_item)` (`btrfs_tree.h:881-908`, packed).
pub const BTRFS_INODE_ITEM_SIZE: usize = 160;

#[cfg(test)]
mod tests {
    use super::*;

    /// The values the C macros produce, printed by a C program built against
    /// `make headers_install` of linux 7.2.5 (which also confirmed every
    /// size and offset asserted above).
    #[test]
    fn opcodes() {
        assert_eq!(FIDEDUPERANGE, 0xC018_9436);
        assert_eq!(FS_IOC_FIEMAP, 0xC020_660B);
        assert_eq!(BTRFS_IOC_FS_INFO, 0x8400_941F);
        assert_eq!(BTRFS_IOC_GET_CSUMS, 0xC020_9442);
        assert_eq!(BTRFS_IOC_TREE_SEARCH_V2, 0xC070_9411);
        assert_eq!(BTRFS_IOC_LOGICAL_INO_V2, 0xC038_943B);
        assert_eq!(BTRFS_IOC_GET_SUBVOL_INFO, 0x81F8_943C);
        assert_eq!(BTRFS_IOC_INO_LOOKUP, 0xD000_9412);
    }
}
