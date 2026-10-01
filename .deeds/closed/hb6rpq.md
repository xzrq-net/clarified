---
blocked-by: [38zxgr]
---
# sys: raw ioctl/syscall layer with layout-asserted structs

Thin, safe Rust wrappers over: FIDEDUPERANGE (no chunking policy here, just a
correct call with per-destination status and top-level errno kept distinct),
FIEMAP (with FIEMAP_FLAG_SYNC, full extent iteration), BTRFS_IOC_GET_CSUMS
(resumable iteration, typed ranges), BTRFS_IOC_FS_INFO (with csum type/size
flags), BTRFS_IOC_TREE_SEARCH_V2, BTRFS_IOC_LOGICAL_INO_V2 (IGNORE_OFFSET,
truncation surfaced), BTRFS_IOC_GET_SUBVOL_INFO, BTRFS_IOC_INO_LOOKUP, statx
(incl. STATX_MNT_ID_UNIQUE, attributes), openat2 (RESOLVE_* flags),
name_to_handle_at / open_by_handle_at, FS_IOC_GETFLAGS.

Struct layouts mirror include/uapi headers in ~/src/linux-7.2.5 and carry
compile-time size/offset assertions. Each wrapper gets a VM test against a real
btrfs. See docs/design.md "Kernel facts".

Closed: src/sys + tests/vm fixture + scripts/check; two review rounds (GPT, opus) folded in.
