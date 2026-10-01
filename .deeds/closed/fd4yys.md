---
blocked-by: [38zxgr, hb6rpq, rm9bv9, 32ake7]
---
# M1: Primitives: ioctls, safe walker, identity

See docs/design.md "Kernel facts", "Walk". Raw ioctl wrappers with struct
layouts asserted against kernel headers: FIDEDUPERANGE (chunked, truthful
accounting), FIEMAP, TREE_SEARCH_V2, LOGICAL_INO_V2, FS_INFO, statx. Safe
walker (O_PATH + O_NOFOLLOW, mount boundary, subvolume detection), file
identity and reopen (handles / verified re-walk). Each tested in the VM.

Closed: M1 parts done: sys, csum, walk.
