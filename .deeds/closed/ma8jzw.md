---
blocked-by: [32ake7]
---
# layout: per-file extent model (root tree search + census; unprivileged GET_CSUMS + FIEMAP)

Builds the planner's model inputs from the filesystem. Root: file extent items
via TREE_SEARCH_V2, allocation identity incl. extent item generation, census via
LOGICAL_INO_V2 (truncated/ENOENT => unknown). Unprivileged: GET_CSUMS ranges +
FIEMAP (SYNC) for SHARED/UNWRITTEN; allocation sizes unknown for compressed.
Shortcut for identical layouts (already shared) per design "Fingerprint".

Implemented together with 2byn9b as `src/scan/` (layout.rs, census.rs,
model.rs): root layout from file extent items after `sys::sync_extents`
(counting-mode FIEMAP SYNC, which waits for ordered extents); allocations keyed
`(disk_bytenr, disk_num_bytes)` in bytenr order, extent item generation looked
up in the extent tree (`AllocIdentity::Extent`); census via LOGICAL_INO_V2
IGNORE_OFFSET, bracketed by two extent-item generation lookups, taken only for
allocations whose every model reference is data in a Both file (others are
`Census::Unknown`, "not taken"). Unprivileged: FIEMAP layout, one synthetic
allocation per file, extents packed one block apart in that allocation (not at
file offset + n blocks, which overflowed the planner limit near max file size;
src/plan/mod.rs doc updated), AssertedUnshared only without SHARED and
UNWRITTEN. Identical-layout shortcut: root mode only, datasum files only (item
key includes the item generation); FIEMAP addresses can be reused and
NODATASUM data can be overwritten in place, both reproduced by review.

Closed: src/scan layout (tree search/census; GET_CSUMS+FIEMAP).
