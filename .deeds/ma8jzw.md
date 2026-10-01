---
blocked-by: [32ake7]
---
# layout: per-file extent model (root tree search + census; unprivileged GET_CSUMS + FIEMAP)

Builds the planner's model inputs from the filesystem. Root: file extent items
via TREE_SEARCH_V2, allocation identity incl. extent item generation, census via
LOGICAL_INO_V2 (truncated/ENOENT => unknown). Unprivileged: GET_CSUMS ranges +
FIEMAP (SYNC) for SHARED/UNWRITTEN; allocation sizes unknown for compressed.
Shortcut for identical layouts (already shared) per design "Fingerprint".
