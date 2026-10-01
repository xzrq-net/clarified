# Extent-level nomination: sampled block index, run extension, confirm, --min-size/--whole-files

docs/design.md "Nominate" (extent-level), "Confirm", P5, "Cache" (pinned
sampling policy). Root mode only. Build a deterministic content-defined sample
index over block hashes (csum domain; zero blocks excluded), extend matches
block by block in both directions (neighbor hashes fetched on demand), drop
runs below --min-size (default 128 KiB), cap hot buckets with coverage-loss
reporting, confirm runs with keyed BLAKE3 on weak-csum filesystems, emit
EqualRun candidates (incl. within-file; same-file ranges may overlap, the planner keeps actions disjoint) to the planner alongside
whole-file classes. Memory budget → modulus M, pinned in the cache and
reported in run_started. CLI: --min-size, --whole-files. Scan's size-set
prefilter is whole-file specific: extent-level needs block hashes of every
Both-role file (and source-only files that could serve), streamed without
holding per-file state beyond the sample index. Within-file dedupe included.
End-to-end VM scenarios: VM-image-like files sharing large ranges at
different offsets, appended logs, bookend extents, within-file duplicates,
compressed vs uncompressed partial matches, crafted hot buckets.

Closed: Extent-level nomination integrated (src/scan/partial.rs), cache v2 pinned policy, --min-size/--whole-files, pair-grouped plan output.
