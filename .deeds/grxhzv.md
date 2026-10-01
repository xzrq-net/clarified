---
blocked-by: [8smqf3]
---
# M3: Cache

Storage core implemented in `936tqh`; integration remains. See docs/design.md
"Cache" and `src/cache/mod.rs` for the API. This issue stays open for connecting
the cache to scan/apply/CLI/walk and testing cross-run convergence.

`Cache::open(&FsInfo)` locates, takes the nonblocking lifetime lock and loads.
Report errors and `LoadStatus::Ignored` diagnostics, proceeding uncached on
failure. Update `cache.data` while retaining the handle; `save()` expires
entries unseen for 30 days and replaces the cache atomically. No path override.

Scan records use `scan::Fingerprint { marker: ContentMarker { size, mtime,
ctime }, nodatasum, digest }`, in `Scan::fingerprints`. `ContentMarker` no
longer has `transid`; the old design/handoff text mentioning it is stale.
Fingerprint sequence semantics are pinned by the BLAKE3 derive-key context in
`src/scan/fingerprint.rs` ("... v1"); changing that encoding also requires a
cache-format version bump.

Apply supplies `Applied::rejections` as `apply::Rejection { src, src_marker,
src_offset, dst, dst_marker, dst_offset, len }`. Cache stores these directly in
explicit wire fields. Integration must refresh `Seen::last_seen` only when
identities and corresponding content markers are observed again; merely
loading a record must not refresh it. Only matching markers may suppress a
retry. Hints cannot authorize actions or establish correctness.

Walk hook: retain the cache handle and compare `Cache::files()` keys against
the walk's actual superblock first, then `(subvol, ino)`; matching files are
Neither with a new reason. The keys include the lock and all cache inodes held
through replacement; pins prevent reuse until drop. The cache can live on a
different filesystem than its data describes. Refresh keys after save. The
old handoff's `(dev, ino)` advice is obsolete for btrfs.

M4: wire v1 has fingerprint and rejection sections; IDs 3 and 4 are reserved
for pinned sampling policy and per-file sampled hashes. Adding these requires
a file-version bump and an explicit v1 migration in the new reader. Current
readers ignore and refuse to overwrite unknown versions/sections, preserving
future pinned policies. See `src/cache/format.rs` for the byte-level contract.

Proposed design updates (not applied to docs/design.md): remove transid from
markers/change bracketing; specify the HOME default, 64 MiB bound, exact owner
and link-count checks, preservation of unknown formats, and M4 bump policy.
The shared cache ancestor traversal distinguishes mount aliases; the run
lock's existing behavior is unchanged, with its remaining alias issue in
`jpevak`.
