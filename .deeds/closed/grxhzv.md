---
blocked-by: [hjgfq6]
---
# M3: Cache

Storage core implemented in `936tqh`; integration remains. See docs/design.md
"Cache" and `src/cache/mod.rs` for the API. This issue stays open for connecting
the cache to scan/apply/CLI/walk and testing cross-run convergence.

`Cache::open(&FsInfo)` locates, takes the nonblocking lifetime lock and loads.
Report errors and `LoadStatus::Ignored` diagnostics, proceeding uncached on
failure. Update `cache.data` while retaining the handle; `save()` expires
entries unseen for 30 days and replaces the cache atomically. It returns a
`SaveReport` with expired/invalid/capacity-evicted counts; report nonzero
invalid/evicted counts. The file limit is 1 GiB, with oldest-first eviction
across both record types. No path override.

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
Neither with a new reason. Keys include the lock, initial cache inode and
current cache inode, at most three. Initial pins survive until drop;
intermediate replacements are unpinned when superseded. The cache can live on a
different filesystem than its data describes. Refresh keys after save. The
old handoff's `(dev, ino)` advice is obsolete for btrfs.

M4: wire v1 has fingerprint and rejection sections; IDs 3 and 4 are reserved
for pinned sampling policy and per-file sampled hashes. Adding these requires
a file-version bump and an explicit v1 migration in the new reader. Current
readers ignore and refuse to overwrite unknown versions/sections, preserving
future pinned policies. See `src/cache/format.rs` for the byte-level contract.

Storage review follow-up (`vtbpqk`) hardened directory creation against
restrictive umasks, made all duplicate descriptors close-on-exec, and applied
mount-aware ancestor checks to the run lock as well (`jpevak`, closed). Root
requires `/var/cache` to exist; missing user parents are created 0700. Cache
locks use `<uuid>.cache.lock`, so a shared XDG cache/runtime base is safe.
UUID-scoped O_EXCL temps are reclaimed after acquiring that UUID's lock.

V1 verifies file length and BLAKE3 before comparing the filesystem UUID;
wrong magic and unknown versions remain preserved. `Cache` Debug prints
counts, never hashes. Save preparation updates in-memory records before I/O;
on save failure report the error and proceed uncached. docs/design.md's Cache
section reflects these policies. Pipeline integration is still outstanding.

Closed: Cache wired into walk/scan/apply/cli; schema v3.
