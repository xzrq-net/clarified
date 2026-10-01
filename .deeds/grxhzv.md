---
blocked-by: [8smqf3]
---
# M3: Cache

docs/design.md "Cache".

Walk hook needed (from 32ake7): the cache and lock files must classify as
Neither (design "Walk", Classification). The walker matches excludes by
`(dev, ino)` of pinned inodes (`src/walk/scope.rs`); the cache module should
register its own files the same way, with a new `Reason`.

From scan (2byn9b): the per-file record is `scan::Fingerprint { marker:
ContentMarker { size, mtime, ctime, transid }, nodatasum, digest }`, returned
for every fingerprinted file in `Scan::fingerprints`. The digest's encoding is
pinned by the BLAKE3 derive-key context in src/scan/fingerprint.rs ("... v1");
bump it if the encoding changes. Root-mode `transid` is read from the inode
item via tree search and lags the inode until delayed inode updates are
flushed, so a cached marker can match a file whose layout (not content)
changed by dedupe.

From apply (skxnxh): `Applied::rejections` carries each kernel `DIFFERS` as
`apply::Rejection { src, src_marker, src_offset, dst, dst_marker, dst_offset,
len }` (identities and the scan's content markers, which preflight verified
on size/mtime/ctime; root-mode `transid` is the scan's and may lag). The
run-lock trust check lives in `src/lock.rs` (`check_ancestors`,
`open_private_dir`); the cache directory check can reuse it.
