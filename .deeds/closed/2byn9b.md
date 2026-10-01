---
blocked-by: [32ake7, rm9bv9, ma8jzw]
---
# fingerprint + nominate + confirm (whole-file)

Block hashes from GET_CSUMS with read fallback using src/csum, EOF partial
block by reading, change bracketing (statx before/after; inode transid in root
mode). Whole-file grouping by (size, NODATASUM, owner unless cross-owner) and
block-hash sequence. Confirm with keyed BLAKE3 read when the csum algorithm is
not collision resistant. NOREUSE fadvise on discovery reads.

Implemented in `src/scan/` (mod.rs, fingerprint.rs, confirm.rs); API
`scan::scan(scope, fd_budget, Options { policy, cross_owner })` runs the walk
itself (so no file can be missed), then fingerprints each (size, owner)
candidate set one file at a time between content markers (size, mtime, ctime,
root: inode item transid via tree search, which lags until delayed inode
updates are flushed). Block hashes: GET_CSUMS over data spans only, reading for
compressed/NODATASUM/zero csums/partial EOF block (NOREUSE); holes and prealloc
hashed as run-length zeroed runs, so huge sparse files cost only their data.
Classes by (Compat, BLAKE3 digest of the sequence); confirm (crc32c/xxhash64)
reads data spans with a per-run random-keyed BLAKE3 and splits classes. Output:
plan::Model, model→inventory ids, AllocIdentity per allocation, per-file
`Fingerprint` records (for M3), diagnostics, stats. 17 VM scenarios in
tests/vm/scan.rs, each fed through plan::plan. Ready to close with the commit.

Closed: src/scan fingerprint/nominate/confirm; GPT-reviewed via implementer.
