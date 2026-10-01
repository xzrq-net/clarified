---
blocked-by: [38zxgr]
---
# csum: native btrfs data checksum algorithms

Userspace implementations (crates are fine) of crc32c, xxhash64, sha256,
blake2b exactly as btrfs computes data csums (seed, final xor, output byte
order, truncation to csum_size). Verified in the VM against GET_CSUMS output
for every csum type (mkfs.btrfs --csum).

Implemented in `src/csum.rs`: `compute(CsumType, &[u8])` returns an owned,
allocation-free `Checksum` with `as_bytes()`, or `UnsupportedCsumType` for an
unknown type. Hashes exactly the supplied bytes without implicit padding.
Dependencies: crc32c 0.6.8, xxhash-rust 0.8.19 (xxh64 only), sha2 0.11.0,
blake2 0.11.0; default features disabled. BLAKE2b uses the 32-byte digest-length
parameter, not truncation of a 64-byte digest.

`tests/vm/csum.rs` cross-checks all four algorithms against GET_CSUMS for
written zero sectors, deterministic random sectors, and partial EOF sectors.
Fresh writes zero-pad the EOF sector, but truncating a persisted regular
extent can retain its original nonzero bytes beyond EOF and its old checksum.
Rewriting even an unchanged byte in that sector zero-pads the tail again.
Fingerprinting must read and hash only visible bytes for every partial EOF
block; equal file contents do not imply equal stored EOF checksums.
Documented in `docs/design.md` and corrected the EOF comment in
`src/sys/csums.rs`; no sys implementation or API changes.

Validation: full `scripts/check` passed (fmt, clippy with warnings denied,
14 host tests, 67 VM tests). `cargo doc --no-deps` with rustdoc warnings denied
also passed.

Closed: Implemented native checksum API and VM cross-checks for every supported algorithm, including EOF truncation behavior. Full scripts/check passed: 14 host and 67 VM tests. Opus and GPT static reviews found no correctness issues; dependency internals were not exhaustively audited. No commit made.
