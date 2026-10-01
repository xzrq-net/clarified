# Cache per-file sampled hashes so unchanged files aren't re-streamed

Extent-level matching (src/scan/partial.rs) streams every file at least
`--min-size` long through the matcher on every run. For data with stored
csums that is `GET_CSUMS` only (csum-tree reads, roughly csum size per 4 KiB
block), but compressed data, `NODATASUM` data and each file's partial EOF
block are read and hashed again every run: on a compress-force filesystem
that is all data in scope, every run.

The cache format reserves section 4 (src/cache/format.rs) for per-file
samples. The matcher's `BlockSource::visit` contract is "one stable sequence
per file": a cached record would need everything the index uses (sampled
positions and hashes, written/zero block counts, the policy and min_size
they were taken under) and a replay that the matcher cannot tell from a
stream, keyed by identity + content marker + `NODATASUM`, like whole-file
fingerprints. Lookups (`BlockSource::block`) still read live data, so
compressed neighbourhoods of real matches are still read. Needs a format
version bump (v3) with v2 migration.

Closed: Per-file cached csums for read-only-hashable blocks (cache v4); unchanged compressed rerun reads 0.
