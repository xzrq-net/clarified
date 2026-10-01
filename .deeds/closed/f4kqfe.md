---
tier: nit
---
# Peak memory: Cache::hints copies the fingerprint table

Peak cache memory is ~2x the loaded cache (worst case at the 1 GiB cap). Index in place instead of copying into a HashMap.

Implemented, awaiting the user's commit/closure: `Cached` borrows fingerprint
records from `Data`; its identity index stores references. Latest-record
selection indexes the original vector by position, avoiding an intermediate
copy of the full records as well. Recording new observations still builds an
owned mutable table as before.

The existing duplicate/expiry regression now also checks that equal-age ties
keep the first record and that the hint points to the original vector entry.
`scripts/check` passed, including cache/scan integration tests.

Closed: Fixed (see notes above).
