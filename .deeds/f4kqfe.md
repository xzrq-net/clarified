---
tier: nit
---
# Peak memory: Cache::hints copies the fingerprint table

Peak cache memory is ~2x the loaded cache (worst case at the 1 GiB cap). Index in place instead of copying into a HashMap.
