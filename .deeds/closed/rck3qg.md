# Cache extent range confirmation digests (unretirable remainders are re-read every run)

On weak csums every extent-level class is confirmed by reading its ranges
(keyed BLAKE3). Sub-ranges where all members already share bytes are cut
before confirmation (src/scan/partial.rs `unshared`), so a converged tree
reads nothing again. But a class that stays unretirable for non-structural
reasons (no source for part of an allocation, fragmentation) is re-read on
every run: a 600 MiB shifted-image test re-read 26 MiB per run after apply.

Whole-file confirmation digests are cached per file (format section 1); a
range digest record would be (identity, marker, offset, len) → digest under
the cache's confirm key, expiring with the marker like fingerprints.
Alternatively extend triage to skip classes whose allocations the
provisional plan can't retire for reasons that confirmation can't change.

Closed: Done in the extent integration review round (schema v4, cache v3, policy v5).
