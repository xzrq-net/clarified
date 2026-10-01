# Skip confirm reads for classes that can't retire anything; persist confirm digests

Observed in a VM demo: three 64 MiB copies, all also referenced by a read-only
snapshot, are re-read in full (keyed BLAKE3 confirm on crc32c) on every run,
although no allocation in the class can ever be retired without
--modify-readonly. Order the scan so the census/viability check (root: census
shows every member allocation pinned by source-only/Outside refs; unprivileged:
no AssertedUnshared member) runs before confirm, and skip confirm (reporting
the class as unretired with its reason, unconfirmed) when nothing could be
retired. Also persist confirm results in the cache keyed by content marker
(the confirm key lives in the 0600 cache) so unchanged files aren't re-read
every run. Part of M3 integration.

Closed: Census before confirm; structurally pinned classes unread; confirm digests cached.
