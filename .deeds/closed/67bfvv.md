# Scan files in parallel

Survey and fingerprint handle one file at a time on one thread, as system calls
that are CPU-bound once metadata is cached. Unprivileged on a home directory of
9.1M files (NVMe): 257 s, of them 251 s CPU; walk 31 s, survey and fingerprint
210 s, the rest 15 s.

The same calls per file, on 300,000 files of that directory with metadata cached
(Ryzen 9950X3D, unprivileged):

| threads | files/s | CPU per file |
|---|---|---|
| 1 | 34,000 | 29 µs |
| 2 | 66,000 | 30 µs |
| 4 | 128,000 | 31 µs |
| 8 | 167,000-223,000 | 35-48 µs |
| 16 | 102,000 | 155 µs |

So a small fixed number, 4, whatever the CPU count: more threads mostly contend
in the kernel. Not measured: root mode's calls, uncached metadata, spinning
disks.

No special case for spinning disks. On btrfs raid1 and raid10 the kernel picks
the mirror by thread ID (`find_live_mirror`, fs/btrfs/volumes.c), so one thread
only ever reads one copy of each block. What the scan reads is mostly scattered
metadata, where more requests in flight help; the exception is data without
stored checksums (compressed, `NODATASUM`), read in long runs.

Design: `std::thread::scope` and bounded blocking queues (not rayon, whose idle
workers spin before they sleep). Each worker takes a whole candidate set through
survey, fingerprint and nomination; the main thread takes results in set order,
so output and plans stay deterministic, and keeps the observer, statistics and
diagnostics, which `Scanner` now holds as `&mut self`. The largest set there was
16,000 files. The walk, the matcher's streaming (`extent::find`) and planning
stay on one thread.

## Log

- 2026-12-22 clarified: Closed: Whole files are surveyed, fingerprinted and nominated on four threads (src/scan/pool.rs): 257 s to 97 s unprivileged. The walk, partial matching and planning stay on one thread.
