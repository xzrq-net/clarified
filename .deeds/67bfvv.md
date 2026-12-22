# Scan files in parallel

Survey, fingerprint and confirm handle one file at a time on one thread. On a
home directory of 9.1M files (NVMe, 32 threads) that is most of a cold run: the
kernel side is CPU-bound system calls (~10-20 µs per file), and confirmation of
small files waits for one read at a time (~70 MB/s, against > 3 GB/s on large
files). Eight processes over eight source trees took 1.7 s where one after
the other took 5.6 s, limited by the largest tree.

Each candidate set is independent of the others, so a pool of threads working on
sets, with results taken in set order, would keep output and plans
deterministic. In the way: `Scanner` holds the observer, statistics, cached
hints and diagnostics as `&mut self`. The matcher's streaming (`extent::find`)
is sequential by design and would need read-ahead instead.
