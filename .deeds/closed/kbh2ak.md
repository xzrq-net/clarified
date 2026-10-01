# M5 tests: open-attempt observer via strace, concurrent-writer stress, ENOSPC

New VM test files only (tests/vm/hardening*.rs), exercising the real binary:
- P2 open observer: fanotify can't see special files on 7.2, so run the
  binary under `strace -f -e trace=open,openat,openat2,open_by_handle_at` in
  the guest over a tree containing FIFOs, char/block devices, sockets,
  symlinks, bind mounts, and assert no non-O_PATH open ever targets a special
  file or an out-of-scope path, and nothing opens for write.
- Concurrent writers: random writers (overwrite, append, truncate, punch
  hole, reflink, rename, delete) racing `--apply` across many files; oracle:
  every file ends with exactly what its writer last wrote (writers keep a
  model), files no writer touched are unchanged, scrub + btrfs check clean.
  Repeat with seeds; bounded runtime.
- ENOSPC/EDQUOT: tiny filesystem filled to data and metadata ENOSPC during
  apply; the run stops or skips per design and content is intact.

Closed: tests/vm/hardening.rs: strace open observer, concurrent-writer P1 oracle (3 seeds), ENOSPC/EDQUOT; 20/20 repeated VM runs.
