# Address persistent cache storage review findings

Storage-only follow-up to `936tqh`, committed by the user as `xplkwyxm`.
All requested changes implemented without pipeline integration:

- Cache lock and ancestor duplicate fds use fcntl_dupfd_cloexec.
- File limit is 1 GiB; oldest-first eviction spans fingerprints and rejections.
  `save()` returns SaveReport with expired, invalid and evicted counts. Invalid
  in-memory records are dropped individually, not labelled corrupt disk data.
- Cache lock is `<uuid>.cache.lock`; O_EXCL temp names include the UUID and
  stale temps for that UUID are unlinked under its exclusive lock.
- V1 length/BLAKE3 verification precedes filesystem-id interpretation.
- Shared directory creation pins before chmod/read-open, so restrictive umasks
  work. Concurrent first creation gets one bounded retry for narrowed modes.
  Root refuses missing system cache parents; user parents are private.
- Run-lock ancestry now uses mount IDs (`jpevak`). Cache Debug prints counts;
  inode retention uses O_PATH and stays bounded to lock/initial/current.
  Ancestor checks and save validation avoid duplicate walks/record decoding.
- Specific trust assertions and deterministic save race injection cover
  directory/inode replacement and effective-user changes. Added exec,
  SIGKILL temp recovery, cache/run lock coexistence, intermediate modes,
  oldest-first/counting/header corruption and bind-alias regressions.

Validation: scripts/check cache passed (fmt, clippy -D warnings, rustdoc,
135 host tests, 21 cache VM tests including two child harnesses). Separate
VM lock_ filter passed all 10 selected tests, including existing run-lock
coverage. The earlier unrelated scan::layout WIP build error was resolved
before the final gate. No commit.

Closed: All storage review fixes and regressions implemented; scripts/check cache and lock_ tests pass. No integration or commit.
