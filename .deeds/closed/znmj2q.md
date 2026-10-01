---
tier: nit
---
# Flaky VM fixture: loop-device setup races across test subprocesses

One-off failure of cache::cache_rechecks_trust_and_magic_before_save inside a cache_child subprocess (panic in fixture run(), message lost); not reproduced in 8 reruns. The fixture's mkfs/mount mutex is per process, so subprocess-based tests can race loop setup. Consider a cross-process flock in the fixture. Related: unmount retry added in the cache integration; scan::unprivileged_changed_and_vanished_files_are_left_out flake (separate nit).

Implemented, awaiting the user's commit/closure:

- Reproduced **3 failures in 800 runs** of the exact
  `cache::cache_rechecks_trust_and_magic_before_save` test: four concurrent
  processes, 200 runs each, alongside 200 `scan:: --test-threads=8` suite runs
  in one guest. Each failure was mkfs's mount-status check returning ENXIO
  (`No such device or address`), confirming the process-local mutex's gap.
- Replaced that mutex with an exclusive flock on a persistent guest-/tmp
  inode, opened separately per acquisition. Setup and teardown now serialize
  across threads and subprocesses. Teardown uses `umount -R --all-targets`
  so aliases such as `/var/cache` are removed under the same lock.
- Identical stress after the fix: **0 failures in 800 targeted runs** and
  **0 failures in 200 scan-suite runs**. Logs/scripts remain under the ignored
  `temp/flakes/` directory. `scripts/check` passed (236 active VM tests).
- A separate CLI-cache stress failure is tracked in sktkc3.

Closed: Fixed (see notes above).
