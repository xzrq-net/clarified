---
tier: nit
---
# Flaky VM fixture: loop-device setup races across test subprocesses

One-off failure of cache::cache_rechecks_trust_and_magic_before_save inside a cache_child subprocess (panic in fixture run(), message lost); not reproduced in 8 reruns. The fixture's mkfs/mount mutex is per process, so subprocess-based tests can race loop setup. Consider a cross-process flock in the fixture. Related: unmount retry added in the cache integration; scan::unprivileged_changed_and_vanished_files_are_left_out flake (separate nit).
