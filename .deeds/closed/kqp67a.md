---
tier: nit
---
# Flaky: scan::unprivileged_changed_and_vanished_files_are_left_out failed once in ~60 runs

Reported by the cache integrator; message not captured. Loop the test in the VM (e.g. 200 runs) to reproduce, then fix the race or the test.

Investigation and hardening, awaiting the user's commit/closure:

- Before: **0 failures in 2,400 executions** (2,200 exact-test runs plus 200
  full scan-suite runs; the latter shared a guest with four concurrent cache
  test loops). The original failure remains unreproduced, so its cause cannot
  be established from the missing diagnostic. The shared fixture's mkfs race
  was independently reproduced and fixed under znmj2q.
- The survey hook now truncates `victim` after admission and before reopening
  it, making the content marker differ by size, without relying on timestamp
  advancement from a same-byte write. It removes `gone` at that same hook.
  The existing assertions still require Changed/Vanished diagnostics and an
  equality class containing only the two untouched files.
- After: **0 failures in the same 2,400 executions**. `scripts/check` passed.
  The concurrently edited `many_copies_of_one_range_keep_the_model_linear`
  test was not modified.

Closed: Fixed (see notes above).
