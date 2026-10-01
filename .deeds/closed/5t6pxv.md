---
tier: nit
---
# Test flake: run-lock fd inherited across fork by other test threads' children

Full `scripts/check` run: apply::crafted_plans_are_refused failed at
tests/vm/apply.rs:75 (`RunLock::acquire(..).unwrap()` ⇒ Held) after the
first crafted apply panicked and dropped its lock; passes 3/3 in isolation.
Same mechanism as sktkc3 (closed: cache-owning CLI scenarios moved to
subprocesses): another test thread's Command::spawn forks while our lock fd
is open; CLOEXEC closes it only at exec. Generalize the fix instead of
moving tests one by one: a process-wide test mutex held across every child
spawn (Rust's spawn returns after exec succeeded) and across lock/cache
open and drop in the test process (fixture helper; all spawns in tests/vm go
through it). Production spawns no children (confirmed in sktkc3).

Implemented, awaiting the user's commit/closure:

- A process-wide fixture mutex now covers every Command spawn and the
  acquisition/destruction of test-owned Cache and RunLock values. The fixture
  aliases wrap these values so destruction during unwinding is covered too.
  The mutex is released after exec, before waiting for child completion;
  tests can still spawn real contenders while holding their filesystem lock.
- All VM command execution routes through fixture spawn/output/status
  helpers. The concurrent first-creation test holds the mutex around the
  entire thread wave and uses raw acquisitions within it, preserving actual
  concurrent lock creation while excluding forks.
- Removed sktkc3's now-redundant CLI-cache subprocess isolation; those
  scenarios run in the parallel test process with guarded Cache values.
  Production code and lock-contention behavior are unchanged.
- Whole-suite stress, default test threads, 50 iterations in one VM per
  before/after loop: **5/50 failed before**, all unexpected Held errors in
  `apply::crafted_plans_are_refused`; **0/50 failed after**. Test and CLI
  binaries were saved and pinned for each loop. Reproduction script and logs
  are in the ignored `temp/spawn-lock/` directory.
- `scripts/check` passed, including **237 active VM tests**. The count is
  one lower because the redundant CLI-cache child dispatcher was removed.
  Source audit found no direct Command execution outside the fixture helper;
  the only raw lock acquisition outside the fixture is the protected
  concurrent first-creation wave described above.

Closed: Fixture spawn mutex across child spawns and test-owned lock/cache lifetimes; 0/50 full-suite failures.
