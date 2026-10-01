---
tier: nit
---
# CLI cache VM tests can transiently see Held after dropping a cache

During fixture-flake investigation, looping the original VM test binary with
`cache:: --test-threads=8` in one guest failed in 22/200 suite iterations.
Nineteen failures unwrap `Cache::open` at `tests/vm/cli_cache.rs:40` with
`Error::Held`. Three others concern the poisoned-fingerprint test (two missing
cache entries at line 224; one exit-code mismatch at line 27), possibly from
the same transient lock contention; that connection is not established.
Captured output: `temp/flakes/before.log` (disposable local artifact).

Likely cause: another test's concurrent process spawn inherits the cache lock
descriptor between fork and exec; dropping the parent's descriptor does not
release the flock until the child closes its inherited copy. CLOEXEC closes
it at exec, not fork. This is separate from the reproduced mkfs ENXIO race
tracked by znmj2q. Investigate deterministic test isolation/synchronization;
do not hide genuinely held production locks with an unconditional retry.

Implemented, awaiting the user's commit/closure:

- The three CLI-cache scenarios that open Cache now run in isolated test
  subprocesses, selected with `--exact` and `--test-threads=1`. Their own
  commands finish before subsequent cache open/drop operations. Other test
  threads therefore cannot fork with these lock descriptors open. The cache
  helper asserts that it is running in an isolated scenario. Assertions and
  production lock behavior are unchanged; no retries were added.
- Controlled before/after: looping `cache:: --test-threads=8` in one VM per
  loop failed in **23/200 suite iterations before** (24 Held panics at the
  cache-open helper), and **0/200 after**. The filter includes both cache and
  cli_cache. Matching test/CLI binaries were pinned; preliminary runs affected
  by concurrent cache-format rebuilds were excluded. Logs are under the
  ignored `temp/cache-lock-flake/` directory (`before-pinned.log` and
  `after-isolated.log`).
- The production CLI has no process-spawning calls. A normal build traced
  with `strace -f -e trace=process` on cached report/apply runs showed only its
  initial exec and exit, with no fork, clone, or subsequent exec. The CLI
  cannot create this inheritance race itself. A library caller that forks
  with a live Cache can still retain its flock in a child until exec/exit.
- `scripts/check` passed, including **237 active VM tests**, on the committed
  tree plus this test-only change. Validation used an isolated source archive
  because concurrent cache/scan edits were unfinished; NIX_LDFLAGS's devshell
  rpath was adjusted to that archive's `outputs/out/lib`. Only
  `tests/vm/cli_cache.rs` and these appended notes were changed for this task.

Closed: Cache-owning CLI scenarios run in isolated subprocesses; 0/200 after.
