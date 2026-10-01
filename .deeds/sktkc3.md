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
