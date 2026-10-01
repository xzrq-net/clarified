---
blocked-by: [skxnxh, bcs93z]
---
# events, renderers (human, JSONL), CLI, end-to-end whole-file scenarios

docs/design.md "CLI", "Output events". One event stream, two renderers; status
block up front; escaping of control chars; lossless paths in JSONL; exit codes.
End-to-end VM scenarios for whole-file dedupe in both modes with the
per-scenario oracles from "Testing".

From the walker (32ake7): at startup, before `Scope::resolve`, the CLI must
raise the soft `RLIMIT_NOFILE` to the hard limit. The library never changes
it; `walk::default_fd_budget()` takes half of whatever soft limit is current,
and `Walk::new` panics if the budget leaves no fd for a root directory.

From apply (skxnxh): `apply::apply(&scan, &plan, &lock, &Options::new(&cancel))`
returns plain values (`Applied`: per group `GroupState`, per action
`ActionResult { outcome, deduped, tail }`, `Retirement`; `stopped`;
`rejections`) for the CLI to map onto `events::Operation`/`RunFinished`. Take
the lock with `lock::RunLock::acquire(scope.fs_info())` before apply and hold
it through verify and cache save; `LockError::Held` is a clear fatal error
(exit 1). SIGINT/SIGTERM handlers only set the `AtomicBool` passed as
`Options::cancel`; apply finishes the current call, verifies, and returns
`stopped: Some(Stop::Cancelled)`. Mapping notes: an action with
`deduped > 0` that isn't `Ok` (stopped mid-way, or `Different`/`Failed` on a
later chunk) is `partial` (the schema forbids remapped bytes on
`different`/`skipped`); `Unfinished` with 0 bytes is `skipped`; a tail with
`observed_shared == false` is `unknown_bytes` with reason `uncertain_tail`;
`Retirement::Pending` → `pending_bytes`; `Unobservable` → unknown
(`unprivileged`); `NotAttempted` has no schema status yet (likely
`not_applicable`). `Mismatch` variants need reason codes (vanished, changed,
census, mapping, ...); `ReasonCode` lacks a few (`replaced`, `owner_changed`,
`remapped`).

Closed: src/cli + tests/vm/cli.rs; GPT-reviewed twice via implementer.
