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
