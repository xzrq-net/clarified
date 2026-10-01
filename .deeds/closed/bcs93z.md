# events: event model + human and JSONL renderers

docs/design.md "CLI" and "Output events". Serializable event types (run_started
with status block content, progress, diagnostic, candidate, operation,
run_finished), a human renderer (status block first, escaped control chars,
progress on stderr) and a JSONL renderer (stdout strictly JSONL, lossless
non-UTF-8 paths via path_b64, exact u64 numbers). Producers (walk, scan, plan,
apply) convert into these types; renderers know nothing about the producers.
Golden-output unit tests.

Closed: src/events: event model, human + JSONL renderers with golden tests.
