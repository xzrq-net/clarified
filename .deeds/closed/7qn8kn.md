# Explain why nothing (or less) was planned

When identical files exist but nothing (or not all) is planned, the human
output just says "plan: nothing to dedupe". Example from the CLI demo:
identical copies sharing data with a read-only snapshot plan nothing, which is
correct but unexplained. Summarize why identical content was not retirable,
by reason (already shared, held by read-only/out-of-scope/other-owner refs,
census unknown, NOCOW, prealloc, fragmentation bound, unprivileged SHARED,
...), with counts and bytes, and per-group detail under -v. JSONL needs the
same information as structured records. Needs the planner/scan to surface
reasons for non-retirement rather than silently dropping.

Closed: Plan::unretired + scan unmodelled reasons; unretired events; human summary.
