---
tier: nit
---
# Reason codes never emitted; event doc comments disagree with schema.md

- `ReasonCode` variants with no producer (grep src/ excluding events tests
  and the human renderer): cross_owner, hole, outside_scope, unconfirmed,
  get_csums_unavailable, not_implemented. Remove or mark reserved; the
  schema's reason-code list should match.
- src/events/mod.rs doc comments that contradict schema.md: :3 says the
  schema has examples (it has none); :209-211 cache_hits counts only
  fingerprint and confirm digests (report.rs:646-649 counts more); :472
  "Each has a warning diagnostic" (the info/warning split in schema.md is
  right); :440 "includes diagnostics suppressed by -v" (means aggregated).

Closed: Removed the never-emitted ReasonCode variants cross_owner, hole, outside_scope, unconfirmed, get_csums_unavailable, not_implemented (re-verified: no producer; schema.md never listed them) and their human strings. Fixed event doc comments: Progress.cache_hits (fingerprint, confirmation digests incl. range digests, partial block hashes), RunFinished.reason_counts (aggregated, not suppressed), SamplingSummary loss counters (bucket_capped/work_limit are info, memory_limit warning). mod.rs:3 'schema has examples' was already fixed. Every remaining code is documented in schema.md.
