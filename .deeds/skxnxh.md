---
blocked-by: [8n5str, 2byn9b]
---
# apply + verify

docs/design.md "Apply", "Verify". Per-retirement-group preflight (reopen,
identity, mappings both sides, census, policy attributes), chunked
FIDEDUPERANGE (<=16 MiB, <=64 dests), stop group on first failure, errno
classification, rejection evidence, signal handling, run lock. Verify computes
deduped (aligned request arithmetic; EOF tails only when observed shared),
retired (root: extent item gone or generation changed; pending deletions),
unknown. Test hooks at stage boundaries for deterministic races.
