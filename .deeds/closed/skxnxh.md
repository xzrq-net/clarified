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

From scan (ma8jzw/2byn9b): `scan::Scan` carries what apply needs: `files`
(model id → inventory id, reopen via `Scan::inventory`), `allocations`
(`AllocIdentity::Extent { disk_bytenr, disk_num_bytes, generation }` for root,
`FileData { file }` for unprivileged synthetic allocations, whose
`alloc_offset`s are synthetic and not checkable at preflight), and per-file
`Fingerprint.marker` to compare at preflight. Unprivileged FIEMAP SHARED must be
re-checked at preflight (scan's assertion is only as of the scan).

Implemented in src/apply/ (preflight, calls, verify, layout) and src/lock.rs;
VM tests in tests/vm/apply.rs. Not covered by tests: `Retirement::Pending`
(the cleaner can't be held back deterministically), a later round relying on
an earlier round's sharing (whole-file plans don't produce one; preflight
checks the actions' expected mappings, which include it), and ENOSPC (dedupe
succeeded on a filesystem filled to data and metadata ENOSPC, so the
classification is tested only on host).

Closed: src/apply + src/lock; GPT-reviewed twice via implementer.
