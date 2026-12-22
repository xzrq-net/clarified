# Partial matching misses scattered divergence at the default min-size, silently

Found by the veher2 study (harness in temp/veher2/, local and gitignored).

At the default `--min-size 128K`, a match needs 32 consecutive equal blocks
to anchor. Clones with scattered 4 KiB rewrites lose most anchors:
- a 256 MiB VM image clone with 20% of blocks rewritten: 0 of 256 MiB freed;
- 10% scattered writes plus a journal-like hot zone: 128 of 256 MiB (a few
  dozen isolated equal blocks in the hot zone leave a 128 MiB allocation
  `no_source`);
- a sqlite copy with 10% churn: no classes found at all.
`--min-size 4K` frees the full 256 MiB in the first two; 16K frees 128 in
each.

Worse than the miss itself: in the sqlite case the report shows no
`unretired` record, so the duplicate data is invisible to the user, and
coverage is `complete` (sampling is policy, not loss). Options to weigh:
anchoring on shorter equal runs when sampled seeds agree along a diagonal,
a smaller default `--min-size` (memory and time cost), or at least
reporting equal-but-unmatched data. This touches the matcher (`src/extent`):
keep its invariants and property-test oracles independent.

## Log

- 2026-12-21 clarified: Closed: The matcher walks each nominated diagonal across differing blocks and applies --min-size to the total equal there, not to one run: a copy with 30% of its blocks rewritten retires in full at the default size.
