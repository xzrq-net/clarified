# Retirement order loses most savings on database-like layouts

Found by the veher2 study (harness in temp/veher2/, local and gitignored:
`t.py` builds scenarios in the VM, `oracle.py` computes the best a
dedupe-only tool could free, `run.sh`/`summarize.py` run and tabulate).

A 256 MiB sqlite database copied (write, not reflink) and then given 1%
churn: clarified frees 4.4 MiB where about 160 MiB is achievable. Plan rule
3 tries the least efficient allocations first; the original's many small,
bookended allocations go first and each keeps the copy's single large
allocation as its source, so that allocation is later reported
`no_source`. Retiring larger allocations first (a patched build) frees
160 MiB; deferring retirements regardless of fragmentation doesn't help.

The study also found that the fragmentation bound judges each stretch
against its own piece count, which is pessimistic for destinations that are
already fragmented: with larger-first order, 10% churn and `--min-size 4K`,
bound on frees 33 MiB, bound off 161 MiB with the file's total pieces not
growing (28871 → 28800). If the order changes, consider judging an
already-fragmented destination at file level (pieces after vs
max(pieces now, ceil(size / 128 KiB))).

Any change here is a planner change: keep the property tests' oracles
independent, keep `retirements_ignore_walk_order`, re-run at high case
counts.

## Log

- 2026-12-21 clarified: Closed: Largest allocations first, one fragmentation bound per destination file (at most double the pieces, or one more per 128 KiB). The bound, not only the order, was what lost savings on sqlite layouts.
