---
tier: nit
---
# Validate the plan fragmentation bound against realistic layouts

Carried over from design.md's former "Open questions": the bound in plan
rule 3 (`src/plan/fragmentation.rs`, `1 + ceil((L - block) / 128 KiB)`
pieces per stretch plus a per-file growth cap) was chosen analytically and
tested on synthetic and property-test layouts. It has not been checked
against real-world layouts (long-lived VM images, databases, container
layers) for missed savings or excess fragmentation.

## Findings (2026-10-01, at 72f6a1d)

Scripts in `temp/veher2/` (gitignored; repeat with
`VM_MEM=10G vm temp/veher2/run.sh BIN TAG $(cat temp/veher2/scenarios.txt)`,
then `python3 temp/veher2/summarize.py temp/veher2/out/TAG/*`). `t.py`
builds scenarios with write() only; `oracle.py` computes a block-granular,
dedupe-only ideal from dump-tree (no min-size, no bound). Counterfactual
binaries were built from patched copies under `temp/veher2/` (bound off;
larger-first retirement order; growth cap off). 24 scenarios, 256 MiB class:
diverged VM clones (0.1–20%, scattered-only 2%/10%, both diverged),
in-place-aged image vs fresh copy, scatter-written copy, sqlite (copy + 1%/10%
churn), compress-force=zstd clones, plain vs zstd copy, container layers, and
`snap_*` variants where the fragmented copy is under a read-only snapshot.

- **(b) Excess fragmentation: none.** No destination ended above
  max(its own pieces, ceil(size/128 KiB)). Worst allowed: a fresh copy 1 → 714
  pieces (aged source under snapshot), plain file 1 → 2048 when retired onto
  its zstd copy (frees 256 vs 136 MiB; intended). Layers: 33 of 1920 files +1
  piece. Fragmented copies that can be retired are retired onto the
  contiguous one (aged image 4104 → 1 pieces, scatter copy 65240 → 1).
- **(a) Missed savings from the bound: only when the fragmented copy is held**
  (snapshot) and the contiguous copy's only source is it: aged VM image (2.0×
  compressed-copy piece density) 256 MiB refused; aged+diverged clone 256;
  sqlite 1%/10% churn (6×/21×) 161/170; scatter (32×) 256. Bound off: all
  retired, destination inherits the source's pieces (1 → 4104 … 65240).
  Lightly aged (≤ ~1 piece/128 KiB) passes; at 0.87× average one 128 MiB
  allocation passed and one (hot zone, locally denser) was refused.
- **Per-stretch judgment is pessimistic on already-fragmented destinations.**
  sqlite_hi with `--min-size 4K` and larger-first order: bound on 33 MiB,
  bound off 161 MiB with file pieces 28871 → 28800 (no net growth). The
  per-stretch part alone refuses (growth cap off: still 33): one short
  stretch spanning 3+ tiny source pieces forfeits a 128 MiB allocation.
  sqlite_lo same setup: 4.5 vs 160 MiB, db2 pieces 5974 → 7988 (+34%).
- **Larger misses are not the bound's** (same with bound off):
  - matcher coverage at default `--min-size`: VM clone 20% diverged 0/256 MiB,
    10% scattered 4K writes with a journal-like hot zone 128/256 MiB (a few
    dozen isolated equal blocks in the hot zone leave a 128 MiB allocation
    `no_source`); `--min-size 4K` gets 256 in both, 16K gets 128/128.
    sqlite_hi finds no classes at all at 128K (and reports no `unretired`).
  - retirement order: sqlite_lo frees 4.4 MiB where ~160 is achievable even
    with bound off; the original's many small, more bookended allocations go
    first and keep the copy's big allocation as their source (then reported
    `no_source`). Larger-first + bound off gets 160. Deferring regardless of
    fragmentation (dropping `fragments &&` in `worth_deferring`) doesn't help.

Verdict: the bound is validated for (b). Its refusals in (a) are the intended
trade-off for held fragmented sources. The only evidence for changing it is
the already-fragmented-destination case, which only pays off if the
retirement order changes too: then judge the destination at file level
(pieces after vs max(file pieces now, ceil(size/128 KiB))) rather than
every stretch with stretch-local "now". Candidate follow-ups (not filed):
matcher coverage for scattered divergence at the default min-size; greedy
retirement order on database-like layouts.

Closed: Validated on 24 realistic scenarios in the VM: no excess fragmentation; refusals only where a held source is fragmented (intended). Larger misses are the matcher's and the retirement order's: filed .deeds/renjv7.md and .deeds/et42mk.md.
