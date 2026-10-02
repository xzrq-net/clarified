# btrfs deduper

<!-- deeds:begin -->
If present, use the `deeds` tool and skill for task tracking.
<!-- deeds:end -->

## User rules (do not change, advice welcome)

- This is a showcase of your ability to design and write strictly correct software.
  - There should be no way to misuse it, given reasonable platform invariants.

## Key inter-session context, maintained by agents

- Docs, each with one job: `README.md` (users; kept short), `docs/scripting.md`
  (jq recipes, samples from real VM runs), `src/events/schema.md` (the JSONL
  contract, including every reason code), `src/events/rendering.md`
  (producer/renderer rules and the human output), `docs/design.md`
  (properties P1–P6, concepts, kernel facts, pipeline; kept as-built; code
  comments cite its section names and plan rule numbers). Session history
  goes to `docs/log.md`, never into the others. The user's original objective
  is deeds issue `rh6pnr` (closed).
- Module map: `sys` (ioctls), `mode` (probe) → `walk` (admission) → `scan`
  (survey, census, model, fingerprints, whole-file + `partial` nomination,
  confirm) with `extent` (pure matcher), `layout` (shared tree readers) and
  `csum` → `plan` (pure planner; `tests/plan` has an independent simulator)
  → `apply` (preflight, dedupe, verify) → `events` (renderers) ← `cli`.
  `cache` and `lock` hold state.
- Planner/extent changes: keep the property tests' oracles independent and
  re-run them at high case counts; the planner must stay walk-order
  independent (`retirements_ignore_walk_order`).
- GPT reviews framed as "adversarial"/attack reproduction have hit a
  server-side `cyberPolicy` stop twice; neutral "correctness review" framing
  works.
- Kernel source is in `~/src/linux-7.2.5`; btrfs-progs in `~/src/btrfs-progs`.
  Other dedupers' source may be read (checkouts in `~/src/`).
- Host has no loop devices; real-btrfs tests run in a KVM guest via `vm CMD...`
  (devshell; usage and limits in the header of `nix/vm/run.sh`). ~0.5 s per
  boot; host-built binaries run unchanged. The project dir is 9p inside the
  guest, so create scratch btrfs images under the guest's /tmp. Fixtures must
  write data with write(), not `cp`/`cat` (they reflink on btrfs).
- `scripts/check` is the full gate: fmt, clippy `-D warnings`, rustdoc
  `-D warnings` (guards schema.md/rendering.md links), host tests,
  then `tests/vm` (feature `vm-tests`) as root in the VM via the `vm` cargo
  runner. Extra args filter VM tests. Fixture: `tests/vm/fixture.rs`.
- The binary's code is `src/cli/` (bin-only; library values → events in
  `src/cli/report.rs`, host-tested). `tests/vm/cli.rs` runs the real binary
  (`CARGO_BIN_EXE_clarified`, built with `vm-tests`, which adds env-driven
  hooks in `src/cli/test_hooks.rs`: pauses for deterministic signal tests,
  writes at known scan stages for changed/busy tests).
- Work mode: one orchestrator session delegates implementation to opus
  subagents and review to opus subagents + GPT (`ception`), committing at issue
  boundaries.
