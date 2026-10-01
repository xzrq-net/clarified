# btrfs deduper

<!-- deeds:begin -->
If present, use the `deeds` tool and skill for task tracking.
<!-- deeds:end -->

## User rules (do not change, advice welcome)

- This is a showcase of your ability to design and write strictly correct software.
  - There should be no way to misuse it, given reasonable platform invariants.

## Key inter-session context, maintained by agents

- Design: `docs/design.md` (properties P1–P5, kernel facts, pipeline). The
  user's objective and decisions live in the objective-tier deeds issue.
- Do not read other dedupe projects' source (duperemove, bees, …). Kernel
  source (`~/src/linux-7.2.5`) and btrfs-progs are fine.
- Host has no loop devices; real-btrfs tests run in a KVM guest via `vm CMD...`
  (devshell; usage and limits in the header of `nix/vm/run.sh`). ~0.5 s per
  boot; host-built binaries run unchanged. The project dir is 9p inside the
  guest, so create scratch btrfs images under the guest's /tmp. Fixtures must
  write data with write(), not `cp`/`cat` (they reflink on btrfs).
- `scripts/check` is the full gate: fmt, clippy `-D warnings`, host tests,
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
