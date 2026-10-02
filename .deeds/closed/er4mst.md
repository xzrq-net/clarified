# docs/scripting.md: re-derive recipe samples from real runs

The recipe sample outputs were carried over from the old README. One looks
inconsistent: the apply totals show `groups_failed: 3`, but the "What
failed" recipe output shows a single line. Re-run the three source scenarios
in the VM and refresh the samples; check every recipe still runs.

## Notes (re-derivation, 2026-10-01)

- Fixtures: `temp/er4mst-fixtures.sh` (`VM_MEM=16G vm temp/er4mst-fixtures.sh`,
  outputs in `temp/er4mst-out/`); `temp/er4mst-recipes.sh` runs the recipes on
  them. Scenario 1 reproduces the README example exactly (paths, subvolume
  ids, uuid, every number) except the `sampling` line: a 3 GiB fs fits every
  block in a 4 GiB budget, so it reads "every block indexed", not "1 in 8".
  vm1.img must be synced before vm2.img is written: the planner keeps the
  lower disk_bytenr on ties, and otherwise vm1's second extent is retired
  instead (`vm1 ← vm2`).
- The `groups_failed: 3` vs one-line mismatch was a truncated sample: the
  recipe prints one line per failed group (3). Recipes that printed pretty
  multi-line JSON now use `-c`, matching their compact samples.
- Added `run_started.warnings` to the "skip or warn" recipe: the qgroups
  warning lives there, not in a diagnostic, and the recipe missed it.

Closed: Samples re-derived from VM runs (temp/er4mst-fixtures.sh); What-failed sample was truncated (3 groups); -c added to four recipes; run_started.warnings added to the skip/warn recipe.
