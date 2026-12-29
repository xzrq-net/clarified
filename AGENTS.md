# clarified: a btrfs deduper

## User rules (do not change, advice welcome)

- This is a showcase of your ability to design and write strictly correct software.
  - There should be no way to misuse it, given reasonable platform invariants.

## Working on the code

- `scripts/check` is the full gate: fmt, clippy and rustdoc with `-D warnings`
  (rustdoc guards the links in schema.md and rendering.md), host tests, then
  `tests/vm` (feature `vm-tests`) as root on real btrfs filesystems in a KVM
  guest. Extra arguments filter the VM tests.
- `vm CMD...` (in the devshell) runs a binary from the project directory or the
  Nix store as root in such a guest, in about half a second; usage and limits are
  in the header of `nix/vm/run.sh`. The project directory is 9p there, so create
  btrfs images under the guest's `/tmp`. Write test data with write(), not `cp`
  or `cat`, which reflink on btrfs.
- Binaries built with `vm-tests` have hooks that can shut a filesystem down. Run
  them in the guest only.
- VM tests run concurrently in one process: spawn commands and take locks through
  the wrappers in `tests/vm/fixture.rs`, or a child inherits another test's lock.
- When changing the planner (`src/plan`) or the matcher (`src/extent`), run their
  property tests at a high case count (`PROPTEST_CASES`). Keep the oracles
  independent of the code under test, and the planner independent of walk order
  (`retirements_ignore_walk_order`).
- Threads may finish in any order, and nothing they find may show it: not in the
  walk (`threads_change_nothing`), nor in the matcher
  (`the_index_does_not_depend_on_the_order_of_samples`).
- Prefer rules that follow from how btrfs frees space to heuristics whose
  constants need trials.
- When the matcher's rules or caps change, or the meaning of anything cached,
  bump the cache format version (`src/cache/format.rs`). When a reason code's
  spelling or meaning changes, bump `SCHEMA_VERSION` (`src/events/mod.rs`).

## Map

`sys` (ioctls), `mode` (root or not) → `walk` (scope, names of files, rules for
roles) → `scan` (admission with the survey, one read of each content, classes,
layouts, allocations, census, model), using `extent` (pure matcher), `layout`
(readers of inode and extent items) and `csum` → `plan` (pure planner;
`tests/plan` has an independent simulator) → `apply` (preflight, dedupe,
verify). `cache` and `lock` hold state across runs. `events` defines the output
and its renderers.

`src/cli/` is the binary; it turns library values into events in
`src/cli/report.rs`. `tests/vm/cli.rs` runs the real binary, built with test
hooks (`src/cli/test_hooks.rs`) that pause it or write files at known stages.

## Docs, one job each

- `README.md`: first contact, one page. `docs/manual.md`: the rest of what users
  need.
- `docs/scripting.md`: jq recipes, with samples from real runs.
- `src/events/schema.md`: the JSONL contract, with every reason code.
  `src/events/rendering.md`: rules for event producers and the human output.
- `docs/design.md`: promises, kernel facts and pipeline, as built. Code comments
  cite its section names and the planner's rule numbers.
- `docs/log.md`: history. It goes nowhere else.
