# UX batch from acceptance review: stuck states, exit-3 noise, output noise

Final acceptance review (2026-10-01) findings, with orchestrator decisions:
1. Pinned sampling policy vs later smaller memory budget (e.g. a cgroup
   MemoryMax): today "index is full", nothing found, coverage incomplete,
   exit 3 forever until the cache is deleted. Decision: when the pinned M
   can't fit the current budget, automatically re-pin a coarser M that fits,
   with a notice (convergence restarts once); never auto-refine. Status text
   should name the actual limit (cgroup vs RAM), not "this machine's memory".
2. Exit 3 as routine noise: a live-written file (`changed`) or, in
   unprivileged mode, other users' unreadable dirs make every run exit 3.
   Decision: retry `changed` files once at the end of the scan; files still
   changing are reported as `busy` and classified `limited` (rerunning won't
   help; nothing to fix). In unprivileged mode, permission_denied/unreadable
   on entries not owned by the running user are `limited` (expected for the
   mode); on the user's own entries they stay `incomplete`. Root mode keeps
   them `incomplete`. Document the classification table in schema/README.
3. Output noise: "plan: 173 groups" next to 21 file pairs — show pairs and
   groups coherently (e.g. "21 file pairs in 173 groups"); `-v` lists every
   allocation separately (124 lines for two compressed files) — aggregate per
   file set and name the blocker in path mode; one status line per subvolume
   (100 snapper snapshots ⇒ 102 header lines) — collapse read-only snapshots
   into one summary line unless -v; interrupted/not-attempted groups counted
   as `groups_failed` and printed "failed: N groups (interrupted)" — they
   weren't attempted; keep failed vs not attempted distinct (schema too);
   mixed units in ranges and raw bytes in notices — consistent IEC with exact
   bytes only under -v; drop "(extent-v5)" jargon from human output (keep in
   JSON).
4. Agents must sum candidates for the would-free figure; add
   `predicted_retired_bytes` (with basis) to run_finished.totals.
7. Cache messages in src/cli/cache.rs use lossy `.display()` for paths; render them with the same reversible path escaping as everywhere else (events::escape / EventPath).
6. Cache notice: when Data::dropped_derived is set (OlderFormat or OtherChecksum), show a notice in human output and a diagnostic in JSONL saying csum-derived cache records were dropped (one-time re-read).
5. Nonexistent `--exclude` path stays a fatal usage error (fail closed: an
   exclude is protective; a typo must not silently dedupe the intended tree),
   but make the message say why and suggest removing the flag; document.
8. Bridge stops: SamplingReport::bridge_stops and the bridge_budget_stops / bridge_capacity_stops counters (src/scan) produce no notice today, so coverage stays complete when a bridge stops for budget or capacity. Report budget stops as work_limit (coverage limited) and capacity stops as memory_limit, and mention stopped bridges in the uncertain-matches wording.
9. Flaky test: cli::a_file_being_written_is_busy_not_incomplete failed 1/5 suite runs (races a 1 ms appender against the scan; heavier VM load from the new 38 s partial test). Make it deterministic (hook-driven writes at a known scan stage).

Closed: UX batch: re-pin coarser, busy/other_owner_denied limited, output noise, predicted totals, cache notices, bridge-stop reporting (schema v5).
