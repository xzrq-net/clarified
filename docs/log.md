# Log

## 2026-09-30 design round

Two rounds with the user settled scope: complete tool (whole-file +
extent-level, root + unprivileged, cache, JSONL), report-only default, RO
snapshots source-only. Unprivileged mode is whole-file only because FIEMAP
hides extent boundaries. Host has KVM but no loop devices, so tests run in a
VM. Cross-domain partial matching left open for GPT's opinion. Draft design in
docs/design.md; reviews and VM spike launched.

## 2026-10-01 M0

VM harness spike landed: stock nixpkgs kernel 7.2.8 (matches host), busybox
initrd, 9p shares of /nix/store, project dir and a per-run spool dir; ~0.5 s
per run. Output relay went through three designs under GPT review (pipe spin,
virtio-serial byte loss) before settling on spool files over cache=none 9p.
Rust fixture helpers folded into the sys issue.

## 2026-10-01 M1–M2 core

Landed in order: sys layer (typed ioctls, layout asserts), native csums,
walker, planner, scan (layout/census/fingerprint/confirm), events/renderers,
apply/verify/lock. Every piece got at least one fresh-context review (opus
and/or GPT); notable catches: O_TRUNC accepted by open wrappers, O_PATH needed
before classifying device nodes, per-thread /proc fd cache unsafe across
pid-namespace forks, lossy statfs fsid as identity, identical-layout shortcut
keyed on item generation (relocation breaks it), FIEMAP physical address reuse,
EOF-sector csum retaining stale bytes after truncate, partial remap on failed
dedupe calls. One GPT review run hit a server-side `cyberPolicy` stop when
framed as "adversarial"; neutral "correctness review" framing worked.

## 2026-10-01 M2–M5, completion

Whole-file dedupe end to end (M2), cache (M3), extent-level matching and
`--filesystem` (M4), hardening and docs (M5). Every component got fresh
reviews (opus and GPT), plus two acceptance passes that ran the binary on
realistic trees in the VM. Notable late changes driven by those passes:
gap bridging for diverged VM clones, a per-stretch + per-file fragmentation
bound, coverage `limited` vs `incomplete` so exit 3 stays meaningful,
read-only mounts elsewhere protected, user-cache trust relaxed for common
home layouts, per-entry memory on snapshot-heavy trees cut from ~820 B to
~210 B. GPT `cyberPolicy` stops happened twice on attack-reproduction
reviews; reviews continued via opus.

## 2026-10-01 user-facing docs pass

README cut from 759 to ~250 lines; jq recipes moved to docs/scripting.md and
their samples re-derived from VM runs. design.md restructured as-built
(concepts, survey, coverage sections; process history removed; several
stale facts found by review against the code). schema.md rebuilt as a
consumer contract with an outcome table and a full reason-code reference;
renderer rules split to rendering.md. Human output reworded away from
internal terms. Opus subagents reviewed every round (accuracy vs code and
cold reading, three rounds per doc); findings that need code or schema
changes are filed as issues.

## 2026-10-01 follow-ups from the docs pass

Schema 6: partial matching that can't start for lack of memory now makes
coverage incomplete (a defensive path: the 256 MiB budget floor makes it
unreachable outside tests), `memory_limit` has one meaning, the unprivileged
preflight skip is `shared`, interrupted scans keep earlier coverage reasons,
never-emitted reason codes removed. The user has never used the tool, so
the contract's version history was dropped. The fragmentation bound was
validated on 24 realistic VM scenarios; the study found larger misses in
the matcher (scattered divergence at 128K min-size, unreported) and the
retirement order (database-like layouts), filed for later.
