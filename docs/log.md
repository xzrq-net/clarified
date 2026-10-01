# Log

## 2026-09-30 design round

Two rounds with the user settled scope: complete tool (whole-file +
extent-level, root + unprivileged, cache, JSONL), report-only default, RO
snapshots source-only. Unprivileged mode is whole-file only because FIEMAP
hides extent boundaries. Host has KVM but no loop devices, so tests run in a
VM. Cross-domain partial matching left open for GPT's opinion. Draft design in
docs/design.md; reviews and VM spike launched.
