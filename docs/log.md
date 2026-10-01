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
