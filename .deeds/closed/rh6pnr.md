---
blocked-by: [38zxgr, fd4yys, 8smqf3, grxhzv, 8d8my3, qybj4j]
tier: objective
---
# Complete btrfs dedupe tool (user objective)

User's words and decisions (2026-09-30 design round):

- "A reasonably complete tool I'd use without asking wtf is this feature here
  for." Tasteful minimalism; the agent decides what complete means. "Please
  impress me."
- Whole files, parts of files, whole volume. Root and unprivileged modes.
  Unprivileged mode is whole-file only (agreed: P3 can't hold without extent
  identity).
- Persistent cache is table stakes. JSON(L) output is table stakes ("I like
  asking agents to perform sysadmin tasks").
- Report-only by default; print the status up front.
- Read-only snapshots are source-only unless opted in.
- Testing must hit a real btrfs; reproducible VM with a quick cycle.
- Correctness is primary; see AGENTS.md user rules.
- Don't read other dedupe projects' source. Kernel and btrfs-progs are fine.
- Work mode: autonomous after premises agreed; one orchestrator session
  delegating implementation (opus subagents) and review (opus subagents + GPT).
- Partial matches across hash domains (compressed vs uncompressed): user called
  it borderline; get GPT's second opinion on it and on the overall feature set.

Design: docs/design.md.

Closed: M1–M5 complete; see README.md and docs/design.md. Reopen for follow-ups.
