---
blocked-by: [yrk25x, hpd548, er4mst, dwf74q]
tier: objective
---
# User-facing docs and output pass

User's words (after the README trim): "sounds like we need a larger pass of
the same process? pick a scope and go. You can commit at will". The
"process" is the README trim: triage and semantic compression (not crass
squishing), policing for context leaks, the orchestrator edits and Opus
subagents review over a few rounds.

Scope chosen: everything a user of the tool reads besides the README:
docs/design.md (linked from the README for "the rest"), the human output's
wording, docs/scripting.md samples, src/events/schema.md.

Closed: README, scripting.md, design.md, schema.md, human output done; follow-ups filed (3ya76b, qm8act, veher2, plus the reason-code overloading nit).
