# design.md: as-built cleanup (context leaks, stale facts, compression)

The README links docs/design.md for details, but the doc still reads as a
pre-implementation plan: "Status: design v2, pre-implementation" header,
"The user's bar" quote, M0/M4/M5 and issue-id references, a Milestones
section, Open questions that are resolved (2nrfhf closed), a stale Code
shape module list, a CLI section duplicating the README, P4's stale
definition of candidate bytes (code: planned destination lengths,
src/cli/report.rs), sampling policy version stated as both v5 and v6.
Audience: contributors and curious users; also the agents' design context
(AGENTS.md), so keep reasoning and kernel facts, cut process history.

Closed: design.md restructured as-built; three review rounds.
