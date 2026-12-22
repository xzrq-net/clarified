---
tier: nit
---
# Candidate events hold every path of the plan in memory at once

`report::candidates` (`src/cli/report.rs`) builds all candidate events, each
action with both full paths, before the first is written. A plan of millions
of actions on long paths takes gigabytes. Building them lazily, one group at a
time, would do; `report::diagnostics` already works that way.

## Log

- 2026-12-21 clarified: Closed: candidates and operations are built one at a time, and failed groups are looked up in the plan rather than kept twice.
