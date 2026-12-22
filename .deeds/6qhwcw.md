---
tier: nit
---
# Candidate events hold every path of the plan in memory at once

`report::candidates` (`src/cli/report.rs`) builds all candidate events, each
action with both full paths, before the first is written. A plan of millions
of actions on long paths takes gigabytes. Building them lazily, one group at a
time, would do; `report::diagnostics` already works that way.
