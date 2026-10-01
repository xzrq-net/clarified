---
tier: nit
---
# Run totals say verification_incomplete when a group stopped

src/cli/report.rs:952: run_finished retirement is unknown with reason verification_incomplete even when the cause was a stopped group (Retirement::Gone/group_stopped). Use the actual cause.
