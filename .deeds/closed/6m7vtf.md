---
tier: nit
---
# Run totals say verification_incomplete when a group stopped

src/cli/report.rs:952: run_finished retirement is unknown with reason verification_incomplete even when the cause was a stopped group (Retirement::Gone/group_stopped). Use the actual cause.

Implemented, awaiting the user's commit/closure: the tally retains the actual
unknown-retirement reasons. Its single summary reason is selected in stable
reason-code order; knowledge lists every cause when groups have different
reasons. Gone now produces group_stopped in totals, while a failed verification
still produces verification_incomplete. Known retired bytes are preserved.

A host regression covers each cause separately and both mixed event orders,
with known retirement alongside them. `scripts/check` passed.

Closed: Fixed (see notes above).
