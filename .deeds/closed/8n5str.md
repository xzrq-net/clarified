# plan: pure retirement planner over an allocation/reference model

docs/design.md "Plan". A pure function from an in-memory model (allocations,
references, file roles, pair-compatibility facts, confirmed equal-content runs,
rejection evidence) to a plan of retirement groups. Must cover whole-file now
and extent-level (M4) without redesign: runs are (file A range, file B range)
equalities, whole-file is the special case of one run spanning both files.
Unprivileged mode's census substitute (no SHARED, no UNWRITTEN, whole-file
coverage) is a model input, not a planner special case, if that can be made
clean. Fixed point (rule 7) and P5 tested by an independent remap simulator:
plan → simulate → plan is empty. Property tests (proptest or similar).

Closed: Pure planner (src/plan) with independent simulator, brute-force oracle, property and scale tests; reviewed by GPT (via implementer) and opus.
