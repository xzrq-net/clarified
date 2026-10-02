---
tier: nit
---
# Validate the plan fragmentation bound against realistic layouts

Carried over from design.md's former "Open questions": the bound in plan
rule 3 (`src/plan/fragmentation.rs`, `1 + ceil((L - block) / 128 KiB)`
pieces per stretch plus a per-file growth cap) was chosen analytically and
tested on synthetic and property-test layouts. It has not been checked
against real-world layouts (long-lived VM images, databases, container
layers) for missed savings or excess fragmentation.
