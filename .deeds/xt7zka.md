---
tier: nit
---
# The event stream's self-check repeats the tally and keeps every group

`Session` (`src/events/render.rs`, ~550 lines) validates every event the binary
emits against the contract at run time, with counters that `Tally`
(`src/cli/report.rs`) also keeps, and holds all groups' actions for it. A
violation aborts the stream. It could run in tests only, or be merged with
`Tally`. Against: it stops a wrong total from being reported.
