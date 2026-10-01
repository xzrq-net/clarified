---
tier: nit
---
# Share root-mode layout/census readers between scan and apply

`src/apply/layout.rs` re-implements, for comparison against plan
expectations, what `src/scan/layout.rs` (`Layout::from_items`) and
`src/scan/census.rs` (`generation`, `take`) read: file extent items, the
extent item generation of an allocation, and the `LOGICAL_INO_V2` census
bracketed by generations. They were kept separate while scan was being
edited concurrently. Fold them into one module both use (design "Code shape"
lists a `layout` module), keeping scan's model-building and apply's
expectation-checking views on top.

Closed: Shared src/layout.rs readers; scan and apply keep explicit per-caller semantics.
