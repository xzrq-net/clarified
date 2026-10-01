---
tier: nit
---
# Unretired summary overstates duplicated data for partially covered allocations

`unretired` records carry the allocation's disk size. With extent-level
matching, an allocation can be listed (no_source) because a small part of
it still has a copy elsewhere, e.g. a source image's 128 MiB extent of
which 1 MiB is still duplicated after the plan: the human summary then says
"172 MiB in 3 allocations: no usable copy to share from" when a few MiB are
actually duplicated. Consider reporting the duplicated logical bytes
alongside (the planner's `copied_elsewhere` already finds the overlap).

Closed: unretired.duplicated_bytes; human summary leads with duplicated bytes.
