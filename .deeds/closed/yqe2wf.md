# Coverage: distinguish policy limits (exit 0) from incomplete runs (exit 3)

Today a file full of one repeated block (e.g. an 0xFF-filled image) trips the
matcher's hot-bucket caps and the run exits 3 on every run, forever. Scripts
and agents then see a permanent "partial failure". Split run_finished
coverage into `complete`, `limited` (stable consequences of the pinned policy:
bucket/per-file caps, work limits, class-size limits for P5; rerunning won't
help; exit 0 with the limits listed) and `incomplete` (transient or actionable:
interrupted, unreadable/permission denied, unreached subvolume, census unknown,
failed groups; exit 3). Update schema, renderers, CLI exit logic, help text
and design.

Closed: Done in the extent integration review round (schema v4, cache v3, policy v5).
