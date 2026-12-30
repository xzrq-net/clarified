# Don't report an extent as retired that a balance has moved

`verify::observe` takes an allocation to be gone if its address no longer has it. A balance, a device removal or
automatic reclaim moves extents, so one that is still referenced looks retired: 33 MiB were
reported with a snapshot-like reference taken during the run and a balance that was still paused at
the final check. Contents are safe, only the report is wrong; it needs a new reference to the old
extent and an overlapping relocation.

`--copy-rest` already refuses while `/sys/fs/btrfs/<fsid>/exclusive_operation` isn't `none`
(`src/apply/room.rs`). The final check could read the same, and report retirement as unknown then. One that
starts and ends between two looks would still be missed.

## Log

- 2026-12-30 clarified: Closed: The watch is a descriptor on sysfs's exclusive_operation, which btrfs notifies when an operation ends; what is gone after one is reported as unknown (may_have_moved).
