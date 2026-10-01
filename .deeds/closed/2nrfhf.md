# Measure the extent index's real bytes per entry and the default memory budget

`extent::BYTES_PER_ENTRY` (2048) is a conservative estimate, and the CLI
budget (src/cli/sampling.rs) is 1/8 of physical memory clamped to
256 MiB..8 GiB, sized against statfs used bytes. Together they choose the
sampling modulus M that the cache pins for the filesystem. A large M makes
short matches unlikely to be found (a 128 KiB match has 32 distinct block
hashes: hit probability 1-(1-1/M)^32). docs/design.md "Open questions"
leaves both to measurement: measure peak RSS per index entry on a large
tree, and decide the budget (cgroup memory limits are not considered yet:
MemTotal is the host's inside a container).

Closed: Done in the extent integration review round (schema v4, cache v3, policy v5).
