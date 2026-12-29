# The snapshot metadata rule miscounts in two ways

`round::worth_its_metadata` compares the disk bytes an allocation frees with one metadata node for each further snapshot that references it.

- **Too lenient with DUP metadata and single data:** each copied node is stored twice, so it costs 32 KiB, not 16. Count the profiles' copies.
- **Too strict on long runs of small extents:** neighbouring references share a node, but each allocation is charged a whole one, so a long compressed file is refused from a few snapshots on although deduping it would pay.

The second changes how the planner judges allocations (together rather than one by one). Prototype it before deciding.
