# Human output: already-shared is not a shortfall; explain unexamined same-size sets

Observed in a VM demo:
- "already shared" sets are listed under "not retired, though equal data
  exists", which reads like a failure; they are already deduplicated. Show
  them as a separate informational line (e.g. "already shared: 3 sets,
  16.6 MiB"), and make the byte semantics clear.
- Unprivileged run over two identical user files that a snapshot also holds
  printed only "plan: nothing to dedupe": the set was skipped before reading
  (no viable destination: FIEMAP SHARED), and on crc32c nothing is reported.
  Say so honestly, e.g. "1 set of same-size files not compared: every member
  shares data with other files (unprivileged mode can't establish
  retirement)". Same for root-mode sets with no possible destination.

Closed: Already-shared and not-compared lines in human output.
