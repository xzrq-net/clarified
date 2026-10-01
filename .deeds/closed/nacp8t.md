---
tier: nit
---
# Random weak-checksum collisions make the matcher's selection-uncertainty bound vacuous

On crc32c, a sampled block hash of unrelated random data collides with a
real pair's sampled hash about once per few hundred thousand sampled blocks
(birthday bound on 32 bits). The bucket then has three members, an
extension diverges, and `extent::search` marks the bucket divergent: every
file with a node in it becomes `selection_uncertain`, and the loss bound
(`run_finished.sampling.uncertain_bytes`, the `uncertain_matches` notice)
becomes the files' whole data. Seen on two 512 MiB random images: about
half the runs flag both files. Nothing is actually hidden there (the
colliding member's extensions stop at once). A tighter rule (e.g. only
count divergence between members whose extensions reached some length, or
key buckets with a second hash) would make the bound informative. The
notice is verbose-only in human output for this reason (src/events/human.rs).

Closed: Covered by explained-divergence audit; forged crc32c collision regression added.
