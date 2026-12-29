# Match contiguous runs of at least `--min-size`, through a window index

Today `--min-size` bounds the *total* equal bytes of two files at one offset, however short the pieces, and whole files have no minimum. Most planned groups are tiny and free almost nothing. The rule should be: **free an allocation if equal runs of at least `--min-size` cover all of it that is referenced.** A run is contiguous, block aligned, at any offset in either file, and may span allocations. A short action inside a long run is fine.

## Design

1. **Admission.** Files smaller than `--min-size` are dropped, in both modes.
2. **Block hashes** as today: the stored csum of whatever type; blocks without one (compressed, nodatasum, zero csum) are read and hashed with the filesystem's algorithm, and cached. The matcher only sees hashes.
3. **Equal files are one content**, by extents, then by digest, as today. This is all that unprivileged mode and `--whole-files` do. Their written spans shorter than the minimum don't count as runs: otherwise equal sparse files bypass it.
4. **Index.** W = `--min-size` in blocks. Of every W consecutive written blocks, index one pair of adjacent blocks: the one whose combined hash is smallest (ties: rightmost). Two equal runs of W blocks or more pick the same pair, so nothing is left to a sampling rate. (W = 1 indexes single blocks.)
   - Pairs, because a 32-bit crc32c isn't enough: blocks picked for a small hash collide with each other far more than random ones. At 10.5 TiB about a third of the entries would, each costing lookups.
   - A pair of two equal blocks is never picked. That covers zeros and other constant data without naming them; a run of one repeated block is found only as part of a longer match.
5. **Memory.** If the expected 2/W of the blocks don't fit, W doubles until they do, and the output reports the window used. Data can be made up to defeat the estimate, so the hard limits per file and in all stay, and what they drop is reported.
6. **Match.** Link each entry to the first and the previous one with its key; extend both ways until blocks differ or aren't written; keep what reaches `--min-size`.
7. **Runs go to the planner as pairs of contents.** The planner's rules stay.

This removes the sampling modulus, walking across gaps (`MAX_GAP`), totals per diagonal, transitive classes (`src/extent/classes.rs`) and the matcher's special case for zeros.

## What is missed

- Files and runs shorter than the minimum, and allocations that need one.
- Runs between the minimum and a widened window, by chance.
- Among many near-copies, two that match each other but neither of the entries they are linked to. A later run may find them (P5 already says so). 16 links instead of 2 gained 0.05 to 0.1%.
- Chains of pairs can stall where a class would not: after 5→4, 3→4 and 2→1, copy 4 has no direct source outside its allocation. The next run sees 3, 4 and 5 as one content.
- Runs of one repeated block standing alone; what the caps and limits drop.

## Measurements

Prototype, report only, warm metadata, one after another. SSD: `/ /home /nix`, 1.5 TiB in files of 128 KiB or more. HDD array: many versions of root backups, 300 GiB in such files.

| | SSD | | | HDD | | |
|---|---|---|---|---|---|---|
| | groups | GiB | s | groups | GiB | s |
| today | 246,896 | 47.48 | 76 | 74,263 | 34.06 | 65 |
| this design | 21,466 | 43.83 | 14 | 13,300 | 32.59 | 24 |

`--min-size` trades time for savings (same setup, prototype without step 5):

| `--min-size` | SSD groups | GiB | s | HDD groups | GiB | s |
|---|---|---|---|---|---|---|
| 1 MiB | 3,590 | 40.22 | 8 | 5,142 | 28.62 | 14 |
| 256 KiB | 12,103 | 42.73 | 10 | 8,314 | 31.23 | 19 |
| 128 KiB | 21,466 | 43.83 | 13 | 13,300 | 32.59 | 23 |
| 64 KiB | 49,879 | 45.01 | 18 | 21,436 | 34.86 | 29 |
| 32 KiB | 73,396 | 45.87 | 27 | 30,377 | 36.59 | 36 |
| 16 KiB | 112,076 | 46.71 | 42 | 44,251 | 38.12 | 45 |

Halving it doubles the index: 176 M entries at 16 KiB on the SSD, or 14 GB at today's 80 bytes each, close to the 16 GiB limit. Applying the extra groups takes time too, which isn't measured.

- Index entries: 85 M to 21 M, and 90 M to 5.6 M.
- On 132 near-identical data sets, classes gave 19.4 GiB and pairs 30.1: large classes hit the planner's limit on layouts.
- No equal-file collapsing: 1 to 3% less, from the linking.

## Rejected

- **Counting all checksums first**, to drop allocations with a unique block. It would discard about 90% on the SSD and 80% on the HDD, but the index already ignores data without a partner, in one pass and without a table that depends on the checksum's width.
- **Index entries deduplicated by physical address.** Snapshots with partly the same extents repeat only 3 to 23% of the blocks.
- **A minimum on the allocation's size.** It rules out compressed data (at most 128 KiB per extent) and depends on how data happened to be written.

## Tests

Exhaustive oracle on small files (few distinct blocks, holes, partial EOF): every equal run of at least W blocks has an index entry in common, except runs of one repeated block. The existing planner simulator stays. Bump the cache format version and the schema's description of `sampling`.

## As built

- Equal files stay whole, sparse ones too: holes count as equal in them. Splitting them at holes would have left sparse copies alone without partial matching.
- W has no special case for 1: the shortest stretch is two blocks, so `--min-size 4K` indexes stretches of 8 KiB and says so.
- W doesn't only double: it is as long as it takes to fill 7/8 of the index. What a longer stretch picks, a shorter one picks too.
- A partial last block isn't picked, only matched.
- In code and docs, W is the *stretch*.

## Log

- 2026-12-29 clarified: Implemented and reviewed. On today's data the default plans 14,475 groups for 25.95 GiB in 10 s on the SSD (the old matcher: 314,139, 30.08, 72 s) and 13,291 for 32.58 GiB on the HDD.
