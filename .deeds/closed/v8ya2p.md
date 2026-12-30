---
tier: objective
---
# Copy the unique rest of mostly duplicated extents (opt-in)

Asked for: the feature "with sensible bounds and an eye toward blowups", opt-in
if it seems risky. It does at first: clarified would write data for the first time.

The planner retires an allocation only if every block of it has a copy
elsewhere, so one unique block holds on to up to 128 MiB. Instead, the blocks
without a source can be written to a scratch file, and the references redirected
to that and to the sources, all by `FIDEDUPERANGE`. The kernel still compares
everything, so contents can't change.

## Evidence

An early simulation, more generous than the planner, on top of the finished plan (report only, 128 KiB `--min-size`),
retiring where the net gain is at least half of the allocation, under the
present rules for fragmentation, sources and metadata:

| data | plan now | more, net | written | share of the redundancy left that it frees |
|---|---|---|---|---|
| workstation, `/nix/store` source-only | 27 GiB | 45 GiB | 5.9 GiB | 77 % |
| the same, store writable | 184 GiB | 205 GiB | 45 GiB | 68 % |
| backups of one machine | 45 GiB | 5.6 GiB | 0.5 GiB | 77 % |
| backups of another | 15 GiB | 0.7 GiB | 0.3 GiB | 78 % |

- **Write bound.** Relaxing the least net gain from 75 to 50 % frees 1.5 to 1.6
  bytes for each more written, on all four; from 50 to 25 %, 0.2 to 0.6. So: never write
  more than is freed. bees came to the same rule (its commit 24b08ef).
- **Fragments.** Asking for 256 KiB freed per extent added keeps 83 to 94 % of
  the gain and avoids 29 to 94 % of the extents. 1 MiB keeps 42 to 93 %.
- Of 12,000 blocks to copy per run, compared with what the source has there, 1 to
  2 % were equal, so the matcher isn't what leaves them.

## Decided

- **A nearly full filesystem is refused**, not worked around. With the flag,
  `--apply` checks for room before the scan and exits with an error that says how much
  is missing, and that a run without the flag frees space without writing any data.
  If room runs low during the run (others write, too), copying ends there and the
  output says so; it doesn't go on to look for extents that still fit.
- **Order within a group:** preflight; write the copy to scratch, sync it and read its layout;
  dedupe onto the copy; then onto existing sources; close scratch. Writing comes first because
  what can go wrong with it (no space, more extents than planned) then leaves every file
  as it was, and closing scratch gives the space back. The copy comes before existing sources
  because a group that ends in between can then be finished by an ordinary run.
- A copy that is stored otherwise than planned skips the group. Scratch is set not to
  compress, which `compress-force` overrides for data that compresses.
- What is written and not yet seen to be freed is bounded, over the whole run. A failed
  group's share is not given back, so that failures can't add up.

- **All costs are one sum**, so that a refusal can be worked out by hand and the output can
  show it: "would free 3 MiB, costs 4 MiB". What an extent takes on disk has to be at
  least twice the bytes written, plus 128 KiB per piece added (over all files), plus the
  metadata that snapshots stop sharing. The constant is the present one: the pieces that compressed
  data has anyway. Which sources a file may take is decided as for ordinary retirements.
- **Which blocks are copied:** at first only those without a known equal block at another
  physical place, and only if every reference to them moves to the copy. It is one
  predicate, to be relaxed if the property tests still hold: termination doesn't rest
  on it, as every retirement lowers the sum of allocation sizes.
- Scratch: an unnamed file in a directory that the operator names, on the same
  filesystem. Refused with simple quotas, which charge an extent to where it was
  written for as long as it lives.

What the planner makes of it (net GiB / GiB written / pieces added):

| data | net / written / pieces |
|---|---|
| workstation, store source-only | 40.6 / 3.4 / 40k |
| the same, store writable | 103.3 / 6.8 / 83k |

Separate limits for writes, pieces per group, pieces per file, metadata and the use made of the
copy came to 39.9 and 101.3 net. A limit per file, beside the sum, changes two groups.
Copying any block without a permitted source comes to 169 net for 23 written with
the store writable, and to 2 to 3 GiB more on the others.

## What can blow up

- Space: the old allocation is freed only with its last reference, and only when
  the transaction commits.
- A group that fails midway leaves both the old allocation and the copy.
- Metadata and fragments, above all with many snapshots.
- Repeated runs: a copy must not become work for the next run.
- The kernel can hang when `LOGICAL_INO` and dedupe or clone run on one extent at
  the same time (bees, `docs/btrfs-kernel.md`); keep them apart.

`temp/competitive/bees.md` has what went wrong there.

## Log

- 2026-12-29 clarified: Planner stage done (`plan_with_copies`, src/plan/round/mixed.rs); nothing acts on it yet.
  The simulator in tests/plan derives copies on its own, block by block, and replans the result
  without knowing what was copied: 240,000 cases pass, and each of five planted faults is found.

  - Refusing to copy a partial last block cost more than half of the gain, as most files end
    within one. It is allowed as the end of scratch, once per group.
  - Real plans, 128 KiB per extent, net GiB / GiB written: 39.9 / 2.8 with the store
    source-only, 101.3 / 5.7 with it writable, 5.1 / 0.3 for one machine's backups. The largest
    single write is 62 MiB. Planning takes 2 to 21 s more.
  - Copying any block without a *permitted* source instead (the wider choice): 169 net for 23
    written with the store writable, 2 to 3 GiB more elsewhere. One case in 180,000 failed: it copied a block
    that had a permitted source (cause not established; that model has many allocations).
    No loop was seen. Left out for now.

  Next: apply.
- 2026-12-29 clarified: All of `/files/backup` (16M files, four machines; the older simulation, which copies any block
  without a permitted source): 426 GiB planned now; 110 net more for 26 written at a net gain of
  half, of a ceiling of 159. One machine's backups alone had shown 5 and 0.7: what they
  have in common with each other is where the near-copies are. Bytes freed for each more written:
  4.2 from 90 to 75 %, 1.3 from 75 to 50, 0.5 from 50 to 25, as elsewhere. 256 KiB per extent keeps
  75 % of the gain here, less than on the others.
- 2026-12-29 clarified: Independent review of the planner stage: no wrong plan and no endless loop found, but costs
  that weren't bounded, and things that apply has to handle. Fixed in the planner:

  - Metadata was charged as one leaf per snapshot and file, however many leaves the references
    are in. With 2,048 scattered references, freeing 128 KiB of data cost 288 KiB of metadata on a
    real filesystem. All leaves count now, for ordinary retirements too. Leaves are assumed full,
    so it is still an estimate and can be too low.
  - Memory for known copies grew with references times blocks. Only their union is kept.
  - A chain of extents can need a copying round for each. At most 32 rounds copy;
    `copies_cut_short` says that it ended there, and the output should.
  - Random worlds rarely led to a copy (0.8 %). tests/plan/near.rs makes near-copies: 37 % do.

  For apply:

  - Scratch may be stored in more extents than were planned: always above 128 KiB with
    compress-force, and whenever space is fragmented or writeback starts early. Then files get more
    pieces than the bound allows. Write, sync, read the layout of scratch, and only then
    redirect; otherwise skip the group, or weigh it again with the real layout.
  - Copying a partial last block can change its stored checksum, if the file was once
    longer. The next scan may then match that block and retire the copy: one more small group, and none
    after that. Accepted; "a second run finds nothing" has to be worded with that exception.

  The wider choice's failure is explained: an equal run that was only sampled (more than 32
  layouts) hides uses of a source elsewhere in the file, so the source looks wasteful and is
  refused. The committed rule isn't affected, as it goes by known copies, permitted or not.
- 2026-12-29 clarified: The steps of a group, tried by hand on btrfs (Linux 7.3.0, in the VM): an 8 MiB extent with a
  unique tail that ends within a block, in a file and its read-only snapshot, is freed by writing
  12 KiB. An unnamed file (`O_TMPFILE|O_EXCL`) leaves no orphan once closed. 1 MiB written at once is
  one extent, also with `compress=zstd`; with `compress-force=zstd`, text is stored in 128 KiB
  extents in spite of the no-compress flag. On a full filesystem, the write itself fails with
  `ENOSPC`.
- 2026-12-29 clarified: The library's half of apply is done (src/apply/scratch.rs), and tested on btrfs in the VM: a copy shared
  by a file and its snapshot; one stored in more extents than planned, which is given up with
  every file as it was; no room; no checksums; a write that comes between; and the bound on
  unconfirmed writes, with and without someone else holding on to what was to be freed.
  Free space has to exceed 1 GiB (btrfs's largest data chunk) plus the 128 MiB that may be
  unconfirmed. btrfs reports none once metadata can't grow, so that is covered as well.

  Left: the option and its refusals up front (a nearly full filesystem, simple quotas, not root), what
  is reported (written and net bytes, `SCHEMA_VERSION`), the documents, and tests of a power cut
  midway and of a later group that reads from a copy. Then a review of all of it.
- 2026-12-29 clarified: `--copy-rest DIR` works from the command line: refused up front without root, on another
  filesystem, with simple quotas, for NOCOW directories and on a nearly full filesystem (a warning
  in report-only runs); written and net bytes, and the cost sum behind each refusal, in both
  outputs (schema 9); documented. 255 VM tests pass.

  - A power cut at every step, tested in the VM, showed that dedupe onto the copy has to come
    before existing sources (see "Decided"): otherwise 38 % of generated cuts lose the gain for
    good, now 1.2 %.
  - Later groups never read or retire a copy, as only data without any equal is copied. The
    bookkeeping in apply for that case is gone; the property tests check that it can't occur.
  - All of `/files/backup` with the present rules: 72.6 GiB net for 8.6 written, on top of 426;
    26,730 groups, 13 rounds, 71 s of planning, 4.4 GiB peak memory for the whole run (6,707 s).

  Left: an independent review of everything since `cdc58287`, and a first `--apply` on a real filesystem.
- 2026-12-29 clarified: A second review (GPT, on the finished option) found no way to lose or change contents, and none for another
  group to read or retire a copy. It did find ways to take more space than is freed, all of them now
  fixed or refused, with tests:

  - Interrupted runs pinned a long copy each: copies are in parts of at most 16 MiB (one call).
  - Snapshot metadata was estimated too low: leaves count four times (the node above, and DUP).
  - Data in several profiles, a balance or device removal (running or paused), metadata that can't
    grow, and sysfs that doesn't tell: refused up front, and copying ends if it comes up midway.
  - An interrupted group could be left for good by the bound on pieces: the cost sum now also decides
    where nothing is left to write. about 1 % of generated cuts remain unfinished.
  - A net loss is shown as one.

  Known and accepted: a relocation that starts and ends between two groups isn't seen.

  Left: a first `--apply` on a real filesystem, which needs the user's go-ahead.
- 2026-12-29 clarified: Rechecked by the same reviewer, whose reproducers now all pass or are refused. First `--apply` on a real
  filesystem, with the user's consent: 775.5 MiB net, as reported and as btrfs counts it, contents and metadata of
  all files unchanged, nothing left for the next run (`docs/log.md`). What is left over is in its own issues: `83ddn6`
  (rule 3's estimate) and `xsneky` (retirement reported during a balance).
- 2026-12-29 clarified: Closed.
