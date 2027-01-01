# Log

## 2026-09-30 design round

Two rounds with the user settled scope: complete tool (whole-file +
extent-level, root + unprivileged, cache, JSONL), report-only default, RO
snapshots source-only. Unprivileged mode is whole-file only because FIEMAP
hides extent boundaries. Host has KVM but no loop devices, so tests run in a
VM. Cross-domain partial matching left open for GPT's opinion. Draft design in
docs/design.md; reviews and VM spike launched.

## 2026-10-01 M0

VM harness spike landed: stock nixpkgs kernel 7.2.8 (matches host), busybox
initrd, 9p shares of /nix/store, project dir and a per-run spool dir; ~0.5 s
per run. Output relay went through three designs under GPT review (pipe spin,
virtio-serial byte loss) before settling on spool files over cache=none 9p.
Rust fixture helpers folded into the sys issue.

## 2026-10-01 M1–M2 core

Landed in order: sys layer (typed ioctls, layout asserts), native csums,
walker, planner, scan (layout/census/fingerprint/confirm), events/renderers,
apply/verify/lock. Every piece got at least one fresh-context review (opus
and/or GPT); notable catches: O_TRUNC accepted by open wrappers, O_PATH needed
before classifying device nodes, per-thread /proc fd cache unsafe across
pid-namespace forks, lossy statfs fsid as identity, identical-layout shortcut
keyed on item generation (relocation breaks it), FIEMAP physical address reuse,
EOF-sector csum retaining stale bytes after truncate, partial remap on failed
dedupe calls. One GPT review run hit a server-side `cyberPolicy` stop when
framed as "adversarial"; neutral "correctness review" framing worked.

## 2026-10-01 M2–M5, completion

Whole-file dedupe end to end (M2), cache (M3), extent-level matching and
`--filesystem` (M4), hardening and docs (M5). Every component got fresh
reviews (opus and GPT), plus two acceptance passes that ran the binary on
realistic trees in the VM. Notable late changes driven by those passes:
gap bridging for diverged VM clones, a per-stretch + per-file fragmentation
bound, coverage `limited` vs `incomplete` so exit 3 stays meaningful,
read-only mounts elsewhere protected, user-cache trust relaxed for common
home layouts, per-entry memory on snapshot-heavy trees cut from ~820 B to
~210 B. GPT `cyberPolicy` stops happened twice on attack-reproduction
reviews; reviews continued via opus.

## 2026-10-01 user-facing docs pass

README cut from 759 to ~250 lines; jq recipes moved to docs/scripting.md and
their samples re-derived from VM runs. design.md restructured as-built
(concepts, survey, coverage sections; process history removed; several
stale facts found by review against the code). schema.md rebuilt as a
consumer contract with an outcome table and a full reason-code reference;
renderer rules split to rendering.md. Human output reworded away from
internal terms. Opus subagents reviewed every round (accuracy vs code and
cold reading, three rounds per doc); findings that need code or schema
changes are filed as issues.

## 2026-10-01 follow-ups from the docs pass

Schema 6: partial matching that can't start for lack of memory now makes
coverage incomplete (a defensive path: the 256 MiB budget floor makes it
unreachable outside tests), `memory_limit` has one meaning, the unprivileged
preflight skip is `shared`, interrupted scans keep earlier coverage reasons,
never-emitted reason codes removed. The user has never used the tool, so
the contract's version history was dropped. The fragmentation bound was
validated on 24 realistic VM scenarios; the study found larger misses in
the matcher (scattered divergence at 128K min-size, unreported) and the
retirement order (database-like layouts), filed for later.

## 2026-12-21 broad review: fewer heuristics

The user asked for a broad review with a target of modest complexity and no
heuristics that need trials to converge. State found: gate green, two open
issues, both heuristics misbehaving at defaults (et42mk, renjv7), and an
unlogged comparison with duperemove, bees and others in temp/competitive.
GPT (ception) and agy each reviewed heuristics and correctness separately;
both independently proposed cutting the same matcher machinery.

- Matcher: run discovery, gap bridging, round-robin scheduling, sparse
  proofs, bucket repair and the divergence audit replaced by one walk per
  nominated diagonal. Planner: largest first, one fragmentation rule, exact
  linking up to 32 layouts instead of all pairs up to 16 members.
- Measured with the veher2 harness (27 scenarios, up to 256 MiB each, a
  rerun after every apply): at defaults it now frees what the oracle says is
  achievable, except where a snapshot holds the fragmented copy (by design).
  The old build frees 4 of 160 MiB on a sqlite copy with 1% churn; the new
  one all of it, for 21% more pieces. The sampling rate (1, 16, 64) made no
  difference. renjv7's diagnosis was partly wrong: with 10% churn the
  per-stretch bound, not the order, lost the savings.
- Considered and not done: GPT's proposal to match only at equal offsets,
  which needs no sampling, caps or index at all but loses shifted content
  (appended or prepended data) and repeats within a file. Dropping deferral
  in the planner: no bytes in any scenario, but it keeps a contiguous copy
  where one exists, and has nothing to tune.
- Given up: deduping a file filled with a short repeating pattern within
  itself.
- About twenty correctness and reporting fixes from the reviews.
- The final reviews of the result found, among smaller things, matches that
  went past the matcher's work and memory limits, and an overflow with
  thousands of maximal sparse files. Checked and rejected: that closing
  classes is quadratic (the walk's step limit bounds it).
- The VM no longer writes back before a sync: a test had failed under load
  because its file was split into two allocations.

## 2026-12-21 presentation, bounded output, failures that don't stop a run

Follow-up to the review, on the user's questions.

- Kept, after asking: fragmented and database-like layouts (they fall out of
  matching at any offset; only the bound's one rule concerns them). Not added: a
  mode between the default and `--whole-files` that matches at equal offsets
  only. It would be a second matcher next to the first and find a subset of what
  the first finds.
- An EIO during apply used to stop the whole run; now only EROFS and ENOSPC do.
- The default output was already capped for groups, but not for subvolumes,
  notices about files or ranges in a group. A filesystem of 30 subvolumes and
  one of 400 now both take 25 lines.
- Schema, cache format and sampling policy versions reset to one version each
  (1, 1, none), without compatibility code: nothing was ever released.
- README cut from 268 lines to about 110; the rest is in docs/manual.md.
  AGENTS.md is about the repo only. design.md was checked against the code by
  GPT (first half) and agy (second half), about 40 corrections.
- GPT reviews framed as "adversarial" or as attack reproduction have hit a
  server-side `cyberPolicy` stop; "correctness review" works.

The user found a run on a real home directory slow (9.1M files, 1 TiB). Cold,
unprivileged: 11.5 minutes on one core. Half the files are inline and quick;
for the other half the scan waited for one 4 KiB read each, of the last,
partial block. The stored checksum is now trusted there too.
As root, a whole report-only run went from 963 s to 633 s (scan 425 s to 117 s)
with the same candidate bytes to within 0.02%, on a filesystem in use.
Unprivileged, confirmation started after 276 s instead of 430 s. As root, half
of what remains is confirmation, mostly 3.5M small files read one at a time.

Files and ranges with equal checksums are no longer read and compared before
planning ("confirm"). It guarded against crafted crc32c collisions, which the
kernel's compare catches anyway, and took half of a cold run. With it went the
provisional plan, the secret key and range digests in the cache (format 3), and
`evidence` in the JSONL (schema 2). About 1,700 lines, all told. An older cache
is now started over; before, it was left alone, so that a build with a new
format would have run without a cache until someone deleted the file.
Unprivileged, the whole run on that home directory now takes 257 s, from 693 s
before the last-block change.

Whole files are scanned on four threads. The same run went from 257 s to 97 s
(scan phase 210 s to 51 s) for the same CPU time. As root, the scan phase went
from 117 s to 33 s, and the whole run, with confirmation gone too, from 633 s to
210 s. Files/s for the same system
calls on 300,000 files with cached metadata (Ryzen 9950X3D): 34,000 on one
thread, 66,000 on two, 128,000 on four, 167,000-223,000 on eight, 102,000 on
sixteen. Not measured: uncached metadata and spinning disks.

The user asked why a 128 KiB match was found with only 64% probability: 1 block
in 32 was sampled on a filesystem with 2.28 TiB in use, though the index was 11%
full. An index entry was budgeted at 256 B; it takes 80 (measured: 83 at worst
shapes). Now 1 in 8 there, 98.6%. Report-only as root on that home directory, 1 in 32 against
1 in 8: 7.6M and 30.5M blocks indexed, 776k and 1,134k classes, 138.37 and
138.43 GB to dedupe, 4.6 and 4.7 GB peak memory, 210 s and 207 s.

A second review round (GPT, agy, a fresh Claude) asked where the program does
more than a systems tool should. The user agreed that policing other programs
is out of scope:
- Files that change or vanish during a run are ordinary skips, and no longer
  make it exit 3. The rule telling a file being written from one that had
  settled (`busy`) is gone. Groups overtaken by changes count in
  `groups_skipped` (schema 3).
- Read-only mounts of the filesystem elsewhere no longer make files source
  only. The kernel refuses only what is reached through such a mount. One hidden
  mount had made every file source only.
- Half the system calls of a scan repeated checks already made: 4.74M to 2.49M
  on a Linux source tree, 0.61 s to 0.49 s with cached metadata, same output.
- The cache and lock files are ordinary files. The checks on every ancestor
  directory, the symlink resolver, the second trust check before a save and the
  refusal to replace foreign files are gone: a wrong hint can't cause a wrong
  dedupe, and the directory is private. The run lock moved next to the cache, so
  `--apply` without root no longer needs `XDG_RUNTIME_DIR` (cron). Format 4.
- The sampling rate is no longer pinned in the cache. It is chosen from the data
  the run will match, once that is known.
- Cache entries are renewed while their files exist, and a run that learned
  nothing doesn't rewrite the file.
- As root, a compressed file with others of its size was read twice, once to
  fingerprint it and once to match its parts. The block hashes now pass from one
  to the other, and there is one hashing loop instead of two.
- `knowledge` is gone from `run_finished` and the human output: it restated
  `completion`, `coverage` and the totals, and an unprivileged apply said
  "retirement unknown" twice. So is reading back the mapping of a partial last
  block after a dedupe: that both files are unchanged after the call says that
  the kernel didn't leave it out.
- Classes of equal ranges count against the memory budget with every snapshot
  and reflink that shares their extents, not only the files matched.
- An allocation written or freed during the scan is an ordinary skip too
  (`allocation_changed`). As `census_unknown` it had made every root run on the
  home directory exit 3.

Report-only on that home directory, now 9.14M files, as root: 251 s, from 213 s
for the version before this round on the same day. All of the difference is
matching, as 1 block in 4 is now sampled instead of 1 in 8. It finds no more
there (139.09 and 139.07 GB to dedupe) but a 128 KiB match is practically
certain to be found (99.99%, from 98.6%). Unprivileged: 77 s, from 97 s.

## 2026-12-22 `--filesystem` removed

The tool works on the PATHs it is given. `--filesystem` went behind the mounts to
reach every subvolume, for which it needed `open_tree_attr`, the `fs:/` names and
a listing of the root tree. Whoever wants unmounted subvolumes mounts the top
level. Mounts below a PATH are still skipped and counted. A hint naming those on the
same filesystem was considered and dropped as excessive. `scope.kind`,
`pending_deletion` and `unreached_subvolume` left schema 3 with it.

## 2026-12-22 review before publishing

Three independent reviews (GPT, agy, a fresh Claude) found nothing that threatens
file contents. What changed:

- `nobody` is an owner like any other, except on ID-mapped mounts and in user
  namespaces that don't map every uid. Before, its files were always left out.
- Kernels before 7.2 get one message that names the requirement. 6.8 said "not on
  btrfs".
- By default the output names the files that make a run exit 3. With
  `--whole-files` it lists pairs of files, as it does otherwise.
- Saving the cache no longer writes through a leftover temporary file, which
  could have been a hard link to another file.
- The samples in scripting.md had fallen behind the README's twice. Both now come
  from the same run.

Considered and not done: telling two mounts of one directory apart when both are
given as PATHs, and a comparison of our own when the kernel says that data differs.

## 2026-12-22 scan and cache rebuilt around contents

Profiles of an 18.8M file filesystem (563 s as root, 342 s cold for
`--whole-files`) showed the same files opened and described again by the walk,
the survey, the fingerprints and the matcher, and a 695 MiB cache that saved 4%.

- The scan keeps one table of files. As root it surveys them by bulk tree search,
  without opening any; files with identical extents are one *content*, read once
  for both whole-file and partial matching; layouts and their allocation
  generations are read only for members of classes. All of it goes in inode
  order. Before, it went by size, and read every layout up front.
- The walk reads ahead on four threads. Order and output are unchanged.
- The thread pool bounds how far results may get ahead of a slow one.
- Sampling mixes the block hash with a cheap function in place of a keyed BLAKE3
  per block, and the matcher compares by windows, not by single blocks.
- The cache keeps only what took reading file data, and rejections. Format 5.
  `--no-cache` no longer collects findings.
- The index yields to the memory the run holds per file, and layouts are charged
  to the budget before they are read.
- Later rounds of the planner replan only what the last one changed. Its output
  is the same as before on 12,000 generated models.
- `mirrors_dropped` left schema 3: mirrors no longer cost budget on their own.

In a VM, 60,000 files and a read-only snapshot of them, `--no-cache`:

| | before | after |
|---|---|---|
| partial matching, cold | 3.5–3.6 s | 1.5–2.1 s |
| partial matching, hot | 2.5–2.7 s | 1.4–1.6 s |
| `--whole-files`, cold | 3.1–3.5 s | 1.3–1.8 s |
| `--whole-files`, hot | 1.9–2.1 s | 1.1–1.4 s |

Whole-file candidates are the same as before on four random trees. Those of
partial matching differ by up to 0.5%, both ways, since files reach the matcher in
another order. Not measured again on the large filesystem yet.

## 2026-12-23 the walk opens directories only

Bringing every file into memory was most of the work of a walk and of the survey
after it. Two independent reviews against the kernel source (7.2.5 and 7.3) went
over what it takes to do without, and agreed on the design now in design.md,
"Walk and scope" and "Admission".

- As root the walk lists directories, and files are classified and surveyed in
  one pass over their inode and extent items, in inode order. Files with nothing
  to be compared with are dropped there, before the inventory.
- Without root, files are still pinned, but no longer opened to be classified.
  Their write leases and atimes are left alone until they are compared.
- Names covered by a mount are found by comparing with the names of mount
  points. Matching whole paths was rejected: a rename above the mount point
  defeats it.
- An item is believed only if its ctime is before a clock reading taken before
  the sync. An inode ahead of its item because a write failed is looked at once
  more, instead of being left out by each run. Extent items can be ahead of the
  inode item as well, so cached hashes are used only once the inode itself
  confirms the marker.
- `O_EMPTYPATH | OPENAT2_REGULAR` replaces opening through `/proc`.
- Schema 4: `nocow`, `inline`, `unreadable` and `unclassified` are reported only
  for files that the new stages look at, `unclassified` has its own errno, and
  `progress` counts names while walking as root. The cache format stays, as
  markers mean the same.

A file that changes between the sync and the reading of its items is now either
taken as it is then, or left out as before.

Not done here: listing directories in parallel for cold walks, beyond the
reading ahead there is, and the order of requests to disks. Admission works on
ranges of (subvolume, inode) that could be split differently. Not benchmarked
yet.

## 2026-12-28 threads that don't wait for each other

For hot NVMe and cold disk arrays alike, without telling them apart. Two reviews
were merged into the plan, and the bound that identifies allocations was derived
twice, independently, from the kernel source (7.3).

- **Walk.** Threads used to read ahead of one walker, which took everything in
  order. Now each walks a part of the tree and gives some of it away when another
  is idle, and what they find is ordered at the end. That order has a directory's
  files before the directories in it. It used to be as listed, so of a file with
  names in both, another one can now count. Subvolumes and diagnostics of the walk
  are told once it is over.
- **Depth.** What may be nested is half the fds (or 64 levels), whatever the
  threads do.
- **Allocations** were identified by a search each, as layouts were read, so the
  same ones many times. Now they are looked up once, by address, after all
  layouts. That made address reuse in between a case to rule out: design.md,
  "Allocation identity".
- **Census** runs on all threads, only for allocations that could be retired. One
  reference from outside the model ends it.
- **Pool.** Results are taken as they are done: before, 64 at most could wait
  behind one large file. The matcher keeps the same sample whatever the order.
- **Reading** goes by the address of the checksums, large contents first. The
  address is kept in steps of 16 MiB, which costs no memory per file.
- **Threads** went from four to eight, for all stages, to be compared with sixteen
  on real filesystems. The earlier measurement, by which sixteen did less than
  four, was of the old stages on cached metadata.
- Searches always have 64 KiB of room. A point lookup costs the same with that as
  with 4 KiB (1.04 and 1.03 µs in a VM).
- Schema 5: phases `layout`, `identify` and `census`, and `progress.allocations`.
  The cache format stays.

Comparing for partial matching is still on one thread. Not benchmarked yet.

## 2026-12-28 what a source costs, and less checking ahead

Several independent reviews of the whole tool looked for leftovers of earlier
trimming, tuned constants, and dedupes that are correct but do harm. They agreed on the architecture: nominate freely, let the kernel be the judge,
retire whole allocations, test the planner against a simulator. They found it
counting one end only: what a retirement frees, but not what its sources cost.

- **Holding.** A new reference keeps the whole of its source allocated. A file no
  longer takes one whose unused rest is more than what the group frees, nor any
  that is partly preallocated: a reference from elsewhere ends the owner's right
  to write there in place, and on a full filesystem a write to space reserved
  with `fallocate` then failed with `ENOSPC` (reproduced in a VM).
  Allocations that couldn't be identified are no sources either now: the rule
  can't tell whether they are partly preallocated. What a file could use of a
  source is an estimate. Exact accounting was tried, as a sum over the sources
  chosen, and made the result depend on the order of allocations; as a limit per
  piece, it gave up diverged copies of large images.
- **Leaves.** Redirecting the same inode in n subvolumes unshares up to n − 1
  metadata leaves, so the group has to free more than those.
- **Fragmentation** has one bound now. There was a second, by which a file's
  extents could double each round.
- **Races.** Files that changed between the sync and the survey were looked at
  again, with much machinery to tell what could still be used. That never happened
  in a million files, and preflight and the kernel's compare cover it, so such a
  file is now left out like any other that changed. The scan no longer reads
  listed references again either, and a census is checked against the
  allocation's generation once.
- **Messages.** `different` is a skipped group, not an error: the kernel doesn't
  say why. Unreadable metadata is no longer taken for a deleted file. The chance
  of finding a match is no longer estimated.
- **Cache.** Rejections expire. Digests that no later run asks for aren't kept.
  Format 6.
- **Limits.** Apply doesn't start under an `RLIMIT_FSIZE`; it used to compare
  each call with it.
- **`--include-nocow`** is gone, and with it the reading of `/proc/swaps`. Its only
  use was to undo what the flag on the file asks for.
- Schema 6: `unfit_source` and `metadata` are new; `file_size_limit`, `swapfile`
  and `policies.include_nocow` are gone; `different` and `amplified` have other
  outcomes.

On a workstation's NVMe filesystem (`/`, `/home` and `/nix`), the predicted
savings go from 54.77 to 54.47 GiB, and a run takes the same 100 s as before. On a
part of a disk array, with an earlier form of the holding rule, they went from
0.830 to 0.823 GiB, and dead space kept by sources from 0.041 to 0.001 GiB.

The rule for leaves, measured in a VM: 4,000 duplicates of 8 KiB, 31 MiB in all,
in a subvolume and its snapshots, retired with and without it. With it, none are.

| snapshots | duplicates | data freed without it | metadata added |
|---|---|---|---|
| 1 | all files | 31 MiB | 3 MiB |
| 10 | all files | 31 MiB | 32 MiB |
| 50 | all files | 31 MiB | 168 MiB |
| 1 | 1 file in 100 | 0.3 MiB | 0.8 MiB |
| 50 | 1 file in 100 | 0.3 MiB | 35 MiB |

So it prevents a real loss, and gives up small files next to each other that
would be worth it with few snapshots.

Not graded for lack of data: the number of threads on disk arrays.

## 2026-12-28 two cuts

After the review, a walk through the architecture asked of each part why it is
there. Two went.

- **`--modify-readonly`.** Files in read-only subvolumes are destinations like any
  others now. On a disk array of backups, 43 of 46 subvolumes were read-only, so
  without the option the tool could do next to nothing there. In a VM, deduping
  the sent or the received snapshot changed neither the flag nor the UUIDs, the
  incremental send that followed was as small as without, and it could be
  received. The rule for snapshot metadata matters more this way: it is what
  keeps small files in many snapshots from costing more than they free. The
  policy that roles were judged by, and what a run said of each subvolume's
  access, went with it. Schema 7.
- **Rejections**, the kernel's `DIFFERS` verdicts, kept for 30 days so that later
  runs could plan around them. They were threaded through every stage for the sake
  of checksum collisions, of which one kind has been seen. Now each group
  that pairs such files fails its call on every run, and a file that collides with real copies can keep them
  from being deduped. As only the scan teaches the cache anything now, it is saved
  before planning. Format 7.

## 2026-12-29 matches have a least length

`--min-size` used to bound the *total* of what two files had equal at one offset,
in however short pieces, and whole files had no minimum. Most groups were tiny and
freed next to nothing. Now it is the least length of a match, be it a file
or a range without a difference in it. Files under 128 KiB are left alone by default.

- **Index.** It took a sample of all blocks. Now it takes one of every stretch of
  `--min-size`, picked by content, so that no match that long depends on chance.
  Where memory is short the stretch grows, and the output says so.
- **Gone**: walking across differences, totals per offset, joining matches into
  classes, and the special case for zeros.
- **Kept as they were**: equal files as one content, the caps, the planner.
- `--min-size` also goes for `--whole-files` and unprivileged runs.
- Schema 8: `sampling` has `stretch`, `matches` and `matches_dropped` for
  `modulus`, `classes` and `classes_dropped`. Cache format 8.

Report only, warm metadata: `/`, `/home` and `/nix` of a workstation on NVMe, and
300 GiB of root backups on a disk array.

| | NVMe: groups | GiB | s | disks: groups | GiB | s |
|---|---|---|---|---|---|---|
| before | 314,139 | 30.08 | 72 | 74,263 | 34.06 | 65 |
| `--min-size 16K` | 93,969 | 28.71 | 30 | 44,240 | 38.10 | 27 |
| 128K | 14,475 | 25.95 | 10 | 13,291 | 32.58 | 10 |

(On the disks, the time before is from another day, with colder caches.)

## 2026-12-29 every part asked again why it is there

Each of the planner's rules was switched off in turn, on the two filesystems above
and on generated ones: growing backups, disk images with changed blocks, copies
partly rewritten, archives of the same files in other orders, contiguous copies
beside shredded ones, versions of many files. The real ones alone would have
misled: there, planning a single round lost under 1 %, but 13 % on the rewritten
copies and, together with other cuts, 40 % on the archives.

- **Cut**, with the same result (but that a class of more than 32 layouts can
  choose other hubs, now that its range isn't cut up): replanning only the changed parts of the model
  (planning took 8.9 s instead of 5.8 at worst), cutting what members share already
  out of partial matches (0.2 s more with 60 snapshots of edited files), the packed
  LRU cache of windows (a map that is emptied when full is as fast to within 1 s),
  and several destinations per dedupe call (4.9 s instead of 4.5 for 49,000 remaps).
- **Cut**, at a price: when the file that partial matching read for several equal
  ones changes during the run, the others no longer stand in for it. The next run
  finds their matches.
- **Kept.** Deferral costs 2 % on the real filesystems, but without it a contiguous
  16 MiB file ended up in 128 pieces. Without the preference for sources that stay,
  and marking those up front, the disk images lost 12 %. A single hub for more than
  two layouts frees about as much, in more fragments. The holding rule costs under
  1 % on the real filesystems and up to 13 % on the many versions, where it gained
  nothing clear; on the array of backups it keeps the data that could be left
  unused once old ones are deleted at 2 GiB instead of 11.
- **Metadata of snapshots.** Each allocation was charged whole tree blocks. Now it
  bears its share of those, by its part of the stretch that has copies elsewhere.
  In a VM, with both copies of the metadata counted:

| duplicates | snapshots | data freed | metadata added | before | now |
|---|---|---|---|---|---|
| 150 MiB in one compressed file | 10 | 80 MiB | 2.7 MiB | refused | planned |
| | 40 | 80 MiB | 12.6 MiB | refused | planned |
| 40 files of 128 KiB among 4,000 | 10 | 5 MiB | 14 MiB | refused | refused |
| | 40 | 5 MiB | 58 MiB | refused | refused |

Stored checksums aren't cached, which used to be put down to a lookup costing as
much. With cold metadata on spinning disks it doesn't. Report only, seconds, on a
five-disk raid10 and an NVMe drive, the page cache dropped before each cold run:

| | cold | warm |
|---|---|---|
| disks: 236 GB in large files | 8.3–9.4 | 1.1 |
| the same, file extents cached, checksums not | 7.7–8.9 | |
| disks: 15 root backups | 97 | 10.6 |
| NVMe: `/nix/store` and `/home` | 4.6 | 1.6 |

So reading checksums takes about 7 s for 236 GB of large files, 30 s per TiB. In
the backups it is some 15 s of the 97; the rest is mostly listing directories and
reading inodes and extents, which a cache would have to check anyway. It stays as
it is: a cache would need 1 GiB per TiB, and a format that isn't loaded whole.

## 2026-12-29 copying the rest

`--copy-rest DIR`: one unique block keeps an extent of up to 128 MiB, so write
such blocks anew and free the rest. Report only, `--min-size 128K`, on top of what
ordinary dedupe frees:

| | ordinary | net of copying | written | planned in |
|---|---|---|---|---|
| workstation, `/nix/store` source-only | 28 GiB | 40.6 GiB | 3.4 GiB | 5–26 s |
| the same, store writable | 201 GiB | 103.3 GiB | 6.8 GiB | |
| backups of four machines, 16M files | 426 GiB | 72.6 GiB | 8.6 GiB | 71 s |

- **One sum for the cost.** Limits of their own for bytes written, pieces per
  group, pieces per file and metadata came to 2 % less on the workstation, and no
  single one of them said why an extent was left.
- **Copying any block without a *permitted* source**, rather than without any,
  comes to 169 GiB net for 23 written with the store writable. It was left out:
  it writes data that exists already.
- **Partial last blocks.** Refusing to copy them cost more than half of the gain,
  as most files end within a block.
- **The copy first, then existing sources.** The other order seemed safer, as
  comparing with those can fail. But a power cut in the VM showed that a run which
  ends in between leaves an allocation with only its unique blocks, which nothing
  equals and no run looks at again. Of 5,030 cuts in generated plans, that lost the
  gain in 1,931, and in 58 with the copy first (56 of 4,950 since the rules for
  copying also decide where nothing is left to copy).

A review found ways for a group to take more space than it freed, all reproduced in
the VM and refused since:

- **Interrupted runs**, each leaving a long copy of which hardly any was in use: four
  took 152 MiB to free 128. Copies are now in parts of 16 MiB, each redirected to
  by all that needs it before the next.
- **Metadata of snapshots.** The nodes above the leaves came to as much as the leaves
  with 23 snapshots, and are stored twice; and rule 3's share of a leaf came to 1/65
  where all of it was copied, with 64. Counting whole leaves four times costs nothing
  on the workstation (69.6 GiB net with either).
- **Data in several profiles**, also one with nothing in it yet; **RAID6** chunks on
  fewer devices; a **seed device**; a **balance** that made an extent look freed; and
  **metadata without room to grow** while btrfs reported gigabytes free.

First run on a real filesystem: a directory of 3.9 GiB with near-identical game
archives, and its copy in a read-only snapshot. 10 groups, 835.5 MiB retired for
60 MiB written. btrfs counted 775.5 MiB less data in use, just the net reported, and
768 KiB less metadata. Checksums, sizes, modes and times of all files were as before,
and the next run found nothing to do.

## 2026-12-30 moved or freed

Verification took an extent that a balance had moved for one that was
freed, and so did the limit on what `--copy-rest` writes before it sees space come free: a
balance between two groups let it be spent twice. Reading sysfs before and after would miss a
short one, but btrfs notifies whoever has `exclusive_operation` open when an operation ends.

## 2026-12-30 fewer, coarser rules for the ordinary dedupe

The planner had grown estimates that nobody could check by hand: how much of a source a
retirement may leave unused, shared out over its sources; the share of a leaf that a
stretch of neighbours pays for; a score for which two layouts of a large class to compare. Each
rule was switched off or replaced on models captured from two real machines and 22
generated ones.

- The **fragmentation bound** refuses next to nothing on real data. It stays, as the guard
  against shredded copies.
- **What a source leaves unused** was the only rule with weight: without any, 7 GiB more
  of 202, but 64 GiB instead of 9 that could be left unused. Now a file has to have a use for half of a
  source.
- **Metadata**: whole leaves for each extent refused every compressed file with
  snapshots, so leaves are still shared, but one by one, and only by what one round retires. Reviewers
  broke every looser way: shared among all that could be retired, a 4 KiB extent costs a leaf in
  every snapshot when its neighbours stay as sources; shared over a whole file, one large extent
  pays for leaves it isn't in, and again in each of its reflinks.
- **More than 32 layouts** occur nowhere, so any simple choice will do.
- **One sum for everything**, as copying has, refused compressed copies at another
  alignment, and took 14 rounds.
- **Without deferral** 0.2 to 2 % more is freed, but contiguous copies are given up for
  fragments.

Freed, pieces added, and what could be left unused:

| | before | after |
|---|---|---|
| workstation, `/nix/store` source-only | 29.5 GiB, -169, 1.8 GiB | 29.4 GiB, -404, 1.6 GiB |
| the same, store writable | 202.5 GiB, 5973, 9.4 GiB | 206.5 GiB, 3728, 29.8 GiB |
| backups, home directories | 148.3 GiB, 922, 1.7 GiB | 148.5 GiB, -169, 1.1 GiB |
| backups, system | 32.6 GiB, -171, 2.1 GiB | 32.7 GiB, -344, 5.3 GiB |
| all backups, 16M files | 426.4 GiB, 34460, 22.8 GiB | 437.1 GiB, -50077, 47.2 GiB |

Planning takes as long as before: 31 s for all backups.

Of the generated ones, disk images and rewritten copies lose 2 to 7 %: what is left of
an old extent is often equal to less than half of another. Versions of files that were
written in pieces of different sizes gain 6 to 12 %.

## 2026-12-30 the same for everything else

Three independent reviews of the whole tool looked for logic that is tighter than what is
known justifies; what was in doubt was tried on the workstation (6.5M symlinks, 656K
files to match) or on the backup array. What went, and what that costs:

- **A guess at the overflow uid**: a bug. Where it couldn't be read, 65534 was assumed, and
  files of different unknown owners could pass for one owner's. Such a run is refused.
- **An epoch for each group's extents, a second wait for deleted subvolumes, and a forecast of
  whether btrfs could make another metadata chunk.** If a balance ran at any time since the
  run began to apply, all of its retirements are unknown; what is still there after a commit remains;
  copying takes 128 MiB of free metadata.
- **Nine reasons for "it changed since the scan"** are one.
- **Shared fds for the walk**, with threads waiting for them and one that could go beyond. An
  eighth each is still 253 levels with a limit of 4096 open files.
- **The cap on blocks per content** (4096) was never reached. **Comparing offsets with the most
  equal blocks first** changed no result, and at a stretch of 16 KiB hit the work limit
  963 times instead of 812.
- **Files numbered in walk order** had to be sorted by inode again wherever it mattered, and
  threads had to wait for a slow one to keep them in order.
- **An index that shrinks** by a guess at what else the run will hold. Peak memory is the same,
  2.5 GiB on the workstation.
- **Reading in the order of checksums**: 100 and 102 s with cold caches on the array, by inode
  98 and 103 s.
- **Renewing cache entries**: they expire 30 days after they were learned.
- **A limit on the block hashes kept of one file**, a quarter of the room that is left. It was
  a guess at what is fair, and kept out the largest files, which cost the most to read again.
- **"These files share their data already", without root**: FIEMAP can't tell for sure.

Together some 1100 lines. On the workstation the run predicts the same 31.6 GB, in the same
time.

Tried and kept:

- **Eight threads for the walk**: one takes 11 s instead of 2, in a run of 26.
- **Metadata refusals that follow from each other** in one go: left to the planner's outer
  loop, a cascade takes over a minute.
- **Joining actions that continue each other** before pieces are counted: without, plans depend
  on the order of the walk.
- **The cache.** It did nothing on the workstation, and on the backups it saved 12% of the
  reading and 1.5% of the time (89 of 90 minutes, while large files still had a limit). But where
  most data is compressed, nothing else spares a run from reading all of it again, not even
  `--apply` right after a report. It holds only hints, so it can't make a run wrong.

## 2026-12-30 apply waited for single reads

An apply on a PCIe 5.0 SSD (btrfs on dm-crypt) read 115 MB/s, in 28,500 reads of 4 KiB a second.
98% of its time was in `FIDEDUPERANGE`, and in nearly all samples of its stack the
kernel's comparison was waiting for a page. It reads page by page, without readahead.
Preflight cost next to nothing.

Data not in the page cache, one call at a time, in MiB/s deduped:

| prefetched | 16 MiB calls | 128 KiB extents |
|---|---|---|
| nothing | 65 | 52 |
| the current call | 3,400 | 640 |
| 8 MiB ahead | | 2,200 |
| 32 MiB ahead | 3,200 | 2,900 |
| 128 MiB ahead | 3,200 | 1,400 |

So calls are prefetched as far as they start in the next 16 MiB. The whole program took 0.15 s
instead of 12.3 for four pairs of 128 MiB files, and 0.36 s instead of 2.65 for 2000 pairs of
64 KiB, each a group of its own.

- One `WILLNEED` for 16 MiB did little (87 MiB/s): the kernel cuts it to its readahead
  window, 4 MiB here, without saying so. Hence pieces of 1 MiB.
- Left out: four threads (4,200 MiB/s), and prefetching across groups, which would only help
  small ones. Neither is worth giving up that groups run strictly one after the other.

## 2026-12-31 `--copy-rest` finds its own directory

It used to require a DIR, which nearly always was one of the PATHs again. Now it takes the first
PATH that will do, and `--copy-rest=DIR` is for when none does. It isn't a plain flag because of
read-only snapshots: their files can share a copy, but it has to be made elsewhere, and giving
another PATH just for that would dedupe what is in it, too. The `=` is required, as the option would
otherwise take a PATH for DIR.

## 2026-12-31 output for those who haven't read the manual

Two readers who knew btrfs, but not clarified, got the output of seven runs and nothing else.
Independently they stumbled over the same things, worst first:

- "and 1 more range" stood for a file in a snapshot. Both would have approved a plan without
  knowing that it changes files there. Now every file is named or counted.
- "no remaps confirmed", "uncertain: 4 MiB of file data": one feared for the contents.
- "227.9 MiB duplicated" was taken for what could be gained, but it counts every copy.
- "Retire", "allocation" and "source-only" are words of the code. They stay in JSON.
- "None may be a destination (source-only, preallocated or shared)" gave three reasons for one.
  The `unretired` record now has it in `detail` (schema 12).

A third reader, given the new output, saw at once that snapshots change, and that contents don't.

Long paths aren't shortened: which files are concerned is the point of the list, and what is left
out could be where they differ. One path to a line, they can be compared, and copied.

## 2026-12-31 the order in which copying tries extents

Of two near-copies, 96 and 80 MiB with 72 in common, `--copy-rest` retired the larger and wrote
24 MiB, where retiring the smaller gains the same 72 MiB for 8. The largest go first, as in
ordinary rounds. Other orders for the rounds that copy, on models captured from real filesystems and on
generated ones, with random orders to show how much any order matters:

| net gain / written, GiB | workstation | backups, system | backups, home directories | generated, 10 that copy |
|---|---|---|---|---|
| largest first (as is) | 2.81 / 0.85 | 19.70 / 1.88 | 21.52 / 1.51 | 1.30 / 0.30 |
| smallest first | 2.81 / 0.85 | 19.01 / 1.74 | 21.49 / 1.51 | 1.30 / 0.27 |
| most freed per byte written | 2.79 / 0.80 | 19.22 / 1.67 | 21.57 / 1.49 | 1.30 / 0.27 |
| largest net gain | 2.79 / 0.80 | 19.72 / 1.82 | 21.57 / 1.50 | 1.30 / 0.29 |
| three random ones | 2.76–2.81 / 0.83–0.86 | 19.02–19.23 / 1.75–1.82 | 21.55–21.58 / 1.54–1.63 | 1.29–1.30 / 0.28–0.30 |

It stays. The pair is real, but the argument doesn't carry over to many small extents that each
share a part of a large one: smallest first loses 0.7 GiB on the backups. Only the largest net
gain is never clearly worse, and it isn't clearly better either: it would save at most 65 MiB of writes, once,
for a second rule and another pass over all candidates. The workstation had been deduped before,
and most of what it had left to copy was of one size, so it says little.

## 2026-12-31 mounts of the same filesystem are named

A hint naming them was dropped as excessive when `--filesystem` was removed. Then a backup server
with `@` on `/files` and `@backup` on `/files/backup` was deduped with `clarified /files`, and it
took a look at the mount table to see that 44 snapshots had been left out: "1 mount point" in the
summary doesn't say so, and comes after the scan. Now they are listed with the scope, before it.
Crossing them stays ruled out, as one PATH would mix read-only, ID-mapped and duplicate views.
