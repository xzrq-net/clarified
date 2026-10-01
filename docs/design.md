# clarified: design

A btrfs deduplication tool. Status: design v2, pre-implementation, after
adversarial review by GPT and a fresh Opus reviewer (findings folded in; the
rejected ones are listed at the end). Living document: update it when the design
changes.

## Objective

The user's bar: "a reasonably complete tool I'd use without asking wtf is this
feature here for", built as a showcase of strictly correct software: "there
should be no way to misuse it, given reasonable platform invariants."

In scope: whole-file and partial (extent-level) dedupe; scope from a subtree up
to a whole filesystem; root and unprivileged modes; a persistent cache; human
and JSONL output; report-only by default.

Out of scope: multiple filesystems per run, daemon/watch mode, scheduling,
defrag/recompression, hardlinking or deleting files, saved/replayable plans,
filesystems other than btrfs, converting zero-filled data to holes.

## Platform invariants we rely on

1. `FIDEDUPERANGE` remaps a range only after an in-kernel byte comparison done
   while holding both inode locks and `i_mmap_lock` (`fs/btrfs/reflink.c:943`,
   `fs/remap_range.c:334-352`, `-EBADE` on mismatch). **No bug in candidate
   finding, hashing, caching or planning can change file contents.** Everything
   else is optimization and policy layered over this ioctl.
2. Kernel metadata (file extent items, csums, backrefs) is self-consistent when
   read, and may be stale by the time we act. All metadata is a hint that
   concurrent activity can invalidate.
3. Root is not adversarial. Unprivileged users sharing the filesystem may be.
   While we run, they can rename, replace, reflink, snapshot (their own
   subvolumes), lease and modify files they control, and they can craft file
   contents and names.

## Properties

In priority order. Each is a promise the tests check.

- **P1 Content.** We never change file contents. Guaranteed by invariant 1: we
  write file data in no other way.
- **P2 Scope and side effects.**
  - Dedupe destinations are inodes *admitted* during this run's walk. A file is
    admitted when it is reached through the given paths, on the same mount,
    and is not excluded. Admission authorizes the inode, so a later rename out
    of scope does not revoke it. Hardlinks make path-based promises meaningless
    anyway.
  - Read-only subvolumes, read-only mounts and excluded paths are never
    destinations unless opted in.
  - We never open FIFOs, devices or sockets, never follow symlinks or cross
    mounts during the walk, and never trigger automounts.
  - We avoid atime updates where the kernel allows it (`O_NOATIME` needs
    ownership).
  - Known unavoidable side effects of a successful dedupe, documented in the
    user docs (the status block only shows mode, scope and enabled exceptions):
    - mtime and ctime are preserved;
    - `i_version` is bumped (NFS change attribute);
    - the inode item is rewritten, so the inode transid changes and
      incremental send / `find-new` see the file as changed;
    - a concurrent `btrfs send` of a destination subvolume fails with `EAGAIN`.
  - Reading a file breaks a write lease held on it. `O_NONBLOCK` keeps us from
    waiting, but the holder is still notified and must downgrade
    (`__break_lease`, `fs/locks.c:1734`).
- **P3 Retirement, not churn.**
  - We only plan dedupe that is predicted to *retire whole data allocations*:
    every reference to a destination allocation is redirected, and every such
    reference is admitted, modifiable and kernel-compatible with its source.
  - Before acting, we revalidate.
  - We never turn holes or preallocated ranges into references.
  - Races can still prevent retirement. When they do, we report it honestly; we
    do not promise it cannot happen.
- **P4 Truthful reporting.** We keep three quantities distinct:
  - *candidate* bytes (nominated by fingerprints, not yet compared);
  - *deduped* bytes (kernel compare succeeded and the remap was applied,
    computed from our own request arithmetic, never from `bytes_deduped`);
  - *retired* bytes (allocations observed to be gone afterwards; root only).

  Estimates are labelled as such, and anything unknown is reported as unknown.
- **P5 Convergence.** A second run with unchanged options and an unchanged
  sampling policy (pinned in the cache, reported in `run_started`) over an
  unchanged tree plans nothing. Planning iterates to a fixed point within a run,
  and range pairings the kernel has already rejected are remembered (see Cache).
  With `--no-cache`, a rejected pairing is re-tried once per run.
- **P6 Privacy.** By default no dedupe action pairs a source and a destination
  with different owners. A file whose owner reads as the overflow uid (an
  idmapped mount or user namespace with no mapping for its owner) takes no
  part in dedupe, even with `--cross-owner` (`unknown_owner`). Sharing is observable to each owner (FIEMAP `SHARED`,
  physical address changes), which would confirm that someone else holds
  identical content. Allocations that are *already* shared across owners, for
  example by a reflink followed by a chown, are outside our control: we promise
  no new disclosure, not the absence of existing sharing. `--cross-owner` opts
  in.

## Kernel facts that shape the design

Verified against `~/src/linux-7.2.5`. The minimum kernel is the one that
introduced `BTRFS_IOC_GET_CSUMS`. The tool checks for it at startup, along
with a supported csum algorithm, and refuses to run with a clear message
otherwise. There is no read-everything fallback mode.

**Dedupe ioctl**

- `bytes_deduped` is not trustworthy. With `REMAP_FILE_CAN_SHORTEN` (always
  set on the ioctl path), an unaligned length that doesn't end at destination
  EOF is silently rounded down, yet `bytes_deduped` reports the requested length
  (`generic_remap_check_len`, `remap_range.c:133`; `vfs_dedupe_file_range`).
- One call is capped at 1 GiB of length (`remap_range.c:530`). btrfs loops in
  16 MiB pieces internally (`reflink.c:20`, `:732`) and remaps item by item
  within a piece. A failed call can therefore leave part of its range
  remapped: 448 KiB was observed before an `EDQUOT`. Failed ranges count as
  *uncertain*.
- `RLIMIT_FSIZE` silently shortens a dedupe (`generic_write_check_limits`),
  and a call starting past the limit raises `SIGXFSZ`. The CLI raises the soft
  limit at startup; apply refuses calls past the current limit.
- `dest_count` above about 127 fails with `ENOMEM` (`fs/ioctl.c:428`).
  Per-destination status is separate from the top-level return; a source that
  shrank yields a top-level `EINVAL`.
- Alignment:
  - offsets must be block aligned;
  - the length must be block aligned unless both ranges end at their own EOF;
  - ranges must lie within EOF;
  - same-inode ranges must not overlap (`remap_range.c:40-100`).
- Refusals:
  - mismatched `NODATASUM` → `EINVAL` (`reflink.c:862`);
  - swapfile → `ETXTBSY`;
  - immutable destination → `EPERM`;
  - different superblocks → `EXDEV`;
  - destination mount read-only → `EROFS`;
  - qgroup limit → `EDQUOT`.
- Read-only subvolumes are *not* protected. The `EROFS` check skips dedupe
  (`reflink.c:848`), and the only guard is `EAGAIN` while a send uses the
  destination root (`reflink.c:720`).
- Destination permission (`may_dedupe_file`, `remap_range.c:416`): any one of
  `CAP_SYS_ADMIN`, opened for write, owner, or write permission. A read-only
  open is enough for owners and root. Owners can therefore dedupe into their own
  files inside read-only snapshots.
- Inline source extents are copied into the destination, not shared
  (`copy_inline_to_page`, `reflink.c:55`). This churns and saves nothing.

**Checksums, extents and backrefs**

- `BTRFS_IOC_GET_CSUMS` (`ioctl.c:5209`, uapi `btrfs.h:1103-1135`):
  - needs only a readable fd;
  - forces writeback of the range first;
  - returns per-range types (has-csums, zeroed = hole or prealloc, inline,
    compressed, nodatasum) plus native data csums for uncompressed regular
    extents;
  - csums the kernel can't find come back as zero bytes, indistinguishable
    from a real zero csum.
- Data csums are a function of the bytes only, with no address salt. The
  algorithm and size come from `BTRFS_IOC_FS_INFO`; `fs/btrfs/fs.c:12-17` lists
  them (crc32c, xxhash64, sha256, blake2b). crc32c and xxhash64 are not
  collision resistant and can be crafted.
- FIEMAP (unprivileged):
  - merges entries that are contiguous both logically and physically,
    regardless of extent boundaries (`fiemap.c:221`), so allocation identity is
    not observable;
  - `SHARED` is set when another inode or root, or the same inode at a
    different backref offset, references the allocation;
  - references with the same backref offset merge and do not set `SHARED`.
    This happens with prealloc tails of a written extent (`backref.c:268-327`);
  - for compressed extents it reports logical length, not allocation size;
  - delalloc ranges carry no sharing info, so use `FIEMAP_FLAG_SYNC`.
- `LOGICAL_INO_V2` (`CAP_SYS_ADMIN`):
  - needs `IGNORE_OFFSET` to return all refs of an allocation;
  - returns (inode, offset, root) only, with no lengths;
  - truncates at 16 MiB of output (`bytes_missing`, `elem_missed`);
  - returns `ENOENT` for allocations still in delayed refs, i.e. recent writes;
  - omits refs only from roots the cleaner is already dropping
    (`BTRFS_ROOT_DELETING`, `backref.c:620`). Deleted subvolumes the cleaner
    hasn't started on are still listed. Verify detects pending ones through
    orphan items in the root tree.
  - Truncated or `ENOENT` means *unknown*, never *complete*.
- `TREE_SEARCH_V2` needs `CAP_SYS_ADMIN`. `open_by_handle_at` needs
  `CAP_DAC_READ_SEARCH`. btrfs handles encode (root, inode, generation) and do
  not validate ancestry (`export.c:79`).
- `BTRFS_IOC_GET_SUBVOL_INFO` is unprivileged and reports read-only
  subvolumes.
- NOCOW (`FS_NOCOW_FL`, implies nodatasum): sharing forces later in-place
  writes to COW (`inode.c:1857`), defeating the reason the file is NOCOW.
- btrfs uses multigrain timestamps (`FS_MGTIME`, `super.c:2238`). Once ctime
  has been observed, the next change gets a distinct ctime. The inode transid
  is a transaction id, not a per-write counter (`inode.c:4307`).
- An open can stall up to `lease_break_time` (45 s) on a user-held write lease
  unless `O_NONBLOCK` is used (`fs/locks.c:1742`).
- btrfs in 7.2 has no fscrypt wiring, so encrypted files don't exist yet. Treat
  the `ENCRYPTED` csum type as unsupported if it ever appears.

## Modes

Chosen by probing, not by checking capabilities, because capabilities lie inside
user namespaces. Root mode needs both `CAP_SYS_ADMIN` (`TREE_SEARCH_V2`,
`LOGICAL_INO_V2`) and `CAP_DAC_READ_SEARCH` (`open_by_handle_at` on regular
files). The probe therefore runs a trivial tree search and also decodes a file
handle through the same permission path that regular-file reopen uses (not the
`O_DIRECTORY` route that namespaced `CAP_SYS_ADMIN` also unlocks,
`fs/fhandle.c:301-346`). Root mode applies only if both succeed; anything else
is unprivileged mode. The chosen mode is printed up front.

| | root | unprivileged |
|---|---|---|
| extent layout | file extent items (`TREE_SEARCH_V2`) | `GET_CSUMS` ranges + FIEMAP (`SYNC`) |
| reference census | `LOGICAL_INO_V2` + `IGNORE_OFFSET` | FIEMAP `SHARED` only |
| fingerprints | `GET_CSUMS`, else read | same |
| reopen for apply | `open_by_handle_at` | re-walk the admission path, verify identity |
| destinations | admitted, same owner as source | admitted, same owner as source, and owned or writable by the user |
| whole-file dedupe | yes | yes, if the destination has no `SHARED` and no `UNWRITTEN` range (including past EOF) |
| extent-level dedupe | yes | no: allocation identity is unobservable |
| retired bytes | observed | not observable; reported as unknown |

## Pipeline

```
walk → classify → fingerprint → nominate → confirm → plan ⟲ → [apply → verify] → report
                       ↕ cache
```

Every stage emits events (see Output). The human and JSONL renderers consume the
same stream.

### Walk

- Resolve each PATH argument once, normally (symlinks in user-typed paths are
  the user's choice), and print the resolved paths. All of them must be on one
  btrfs filesystem (same fsid). `--filesystem` scope is described under Scope.
- Walk the tree iteratively, keeping one directory fd per depth level. Directories
  deeper than the fd budget are skipped with a diagnostic, never silently.
- Pin every entry first with `openat2(parent, name, O_PATH | O_NOFOLLOW)` and
  resolve flags `RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV`.
  `O_PATH` bypasses the driver's open handler (`fs/open.c:898`); any other open
  of a device would run the handler before we could check the type.
- Classify the pinned fd with `statx`, for regular files too:
  - the type;
  - `STATX_MNT_ID_UNIQUE` equal to the walk's mount (bind-mounted files are not
    admitted);
  - attributes.

  The initial PATH arguments get the same treatment.
- Only then reopen the pinned inode for I/O:
  - regular files through `/proc/self/fd/N` with
    `O_RDONLY | O_NONBLOCK | O_NOATIME` (dropping `O_NOATIME` when we aren't
    the owner). `O_NONBLOCK` avoids stalling on lease breaks;
  - directories with `O_DIRECTORY`, which fails with `ENOTDIR` before any open
    handler runs.

  Anything else is never opened for I/O. Subvolume boundaries are crossed
  freely.
- Identity is (subvolume id, inode number, inode generation). Hardlinks collapse
  to one identity, displayed under the first path seen. statx doesn't expose
  the generation; `name_to_handle_at` is unprivileged and the btrfs handle
  carries it.
- ioctls fail with `EBADF` on `O_PATH` fds. Flags (NOCOW), `GET_SUBVOL_INFO`
  and `GET_CSUMS` therefore run on the reopened regular-file fd, and
  classification completes after the reopen.
- Walk details settled during implementation:
  - **Directories** are reopened as `"."` relative to their pin rather than
    through `/proc`. This needs search permission; a readable but unsearchable
    directory yields one `permission_denied` diagnostic, and it loses nothing,
    because its entries couldn't be pinned anyway.
  - **Snapshot placeholders** (the empty stand-in directory left where a nested
    subvolume was, ino 2, no `STATX_SUBVOL`) are skipped silently.
  - **Excludes** match pinned inodes by `(subvol, ino)` on the scope's
    filesystem (`sys::fs_key`), not by path prefix, so excluding a file
    excludes all of its hardlinks. Excludes on another filesystem never
    match. A PATH at or under an
    exclude is an error. An exclude the walk never reaches produces an
    `exclude_unreached` warning.
  - **Swapfiles** are found via `/proc/swaps`, because no inode flag marks
    them. A missed swapfile can only be NOCOW, so it needs `--include-nocow`,
    and apply's `ETXTBSY` skip still catches it.
  - **Unreadable files** take neither role (`unreadable`).
  - A hardlinked inode takes the role of the first path it was reached
    through.
  - **Scope is evaluated when an entry is reached.** A directory renamed out of
    scope mid-walk is still walked through its held fd, and its entries are
    admitted. This is not an authorization boundary against the user doing the
    renaming: anyone who can move an entry out of scope, or move a file into a
    directory, can equally move it into scope. Data safety rests on P1, P6
    (same owner by default) and roles, not on path scope.
- `NODATASUM` without NOCOW (files created under `-o nodatasum`) is invisible
  to `FS_IOC_GETFLAGS`. It is detected from `GET_CSUMS` (one `NoDataSum` range)
  in both modes.
- **Read-only mounts elsewhere.** Mounts are listed once, when the scope is
  resolved (`listmount` + `statmount`), and the read-only ones on this
  superblock are kept. A file at or under the root of such a mount is
  source-only (`readonly_mount_elsewhere`) unless `--modify-readonly` is
  given; a bind-mounted file counts too.
  - A read-only mount whose root can't be identified (hidden by another mount,
    mount point unreachable) makes *every* file source-only, with a warning
    naming the mount. We can't tell which files it shows, so protecting all of
    them is the only safe answer.
  - Limits: mounts in other mount namespaces are invisible, mounts and
    remounts after resolution are missed, and apply doesn't re-check.
  - `statmount` and `listmount` (Linux 6.8+) are hard requirements. If they are
    unavailable (for example refused by a seccomp filter), the run exits 1
    naming the syscall. A non-btrfs PATH is detected with `fstatfs` first, so
    it still exits 2.
- Classification:
  - **Neither role:**
    - excluded paths;
    - swapfiles;
    - NOCOW files without `--include-nocow`;
    - inline extents;
    - the tool's own cache and lock files.
  - **Source only:**
    - immutable, append-only and fs-verity files;
    - files in read-only subvolumes or on read-only mounts (without
      `--modify-readonly` in the subvolume case);
    - files not owned by and not writable by the user (unprivileged mode).
  - **Pair compatibility:** source and destination must agree on `NODATASUM`,
    and must have the same owner unless `--cross-owner` is given.

### Fingerprint

- **One block hash domain.** The native btrfs data csum of each logical block:
  - from `GET_CSUMS` for uncompressed checksummed extents;
  - computed by reading for everything else: compressed data (decompressed
    bytes), nodatasum data, and csums that came back zero.

  Compressed and uncompressed copies of the same data therefore match without
  reading the uncompressed side.
- **Block classes.**
  - Holes and prealloc are marked as such and never matched. `GET_CSUMS`
    reports both as `Zeroed`; FIEMAP's `UNWRITTEN` flag tells them apart and
    also reveals prealloc past EOF.
  - All-zero data blocks are ordinary data. They are only left out of the
    sample index, where they would form a giant bucket.
  - The EOF partial block is hashed by reading exactly the bytes before EOF,
    without padding. Its stored csum covers the entire sector: fresh writes
    zero-pad it, but shrinking a persisted regular extent can retain old nonzero
    bytes beyond EOF. Identical readable files can therefore have different
    stored EOF csums. Rewriting that sector zero-pads its tail again. Verified
    for all four algorithms by `tests/vm/csum.rs`; see `extent_writepage` in
    `fs/btrfs/extent_io.c` and `btrfs_truncate_inode_items` in
    `fs/btrfs/inode-item.c` (kernel 7.2.5).
- **Snapshot-heavy trees.**
  - A file laid out exactly like one already fingerprinted in the run gets no
    cache record of its own; it takes its digest from that file every run.
    Such copies, and files whose fingerprint comes from the cache, aren't
    reopened at the fingerprint step. The survey re-checks size, mtime and
    ctime after reading the layout.
  - Partial matching reuses the whole-file survey instead of surveying long
    files again.
  - Files in read-only subvolumes skip the per-file FIEMAP write wait, but
    only when the filesystem sync after the walk succeeded. That sync covers
    every earlier write, and any later write bumps mtime/ctime even through
    an fd opened before the subvolume became read-only
    (`btrfs_write_check`). Every later use of the layout re-checks those
    times. Read-write files still wait.
- **Shortcut for snapshot-heavy trees** (root mode, datasum files only). Files
  whose extent layout is identical are already shared and are fingerprinted
  once. Identical means the same disk addresses *and* the same extent item
  generations. Unprivileged mode can't use the shortcut, because FIEMAP
  physical addresses are reused after frees, and NOCOW/nodatasum data can be
  overwritten in place. Checksummed data never is (`can_nocow_file_extent`).
- **Change bracketing.** We `statx` before and after fingerprinting and keep the
  result only if size, mtime and ctime are unchanged. Multigrain timestamps make
  this sound for ordinary writes. The inode transid is deliberately not part
  of the marker: tree search sees it only after btrfs flushes delayed inode
  updates, and our own dedupes change it.
  - Known limits:
    - **Direct-IO overwrites.** They stamp ctime before their data is flushed
      (`fs/btrfs/direct-io.c:874`, `file.c:1062`). A bracket that lands in that
      window can keep a stale fingerprint. Only files the racer can write are
      affected, and the kernel compare still protects content.
    - **FIEMAP stalls.** FIEMAP takes the inode lock shared, and the wait
      can't be interrupted. A buffered writer whose source buffer is backed by
      FUSE could stall the scan (not reproduced).

### Nominate

Nomination hands the planner equal content as `EqualRun` classes: members at
given offsets, all equal over a given length. An N-file whole-file group is a
single class. The planner links classes of up to 16 members all-pairs, and
larger classes as two stars whose hubs are chosen independently of walk order
(see "Runs handed to the planner" below), so edges stay linear. The planner
does not close equality across separate classes.

- **Whole-file.** Group by (size, `NODATASUM`, owner unless `--cross-owner`),
  then by the sequence of block hashes.
- **Extent-level (root)** — `src/extent`, a pure module; its header lists the
  numbered invariants.
  - **Sampling.** Index only blocks whose native csum falls in a
    deterministic 1-in-M sample (all-zero blocks excluded), so runs are
    reproducible and P5 holds. Per file, retained occurrences of a hash are
    spaced at least `--min-size` apart, so short-period data still matches.
  - **Seeds.** Each bucket links its occurrences as a star around a hub, plus
    each member to its predecessor, so seeds are linear in bucket size. Seeds
    are extended in both directions block by block while hashes match, with
    neighbour hashes fetched on demand. Zero blocks extend a match; holes and
    prealloc stop it.
  - **Output is classes, not pairs**, because the planner treats each class
    as a star and does not close equality across classes.
    - Connected matches become classes over their common intervals; nested
      intervals give several classes.
    - Periodic data within one file becomes classes of tiles.
    - `--min-size` filters *maximal* matches. Slices the planner composes from
      them may be shorter; the planner's fragmentation bound governs those.
  - **Gap bridging.** A run of at least `--min-size` anchors bridging along
    its diagonal (file pair and offset delta) in both directions, across up
    to `ceil(min_size / block)` consecutive mismatching blocks. Equal segments
    between them enter the class output even when shorter than `--min-size`.
    - This is what retires diverged clones: a VM image copied and then
      rewritten in scattered places. A 512 MiB clone with 1% of its blocks
      rewritten retires completely.
    - A gap-limit stop is the documented boundary of the promise, not a loss.
      Budget and capacity stops are losses (`work_limit`, `memory_limit`).
    - Selection uncertainty is attributed only to divergence an emitted run
      doesn't explain, so clean clones report none.
    - Sampling policy v6.
  - **Work bounds.** Lookups are charged against an allowance proportional to
    *written* blocks (at most 24× written blocks), so holes and sparse files
    can't inflate the budget. Extension is round-robin. Buckets beyond a
    backstop cap, and per-file occurrence caps, are reported as coverage loss.
  - **Changes during a run.** A file that changes or vanishes during lookups
    invalidates only its own seeds; its bucket neighbours are re-linked.
  - **Policy.** M is chosen on the first run from a memory budget and pinned in
    the cache, so it doesn't drift with free RAM; `run_started` reports it. If
    the budget can no longer hold the pinned M, M is re-pinned coarser with a
    warning (see Exit codes). P5 holds only for runs without capacity loss.
  - **Coverage.** The coverage figure is a probability for non-adversarial
    content, counted per distinct sampled hash (repeated identical blocks share
    one sampling decision). Crafted content gets no probabilistic guarantee.
    Decoy members (blocks scrambled across lower-ordered files) can hide a pair,
    and that uncertainty is reported with a loss bound rather than silently.
  - **Confirmation gate.** Candidates turn into planner input only through
    confirmation (a `Confirmed` value with a private constructor). The confirm
    digest provider is trusted.
  - **Integration** (`src/scan/partial.rs`). Runs in root mode unless
    `--whole-files` is given, after whole-file nomination.
    1. Survey every file at least `--min-size` long.
    2. Find *mirrors*: files whose identified layout is exactly another's
       (reflinks, unchanged snapshot copies). Only one of each set is
       matched; the rest follow it.
    3. Stream only data spans; holes are counts. Lookups use cached 256-block
       windows (one `GET_CSUMS` call, or reads for compressed, nodatasum,
       zero-csum and EOF blocks). Each stream and window fill is bracketed by
       the content marker.
    4. Post-process classes: drop those with no possible destination, drop
       those that restate a whole-file class, and cut sub-ranges where every
       member already shares bytes. The cut is what lets a converged second
       run read nothing.
    5. Triage (census before confirm), then confirm, splitting classes by
       digest.
    - Whole-file classes stay in the same model as an exact special case (no
      sampling, no minimum size). Retirement is counted per allocation, so a
      twice-stated equality never double-counts.
    - **Runs handed to the planner** (`runs_of`) depend on class size:
      - up to 16 copies: one run, which the planner plans all-pairs;
      - up to 32 groups of copies referencing distinct bytes: linear pairwise
        links (mirrors don't count toward the limit);
      - beyond that: one run. The planner splits it by `Compat`; parts of up
        to 16 members get all pairs. Larger parts are grouped by layout
        (which allocation bytes each block references), so twins such as a
        file and its reflink are always treated alike and file ids never
        enter a choice.
        - Two hub groups: the first is the best by a layout-only score (a
          copy the fragmentation bound accepts, then the most blocks in
          never-retirable allocations, then the most written blocks, then
          retirement order). The second is the group whose written blocks
          differ most from the first's.
        - Every member takes both hub groups, other than its own, as
          sources, through one representative each.
        - Hubs are re-chosen every round, so a retirement in round 0 can't
          leave copies sourceless. Reported as `class_size_limit`, which
        makes coverage *limited*; P5 is not promised there.
    - Files that become mirrors after apply stop being streamed. A mirror
      holds exactly its representative's bytes, so no equality is lost except
      under caps, which already make coverage limited.
    - The matcher extends each pair up to 256 steps per turn, so the lookup
      window cache doesn't thrash with thousands of concurrently extending
      pairs.
  - **Memory budget.** A quarter of the smaller of RAM and the cgroup's
    `memory.max`, clamped to 256 MiB–16 GiB, at a measured 256 B per index
    entry (123–163 B observed at peak). Member layouts count against it at
    256 B per extent; files past the budget are left out with a
    `memory_limit` warning. M follows from the budget and the filesystem's
    used bytes, and is pinned with the caps (sampling policy v5).
    - `--min-size` is not pinned: it is a user option, and P5 already assumes
      unchanged options.
    - The status block states the detection probability, for example "a
      128 KiB match of distinct blocks is found with ≥ 64%".

### Confirm

Weak csums (crc32c, xxhash64) can be crafted to collide. A crafted member could
then join a group, win the source rank, and turn every real dedupe into `EBADE`.

- When the filesystem's csum algorithm is not collision resistant, nominated
  ranges are confirmed by reading and comparing a keyed BLAKE3 hash before
  planning. This reads only candidates, and only their data spans, since
  sparseness is already equal within a class. The kernel compare that follows
  then mostly hits the page cache.
- sha256 and blake2b filesystems skip confirmation for whole-file classes.
  Extent classes are always confirmed: on strong csums by re-deriving native
  csums over the range (which reads compressed blocks).
- The confirm key lives in the 0600 cache, so confirm digests can be reused
  across runs while the content marker is unchanged.
- **Census before confirm.** The scan runs survey → fingerprint → nominate →
  provisional plan (which takes the census once per allocation) → confirm →
  final model. A class is left unread only if every one of its allocations is
  pinned in a way no choice of sources can change: a source-only or
  preallocated reference, or an incomplete census. Such classes are reported
  as unretired with `equality: unconfirmed`. Skipping any class the provisional
  plan didn't act on would be wrong: a crafted case showed it can permanently
  hide a real retirement.
- Report-only output marks unconfirmed candidates as such, if any remain.

### Plan

**Model.**

- An *allocation* is identified by (disk_bytenr, disk_num_bytes, extent item
  generation).
- Its *references* are file ranges (root, inode, file offset, extent offset,
  length). Root mode gets these from tree search; `LOGICAL_INO_V2` supplies the
  census, and tree search the lengths.
- An *action* redirects one destination file range to a source file range with
  equal content.
- A *retirement group* is the set of actions that together redirect every
  reference to one destination allocation.

**Census input.** An allocation's census is one of three forms:
- `Listed`: root mode. The `LOGICAL_INO_V2` refs, resolved to (file, offset)
  or `Outside`. The planner derives completeness itself: the list must match
  the model's references exactly, with nothing `Outside`.
- `Unknown`: the census was truncated or returned `ENOENT`.
- `AssertedUnshared`: unprivileged mode, from FIEMAP showing no `SHARED`. Once
  a planned remap shares such an allocation, later rounds no longer treat it as
  complete.

Malformed model input is never fatal. The offending file, run or rejection is
dropped with a diagnostic, always in the direction of planning less.

**Rules.**

1. A destination allocation is planned only if:
   - its census is complete (not truncated, not `ENOENT`). Refs from roots
     the cleaner is already dropping are omitted, and they don't matter: they
     disappear when the cleaner finishes, so retirement is only delayed, and
     verify reports that case as `pending`. Deleted subvolumes the cleaner
     hasn't started on still appear in the census as `Outside`, so their
     allocations are not planned (the safe direction);
   - every reference is admitted, a permitted destination and pair-compatible;
   - every reference range is covered by confirmed runs, with no hole or
     prealloc range on either side of any action.

   Unprivileged whole-file mode replaces the census with: no `SHARED`, no
   `UNWRITTEN` anywhere in the file, and the whole file covered.
2. No allocation is both retired and used as a source within one plan round.
3. Source choice is greedy, not optimal.
   - **Retirement order.** Allocations are tried for retirement least efficient
     first: fewest logical blocks served per disk byte. Ties go to the larger
     allocation, then the higher model index. Builders list allocations in
     `disk_bytenr` order, so ties keep the lower address.
   - **Source preference.** At each block, the planner prefers a source whose
     allocation stays anyway, then the longest reach.
   - **Fragmentation bound** (`src/plan/fragmentation.rs`). The bound is
     judged per *stretch*: a run of adjacent destination blocks that all
     reference the allocation being retired. Pieces are counted
     *physically*: a run referencing consecutive bytes of one allocation is
     one piece, however many source files supply it. After the remap, a
     stretch may be in at most `max(current pieces, 1 + ceil((L − block) /
     128 KiB))` pieces, where L is the stretch's length.
     - Ordinary compressed sources therefore pass.
     - Diverged clones pass too: each rewritten block cuts the clone into
       short stretches, and each stretch is judged on its own growth.
     - A second, per-file rule caps growth: the pieces gained, summed over a
       destination file's stretches in a group, may not exceed
       `ceil(footprint / 128 KiB)`, the extent-boundary density of an
       ordinary compressed copy. This refuses a deliberately fragmented
       source even when every stretch is short (for example every third
       block rewritten, with a source in 4 KiB allocations).
     - The planner prefers the fewest pieces whenever a contiguous source
       exists.
     - Stretches lined up adversarially so that each straddles a compressed
       source's 128 KiB extent boundary can still be refused. That is a
       missed opportunity, never a wrong action.
   - The bound is evaluated before splitting into actions, so splitting can't
     bypass it. When the bound refuses, the planner retries with the fewest
     possible pieces. This also stops an attacker from steering victims onto a
     deliberately fragmented copy. A retirement that would increase a
   destination's pieces is deferred to the end of its round, when it would pin
   at least as many source bytes as it retires, so the less fragmenting
   alternative goes first.
   - Each round starts by marking allocations that can't be retired even on
     their own as "stays anyway"; sources are preferred among those.
   - A block can still be remapped in two rounds (about 2.5% of random worlds).
     Avoiding that in general needs lookahead, which is not worth the cost.
4. Ranges are block aligned, except a final range ending at both files' EOF.
5. Ranges whose source and destination already map the same disk bytes are not
   planned. This follows from rule 2.
6. Pairs carrying cached rejection evidence (kernel `DIFFERS` under the same
   content markers) are not planned.
7. **Fixed point.** The planner applies its plan to an in-memory model and
   replans until no new action appears, so a single run converges (P5).
8. **Predicted retired bytes** are the sum of planned destination allocation
   sizes. Unprivileged mode reports logical bytes, labelled as such, because
   compressed allocation sizes aren't observable there.

The planner is a pure function over the model. Property tests derive
post-remap references independently, by simulating the remap, and check
retirement, P5 (plan → simulate → plan is empty) and the rules.

### Apply

- Take the per-filesystem run lock (see Cache) for the duration of apply.
- Process one retirement group at a time.
  1. **Preflight the whole group.** Reopen every source and destination (by
     handle, or by re-walking the admission path and verifying identity).
     Re-read both sides' extent mappings. In root mode, re-run the census.
     Re-check policy attributes: owner, NOCOW, immutable, subvolume read-only,
     mount read-only. Any mismatch cancels the group, with a reason. Attribute
     changes in the window between preflight and the ioctl are not covered;
     the docs state this. Groups from round 1 onward may rely on sharing that
     round 0 created. Preflight compares against the mappings the plan
     expects, which include that sharing; it must not reject FIEMAP `SHARED`
     that it caused itself.
  2. Issue `FIDEDUPERANGE` in chunks of at most 16 MiB and at most 64
     destinations per call.
  3. On the first failure, stop the group. Earlier actions in the group stay
     `ok`, because their calls succeeded. The group counts as failed, and its
     allocation is reported as still present.
- Outcomes:
  - `FILE_DEDUPE_RANGE_DIFFERS` → reported as `different`, never as "file
    changed", because inequality doesn't reveal its cause. Rejection evidence
    is recorded.
  - Skip the group, with a reason: `EAGAIN` (send in progress), `EPERM`,
    `ETXTBSY`, `EINVAL`, `EDQUOT`.
  - Stop the run: `EIO`, `ENOSPC`, `EROFS`, `ENOMEM`, and any errno not
    listed. Preflight `EIO`, `ENOMEM` and `EUCLEAN` also stop the run.
  - Preflight compares size, mtime and ctime. Renaming, chmod or chattr on a
    file bumps its ctime, so they cancel the group as `changed`, even in root
    mode. A rename of a parent directory does not.
- SIGINT and SIGTERM: finish the current call, stop, verify what was done,
  save the cache, report, exit 1. Interruption at any point is content-safe.
  - The handlers only set a flag and reset both signals to their default, so
    a second signal kills at once.
  - `SA_RESTART` keeps dedupe calls from failing with `EINTR`.
  - With `--apply`, the run lock is taken *before* the scan, so a held lock
    fails fast and no other apply changes the tree under the scan.
    Report-only runs never take the lock.

### Verify

- *Deduped* bytes come from the successful calls' request arithmetic, counting
  only block-aligned requests. The kernel can silently shorten an EOF tail
  request, even to zero, if the destination grew. Tails therefore count only
  when verify observes the tail block shared; otherwise they are reported as
  `uncertain`.
- *Retired* bytes (root only) are planned destination allocations whose extent
  item is gone, or whose generation changed because the address was reused.
  Verify first commits with `syncfs`, which also writes back all dirty data on
  the filesystem.
- Allocations held only by subvolumes pending deletion are reported as
  `pending`.
- Unprivileged mode reports retired bytes as unknown.
- Later observations are reported separately from the ioctl outcome. For
  example, a source rewritten after our remap does not turn a success into a
  failure.

## Scope

- **Default.** The trees under the PATH arguments, crossing subvolumes but not
  mounts.
- **`--filesystem` (root only).** Every subvolume of the filesystem containing
  the single PATH, including subvolumes that aren't mounted. This is an
  explicit grant of filesystem-wide destination authority, which is why a plain
  path never expands to it. Unprivileged runs and anything other than exactly
  one PATH are usage errors (exit 2).
  - **Private mount copy.** The walk goes through
    `open_tree_attr(OPEN_TREE_CLONE)` of PATH's mount with the idmap cleared:
    the same superblock, but no submounts and no propagation (anonymous
    namespace, `fs/pnode.c:268`), with real owners visible.
  - **Walk by path.** The top-level subvolume's root (5, 256) is opened by
    handle through the copy, and everything is walked *by path* from there with
    the usual pin/classify/reopen rules. Nested subvolumes are reached as
    directories, and excludes are checked when an entry is reached, exactly as
    in path scope. Directories hidden by other mounts are part of the
    filesystem, so they are walked.
  - **Reporting.** The root-tree listing (ROOT_ITEM, ROOT_BACKREF, orphan
    items) is used only for reporting:
    - deleted subvolumes (orphan item or refs == 0) are `pending_deletion`
      at start;
    - after the walk, every subvolume whose root wasn't reached is reported
      as `vanished` (deleted since), `excluded` (its links place it under an
      exclude), or `unreached_subvolume` (a warning: coverage incomplete).

    A torn read of the links can therefore only change how a subvolume is
    reported, never what is admitted. INODE_REF chains are used only for the
    `fs:/…` display paths.
  - **Fixed mount flags.** The copy's flags are set at creation, so a later
    `remount,bind,ro` of PATH's mount isn't seen. A subvolume (or subtree)
    mounted read-only elsewhere is source-only (`readonly_mount_elsewhere`,
    see Walk) unless `--modify-readonly` is given.
  - **Concurrent renames.** Reach-time semantics are not a guarantee against
    them. A directory read through a held fd can have entries moved into it
    from inside an excluded directory, the same as in path scope. Only someone
    with write access inside the excluded directory can do that, and they
    could just as well move the entry out.
- **`--exclude PATH`** (repeatable) removes a subtree from both roles.

## Cache

The cache holds hints only. It is never an input to correctness or
authorization. A wrong entry costs a wasted compare, a missed opportunity, or a
skipped retry.

- **Location.** Root uses `/var/cache/clarified/`; users use
  `$XDG_CACHE_HOME/clarified/`, defaulting to `$HOME/.cache/clarified/`.
  There is one file per filesystem uuid. There is no path flag, so the tool can never be pointed at an arbitrary file to
  overwrite; `--no-cache` disables it. Root requires `/var/cache` to exist;
  missing user cache parents are created with mode 0700.
- **Trust check**, descriptor-based, applied before reading and before writing:
  - the cache directory and every ancestor are owned by root or the effective
    user and are not group- or world-writable (sticky-bit directories are not
    accepted);
  - the cache directory is owned by the effective user with mode 0700, and its
    files are regular, owned by the effective user, mode 0600, with a single
    link, because the cache holds content hashes of other users' files;
  - ancestors reached through different mounts are told apart by unique mount
    id, so binding a directory onto its own child can't end the check early;
  - temporary files are created with `O_EXCL` and installed by rename after
    file fsync, followed by directory fsync. Temp names include the filesystem
    UUID; the next lock holder removes that UUID's stale temps with `unlinkat`.

  A failed check prints a warning and the run proceeds uncached. An existing
  file without our magic header is never replaced, except an empty regular
  file owned by the user (for example after `: > cache` to reset it).
  - **User caches only** (root's `/var/cache` and the run lock stay strict):
    - symlinks in the path that are owned by root or the effective user are
      resolved step by step, with the same checks on the target chain;
    - directories writable by the effective user's own group (`gid == egid`,
      user-private-group distros with umask 002) are accepted. An
      unprivileged cache holds only hashes of files the user can already
      read, so the worst a group-mate can do is poison hints, which costs
      work, never data.
- **Locks.** A separate lock file, `<uuid>.cache.lock`, is never renamed and is held
  while reading and writing the cache. The run lock for apply lives at
  `/run/clarified/<uuid>.lock` (root) or `$XDG_RUNTIME_DIR/clarified/` (user).
  - The path must be absolute, free of symlinks and `..`.
  - Each ancestor must pass the same trust check as the cache.
  - The lock is taken with `LOCK_NB`, so a held lock fails immediately: an
    apply can run for hours, and waiting would just fail later.
- **Per-file content.**
  - identity;
  - content marker: size, mtime and ctime, taken from the change bracketing;
  - whole-file block hash sequence digest;
  - sampled block hashes, with the sampling policy that produced them (entries
    sampled more coarsely than the current run needs are refreshed).
- **Hints.** A fingerprint (and its confirm digest) is used only when
  identity, content marker and nodatasum all match. The file is still reopened
  and its marker re-checked after the layout read.
- **Rejection evidence.** For each kernel `DIFFERS`: both identities, both
  content markers, both offsets and the compared length. It suppresses every
  block pairing inside that window at that alignment, including equal
  sub-ranges (needed for convergence), and only while both markers are
  unchanged. A rejection also drops both files' cached hints, so a poisoned or
  stale hint is corrected on the next run.
- **Format** (`src/cache/format.rs` is the byte-level contract).
  - Explicit little-endian fields and versioned sections, with a BLAKE3 trailer
    that catches corruption, not tampering; the trust check covers tampering.
  - Files are capped at 1 GiB, and every length is checked against the file
    size before record allocation. Save removes invalid/expired entries, then
    evicts the oldest entries across fingerprints and rejections until it fits.
    Invalid and capacity-evicted record counts are reported by `SaveReport`.
  - For v1, length and BLAKE3 are verified before interpreting the filesystem
    UUID, so header corruption is recoverable. A recognizable but corrupt
    cache is reported and may be replaced. A file of
    an unknown version, or with unknown sections, is ignored and never
    overwritten, so a newer tool's pinned policy survives an older one.
  - Format v2 adds section 3, the pinned sampling policy (version, M and the
    caps). Format v3 adds section 5, range confirmation digests keyed by
    (identity, marker, offset, length). These are used only under the same
    marker and key, and dropped when a file is seen with a new marker or named
    in a rejection.
  - Format v4 adds per-file block hashes: the native csums of blocks that can
    only be hashed by reading them (compressed, nodatasum, missing stored
    csum, partial EOF), keyed by identity, content marker and nodatasum.
    - They are content hashes, so they don't depend on the sampling policy
      or `--min-size`.
    - They replace reads only. Each run still asks `GET_CSUMS` for the file's
      structure and still brackets with the marker, so the matcher sees the
      same stream.
    - Strong-csum confirmation never uses them; weak-csum confirmation reads
      the bytes anyway.
    - In-run memory for them is capped at 256 MiB; files past the cap are read
      again.
  - Format v5 adds the filesystem's csum type and sector size to the header.
    `btrfstune --csum` changes the csum type under the same fsid without
    touching inode times. On a mismatch, or when loading v1–v4 (which don't
    record it), every csum-derived record (fingerprints, range digests, block
    hashes) is dropped, costing a one-time re-read. Rejections, the pinned
    policy and the confirm key are kept.
  - Eviction when over the 1 GiB cap removes block hashes first regardless of
    age, then fingerprints and range digests oldest first, and rejections
    last, so P5's remembered rejections outlive bulk hints.
  - The in-run block-hash memo budget counts allocated capacity and is checked
    every 4096 blocks; one vector reallocation can briefly exceed it.
  - Older formats are read and migrated.
  - An older pinned policy, or this version with other caps, is superseded and
    re-pinned with a notice. Only a *newer* policy write-protects the cache,
    and the warning says to use that version or delete the file.
- **Expiry and hint lifetime.**
  - `last_seen` is the time a run last *derived* a record: it read the file to
    fingerprint it, or recorded a kernel verdict.
  - Using a record as a hint never renews it. Records 30 days old or more stop
    being used as hints at load and are dropped on save, so a wrong hint
    (including one that wrongly keeps equal files apart, which no kernel
    verdict would ever correct) lives at most 30 days.
  - Confirm digests live and die with their fingerprint entry.
  - Rejections are dated when recorded and never renewed, so a rejected
    pairing is retried after 30 days.
- **Save timing.** The cache is saved before any reporting, planning or apply
  error propagates. A broken output pipe therefore doesn't discard a scan's
  fingerprints or an apply's rejections.
- **Own files.** This filesystem's cache file and cache lock take neither
  role, but only when this run holds the cache. Caches of other filesystems in
  the same directory are not excluded. Under `--no-cache`, or when another run holds
  the lock, they can't be identified reliably. Deduping them is content-safe.

## CLI

```
clarified [OPTIONS] PATH...

  --apply          perform dedupe (default: report only)
  --json           JSONL events on stdout instead of human output
  --whole-files    skip extent-level matching
  --min-size SIZE  smallest partial match (default 128K)
  --filesystem     scope is the entire filesystem containing PATH (root)
  --exclude PATH   leave a subtree untouched (repeatable)
  --modify-readonly  allow modifying files in read-only subvolumes
  --cross-owner      allow sharing data between files of different owners
  --include-nocow    include NOCOW files (sharing makes their writes COW)
  --no-cache       neither read nor write the cache
  -v               list per-file skips and reasons
```

The human output starts with a status block:

- `REPORT ONLY` or `APPLYING`;
- the filesystem uuid and csum algorithm;
- the mode and what it implies;
- the scope: paths, subvolumes, which ones are source-only and why;
- the active policies;
- the cache path and entry count;
- notable warnings, such as qgroups being enabled (each dedupe has an
  accounting cost) or a read-only mount in scope.

Then progress on stderr, the plan, and the results. Filenames are printed with
control characters escaped.

Discovery reads use `posix_fadvise(NOREUSE)`, so streaming through the
filesystem doesn't push useful pages out of the cache. Confirmed candidates are
left cached for the kernel compare during apply.

Exit codes:

- 0: success, including nothing to do;
- 1: fatal error or interrupted;
- 2: usage error;
- 3: completed, but some groups failed or coverage was incomplete.

Coverage is `complete`, `limited` or `incomplete`:
- **limited** (exit 0): expected and not actionable, so rerunning won't
  change them; the limits are listed. They are:
  - stable consequences of the pinned sampling policy: hot-content caps
    (`bucket_capped`), the work limit (`work_limit`, including bridge budget
    stops) and class-size limits (`class_size_limit`);
  - files being written during the run (`busy`): a file dropped as changed
    that changed again within 1 s of the scan's end;
  - in unprivileged mode, other users' entries closed to the user
    (`other_owner_denied`).
- **incomplete** (exit 3): transient or actionable causes, where a rerun or a
  fix can help. Examples: an interruption, the user's own unreadable entries,
  root-mode permission errors, an unreached subvolume, an unknown census, a
  one-off change during the scan (`changed`), or the memory limit (including
  bridge capacity stops).

A sampling policy whose pinned M no longer fits the current memory budget
(for example under a smaller cgroup) is re-pinned to a coarser M that fits,
with a `sampling_repinned` warning. It is never automatically refined.

Human output collapses more than three read-only subvolumes into one line
unless `-v` is given. A nonexistent `--exclude` path is a usage error (exit 2):
an exclude is protective, so a typo must not silently dedupe the tree it was
meant to protect.

## Output events (JSONL)

One JSON object per line with a `type` field; stdout carries nothing else.

| type | contents |
|---|---|
| `run_started` | schema and tool version, mode, report/apply, capabilities, scope, policies, cache status |
| `progress` | phase, files and bytes scanned, bytes read, cache hits (rate-limited) |
| `diagnostic` | stable reason code, severity, identity/path, errno; repetitive skips aggregated |
| `candidate` | retirement group: source and destination ranges, allocations, evidence (`csum`, `confirmed`), predicted retired bytes |
| `operation` | group id, per-action outcome (`ok`, `different`, `partial`, `skipped`, `error`), errno, deduped bytes |
| `run_finished` | completion and coverage status, totals (candidate / deduped / retired / unknown), counts by reason, interruption |

- **Paths** appear as a `path` string when they are valid UTF-8, and as
  `path_b64` otherwise.
- Routine info-level skips (inline files, symlinks, …) are counted per reason
  in O(1) memory and emitted as one aggregate diagnostic per reason; with
  `-v` they are streamed per file as they happen. Warnings are always per
  file.
- All integers are JSON numbers holding exact u64 values. The docs tell
  consumers to parse them as such; jq ≥1.7 and Python do.
- A missing `run_finished`, or a `candidate` with no `operation` in apply mode,
  means the knowledge is incomplete.

## Code shape

A library crate plus a thin binary. Rough modules:

- `sys`: raw ioctls and structs, size-asserted against the kernel headers;
- `walk`;
- `layout`: the extent model, from tree search or `GET_CSUMS`/FIEMAP;
- `csum`: native algorithms;
- `nominate`;
- `confirm`;
- `plan`;
- `apply`;
- `verify`;
- `cache`;
- `events` plus the renderers;
- `cli`.

Dependencies stay few: `rustix` or `libc`, `blake3`, `clap`, `serde` and
`serde_json`, and crates for the native csum algorithms.

Stage boundaries expose a test-only hook so tests can pause deterministically
(see Testing).

## Testing

- **Host unit and property tests:**
  - planner (independent simulator, fixed point, retirement);
  - nomination (sampling determinism, bucket caps);
  - cache format (bounded parsing, corruption);
  - native csum implementations against kernel-produced csums;
  - struct layouts.
- **VM tests:** a pinned kernel under KVM shares the host `/nix/store` and the
  project directory. Cargo-built test binaries run as root against fresh btrfs
  filesystems inside the guest, and unprivileged scenarios switch to test uids.
  Runner details are in the M0 issue until documented.
- **Oracles are per scenario,** not global:
  - **Content.** Files that no test writer touched keep their content hash;
    files a writer touched end with exactly what the writer wrote.
  - **Retirement.** The expected retirement outcome is derived independently,
    for example from btrfs's own view (`btrfs inspect-internal`, free-space
    delta after sync).
  - **Convergence.** A second run plans nothing.
  - **Filesystem health.** Scrub and `btrfs check` are clean.
  - **P2 observers.** inotify `IN_OPEN` with a positive control, plus a FIFO
    with no writer as a hang tripwire, plus a structural guard: `sys::reopen`
    refuses any pin that isn't a regular file or directory. fanotify can't help
    here: in 7.2 it only reports permission events for regular files and
    directories (`fanotify.c:322`). Open attempts that fail inside a driver
    remain unobserved; M5 considers strace or a BPF LSM probe. Out-of-scope files'
    layouts and metadata must be unchanged.
- **Deterministic races:** test hooks pause the run at scan, preflight, before
  ioctl and before verify, while the test mutates the filesystem. A concurrent
  writer alone doesn't guarantee that a particular race happened.
- **Scenarios:**
  - **Basic matching:**
    - copies;
    - one-byte differences at start, middle and end;
    - hardlinks;
    - files already reflinked;
    - within-file duplicates;
    - header-plus-copy files (tail retirement);
    - sub-block regular files;
    - inline files.
  - **Snapshots:**
    - read-only snapshots with and without `--modify-readonly`;
    - an owner's own read-only snapshot in unprivileged mode;
    - subvolumes pending deletion;
    - concurrent send;
    - `--filesystem` with unmounted subvolumes.
  - **Holes, zeros and preallocation:**
    - sparse files vs zero-filled files;
    - zero blocks inside extents;
    - prealloc inside EOF and past EOF (`fallocate --keep-size`);
    - bookend extents (overwritten middle).
  - **Csums and data layout:**
    - nodatasum or NOCOW mixed with datasum;
    - compressed vs uncompressed copies;
    - every csum algorithm;
    - crafted crc32c collisions.
  - **Special files and tree shape:**
    - swapfiles;
    - immutable and append-only files;
    - symlinks, FIFOs and device nodes;
    - bind-mounted files and directories;
    - mount points inside the tree;
    - deep trees;
    - write leases;
    - filenames with escape sequences and non-UTF-8 bytes.
  - **Owners and namespaces:**
    - a user vs other owners' files;
    - `--cross-owner`;
    - root inside a user namespace.
  - **Races:**
    - a reflink or snapshot taken between plan and apply;
    - a file renamed out of scope after admission;
    - a source remapped between plan and apply;
    - a file grown between scan and apply.
  - **Cache:**
    - trust-check violations;
    - corruption;
    - a non-cache file placed at the cache path;
    - concurrent runs.
  - **Errors:**
    - `ENOSPC`, `EDQUOT` (qgroup limit);
    - signals at every stage.

## Milestones

0. Test harness: the VM runner and in-guest btrfs fixture helpers.
1. Primitives: ioctl wrappers, native csums, the safe walker, identity and
   reopen.
2. Whole-file dedupe end to end in both modes, with both output formats.
3. Cache.
4. Extent-level dedupe (root) and `--filesystem` scope.
5. Hardening: race scenarios via hooks, error injection, signals, a scale test,
   and user docs.

## Review outcomes not adopted

- *"Ship `--format human|jsonl`"*: `--json` is shorter, and there are only two
  formats.
- *"`--reference PATH` for source-only material"*: read-only snapshots cover
  the common case. It can be added if a real use appears.
- *"`--files-from FILE --null`"*: cut for minimalism; directory walking is the
  interface.
- *"`--cache PATH` / `--rebuild-cache`"*: the path flag was a misuse vector
  (overwriting arbitrary files), and rebuilding is `rm` of the printed path.

- *"Encode byte counts and offsets as decimal strings"*: all integers are
  exact JSON numbers. Agents consume this output with jq or Python, which keep
  u64 exactly. Strings would make every consumer convert.

## Open questions

- The memory budget for the sample index is provisional; follow-up `2nrfhf`
  measures bytes per index entry and cgroup limits.
- The exact fragmentation bound in plan rule 3; to be validated in M4 against
  realistic layouts.
