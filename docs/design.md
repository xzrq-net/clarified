# clarified: design

What clarified promises, the kernel facts those promises rest on, and how each
stage of the pipeline keeps them. It describes the code as built; update it
when the design changes. User-facing behaviour is in the
[README](../README.md), the JSONL contract in
[src/events/schema.md](../src/events/schema.md).

Map: Objective → Platform invariants → Concepts → Properties (P1–P6) →
Kernel facts → Modes → Pipeline, stage by stage (Walk and scope, Survey,
Fingerprint, Nominate, Confirm, Plan, Apply, Verify) → Coverage → Cache →
Output → Code shape → Testing → Rejected alternatives.

## Objective

A reasonably complete dedupe tool with no way to misuse it, given reasonable
platform invariants.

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

## Concepts

- **Allocation.** A data extent on disk, identified by (disk_bytenr,
  disk_num_bytes, extent item generation); the generation tells a reused
  address apart.
- **Reference.** A file range pointing into an allocation: (root, inode, file
  offset, extent offset, length). One allocation can have many: reflinks,
  snapshots, partial overwrites ("bookends").
- **Census.** The complete list of an allocation's references. Root mode takes
  it with `LOGICAL_INO_V2`; it can be *unknown* (truncated, or the allocation
  is too recent). Unprivileged mode only has FIEMAP's `SHARED` flag.
- **Retire.** Free an allocation by redirecting every reference to it.
- **Identity.** (subvolume id, inode number, inode generation). Hardlinks
  collapse to one identity.
- **Content marker.** (size, mtime, ctime) of a file, taken before and after
  reading it; a result is kept only if the marker didn't change.
- **Admitted.** Reached through the given paths on the walked mount, and
  classified when reached.
- **Roles.** Each admitted file is *source and destination*, *source only*,
  or *neither* (see Walk, Classification); an excluded file takes neither
  role. Two files can be paired only if they are *pair-compatible*: the same
  `NODATASUM` and, by default, the same owner.
- **Held allocation.** One no choice of sources can retire: a source-only
  or preallocated reference holds it, or its census is incomplete.
- **Kept allocation.** One that stays this round whatever the planner does:
  held, not retirable even considered on its own (no source, or over the
  fragmentation bound), or already used as a source. Sharing from it costs
  nothing, so the planner prefers it as a source.
- **Class.** A set of members (file, offset) whose content is equal over a
  given length: the unit nomination hands to the planner. A set of N
  identical files is one class.
- **Mirror.** A file whose extents are identical to another's (same disk
  addresses *and* extent item generations), for example a reflink or an
  untouched snapshot copy. It holds exactly its representative's bytes, so it
  is fingerprinted and matched once, through the representative. Root mode
  only: FIEMAP has no generations, and freed addresses are reused. Datasum
  files only: NOCOW data can be overwritten in place
  (`can_nocow_file_extent`).
- **Action / group / round.** An *action* redirects one destination range to
  an equal source range. A *(retirement) group* is the set of actions that
  together redirect every reference to one allocation. The planner plans in
  *rounds*: each round plans against the model as updated by the previous
  rounds' simulated remaps, until a round plans nothing.
- **Coverage.** Whether everything in scope was examined: `complete`,
  `limited` or `incomplete` (see Coverage).

## Properties

In priority order. Each is a promise the tests check.

- **P1 Content.** We never change file contents. Guaranteed by invariant 1: we
  write file data in no other way.
- **P2 Scope and side effects.**
  - Dedupe destinations are admitted files with the destination role.
    Admission authorizes the inode, so a later rename out of scope does not
    revoke it (see Walk, Scope is evaluated when an entry is reached).
  - Excluded paths and files on a read-only walked mount are never
    destinations. Read-only subvolumes and read-only mounts elsewhere are not
    either, unless `--modify-readonly` is given.
  - We never open FIFOs, devices or sockets, never follow symlinks or cross
    mounts during the walk, and never trigger automounts.
  - We avoid atime updates where the kernel allows it (`O_NOATIME` needs
    ownership).
  - Known unavoidable side effects of a successful dedupe, documented in the
    README:
    - mtime and ctime are preserved;
    - `i_version` is bumped (NFS change attribute);
    - the inode item is rewritten, so the inode transid changes and
      incremental send / `find-new` see the file as changed;
    - a concurrent `btrfs send` of a destination subvolume fails with `EAGAIN`.
  - Reading a file breaks a write lease held on it. `O_NONBLOCK` keeps us from
    waiting, but the holder is still notified and must downgrade
    (`__break_lease`, `fs/locks.c:1734`).
- **P3 Retirement, not churn.**
  - We only plan dedupe that is predicted to *retire whole allocations*:
    every reference to a destination allocation is redirected, and every such
    reference is admitted, a permitted destination and pair-compatible with
    its source.
  - Before acting, we revalidate.
  - We never plan to turn holes or preallocated ranges into references, and
    preflight re-checks. Known race: a range that another process punches or
    preallocates between preflight and the ioctl reads as zeros, so if the
    source is zeros too, the kernel's compare passes and the hole or
    preallocation is replaced by a reference.
  - Races can still prevent retirement. When they do, we report it honestly; we
    do not promise it cannot happen.
- **P4 Truthful reporting.** We keep three quantities distinct:
  - *candidate* bytes (destination bytes the plan would remap);
  - *deduped* bytes (kernel compare succeeded and the remap was applied);
  - *retired* bytes (allocations observed to be gone afterwards; root only).

  Estimates are labelled as such, and anything unknown is reported as unknown.
- **P5 Convergence.** A second run with unchanged options and an unchanged
  sampling policy (pinned in the cache, reported in `run_started`) over an
  unchanged tree plans nothing. Planning iterates to a fixed point within a run
  (Plan, rule 7), and range pairings the kernel has already rejected are
  remembered (see Cache). Exceptions, each reported:
  - partial matching's losses: `memory_limit` (including partial matching
    not running at all), `work_limit`, and large classes paired through hubs
    (`class_size_limit`);
  - without a usable cache (`--no-cache`, or the cache reported unavailable
    in `run_started`), a rejected pairing is re-tried once per run;
  - a remembered rejection expires after 30 days, and the pairing is re-tried
    once.
- **P6 Privacy.** By default no dedupe action pairs a source and a destination
  with different owners. Sharing is observable to each owner (FIEMAP `SHARED`,
  physical address changes), which would confirm that someone else holds
  identical content. `--cross-owner` opts in.
  - A file whose owner reads as the overflow uid (an idmapped mount or user
    namespace with no mapping for its owner) takes no part in dedupe, even
    with `--cross-owner` (`unknown_owner`).
  - statx reports owners as the mount maps them, so two owners can read as
    the same uid through differently ID-mapped mounts. PATHs on more than one
    mount are a usage error if any of those mounts is ID-mapped.
    `--filesystem` walks a copy of the mount without the mapping.
  - Allocations that are *already* shared across owners, for example by a
    reflink followed by a chown, are outside our control: we promise no new
    disclosure, not the absence of existing sharing.

## Kernel facts that shape the design

Verified against the Linux 7.2.5 source. The minimum kernel is 7.2, which
introduced `BTRFS_IOC_GET_CSUMS`. The tool checks for it at startup, along
with a supported csum algorithm, and refuses to run with a clear message
otherwise. There is no read-everything fallback mode.

**Dedupe ioctl**

- `bytes_deduped` is not trustworthy. With `REMAP_FILE_CAN_SHORTEN` (always
  set on the ioctl path), an unaligned length that doesn't end at destination
  EOF is silently rounded down, yet `bytes_deduped` reports the requested length
  (`generic_remap_check_len`, `remap_range.c:133`; `vfs_dedupe_file_range`).
  Deduped bytes therefore come from our own request arithmetic (see Verify).
- One call is capped at 1 GiB of length (`remap_range.c:530`). btrfs loops in
  16 MiB pieces internally (`reflink.c:20`, `:732`) and remaps item by item
  within a piece. A failed call can therefore leave part of its range
  remapped (for example before an `EDQUOT`). Failed ranges count as
  *uncertain*.
- `RLIMIT_FSIZE` silently shortens a dedupe (`generic_write_check_limits`),
  and a call starting past the limit fails with `EFBIG` and raises `SIGXFSZ`.
  The CLI raises the soft limit at startup and ignores the signal (so that a
  cache file over a hard limit is only a failed save); apply refuses calls
  past the current limit.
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
    This happens with prealloc tails of a written extent (`backref.c:268-327`),
    hence unprivileged mode's `UNWRITTEN` condition;
  - for compressed extents it reports logical length, not allocation size;
  - delalloc ranges carry no sharing info, so use `FIEMAP_FLAG_SYNC`.
- `LOGICAL_INO_V2` (`CAP_SYS_ADMIN`):
  - needs `IGNORE_OFFSET` to return all refs of an allocation;
  - returns (inode, offset, root) only, with no lengths;
  - truncates at 16 MiB of output (`bytes_missing`, `elem_missed`);
  - returns `ENOENT` for allocations still in delayed refs, i.e. recent writes;
  - omits refs only from roots the cleaner is already dropping
    (`BTRFS_ROOT_DELETING`, `backref.c:620`). Deleted subvolumes the cleaner
    hasn't started on are still listed (see Plan, Census input).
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
files). The probe runs a trivial tree search, a `LOGICAL_INO_V2` of address 0,
and decodes a file handle through the same permission path that regular-file
reopen uses (not the `O_DIRECTORY` route that namespaced `CAP_SYS_ADMIN` also
unlocks, `fs/fhandle.c:301-346`). `EPERM` from any probe means unprivileged
mode; any error other than a probe's expected answer (`ENOENT` for address 0)
aborts the run. The chosen mode is printed up front.

| | root | unprivileged |
|---|---|---|
| extent layout | file extent items (`TREE_SEARCH_V2`) | `GET_CSUMS` ranges + FIEMAP (`SYNC`) |
| census | `LOGICAL_INO_V2` + `IGNORE_OFFSET` | FIEMAP `SHARED` only (see Plan, Census input) |
| fingerprints | `GET_CSUMS`, else read | same |
| reopen for apply | `open_by_handle_at` | re-walk the admission path, verify identity |
| destinations | admitted, same owner as source | also owned or writable by the user |
| whole-file dedupe | yes | yes, if the destination has no `SHARED` and no `UNWRITTEN` range (including past EOF) |
| extent-level dedupe | yes | no: allocation identity is unobservable |
| retired bytes | observed | not observable; reported as unknown |

## Pipeline

```
walk → survey → fingerprint → nominate → confirm → model + census → plan ⟲
     → [apply → verify] → report
```

- **Walk** pins and classifies every entry and admits files with their roles.
  In root mode the filesystem is then synced (`syncfs`), so recent writes
  reach the extent tree and their census can be taken.
- **Survey** reopens candidate files and reads their extent layouts, from
  which mirrors are found.
- **Fingerprint** gives every logical block its native btrfs csum; the cache
  supplies unchanged files' results.
- **Nominate** turns equal fingerprints into classes: whole files by hash
  sequence, then (root, unless `--whole-files`) equal ranges by sampled
  matching.
- **Confirm** reads candidates whose equality a collision-resistant csum
  doesn't establish: every class on crc32c and xxhash64 filesystems, and
  extent classes on every filesystem. On weak-csum filesystems a provisional
  model and plan (with the census) run first, so that classes no plan could
  act on are not read at all.
- **Model + census, plan.** The scan builds the model of allocations and
  references, taking each allocation's census; the planner plans retirement
  groups in rounds until nothing changes.
- **Apply** runs one group at a time after preflight; **verify** observes
  what was freed.

Every stage emits events; the human and JSONL renderers consume the same
stream.

### Walk and scope

**Scope.**

- **Default.** The trees under the PATH arguments, crossing subvolumes but not
  mounts. Each PATH is resolved once, normally (symlinks in user-typed paths
  are the user's choice), and printed. All must be on one btrfs filesystem
  (same fsid).
- **`--exclude PATH`** (repeatable) removes a subtree from both roles. A
  nonexistent exclude is a usage error (exit 2): an exclude is protective, so
  a typo must not silently dedupe the tree it was meant to protect. A PATH at
  or under an exclude is an error, and so is excluding the top level under
  `--filesystem`. Excludes match pinned inodes (the `O_PATH`
  handles, see below) by `(subvol, ino)` on the scope's filesystem, not by
  path prefix, so excluding a file excludes all of its hardlinks; excludes on
  another filesystem never match. An exclude the walk never reaches produces
  an `exclude_unreached` warning.
- **`--filesystem` (root only).** Every subvolume of the filesystem containing
  the single PATH, including subvolumes that aren't mounted. This is an
  explicit grant of filesystem-wide destination authority, which is why a plain
  path never expands to it. Unprivileged runs and anything other than exactly
  one PATH are usage errors (exit 2).
  - **Private mount copy.** The walk goes through
    `open_tree_attr(OPEN_TREE_CLONE)` of PATH's mount with the idmap cleared:
    the same superblock, but no submounts and no propagation (anonymous
    namespace, `fs/pnode.c:268`), with real owners visible. Its flags are set
    at creation, so a later `remount,bind,ro` of PATH's mount isn't seen.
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
- **Scope is evaluated when an entry is reached.** A directory renamed out of
  scope mid-walk is still walked through its held fd, and its entries are
  admitted; a directory read through a held fd can have entries moved into
  it, even from an excluded directory. This is not an authorization boundary
  against the user doing the moving: anyone who can move an entry into scope
  can equally move it out. Data safety rests on P1, P6 (same owner by
  default) and roles, not on path scope.

**Pin, classify, reopen.**

- Walk the tree iteratively, keeping one directory fd per depth level.
  Directories deeper than the fd budget are skipped with a diagnostic
  (`too_deep`), never silently.
- Pin every entry first with `openat2(parent, name, O_PATH | O_NOFOLLOW)` and
  resolve flags `RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV`.
  `O_PATH` bypasses the driver's open handler (`fs/open.c:898`); any other open
  of a device would run the handler before we could check the type.
- Classify the pinned fd with `statx`, for regular files too: the type;
  `STATX_MNT_ID_UNIQUE` equal to the walk's mount (bind-mounted files are not
  admitted); attributes. The initial PATH arguments get the same treatment.
- Only then reopen the pinned inode for I/O:
  - regular files through `/proc/thread-self/fd/N` with
    `O_RDONLY | O_NONBLOCK | O_NOATIME` (dropping `O_NOATIME` when we aren't
    the owner). `O_NONBLOCK` avoids stalling on lease breaks;
  - directories as `"."` relative to their pin, which needs search
    permission; a readable but unsearchable directory yields one
    `permission_denied` diagnostic and loses nothing, because its entries
    couldn't be pinned anyway.

  Anything else is never opened for I/O.
- ioctls fail with `EBADF` on `O_PATH` fds. Flags (NOCOW) and `GET_CSUMS`
  therefore run on the reopened regular-file fd, `GET_SUBVOL_INFO` on the
  reopened directory fd, and classification completes after the reopen.
- **Identity.** statx doesn't expose the inode generation;
  `name_to_handle_at` is unprivileged and the btrfs handle carries it. A
  hardlinked inode is one identity, displayed under, and taking the role of,
  the first path it was reached through.
- **Snapshot placeholders** (the empty stand-in directory left where a nested
  subvolume was, ino 2, no `STATX_SUBVOL`) are skipped silently.
- **Swapfiles** are found via `/proc/swaps`, because no inode flag marks
  them. A missed swapfile can only be NOCOW, so it needs `--include-nocow`,
  and apply's `ETXTBSY` skip still catches it. So a listed path that doesn't
  resolve (a directory closed to an unprivileged user) is ignored.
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

**Classification.**

- **Neither role:**
  - excluded paths;
  - swapfiles;
  - NOCOW files without `--include-nocow`;
  - inline extents;
  - unreadable files (`unreadable`), files whose owner is unmapped
    (`unknown_owner`) and files that couldn't be classified;
  - the tool's own cache and lock files (see Cache, Own files).
- **Source only:**
  - immutable, append-only and fs-verity files;
  - files reached through a read-only walked mount (no override: the kernel
    refuses with `EROFS`);
  - files in read-only subvolumes or under a read-only mount elsewhere
    (unless `--modify-readonly`);
  - files not owned by and not writable by the user (unprivileged mode).
- **Pair compatibility:** source and destination must agree on `NODATASUM`,
  and must have the same owner unless `--cross-owner` is given.

### Survey

The survey reopens files through the walk's inventory and reads their extent
layout (file extent items in root mode, `GET_CSUMS` + FIEMAP otherwise).

- **Whole-file.** A same-size set is surveyed only if it has two or more
  members and one may be a destination; otherwise it is reported unread. Each
  member's content marker, layout and `NODATASUM` flag are read, and the
  marker is checked again after them. A set goes on only if its members
  don't all reference the same bytes already.
- **Partial matching** surveys every file at least `--min-size` long,
  reusing the whole-file survey where one exists. Otherwise it reads a cheap
  layout without extent generations, and reads generations only for files
  whose layouts look alike, to find mirrors.
- **Write wait.** Before reading extent items, root mode waits for the
  file's in-flight writes to reach them (a FIEMAP sync). Files in read-only
  subvolumes skip that wait when the filesystem sync after the walk
  succeeded: the sync covered every earlier write, and any later write bumps
  mtime/ctime even through an fd opened before the subvolume became read-only
  (`btrfs_write_check`), which every later use of the layout re-checks.
  Snapshots make most files such files. The wait takes the inode lock shared
  and uninterruptibly, so a writer holding it while blocked (say, on a buffer
  backed by a stalled FUSE mount) would stall the scan (theoretical).
- **Mirrors** (see Concepts) are found from the survey's layouts. A mirror
  gets no cache record of its own; it takes its digest from its
  representative every run. Mirrors, and files whose fingerprint comes from
  the cache, aren't reopened at the fingerprint step.

### Fingerprint

- **One block hash domain.** The native btrfs data csum of each logical block:
  - from `GET_CSUMS` for uncompressed checksummed extents;
  - computed by reading for everything else: compressed data (decompressed
    bytes), nodatasum data, and csums that came back zero.

  Compressed and uncompressed copies of the same data therefore match without
  reading the uncompressed side. These reads use `posix_fadvise(NOREUSE)`, so
  streaming through the filesystem doesn't push useful pages out of the
  cache.
- **Block kinds.**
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
    `fs/btrfs/inode-item.c`.
- **Change bracketing.** The result is kept only if the content marker is
  unchanged since the survey. Multigrain timestamps make this sound for
  ordinary writes. The inode transid is deliberately not part of the marker:
  tree search sees it only after btrfs flushes delayed inode updates, and our
  own dedupes change it. Known limit: **direct-IO overwrites** stamp ctime
  before their data is flushed (`fs/btrfs/direct-io.c:874`, `file.c:1062`).
  A bracket that lands in that window can keep a stale fingerprint. Only
  files the racer can write are affected, and the kernel compare still
  protects content.

### Nominate

Nomination hands the planner equal content as classes. The planner pairs
files only within a class; it never infers A = C from A = B in one class and
B = C in another. So each class must list every member known to be equal.

**Whole-file.** Group by (size, `NODATASUM`, owner unless `--cross-owner`),
then by the sequence of block hashes.

**Extent-level (root mode, unless `--whole-files`).** The matcher is
`src/extent`, a pure module whose header lists its numbered invariants;
`src/scan/partial.rs` feeds it. In outline: each file's sampled block hashes
are streamed into an index; each bucket of equal sampled hashes yields seed
pairs; seeds are extended by looking up neighbouring hashes, and bridged
across short differences; connected matches are emitted as classes.

#### Sampling policy and memory

- **Sampling.** Index only blocks whose native csum falls in a deterministic
  1-in-M sample (all-zero blocks excluded), so runs are reproducible and P5
  holds. Per file, retained occurrences of a hash are spaced at least
  `--min-size` apart, so short-period data still matches.
- **Memory budget.** A quarter of the smaller of RAM and the cgroup's
  `memory.max`, clamped to 256 MiB–16 GiB. The index costs an estimated
  512 B per entry (`extent::BYTES_PER_ENTRY`, which allows for seeds and
  bridge witnesses); member layouts count against the budget at 256 B per
  extent, and files past it are left out with a `memory_limit` warning. A
  budget that can't hold any index (unreachable above the 256 MiB floor;
  tests force it) leaves partial matching off for the run: whole files only,
  announced in `run_started.warnings`, and coverage incomplete
  (`memory_limit`).
- **Choosing and pinning M.** On the first run, M follows from the budget and
  the filesystem's used bytes, and is pinned in the cache with the caps
  (bucket and per-file occurrence caps, see Bounds) and the policy version
  (`SamplingPolicy::VERSION`, bumped whenever sampling changes), so it
  doesn't drift with free RAM. `run_started` reports it and the status block
  states the detection probability for a `--min-size` match. `--min-size` is
  not pinned: it is a user option, and P5 already assumes unchanged options.
- **Re-pinning.** If the budget can no longer hold the pinned M (for example
  under a smaller cgroup), M is re-pinned coarser with a `sampling_repinned`
  warning. It is never refined automatically; deleting the cache chooses
  again. An older policy version, or this version with other caps, is
  superseded and re-pinned with a notice. A *newer* policy makes this version
  leave the cache unchanged, with a warning to use that version or delete the
  file.
- **Probability.** The detection figure holds for non-adversarial content
  and counts per distinct sampled hash (repeated identical blocks share one
  sampling decision). Crafted content gets no probabilistic guarantee.

#### Seeds, extension and bridging

- **Seeds.** Each bucket (occurrences of one sampled hash) links its
  occurrences as a star around one centre occurrence, plus each member to its
  predecessor, so seeds are linear in bucket size. Seeds are extended in both
  directions block by block while hashes match, with neighbour hashes fetched
  on demand. Zero blocks extend a match; holes and prealloc stop it.
- **Gap bridging.** A run of at least `--min-size` anchors bridging along
  its diagonal (file pair and offset delta) in both directions, across up
  to `ceil(min_size / block)` consecutive mismatching blocks. Equal segments
  between them enter the class output even when shorter than `--min-size`.
  This is what retires diverged clones: a VM image copied and then rewritten
  in scattered places. A 512 MiB clone with 1% of its blocks rewritten
  retires completely. The gap limit is by design and not reported; stops for
  work or memory are (`work_limit`, `memory_limit`).
- **Output is classes, not pairs.**
  - Connected matches become classes over their common intervals; nested
    intervals give several classes.
  - Periodic data within one file becomes classes of tiles.
  - `--min-size` filters *maximal* matches. Slices the planner composes from
    them may be shorter; the fragmentation bound governs those.
- **Uncertainty.** Seeds link each occurrence only to the centre and to its
  predecessor, so other pairs in a bucket are found only through those
  links, which fails when the extensions diverge. Every pair in a bucket must
  therefore be explained by a completed search or a retained *witness* (a
  record of a completed extension); one that isn't is reported as
  `uncertain_matches`, with an upper bound on the data affected, rather than
  silently. Clean clones report none.

#### Bounds

- **Work.** Lookups are charged against an allowance proportional to
  *written* blocks (at most 24× written blocks), so holes and sparse files
  can't inflate the budget. Extension is round-robin, up to 256 steps per
  pair per turn, so the lookup window cache doesn't thrash with thousands of
  concurrently extending pairs.
- **Caps.** Buckets beyond a backstop cap (very common content) and per-file
  occurrence caps are reported as `bucket_capped`.
- **Changes during a run.** A file that changes or vanishes during lookups
  invalidates only its own seeds; its bucket neighbours are re-linked.

#### Integration

1. Survey every file at least `--min-size` long (see Survey).
2. Match only one file of each mirror set; the rest follow it.
3. Stream only data spans; holes are recorded as block counts, never hashed.
   Lookups use cached 256-block windows (one `GET_CSUMS` call, or reads for
   compressed, nodatasum, zero-csum and EOF blocks). Each stream and window
   fill is bracketed by the content marker.
4. Post-process classes: drop those with no possible destination, drop those
   that restate a whole-file class, and cut sub-ranges where every member
   already shares bytes. The cut is what lets a converged second run read
   nothing.
5. Hand classes to Confirm, as runs sized for the planner (see Plan, Large
   classes).

Whole-file classes stay in the same model as an exact special case (no
sampling, no minimum size). Retirement is counted per allocation, so a
twice-stated equality never double-counts.

### Confirm

Weak csums (crc32c, xxhash64) can be crafted to collide. A crafted file could
then join a class, be chosen as the source, and turn every real dedupe into
`EBADE`.

- **Gate.** Candidates become planner input only through confirmation (a
  `Confirmed` value with a private constructor, `src/extent/confirmation.rs`),
  which trusts the digests the scan supplies to come from the files' bytes.
- When the filesystem's csum algorithm is not collision resistant, nominated
  ranges are confirmed by reading and comparing a keyed BLAKE3 hash before
  planning. This reads only candidates, and only their data spans, since
  sparseness is already equal within a class. Confirmation reads don't use
  `NOREUSE`, so the kernel compare that follows mostly hits the page cache.
- sha256 and blake2b filesystems skip confirmation for whole-file classes.
  Extent classes are always confirmed: on strong csums by re-deriving native
  csums over the range (which reads compressed blocks).
- The confirm key lives in the 0600 cache, so confirm digests can be reused
  across runs while the content marker is unchanged.
- **Census before confirm** (weak csums only). Survey → fingerprint →
  nominate → provisional model and plan (which take the census once per
  allocation) → confirm → final model. A class is left unread only if every
  one of its allocations is held (see Concepts). Such
  classes are reported as unretired with `equality: unconfirmed`. Skipping
  every class the provisional plan didn't act on would be wrong: confirmation
  can split a class, a split class gets other pairings, and so the
  provisional plan's source choices prove nothing about the final one.
- Report-only output marks unconfirmed candidates as such, if any remain.

### Plan

The planner is a pure function over the model the scan builds (see
Concepts): references from tree search, the census from `LOGICAL_INO_V2`.
It treats that input as untrusted: malformed input is never fatal, and the
offending file, run or rejection is dropped with a diagnostic, always in the
direction of planning less.

Unprivileged mode models each file's data as one allocation of its own, of
unknown disk size; hence rule 1's whole-file condition, logical bytes in
rule 8, and root-only deferral.

**Census input.** An allocation's census is one of three forms:

- `Listed`: root mode. The `LOGICAL_INO_V2` refs, resolved to (file, offset)
  or `Outside`. The planner derives completeness itself: the list must match
  the model's references exactly, with nothing `Outside`. Refs from roots the
  cleaner is already dropping are omitted; they disappear when the cleaner
  finishes, so retirement is only delayed, and verify reports it as
  `pending`. Deleted subvolumes the cleaner hasn't started on still appear as
  `Outside`, so their allocations are not planned (the safe direction).
- `Unknown`: the census was truncated or returned `ENOENT`, or wasn't taken
  because nothing could retire the allocation anyway; in unprivileged mode,
  FIEMAP shows `SHARED` or `UNWRITTEN` somewhere in the file.
- `AssertedUnshared`: unprivileged mode, when FIEMAP shows neither anywhere
  in the file. Once a planned remap shares such an allocation, later rounds
  no longer treat it as complete.

**Rules.** The numbers are cited in code comments.

1. A destination allocation is planned only if:
   - its census is complete;
   - every reference is admitted, a permitted destination and pair-compatible;
   - every reference range is covered by confirmed runs, with no hole or
     prealloc range on either side of any action.

   Unprivileged whole-file mode also needs the whole file covered.
2. No allocation is both retired and used as a source within one round.
3. Source choice is greedy, not optimal.
   - **Retirement order.** Allocations are tried for retirement least
     efficient first: fewest logical blocks served per disk byte. Ties: the
     larger first, then the higher `disk_bytenr` first, so the lower-address
     copy tends to stay. The order depends only on layout, never on walk
     order.
   - Each round starts by marking kept allocations (see Concepts).
   - **Source preference.** At each block, the planner prefers a source in a
     kept allocation, then the longest reach.
   - A block can still be remapped in two rounds. Avoiding that in general
     needs lookahead, which is not worth the cost.
   - **Fragmentation bound** (`src/plan/fragmentation.rs`). A remap may leave
     a destination no more fragmented than it already is, or than an
     ordinary compressed copy of the same data (btrfs compressed extents are
     at most 128 KiB).
     - The bound is judged per *stretch*: a run of adjacent destination
       blocks that all reference the allocation being retired. Pieces are
       counted *physically*: a run referencing consecutive bytes of one
       allocation is one piece, however many source files supply it. After
       the remap, a stretch may be in at most `max(current pieces, 1 +
       ceil((L − block) / 128 KiB))` pieces, where L is the stretch's
       length. Ordinary compressed sources therefore pass. Diverged clones
       pass too: each rewritten block cuts the clone into short stretches,
       and each stretch is judged on its own growth.
     - A per-file rule caps growth: the pieces gained, summed over a
       destination file's stretches in a group, may not exceed
       `ceil(footprint / 128 KiB)`. This refuses a deliberately fragmented
       source even when every stretch is short (for example every third
       block rewritten, with a source in 4 KiB allocations).
     - The bound is evaluated before splitting into actions, so splitting
       can't bypass it. When it refuses the preferred sources, the planner
       retries with the fewest possible pieces, regardless of keeping. This
       also stops an attacker from steering victims onto a deliberately
       fragmented copy.
     - In root mode, a retirement that would add pieces to some stretch is
       deferred to the end of its round if the source allocations it would
       newly keep are, in disk size, at least as large as the allocation it
       retires, so the less fragmenting alternative goes first.
     - Stretches lined up adversarially so that each straddles a compressed
       source's 128 KiB extent boundary can still be refused. That is a
       missed opportunity, never a wrong action.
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

**Large classes.** Linking every member of a class to every other is
quadratic, so large classes are linked sparsely, independently of walk order.

- **In the planner** (`src/plan/edges.rs`), any run of up to 16 members gets
  all pairs. A larger run is split by pair compatibility; parts of up to 16
  members get all pairs. Larger parts are grouped by layout (which allocation
  bytes each block references), so twins such as a file and its reflink are
  always treated alike and file ids never enter a choice. Every member takes
  as sources the (up to two) *hub* groups other than its own, through one
  representative each:
  1. the best by a layout-only score: a copy the fragmentation bound accepts,
     then the most blocks in held allocations, then the most written blocks,
     then retirement order;
  2. the group whose written blocks differ most from the first's.

  Hubs are re-chosen every round, so a retirement in round 0 can't leave
  copies sourceless.
- **For extent-level classes** (`runs_of` in `src/scan/partial.rs`), copies
  are first grouped by the bytes they reference. With more than 16 copies
  but at most 32 groups, the class is handed over as two-member runs linking
  every copy to one representative of every group, so pairing stays
  complete. Beyond 32 groups it is handed over as one run, gets the
  planner's hubs, and is reported as `class_size_limit` (coverage
  `limited`); P5 is not promised for it.

Property tests (`tests/plan`) derive post-remap references independently, by
simulating the remap, and check retirement, P5 (plan → simulate → plan is
empty) and the rules.

### Apply

- With `--apply`, the run lock (see Cache, Locks) is taken *before* the scan,
  so a held lock fails fast and no other apply by the same user changes the
  tree under the scan. Report-only runs never take it.
- Process one retirement group at a time.
  1. **Preflight the whole group.** Reopen every source and destination (by
     handle, or by re-walking the admission path and verifying identity).
     Re-read both sides' extent mappings. In root mode, re-run the census; in
     unprivileged mode, re-check that destinations show no `SHARED` or
     `UNWRITTEN`. Re-check the content marker, the owner and the role
     attributes (NOCOW, immutable, append-only, verity, subvolume read-only,
     the file's own mount read-only, unprivileged write access). Renaming,
     chmod or chattr bumps ctime, so they cancel the group as `changed`, even
     in root mode; a rename of a parent directory does not. Any mismatch
     cancels the group, with a reason. Attribute changes in the window
     between preflight and the ioctl are not covered (a known limitation in
     the README).
     - Groups from round 1 onward may rely on sharing that round 0 created.
       Preflight compares against the mappings the plan expects, which
       include that sharing; it must not reject FIEMAP `SHARED` that it
       caused itself.
  2. Issue `FIDEDUPERANGE` in chunks of at most 16 MiB and at most 64
     destinations per call.
  3. On the first failure, stop the group. Earlier actions in the group stay
     `ok`, because their calls succeeded. The group counts as failed; verify
     still observes its allocation (see Verify).
- Outcomes:
  - `FILE_DEDUPE_RANGE_DIFFERS` → reported as `different`, never as "file
    changed", because inequality doesn't reveal its cause. Rejection evidence
    is recorded.
  - Skip the group, with a reason: `EAGAIN` (send in progress), `EPERM`,
    `ETXTBSY`, `EINVAL`, `EDQUOT`.
  - Stop the run: `EIO`, `ENOSPC`, `EROFS`, `ENOMEM`, and any errno not
    listed. Preflight `EIO`, `ENOMEM` and `EUCLEAN` also stop the run.
- SIGINT and SIGTERM: finish the current call, stop, verify what was done,
  save the cache, report, exit 1. Interruption at any point is content-safe.
  - The handlers are installed before the walk. They only set a flag (polled
    by the scan between files and by apply before each call) and reset both
    signals to their default, so a second signal kills at once.
  - `SA_RESTART` keeps dedupe calls from failing with `EINTR`.

### Verify

- *Deduped* bytes come from the successful calls' request arithmetic, counting
  only block-aligned requests. The kernel can silently shorten an EOF tail
  request, even to zero, if the destination grew. Tails therefore count only
  when verify observes the tail block shared; otherwise they are reported as
  `uncertain`.
- *Retired* bytes (root only) are planned destination allocations whose extent
  item is gone, or whose generation changed because the address was reused.
  Verify first commits with `syncfs`, which also writes back all dirty data on
  the filesystem. If that fails, retirement is unknown and the run ends as a
  fatal error (exit 1), like an `EIO` during apply.
- Failed and stopped groups that may have remapped something are observed
  too: their allocation is reported as `gone` (freed, but not counted as
  retired by this run, which didn't redirect every reference), `remains`,
  `pending` or unknown. Groups cancelled at preflight or never reached are
  not observed.
- Unprivileged mode reports retired bytes as unknown.
- Later observations are reported separately from the ioctl outcome. For
  example, a source rewritten after our remap does not turn a success into a
  failure.

## Coverage

Coverage says whether everything in scope was examined under the declared
policy: the options, so partial matching in root mode unless
`--whole-files`, even when the memory budget left it off. The rule: a
limit reason makes it `limited`; any warning-level diagnostic emitted before
apply (walk, scan, plan, or the startup choice of sampling) makes it
`incomplete`, except `exclude_unreached`; an interrupted scan adds
`interrupted` to those reasons (a file still being written then stays
`changed`: the settle step that would call it `busy` is skipped). Info-level diagnostics that aren't
limits, startup warnings (`run_started.warnings`) and apply outcomes don't
affect it; when partial matching can't start, a `memory_limit` diagnostic
reports that loss alongside the startup warning.
A reason code names one cause wherever it appears: `memory_limit` always
means the memory budget cost partial-matching coverage, some or all of it.

- **limited** (exit 0): known and not actionable; the limits are listed.
  - partial matching's caps: `bucket_capped`, `work_limit` (including
    bridging stopped by the work allowance) and `class_size_limit`. A later
    run may still find more after the last two (see P5, which also excepts
    `memory_limit`);
  - files being written during the run (`busy`): a file dropped as changed
    that changed again within 1 s of the scan's end;
  - in unprivileged mode, other users' entries closed to the user
    (`other_owner_denied`).
- **incomplete** (exit 3): transient or actionable causes, where a rerun or a
  fix can help. Examples: an interruption, the user's own unreadable entries,
  root-mode permission errors, `too_deep`, an unreached subvolume, an unknown
  census, a one-off change during the scan (`changed`), or `memory_limit`
  (including bridging stopped by capacity, and no index fitting at all).

## Cache

The cache holds hints only. It is never an input to correctness or
authorization. A wrong entry costs a wasted compare, a missed opportunity, or a
skipped retry.

- **Location.** Root uses `/var/cache/clarified/`; users use
  `$XDG_CACHE_HOME/clarified/` when it is absolute, else
  `$HOME/.cache/clarified/`. There is one file per filesystem uuid, and no
  path flag (see Rejected alternatives); `--no-cache` disables it. Root
  requires `/var/cache` to exist; missing user cache parents are created with
  mode 0700.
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
- **Locks.** A separate lock file, `<uuid>.cache.lock`, is never renamed and
  is held while reading and writing the cache. The run lock for apply lives
  at `/run/clarified/<uuid>.lock` (root) or `$XDG_RUNTIME_DIR/clarified/`
  (user), so it excludes applies by the same user.
  - The path must be absolute, free of symlinks and `..`.
  - Each ancestor must pass the same trust check as the cache.
  - Root in containers with a `/run` of their own, or a user with several
    runtime directories, can hold several of these locks at once. That
    costs wasted work, not safety.
  - The lock is taken with `LOCK_NB`, so a held lock fails immediately: an
    apply can run for hours, and waiting would just fail later.
- **Per-file content.**
  - identity;
  - content marker, taken from the change bracketing;
  - whole-file block hash sequence digest;
  - sampled block hashes, with the sampling policy that produced them (entries
    sampled more coarsely than the current run needs are refreshed).
- **Hints.** A fingerprint (and its confirm digest) is used only when
  identity, content marker and nodatasum all match; the survey has re-checked
  the marker after reading the layout.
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
    size before record allocation.
  - Length and BLAKE3 are verified before the header is interpreted (but for
    magic and version), so corruption past those is recoverable. A recognizable cache that is corrupt or of an
    older version is reported and started over. A file of an unknown (newer)
    version, or with unknown sections, is ignored and never overwritten, so
    a newer tool's pinned policy survives an older one.
  - The header records the filesystem's csum type and sector size.
    `btrfstune --csum` changes the csum type under the same fsid without
    touching inode times, so on a mismatch every csum-derived record
    (fingerprints, range digests, block hashes) is dropped, costing a
    one-time re-read. Rejections, the pinned policy and the confirm key are
    kept.
  - **Pinned sampling policy**: version, M and the caps (see Nominate,
    Sampling policy and memory).
  - **Range confirmation digests**, keyed by (identity, marker, offset,
    length). Used only under the same marker and key, and dropped when a file
    is seen with a new marker or named in a rejection.
  - **Block hashes**: the native csums of blocks that can only be hashed by
    reading them (compressed, nodatasum, missing stored csum, partial EOF),
    keyed by identity, content marker and nodatasum.
    - They are content hashes, so they don't depend on the sampling policy
      or `--min-size`.
    - They replace reads only. Each run still asks `GET_CSUMS` for the file's
      structure and still brackets with the marker, so the matcher sees the
      same stream.
    - Confirmation never uses them: it re-derives csums (strong csums) or
      reads the bytes (weak csums), unless it has a cached range digest.
    - In-run memory for them is capped at 256 MiB (allocated capacity,
      checked every 4096 blocks); files past the cap are read again.
  - **Save** removes invalid and expired records, then, when over the 1 GiB
    cap, evicts block hashes first regardless of age, then fingerprints and
    range digests oldest first, and rejections last, so P5's remembered
    rejections outlive bulk hints.
- **Expiry and hint lifetime.**
  - `last_seen` is the time a run last *derived* a record: it read the file to
    fingerprint or confirm it, or recorded a kernel verdict.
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
  role, but only when this run holds the cache. Caches of other filesystems
  in the same directory are not excluded. Under `--no-cache`, or when another
  run holds the lock, they can't be identified reliably. Deduping them is
  content-safe.

## Output

Options and the output's shape are in the README; the JSONL records and
fields in [src/events/schema.md](../src/events/schema.md). Design rules:

- The human output starts with a status block (mode, scope, policies, cache,
  sampling) and warns about conditions that change what apply can do, such
  as qgroups being enabled (each dedupe has an accounting cost) or a
  read-only mount in scope. Progress goes to stderr; filenames are printed
  with control characters escaped.
- JSONL: one object per line; stdout carries nothing else. Integers are
  exact JSON numbers, not decimal strings: jq ≥1.7 and Python keep u64
  exactly, and strings would make every consumer convert.
- Routine info-level skips (inline files, symlinks, …) are counted per reason
  in O(1) memory and emitted as one aggregate diagnostic per reason; with
  `-v` they are streamed per file as they happen.
- A missing `run_finished` means the outcome is unknown. A `candidate` with
  no `operation` in apply mode would make knowledge incomplete; the producer
  emits one operation per group, so this is a consistency check.

## Code shape

A library crate plus a thin binary (`src/cli/`, which maps library values to
events in `report.rs`). Top-level modules, roughly in pipeline order:

- `sys`: raw ioctls and structs, size-asserted against the kernel headers;
- `mode`: the root/unprivileged probe;
- `walk`: pinning, classification and admission;
- `scan`: survey, census, model, fingerprints, whole-file and partial
  nomination (`scan/partial.rs`), confirmation; it uses `extent` (the pure
  matcher), `layout` (extent tree readers shared with apply) and `csum`
  (native algorithms);
- `plan`: the pure planner;
- `apply`: preflight, dedupe calls, verify;
- `events`: the event types and the human and JSONL renderers;
- `cache` and `lock`: state across runs.

## Testing

- **Host unit and property tests** cover the planner (against an independent
  simulator in `tests/plan`: fixed point, retirement), the matcher (sampling
  determinism, caps, crafted collisions), the cache format (bounded parsing,
  corruption), native csums (known answers), struct layouts and the renderers
  (golden output in `src/events/testdata`).
- **VM tests** (`tests/vm`, run by `scripts/check`): a pinned kernel under KVM
  shares the host `/nix/store` and the project directory. Test binaries run
  as root against fresh btrfs filesystems inside the guest, and unprivileged
  scenarios switch to test uids. Native csums are checked against
  `GET_CSUMS` for all four algorithms (`tests/vm/csum.rs`). The runner is
  described in the header of `nix/vm/run.sh`.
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
    remain unobserved. Out-of-scope files' layouts and metadata must be
    unchanged.
- **Deterministic races:** test hooks (scan and apply options, and
  `src/cli/test_hooks.rs`, built only with the `vm-tests` feature) pause the
  run at known stages while the test mutates the filesystem. A concurrent
  writer alone doesn't guarantee that a particular race happened.

## Rejected alternatives

- *`--reference PATH` for source-only material*: read-only snapshots cover
  the common case. It can be added if a real use appears.
- *`--files-from FILE --null`*: cut for minimalism; directory walking is the
  interface.
- *`--cache PATH` / `--rebuild-cache`*: a cache path flag would be a misuse
  vector (pointing the tool at an arbitrary file to overwrite), and
  rebuilding is `rm` of the printed path.
