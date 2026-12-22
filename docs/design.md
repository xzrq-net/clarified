# clarified: design

What clarified promises, the kernel facts those promises rest on, and how each
stage of the pipeline keeps them, as built. How to use it is in the
[README](../README.md) and the [manual](manual.md), the JSONL contract in
[src/events/schema.md](../src/events/schema.md). Rules that concern one module
only are in that module's header.

**In short**

1. *Why it is safe.* The kernel compares the bytes under lock before it shares
   them, and clarified writes file data in no other way. Everything below is
   about being useful, honest and unsurprising, not about protecting content.
2. *What it is for.* btrfs frees a data extent (an *allocation*) only when
   nothing references any part of it. So the unit of work is not a pair of
   equal files but one allocation and every reference to it: it plans to
   redirect all of them to equal data elsewhere, or none.
3. *How it finds data.* btrfs stores a checksum per block. Files whose
   checksums are all equal are candidates, and so are ranges, found by indexing
   a sample of the checksums and comparing outwards from each hit. Contents are
   compared once, by the kernel, as it dedupes.
4. *How it decides.* A pure function goes through the allocations, largest
   first, and plans each whose references can all move without fragmenting a
   file beyond a fixed bound. It repeats on the predicted result until nothing
   is left to do, so that the next run has nothing to do either.
5. *How it acts.* Each group is checked against the filesystem again just before
   its calls. A group that no longer fits is skipped, one that fails midway is
   stopped (what it remapped so far stays, and is harmless), and both are
   reported. Afterwards it looks whether the allocations are really gone.
6. *What it doesn't promise.* Finding everything (matching samples, and has
   limits it reports), or that scope, ownership and roles hold against changes
   made while it runs.

Sections: Objective · Platform invariants · Concepts · Properties (P1–P6) ·
Kernel facts · Modes · Pipeline (Walk and scope, Survey, Fingerprint, Nominate,
Plan, Apply, Verify) · Coverage · Cache · Output · Code shape ·
Testing · Rejected alternatives.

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
3. The process's `RLIMIT_FSIZE` is not lowered during apply. The kernel
   shortens a dedupe to it silently, so deduped bytes would be overstated.
4. Root is not adversarial. Unprivileged users sharing the filesystem may be.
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
  it with `LOGICAL_INO_V2`; it can be *unknown* (see Plan, Census input).
  Unprivileged mode only has FIEMAP's `SHARED` flag.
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
  reference holds it, or one to preallocated space or past EOF, or its census
  is incomplete.
- **Kept allocation.** One that stays this round whatever the planner does:
  held, not retirable even considered on its own (no source, or over the
  fragmentation bound), found unretirable earlier in the round, or already used
  as a source. Sharing from it costs
  nothing, so the planner prefers it as a source.
- **Class.** A set of pair-compatible members (file, offset) whose content is
  equal over a given length: the unit nomination hands to the planner. A set of
  N identical files is one class.
- **Mirror.** A file whose extents are identical to another's (same disk
  addresses *and* extent item generations), for example a reflink or an
  untouched snapshot copy. It holds exactly its representative's bytes, so the
  set is read and matched once, through the representative (a mirror with a
  cached fingerprint of its own uses that). Root mode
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
    either, unless `--modify-readonly` is given. Two limits: excludes and
    read-only mounts elsewhere are looked for between a file and the root of
    the mount it was reached through, so a writable bind mount of a subtree
    stands on its own; and roles are checked once per group just before its
    calls, not atomically with them.
  - We never open FIFOs, devices or sockets, and the walk below a PATH never
    follows symlinks, crosses mounts or triggers automounts. (Resolving the
    PATH arguments, the entries of `/proc/swaps` and the roots of read-only
    mounts can cross mounts, and so trigger one.)
  - We avoid atime updates where the kernel allows it (`O_NOATIME` needs
    ownership or `CAP_FOWNER`).
  - Known unavoidable side effects of a successful dedupe, documented in the
    manual:
    - mtime and ctime are preserved;
    - `i_version` is bumped (NFS change attribute);
    - the inode item is rewritten with the current transaction id, so
      incremental send can see the file as changed (`find-new` may not: the new
      extent items keep their source's generation);
    - send and dedupe exclude each other on the destination's subvolume:
      whichever comes second fails with `EAGAIN`.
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
- **P5 Convergence.** After an apply that completed every group, a run with the
  same options and sampling policy (pinned in the cache, reported in
  `run_started`) over the otherwise unchanged tree plans nothing. Planning
  iterates to a fixed point within a run (Plan, rule 7), and range pairings the
  kernel rejected are remembered (see Cache). A failed or skipped group can
  be planned again. Exceptions, each reported but the last two:
  - partial matching's losses: `memory_limit` (including partial matching
    not running at all) and `work_limit`;
  - sets of copies stored in too many different ways (`class_size_limit`);
  - blocks more than 4096 copies share (`bucket_capped`): once the first 4096
    are deduped to one, a later run indexes others;
  - without a usable cache (`--no-cache`, or the cache reported unavailable),
    a rejected pairing can be tried once per run;
  - a remembered rejection lasts 30 days, or until either file changes or the
    cache has to evict it; then the pairing can be tried once more;
  - partial matching links a sampled block to two others with the same content,
    not to all. If a copy differs from both around that block but would match a
    third, a later run may find that, since deduping changes which copies are
    linked.
- **P6 Privacy.** By default no dedupe action pairs a source and a destination
  with different owners, as observed by the walk and again just before the group
  (the kernel has no such rule, so a chown in between is not covered). Sharing
  is observable to each owner (FIEMAP `SHARED`, physical address changes), which
  would confirm that someone else holds identical content. `--cross-owner` opts
  in.
  - A file whose owner reads as the overflow uid (an idmapped mount or user
    namespace with no mapping for its owner) takes no part in dedupe, even
    with `--cross-owner` (`unknown_owner`). If the overflow uid can't be read, a
    warning says so and 65534 is assumed.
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
  within a piece. A destination that fails can therefore have part of the
  call's range remapped (for example before an `EDQUOT`), so that range counts
  as *uncertain*. After a top-level error or `DIFFERS`, nothing was.
- `RLIMIT_FSIZE` silently shortens a dedupe (`generic_write_check_limits`),
  and a call starting past the limit fails with `EFBIG` and raises `SIGXFSZ`.
  The CLI raises the soft limit at startup and ignores the signal (so that a
  cache file over a hard limit is only a failed save); apply refuses calls
  past the current limit.
- The argument must fit in a page: at most 127 destinations with 4 KiB pages,
  else `ENOMEM` (`fs/ioctl.c:428`). Per-destination status is separate from the
  top-level return; a source range past EOF yields a top-level `EINVAL`.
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
  - merges entries with equal flags that are contiguous both logically and
    physically, regardless of extent boundaries (`fiemap.c:221`), so allocation
    identity is not observable;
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
- `TREE_SEARCH_V2` needs `CAP_SYS_ADMIN`. `open_by_handle_at` of a regular file
  needs `CAP_DAC_READ_SEARCH` in the initial user namespace. btrfs handles
  encode (root, inode, generation) and do not validate ancestry (`export.c:79`).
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

Chosen by trying, not by checking capabilities, because those can belong to a
user namespace (`Mode::probe`, `src/mode.rs`). Root mode needs both
`CAP_SYS_ADMIN` (`TREE_SEARCH_V2`, `LOGICAL_INO_V2`) and `CAP_DAC_READ_SEARCH`
(`open_by_handle_at` on regular files); if any of the three is refused with
`EPERM`, the run is unprivileged. The chosen mode is printed up front.

| | root | unprivileged |
|---|---|---|
| extent layout | file extent items (`TREE_SEARCH_V2`) | `GET_CSUMS` ranges + FIEMAP (`SYNC`) |
| census | `LOGICAL_INO_V2` + `IGNORE_OFFSET` | FIEMAP `SHARED` only (see Plan, Census input) |
| fingerprints | `GET_CSUMS`, else read | same |
| reopen for apply | `open_by_handle_at` | re-walk the admission path, verify identity |
| destinations | admitted, same owner as source | also owned or writable by the user, and no `SHARED` or `UNWRITTEN` range (including past EOF) |
| whole-file dedupe | yes | yes |
| extent-level dedupe | yes | no: allocation identity is unobservable |
| retired bytes | observed | not observable; reported as unknown |

## Pipeline

```
walk → survey → fingerprint → nominate → model + census → plan ⟲
     → [apply → verify] → report
```

One step isn't visible in the diagram. In root mode the filesystem is
synced (`syncfs`) after the walk, so that recent writes reach the extent tree
and their census can be taken; if that fails, the run warns and goes on, waiting
for each file's writes instead.

**Threads.** Whole files are surveyed, fingerprinted and nominated on four
threads (`src/scan/pool.rs`), each working on one candidate set at a time, since
a set needs nothing of another's. The main thread takes what they find in set
order, so results don't depend on timing, and it alone reports. Everything else
runs on the main thread.

- The number is fixed. With metadata cached, the work is system calls bound by
  the CPU: four threads do 3.8 times the work of one, sixteen less than four,
  because they contend in the kernel.
- Spinning disks get no special case. Most reads are scattered metadata, where
  more requests in flight keep more disks busy, and btrfs picks the mirror by
  thread ID (`find_live_mirror`, `volumes.c`), so that one thread only ever
  reads one copy of a raid1 or raid10 block.

### Walk and scope

**Scope.**

- **Default.** The trees under the PATH arguments, crossing subvolumes but not
  mounts. Each PATH is resolved once, normally (symlinks in user-typed paths
  are the user's choice), and printed. All must be on one mounted btrfs
  filesystem.
- **`--exclude PATH`** (repeatable) removes a subtree from both roles. A
  nonexistent exclude is a usage error (exit 2): an exclude is protective, so a
  typo must not silently dedupe the tree it was meant to protect. A PATH at or
  under an exclude is an error, and so is excluding the top level under
  `--filesystem`. Excludes match pinned inodes (the `O_PATH` handles, see below)
  by `(subvol, ino)` on the scope's filesystem, not by path prefix. Excluding a
  file thus excludes all of its hardlinks; excluding a directory keeps the walk
  out of it, but a file in it that is also linked from elsewhere is admitted
  there. Excludes on another filesystem never match. An exclude the walk never
  reaches produces an `exclude_unreached` warning.
- **`--filesystem` (root only).** Every subvolume of the filesystem containing
  the single PATH, including subvolumes that aren't mounted. This is an
  explicit grant of filesystem-wide destination authority, which is why a plain
  path never expands to it. Unprivileged runs and anything other than exactly
  one PATH are usage errors (exit 2).
  - **Private mount copy.** The walk goes through a detached copy of PATH's
    mount without its submounts and idmapping (`src/sys/mount.rs`): directories
    hidden by other mounts are walked, and real owners are visible. Its flags
    are set at creation, so a later `remount,bind,ro` of PATH's mount isn't
    seen.
  - **Walk by path.** The top-level subvolume's root (5, 256) is opened by
    handle through the copy, and everything is walked *by path* from there with
    the usual pin/classify/reopen rules. Nested subvolumes are reached as
    directories, and excludes are checked when an entry is reached, exactly as
    in path scope.
  - **Reporting.** The root-tree listing (ROOT_ITEM, ROOT_BACKREF, orphan
    items) is used only for reporting:
    - deleted subvolumes (orphan item or refs == 0) are `pending_deletion`
      at start;
    - after the walk, every subvolume whose root wasn't reached is reported
      as `vanished` (deleted since), `excluded` (its links place it under an
      exclude), or `unreached_subvolume` (a warning: coverage incomplete).

    INODE_REF chains supply the `fs:/…` display paths, and tell the last two
    apart. A torn read can therefore only change how a subvolume is reported,
    never what is admitted.
- **Scope is evaluated when an entry is reached.** A directory renamed out of
  scope mid-walk is still walked through its held fd, and its entries are
  admitted; a directory read through a held fd can have entries moved into
  it, even from an excluded directory. This is not an authorization boundary
  against the user doing the moving: anyone who can move an entry into scope
  can equally move it out. Data safety rests on P1, P6 (same owner by
  default) and roles, not on path scope.

**Pin, classify, reopen.**

- Walk the tree iteratively, keeping one directory fd per depth level.
  The budget is half the fd limit; directories deeper than that are skipped with
  a diagnostic (`too_deep`), never silently.
- Pin every entry first with `openat2(parent, name, O_PATH | O_NOFOLLOW)` and
  resolve flags `RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV`.
  `O_PATH` bypasses the driver's open handler (`fs/open.c:898`); any other open
  of a device would run the handler before we could check the type.
- Classify the pinned fd with `statx`, for regular files too: the type;
  `STATX_MNT_ID_UNIQUE` equal to the walk's mount (bind-mounted files are not
  admitted); attributes. The initial PATH arguments get the same treatment.
- Only then reopen the pinned inode for I/O:
  - regular files through `/proc/thread-self/fd/N` with
    `O_RDONLY | O_NONBLOCK | O_NOATIME` (without `O_NOATIME` if that
    is refused). `O_NONBLOCK` avoids stalling on lease breaks;
  - directories as `"."` relative to their pin, which needs search
    permission; a readable but unsearchable directory yields one diagnostic and
    loses nothing, because its entries couldn't be pinned anyway.

  Anything else is never opened for I/O.
- ioctls fail with `EBADF` on `O_PATH` fds. Flags (NOCOW) and `GET_CSUMS`
  therefore run on the reopened regular-file fd, `GET_SUBVOL_INFO` on the
  reopened fd, and the walk's classification completes after the reopen.
- **Identity.** statx doesn't expose the inode generation;
  `name_to_handle_at` is unprivileged and the btrfs handle carries it. A
  hardlinked inode is one identity, displayed under, and taking the role of,
  the first path it was reached through.
- **Snapshot placeholders** (the empty stand-in directory left where a nested
  subvolume was, ino 2, no `STATX_SUBVOL`) are skipped silently.
- **Swapfiles** are found via `/proc/swaps`, because no inode flag marks them.
  An active swapfile is always NOCOW, so missing one takes `--include-nocow`,
  and then apply's `ETXTBSY` skips it. That is why a listed path that doesn't
  resolve (a directory closed to an unprivileged user) is ignored.
- `NODATASUM` without NOCOW (files created under `-o nodatasum`) is invisible
  to `FS_IOC_GETFLAGS`. The survey detects it from `GET_CSUMS`.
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

**Classification.** The walk settles most of it; what needs the file's layout
is settled by the survey (marked †), so a file that drops out earlier never gets
that far.

- **Neither role:**
  - excluded paths;
  - swapfiles;
  - NOCOW files without `--include-nocow`;
  - inline or unsupported extents †;
  - unreadable files (`unreadable`; another user's in unprivileged mode are
    `other_owner_denied`), files whose owner is unmapped (`unknown_owner`) and
    files that couldn't be classified;
  - the tool's own cache and lock files (see Cache, Own files).
- **Source only:**
  - immutable, append-only and fs-verity files;
  - files reached through a read-only walked mount (no override: the kernel
    refuses with `EROFS`);
  - files in read-only subvolumes or under a read-only mount elsewhere
    (unless `--modify-readonly`);
  - unprivileged mode: files not owned by and not writable by the user, and
    files with shared or preallocated data †.
- **Pair compatibility:** source and destination must agree on `NODATASUM` †,
  and must have the same owner unless `--cross-owner` is given.

### Survey

The survey reopens files and reads their extent layout (file extent items in
root mode, `GET_CSUMS` + FIEMAP otherwise), checking the content marker against
the walk's.

- **Whole-file.** Nonempty files are grouped by size and owner. A file alone in
  its group is dropped; a group without a possible destination is reported
  unread. The rest are surveyed and split by `NODATASUM`, and a set goes on if
  it still has a possible destination and its members don't all reference the
  same bytes already.
- **Partial matching** surveys every file at least `--min-size` long, reusing
  the whole-file survey where one exists. Generations, which take a lookup per
  extent, are only read for files whose layouts look alike, to find mirrors.
- **Amplified files.** A file whose data spans more than 64 times its size on
  disk plus 64 MiB (many references to the same allocations) is left out with a
  warning: reading it could take a time out of proportion to what it holds.
- **Write wait.** Before reading extent items, root mode waits for the file's
  in-flight writes to reach them (a FIEMAP sync). Files in read-only subvolumes
  skip that when the filesystem sync after the walk succeeded: any later write
  changes the marker. Snapshots make most files such files.
- **Mirrors** (see Concepts) are found from the layouts.

### Fingerprint

- **One block hash domain.** The native btrfs data csum of each logical block:
  - from `GET_CSUMS` for uncompressed checksummed extents;
  - computed by reading for everything else: compressed data (decompressed
    bytes), nodatasum data, and csums that came back zero.

  Compressed and uncompressed copies of the same data therefore match, and
  finding that reads only the compressed side. These reads ask for
  `posix_fadvise(NOREUSE)` to disturb the page cache less; the kernel doesn't
  promise anything.
- **Block kinds.**
  - Holes and prealloc hold no data that could be shared. Whole-file
    fingerprints treat both as the same run of zeros; partial matching skips
    them. `GET_CSUMS` reports both as `Zeroed`; FIEMAP's `UNWRITTEN` flag tells
    them apart and also reveals prealloc past EOF.
  - All-zero data blocks are ordinary data. They are only left out of the
    sample index, where they would form a giant bucket.
  - The EOF partial block counts as padded with zeros, which is how btrfs
    writes and checksums it. Shrinking a file can leave old bytes beyond EOF
    under the stored csum (`tests/vm/csum.rs`), and such a file doesn't match
    an equal one that wasn't shrunk. That saving is given up on purpose:
    ruling it out takes a disk read for every file, which on millions of small
    files is most of the scan. Equal csums still mean what they mean for any
    block.
- **Change bracketing.** The result is kept only if the content marker is
  unchanged since the survey. Multigrain timestamps make this sound for ordinary
  writes. The inode transid is deliberately not part of the marker: tree search
  sees it only after btrfs flushes delayed inode updates, and our own dedupes
  change it. Known limit: a **direct-I/O overwrite** of a `NODATASUM` file
  stamps ctime before its data is written (`fs/btrfs/direct-io.c:905`). A
  bracket that lands in that window can keep a stale fingerprint. Only files the
  racer can write are affected, and the kernel compare still protects content.

### Nominate

Nomination hands the planner equal content as classes. The planner pairs
files only within a class; it never infers A = C from A = B in one class and
B = C in another. So a class should list every member known to be equal.

**Whole-file.** Group by (size, `NODATASUM`, owner unless `--cross-owner`),
then by the sequence of block hashes.

**Extent-level (root mode, unless `--whole-files`).** The matcher is
`src/extent`, a pure module whose header states its rules, what it misses and
its bounds; `src/scan/partial.rs` feeds it. In outline: a sample of every
file's block hashes is indexed; each indexed block is linked to the first and
the previous one with the same hash; from a link, the two files are compared
block by block in both directions, across blocks that differ; if what is equal
adds up to `--min-size`, all of it is kept, however short the pieces; and
connected matches become classes.

Keeping the short pieces is what retires diverged clones, such as a VM image
copied and then rewritten in scattered places: an allocation is freed only if
every block of it still referenced has a source, so an equal block between two
rewritten ones matters as much as a long run.

#### Sampling policy and memory

- **Sampling.** Index only blocks whose native csum falls in a deterministic
  1-in-M sample (all-zero blocks excluded), so runs are reproducible and P5
  holds.
- **Memory budget.** A quarter of the smaller of RAM and the lowest `memory.max`
  of the process's cgroup and its ancestors, at most 16 GiB. It bounds the index
  and the layouts kept for matching, not the whole process. The index costs 80 B
  per entry (`extent::BYTES_PER_ENTRY`); member layouts count
  against the budget at 256 B per extent, and files that don't fit are left out
  with a `memory_limit` warning. A budget that can't hold any index leaves
  partial matching off for the run: whole files only, announced in
  `run_started.warnings`, and coverage incomplete (`memory_limit`).
- **Choosing and pinning M.** The first run takes the smallest power of two at
  which the filesystem's used bytes are expected to fill at most half the
  index (compressed files and slightly changed copies have more blocks to index
  than they use on disk), and pins it in the cache, so that it doesn't drift with free RAM.
  `run_started` reports it, and the status block gives the chance of finding a
  `--min-size` match unless M is 1. `--min-size` is not pinned: it is a user
  option, and P5 already assumes unchanged options.
- **Re-pinning.** If the budget can no longer hold the pinned M (a smaller
  cgroup, a fuller filesystem), M is re-pinned coarser with a
  `sampling_repinned` warning. It is never refined automatically; deleting the
  cache chooses again.
- **Probability.** The figure is the chance that a match has a sampled block,
  before any of the bounds below. It holds for non-adversarial content and
  counts per distinct sampled hash (repeated identical blocks share one sampling
  decision). Crafted content gets no probabilistic guarantee.

#### Bounds

- **Gap.** A comparison goes on across blocks that differ until more than 128
  KiB of them in a row, and more than were equal so far.
- **Work.** A file is compared with those before it in walk order, and with
  itself, for at most 32 times its *written* blocks (`work_limit` beyond), so
  holes and sparse files can't inflate the allowance.
- **Memory.** The blocks indexed, the ranges found (two entries each) and the
  members of all classes are each limited to the entries the budget holds
  (`memory_limit` beyond).
- **Caps.** At most 8 blocks of one content are indexed per file, and 4096 in
  all; more are reported as `bucket_capped`.
- **Changes during a run.** A file that changes or vanishes during lookups
  loses its matches; others keep theirs.

#### Integration

1. Survey every file at least `--min-size` long (see Survey).
2. Match only one file of each mirror set; the rest follow it.
3. Stream only data spans; holes are recorded as block counts, never hashed.
   Lookups use cached 256-block windows (one `GET_CSUMS` call, or reads for
   compressed, nodatasum and zero-csum blocks). Each stream and window
   fill is bracketed by the content marker.
4. Post-process classes: drop those with no possible destination, drop those
   that restate a whole-file class, and cut sub-ranges where every member
   already shares bytes.

Whole-file classes stay in the same model as an exact special case (no
sampling, no minimum size). Retirement is counted per allocation, so a
twice-stated equality never double-counts.

### Equal checksums are taken for equal data

Classes go into the plan as nominated: nobody compares contents before the
kernel does, whatever the checksum algorithm. crc32c and xxhash64 can collide,
which costs a failed group, never data (P1).

- **By accident**, a false match needs two files of one size and owner whose
  blocks all have equal checksums. Files that differ in one block have a chance
  of 2^-32. A home directory with 4.8M files over 2 KiB had 8·10^8 same-size
  pairs, so it can expect 0.2 false matches at the very most. Partial matching
  also compares the blocks that differ between near-copies: 16 TiB of them make
  about one false match.
- **On purpose**, a crafted file can join a class and be chosen as its source.
  Every group that uses it fails and the run exits 3. The kernel's verdicts are
  remembered (see Cache, Rejection evidence), so the next run plans around it
  (`a_forged_file_only_delays_the_dedupe_of_real_copies`). Two cases can last:
  several crafted files in a class stored in more than 32 ways can keep the hub
  places (Plan, Linking classes), and an unprivileged copy that got part of its
  data shared before the mismatch is no longer a destination. The loss is
  savings, and with the default same-owner rule someone can only cause it among
  files with their own owner.
- **What comparing first would cost** is reading every candidate, which the
  kernel then reads again: half of a cold run on that home directory.
- Damaged data is found only at apply, for the same reason (see Apply).

### Plan

The planner is a pure function over the model the scan builds (see
Concepts): references from tree search, the census from `LOGICAL_INO_V2`.
It treats that input as untrusted: a malformed file or run is dropped, a
malformed allocation is never retired, and a malformed rejection suppresses all
pairings of its two files. Each comes with a diagnostic, and always means
planning less, never failing.

Unprivileged mode models each file's data as one allocation of its own, of
unknown disk size; hence rule 1's whole-file condition, logical bytes in
rule 8, and root-only deferral (rule 3).

**Census input.** An allocation's census is one of three forms:

- `Listed`: root mode. The `LOGICAL_INO_V2` refs, resolved to (file, offset)
  or `Outside`. The planner derives completeness itself: the list must match
  the model's references exactly, with nothing `Outside`. Refs from roots the
  cleaner is already dropping are omitted; they disappear when the cleaner
  finishes, so retirement is only delayed, and verify reports it as
  `pending`. Deleted subvolumes the cleaner hasn't started on still appear as
  `Outside`, so their allocations are not planned (the safe direction).
- `Unknown`: the census was truncated or returned `ENOENT`, the
  allocation was reused or changed meanwhile, or the census wasn't taken because
  a reference can't be redirected anyway; in unprivileged mode,
  FIEMAP shows `SHARED` or `UNWRITTEN` somewhere in the file.
- `AssertedUnshared`: unprivileged mode, when FIEMAP shows neither anywhere
  in the file. Once a planned remap shares such an allocation, later rounds
  no longer treat it as complete.

**Rules.** The numbers are cited in code comments.

1. A destination allocation is planned only if:
   - its census is complete;
   - every reference is admitted, a permitted destination and pair-compatible;
   - every reference range is covered by equal runs, with no hole or
     prealloc range on either side of any action.

   Unprivileged whole-file mode also needs the whole file covered.
2. No allocation is both retired and used as a source within one round.
3. Source choice is greedy, not optimal.
   - **Retirement order.** The largest allocations are tried first, so that
     many small ones can't each keep a piece of a large one as their source.
     Ties: the one serving fewer logical blocks first, then the higher
     `disk_bytenr`, so the lower-address copy tends to stay. The order depends
     only on layout, never on walk order (but for ties in unprivileged mode,
     where layouts have no comparable addresses).
   - Each round starts by marking kept allocations (see Concepts).
   - **Source preference.** At each block, the planner prefers a source in a
     kept allocation, then the longest reach.
   - A block can still be remapped in two rounds. Avoiding that in general
     needs lookahead, which is not worth the cost.
   - **Fragmentation bound** (`src/plan/fragmentation.rs`). For each
     destination file, the blocks that reference the allocation being retired
     may end up in at most twice as many pieces as they are in, or one more
     per 128 KiB of them, whichever allows more. The second is what an
     ordinary compressed copy costs a contiguous file (btrfs's compressed
     extents are at most 128 KiB); the first lets a file that is already
     fragmented, such as a database or a diverged clone, become somewhat more
     so. Together they refuse a source shredded into small allocations.
     - Pieces are counted *physically*: a run referencing consecutive bytes
       of one allocation is one piece, however many source files supply it.
     - The bound is evaluated before splitting into actions, so splitting
       can't bypass it. When it refuses the preferred sources, the planner
       retries with the fewest possible pieces, regardless of keeping. This
       also stops an attacker from steering victims onto a deliberately
       fragmented copy.
     - In root mode, a retirement that would add pieces to some file is
       deferred to the end of its round if the source allocations it would
       newly keep are, in disk size, at least as large as the allocation it
       retires, so the less fragmenting alternative goes first.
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

**Linking classes** (`src/plan/edges.rs`). Linking every member of a class to
every other would be quadratic. Instead the members that may be paired are
grouped by layout (which allocation bytes each block references), so twins such
as a file and its reflink are always treated alike and file ids never enter a
choice. Every member takes every other group as a source, through one
representative each: as good as linking all pairs, since a group's members
reference the same bytes. Beyond 32 groups it takes only two *hub* groups:

1. the best by a layout-only score: a copy the fragmentation bound accepts,
   then the most blocks in held allocations, then the most written blocks;
2. the group whose written blocks differ most from the first's.

Hubs are re-chosen every round, so a retirement in round 0 can't leave copies
sourceless. If a class still has more than 32 groups once the plan is done, it
is reported as `class_size_limit` (coverage `limited`), and P5 is not promised
for it.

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
     cancels the group, with a reason. Attribute changes between preflight and
     the ioctl are not covered.
     In root mode, groups from round 1 onward may rely on sharing that earlier
     rounds created, so preflight compares against the mappings the plan
     expects. Unprivileged, the planner never gives such a group a destination
     that an earlier round shared, so `SHARED` always cancels.
     A group with more files than the fd budget fails with `EMFILE`.
  2. Issue `FIDEDUPERANGE` in chunks of at most 16 MiB and at most 64
     destinations per call. A call that would pass `RLIMIT_FSIZE` ends the
     group instead.
  3. On the first failure, stop the group. Earlier actions in the group stay
     `ok`, because their calls succeeded. The group counts as failed; verify
     still observes its allocation (see Verify).
- Outcomes:
  - `FILE_DEDUPE_RANGE_DIFFERS` → reported as `different`, never as "file
    changed", because inequality doesn't reveal its cause. Rejection evidence
    is recorded.
  - Any other failure ends the group with a reason, and the run goes on: a
    send in progress (`EAGAIN`), a quota (`EDQUOT`), a damaged block (`EIO`)
    and so on say nothing about the other groups. At the end the run exits 3
    and names what failed.
  - `EROFS` and `ENOSPC` stop the run: the filesystem has gone read-only
    (which is how btrfs reacts to a failed transaction) or is out of metadata
    space, and every later group would fail too.
- **Damaged data** doesn't keep the rest from being deduped. A file that can't
  be read during the scan is left out with a warning; one that fails during
  apply fails its group. Stored csums are trusted without reading the data, so a
  file with a damaged block can be planned, and its group fails on every run
  until the file is repaired, deleted or excluded.
- SIGINT and SIGTERM: finish the current call, stop, verify what was done,
  save the cache, report, exit 1. Interruption at any point is content-safe.
  - The handlers are installed before the walk. They only set a flag (polled
    by the scan between files and by apply before each call) and reset both
    signals to their default, so a second signal kills at once.
  - `SA_RESTART` keeps dedupe calls from failing with `EINTR`.

### Verify

- *Deduped* bytes come from the successful calls' request arithmetic, counting
  only the block-aligned part of each. The kernel can silently shorten an EOF
  tail request, even to zero, if the destination grew. Tails therefore count
  only when verify observes the tail block shared; otherwise they are reported
  as `unknown_bytes` (always, for compressed tails in unprivileged mode).
- *Retired* bytes (root only) are planned destination allocations whose extent
  item is gone, or whose generation changed because the address was reused. If
  anything may have been remapped, verify first commits with `syncfs`, which
  also writes back all dirty data on the filesystem. If that fails, retirement
  is unknown and the run ends as a fatal error (exit 1).
- Failed and stopped groups that may have remapped something are observed too:
  their allocation may remain, be pending, or be gone. In the last case it is
  not counted as retired by this run, which didn't redirect every reference: the
  amount is reported as unknown. Groups cancelled at preflight or never reached
  are not observed.
- Unprivileged mode reports retired bytes as unknown.
- Later observations are reported separately from the ioctl outcome. For
  example, a source rewritten after our remap does not turn a success into a
  failure.

## Coverage

Coverage says whether everything in scope was examined under the declared
policy: the options, so partial matching in root mode unless `--whole-files`,
even when the memory budget left it off. The rule: a limit reason makes it
`limited`; any warning-level diagnostic emitted before apply (walk, scan, plan,
or the startup choice of sampling) makes it `incomplete`, except
`exclude_unreached`; an interrupted scan adds `interrupted` to those reasons (a
file still being written then stays `changed`: the settle step that would call
it `busy` is skipped). Info-level diagnostics that aren't limits, startup
warnings (`run_started.warnings`) and apply outcomes don't affect it; when
partial matching can't start, a `memory_limit` diagnostic reports that loss
alongside the startup warning. A reason code names one cause wherever it
appears: `memory_limit` always means the memory budget cost partial-matching
coverage, some or all of it.

- **limited** (exit 0 if no group failed): known and not actionable; the limits
  are listed.
  - `bucket_capped` and `work_limit` (partial matching) and
    `class_size_limit`. A later run may still find more after these (see P5,
    which also excepts `memory_limit`);
  - files being written during the run (`busy`): a file dropped as changed
    that changed again within 1 s of the scan's end;
  - in unprivileged mode, other users' entries closed to the user
    (`other_owner_denied`).
- **incomplete** (exit 3 if nothing worse happened): transient or actionable
  causes, where a rerun or a fix can help. Examples: an interruption, the user's
  own unreadable entries, root-mode permission errors, `too_deep`, an unreached
  subvolume, an unknown census, a one-off change during the scan (`changed`), or
  `memory_limit` (including no index fitting at all).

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
    user and are not group- or world-writable (so not `/tmp`, sticky or
    not);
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
  is held from before the scan to the end of the run; another run by the same
  user meanwhile goes without a cache. The run lock for apply lives
  at `/run/clarified/<uuid>.lock` (root) or `$XDG_RUNTIME_DIR/clarified/`
  (user), so it excludes applies by the same user.
  - The path must be absolute, free of symlinks and `..`.
  - Each ancestor must pass the same trust check as the cache.
  - Root in containers with a `/run` of their own, or a user with several
    runtime directories, can hold several of these locks at once. That
    costs wasted work, not safety.
  - The lock is taken with `LOCK_NB`, so a held lock fails immediately: an
    apply can run for hours, and waiting would just fail later.
- **Contents** (`src/cache/format.rs` is the byte-level contract). Each record
  is keyed by identity and content marker, and used only while both match:
  - **Fingerprints**: the digest of a file's block hash sequence.
  - **Block hashes**: the native csums of blocks that can only be hashed by
    reading them (compressed, nodatasum, missing stored csum). They
    replace reads only: each run still asks for the file's structure and
    brackets with the marker, so the matcher sees the same stream. Files past
    256 MiB of them in memory are read again.
  - **Rejections**, described next.
  - **The sampling policy**: M (see Nominate, Sampling policy and memory). A
    change to the matcher's rules or caps bumps the format version.
- **Rejection evidence.** For each kernel `DIFFERS`: both identities, both
  content markers, both offsets and the compared length. It suppresses every
  block pairing inside that window at that alignment, including equal
  sub-ranges (needed for convergence), and only while both markers are
  unchanged. A rejection also drops both files' cached hints, so a poisoned or
  stale hint is corrected on the next run.
- **Unusable files.** A BLAKE3 trailer catches corruption, not tampering, which
  is for the trust check. A corrupt cache, or one of an older format
  version, is reported and started over: it only holds hints. One of a newer
  version, or with unknown sections, is left alone and the run goes without, so
  that an old build doesn't erase what a newer one wrote.
- **Changed checksums.** `btrfstune --csum` changes the csum type under the same
  fsid without touching inode times. The header records the csum type and sector
  size, and on a mismatch every csum-derived record is dropped, costing a
  one-time re-read. Rejections and the pinned policy are kept.
- **Size.** Capped at 1 GiB. When over it, block hashes are evicted first, then
  fingerprints oldest first, and rejections last, so P5's
  remembered rejections outlive bulk hints.
- **Expiry and hint lifetime.**
  - `last_seen` is the time a run last *derived* a record: it read the file's
    checksums or data for it, or recorded a kernel verdict.
  - Using a record as a hint never renews it. Records 30 days old or more stop
    being used as hints at load and are dropped on save, so a wrong hint
    (including one that wrongly keeps equal files apart, which no kernel
    verdict would ever correct) lives at most 30 days.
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

Options are in the [manual](manual.md), rules for the human output in
[src/events/rendering.md](../src/events/rendering.md), the JSONL records and
fields in [src/events/schema.md](../src/events/schema.md). Design rules:

- The default human output doesn't grow with the filesystem: lists are capped,
  with a count of what was left out; `-v` and `--json` give everything.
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
  `-v` they are streamed per file as they happen (from the whole-file scan,
  once the file's candidate set is done).
- A missing `run_finished` means the outcome is unknown. A `candidate` with
  no `operation` in apply mode would make knowledge incomplete; the producer
  emits one operation per group, so this is a consistency check.

## Code shape

A library crate plus a thin binary (`src/cli/`, which maps library values to
events in `report.rs`). The top-level modules follow the pipeline: `sys` (raw
ioctls, size-asserted against the kernel headers), `mode`, `walk`, `scan` (up to
the model), `plan`, `apply` (with verify), `events`. `extent` (the
matcher) and `plan` are pure. `layout` (extent tree readers) is shared by `scan`
and `apply`, so that what is checked before acting is read the same way as what
was planned from. `cache` and `lock` keep state across runs.

## Testing

- **Host unit and property tests** cover the planner (against an independent
  simulator in `tests/plan`: fixed point, retirement), the matcher (sampling
  determinism, caps, decoys), the cache format (bounded parsing,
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
    refuses any pin that isn't a regular file or directory. Open attempts that
    fail inside a driver, which inotify misses, are caught by tracing the open
    calls with `strace` (`tests/vm/hardening.rs`). Out-of-scope files' layouts
    and metadata must be unchanged.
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
