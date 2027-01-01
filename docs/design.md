# clarified: design

What clarified promises, the kernel facts those promises rest on, and how each
stage of the pipeline keeps them, as built. How to use it is in the
[README](../README.md) and the [manual](manual.md), the JSONL contract in
[src/events/schema.md](../src/events/schema.md). Rules that concern one module
only are in that module's header.

**In short**

1. *Why it is safe.* The kernel compares the bytes under lock before it shares
   them, and clarified changes files in no other way. Everything below is
   about being useful, honest and unsurprising, not about protecting content.
2. *What it is for.* btrfs frees a data extent (an *allocation*) only when
   nothing references any part of it. So the unit of work is not a pair of
   equal files but one allocation and every reference to it: it plans to
   redirect all of them to equal data elsewhere, or none.
3. *How it finds data.* btrfs stores a checksum per block. Files whose
   checksums are all equal are candidates, and so are ranges, found by indexing
   a few of the checksums and comparing outwards from each hit. Contents are
   compared once, by the kernel, as it dedupes.
4. *How it decides.* A pure function goes through the allocations, largest
   first, and plans each whose references can all move without costing more than
   that frees, in unused data held on to, in fragments or in metadata. It
   repeats on the predicted result until nothing is left to do, so that the next
   run has nothing to do either. If asked to, it also plans to write anew the
   few blocks of an allocation that have no copy, where that frees at least
   twice as much.
5. *How it acts.* Each group is checked against the filesystem again just before
   its calls. A group that no longer fits is skipped, one that fails midway is
   stopped (what it remapped so far stays, and is harmless), and both are
   reported. Afterwards it looks whether the allocations are really gone.
6. *What it doesn't promise.* Finding everything (matches have a least
   length, and there are limits, which it reports), or that scope, ownership and roles hold against changes
   made while it runs.

Sections: Objective · Platform invariants · Concepts · Properties (P1–P6) ·
Kernel facts · Modes · Pipeline (Walk and scope, Admission, Fingerprint,
Nominate, Allocation identity, Plan, Apply, Copying, Verify) · Coverage · Cache · Output
· Code shape · Testing · Rejected alternatives.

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
3. The process gets no `RLIMIT_FSIZE` during apply, which doesn't start with one.
   The kernel shortens a dedupe to it silently, so deduped bytes would be
   overstated.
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
  classified as a file that may take part.
- **Roles.** An admitted file is *source and destination* or *source only* (see
  Admission, Classification). Any other, such as an excluded file, has no role.
  Two files can be paired only if they are *pair-compatible*: the same
  `NODATASUM` and, by default, the same owner.
- **Held allocation.** One no choice of sources can retire: a source-only
  reference holds it, or one to preallocated space or past EOF, or its census
  is incomplete.
- **Kept allocation.** One that stays this round whatever the planner does:
  held, not retirable even considered on its own (no source, or only beyond the
  bounds of rule 3), found unretirable earlier in the round, or already used
  as a source. Sharing from it costs
  nothing, so the planner prefers it as a source.
- **Class.** A set of pair-compatible members (file, offset) whose content is
  equal over a given length: the unit nomination hands to the planner. A set of
  N identical files is one class.
- **Content.** Files known to be equal without reading them, as the scan sees
  them: one file per content is read and matched, and what is found holds for
  all. Usually that is a single file. The others are its *mirrors*: files of the
  same size whose extent items are identical (same disk addresses *and* item
  generations), for example a reflink or an untouched snapshot copy. Only
  data of NOCOW files, which take no part, is ever overwritten in place
  (`can_nocow_file_extent`). Root mode only: FIEMAP has no generations, and freed
  addresses are reused.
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
  change files in no other way. The only data we write goes to unnamed files of
  our own (see Copying), from which it is deduped like any other.
- **P2 Scope and side effects.**
  - Dedupe destinations are admitted files with the destination role. Admission
    authorizes the inode, so a later rename out of scope does not revoke it (see
    Walk and scope, Scope is evaluated when an entry is reached).
  - Excluded paths and files on a read-only walked mount are never
    destinations. Files in read-only subvolumes are (see Walk and scope,
    Roles). Two limits: excludes are looked for between a
    file and the root of the mount it was reached through, so a bind mount of a
    subtree stands on its own; and roles are checked once per group just before
    its calls, not atomically with them.
  - We never open FIFOs, devices or sockets, whatever takes the place of a file
    meanwhile, and the walk below a PATH never follows symlinks, crosses mounts
    or triggers automounts. (Resolving the PATH arguments and the roots of
    read-only mounts can cross mounts, and so trigger one.)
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
  - Opening a file breaks a write lease held on it. `O_NONBLOCK` keeps us from
    waiting, but the holder is still notified and must downgrade
    (`__break_lease`, `fs/locks.c:1734`). So only files that something may equal
    are opened: those of at least `--min-size`, and without partial matching only
    if there is another of their size and owner. The leased file itself is left out
    (`EAGAIN`). (A PATH that is itself a file is opened in any case.)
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
  - What `--copy-rest` writes is at most half of what it is predicted to retire,
    and at most 128 MiB is written before such space was seen to come free.
  - Races can still prevent retirement. When they do, we report it honestly; we
    do not promise it cannot happen.
- **P4 Truthful reporting.** We keep three quantities distinct:
  - *candidate* bytes (destination bytes the plan would remap);
  - *deduped* bytes (kernel compare succeeded and the remap was applied);
  - *retired* bytes (allocations observed to be gone afterwards; root only).

  Bytes *written* are reported beside those retired, and never left for the reader to find.

  Estimates are labelled as such, and anything unknown is reported as unknown.
- **P5 Convergence.** After an apply that completed every group, a run with the
  same options and index stretch (reported in `run_finished`) over the
  otherwise unchanged tree plans nothing. Planning iterates to a fixed point
  within a run (Plan, rule 6). A failed or skipped group is planned again, also
  one that the kernel finds different every time (see Equal checksums are taken
  for equal data). Exceptions, each reported but the last three:
  - partial matching's losses: `memory_limit`, `work_limit` and `repeats_capped`;
  - sets of copies stored in too many different ways (`class_size_limit`);
  - more than 32 rounds that copy (`copy_rounds`);
  - partial matching links an indexed block to two others with the same content,
    not to all. If a copy differs from both around that block but would match a
    third, a later run may find that, since deduping changes which copies are
    linked;
  - matches are pairs, and a copy may only be paired with copies that
    are redirected themselves in the same run. The next one sees those as one;
  - copying a partial last block gives it a checksum over zeros after the end of
    the file. If the file was longer once, the old checksum covered what was
    there, so the next run may find the block equal to another for the first
    time, and retire the copy: one more small group, and none after that.
- **P6 Privacy.** By default no dedupe action pairs a source and a destination
  with different owners, as observed at admission and again just before the
  group (the kernel has no such rule, so a chown in between is not covered).
  Sharing is observable to each owner (FIEMAP `SHARED`, physical address
  changes), which would confirm that someone else holds identical content.
  `--cross-owner` opts in.
  - On an ID-mapped mount, or in a user namespace that doesn't map every uid,
    all owners without a mapping read as the overflow uid. A file that reads so
    takes no part in dedupe, even with `--cross-owner` (`unknown_owner`). If the
    overflow uid can't be read there, nothing is run. It is read once: an
    administrator isn't expected to change that sysctl during a run.
    Elsewhere that uid, `nobody`, is an owner like any other.
  - statx reports owners as the mount maps them, so two owners can read as
    the same uid through differently ID-mapped mounts. PATHs on more than one
    mount are a usage error if any of those mounts is ID-mapped.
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
  cache file over a hard limit is only a failed save); apply doesn't start under
  a limit.
- A call can take several destinations, but the kernel handles them one after the
  other (`remap_range.c:538`), so we give it one. Its status is separate from the
  top-level return; a source range past EOF yields a top-level `EINVAL`.
- Alignment:
  - offsets must be block aligned;
  - the length must be block aligned unless both ranges end at their own EOF;
  - ranges must lie within EOF;
  - same-inode ranges must not overlap (`remap_range.c:40-100`).
- Refusals:
  - mismatched `NODATASUM` → `EINVAL` (`reflink.c:862`);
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
  Generation 0 matches any, and the inode can be of any type: so a handle is
  always opened with `O_PATH`, and what it leads to is checked with statx.
- A file extent item's generation is the transaction that wrote the data.
  Clones, dedupes and snapshots copy it with the item, and relocation keeps it.
  So two items that agree on it and on the disk range reference the same data,
  except that a balance can move data to an address that other data of the same
  generation had a moment ago. Good enough to decide what to read; to identify
  an allocation, the model uses the generation in the extent tree, which
  relocation renews (see Allocation identity).
- After a successful `syncfs`, the inode and file extent items are current for a
  file whose mtime and ctime haven't changed since before it. Both are stamped
  when a write starts (`btrfs_write_check`, `file.c:1062`) or a clean page is
  made writable (`btrfs_page_mkwrite`), and writeback write-protects pages
  again. The exception is a write(2) still under way since then.
- An inode can also be ahead of its item with nothing to write back: a write
  that fails after the stamp (`EFAULT`, say) leaves it in memory only. syncfs
  doesn't help, and nothing in the item shows it.
- A regular file can have something mounted on one of its names. Its inode, and
  the listing of its directory, don't tell; only looking up the name does. A
  mount point is a dentry, so it moves with the directories above it.
  `listmount` lists the mounts below a mount, at any depth. `statmount` gives
  each one's parent, and its mount point's path as of now, from the caller's
  root, or nothing if it isn't below that (in a chroot, say). The path's last
  component is the name of the entry.
- NOCOW (`FS_NOCOW_FL`, implies nodatasum): sharing forces later in-place
  writes to COW (`inode.c:1857`), defeating the reason the file is NOCOW.
- btrfs uses multigrain timestamps (`FS_MGTIME`, `super.c:2238`). Once ctime has
  been observed, the next change gets a distinct ctime. Only stat observes it:
  reading the inode item doesn't. Otherwise changes within a tick can share a
  ctime, but it is never earlier than `CLOCK_REALTIME_COARSE` at the change. The
  inode transid is a transaction id, not a per-write counter (`inode.c:4307`).
- An open can stall up to `lease_break_time` (45 s) on a user-held write lease
  unless `O_NONBLOCK` is used (`fs/locks.c:1742`).
- openat2(2) takes `O_EMPTYPATH`, which opens what an fd holds without a name or
  `/proc`, and `OPENAT2_REGULAR`, which fails with `EFTYPE` before anything but
  a regular file is opened. Both came with 7.2. `O_PATH` alone runs no driver's
  open handler (`fs/open.c:898`).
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
| files looked at | inode items (`TREE_SEARCH_V2`), by listed inode number | `O_PATH` pin + statx |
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
walk → admission → read → nominate → layouts → identify → census → plan ⟲
     → [apply → verify] → report
```

One step isn't visible in the diagram. In root mode the filesystem is synced
(`syncfs`) after the walk, so that recent changes reach the inode items, and
recent writes the extent tree, where their census can be taken; if that fails,
the run warns and goes on, looking at each file itself and waiting for its
writes instead.

Finding equal content and working out what frees space are separate. Everything
up to nomination rests on a few words per file: its content marker, whether it is
`NODATASUM`, and a digest of its extents. Whole layouts are read only for files
that ended up in a class, then the extent tree is asked once for each allocation
in them, and a census is taken of those that could be retired. The model is made
from that without further I/O.

**Order.** Each stage goes through its work in the order that btrfs stores what
it reads: neighbours share leaves, and a disk seeks forward.

- Admission, the reading and the layouts go by (subvolume, inode). Contents of
  16 MiB or more are read first, the largest before the others, so that none is
  left to one thread at the end. (Checksums are stored by address, but reading by
  that was no faster on spinning disks with cold caches.)
- Identifying allocations and the census go by address.

What comes of a stage doesn't depend on this order. Files are numbered by
(subvolume, inode), whichever was read first, and what depends on an order, like the
limits and links of partial matching, goes by that.

**Threads.** All these stages share one scheme (`src/scan/pool.rs`): threads
take batches of work, and the main thread takes the results as they are done, so
a large file holds up no other. Each result is stored under what it is of, so
the outcome doesn't depend on timing. Few results wait for the main thread,
which bounds their memory, and it alone reports and polls for cancellation.
The walk divides its
work in another way (below). Comparing for partial matching, planning and
applying run on the main thread.

- There are eight threads (`THREADS`), in every stage. With metadata cached, the
  work is system calls bound by the CPU, which more threads slow down by
  contending in the kernel. A disk array is busier with more. Eight is between
  the two.
- Spinning disks get no special case. Most reads are scattered metadata, where
  more requests in flight keep more disks busy, and btrfs picks the mirror by
  thread ID (`find_live_mirror`, `volumes.c`), so that one thread only ever
  reads one copy of a raid1 or raid10 block.

### Walk and scope

**Scope.**

- **Default.** The trees under the PATH arguments, crossing subvolumes but not
  mounts: what is mounted below a PATH takes a PATH of its own, even on the same
  filesystem, where one PATH would otherwise mix read-only, ID-mapped and
  duplicate views. Each PATH is resolved once, normally (symlinks in user-typed
  paths are the user's choice), and printed. All must be on one mounted btrfs
  filesystem. Unmounted subvolumes are reached by mounting the top level
  (`subvolid=5`). Mounts of the same filesystem below a PATH are named at the
  start, from `listmount`; this is a reminder only, and has no part in what is walked.
- **`--exclude PATH`** (repeatable) removes a subtree from both roles. A
  nonexistent exclude is a usage error (exit 2): an exclude is protective, so a
  typo must not silently dedupe the tree it was meant to protect. A PATH at or
  under an exclude is an error. Excludes match by `(subvol, ino)` on the scope's
  filesystem, not by path prefix. Excluding a file thus excludes all of its
  hardlinks; excluding a directory keeps the walk out of it, but a file in it
  that is also linked from elsewhere is admitted there. Excludes on another
  filesystem never match. An exclude the walk never reaches produces an
  `exclude_unreached` warning.
- **Scope is evaluated when an entry is reached.** A directory renamed out of
  scope mid-walk is still walked through its held fd, and its entries are
  admitted; a directory read through a held fd can have entries moved into
  it, even from an excluded directory. This is not an authorization boundary
  against the user doing the moving: anyone who can move an entry into scope
  can equally move it out. Data safety rests on P1, P6 (same owner by
  default) and roles, not on path scope.

**Directories only.** The walk opens the PATHs, and below them directories and
nothing else. What it yields is a *listing*: as root, names of regular files
with their inode numbers; unprivileged, the files as `statx` showed them.

- **Threads** (`src/walk/worker.rs`, `crew.rs`). Each goes depth-first through a
  part of the tree: it lists a directory to its end, then enters the
  directories in it. Once another thread has nothing to do, it gives away the
  entries left in the directory furthest up its path, or half of those left if
  that is the only one. So nothing depends on where a tree is wide or deep, and
  without root, a huge directory's files are divided, too.
- **Walk order.** What threads find is put in an order that depends on the tree
  alone (`assemble.rs`): PATHs as given; in each directory the files, then the
  directories, each with all that is in it, as the directory lists them. It
  decides which name of a file counts (see Names), and the order of
  diagnostics, which are therefore reported once the walk is over
  (`threads_change_nothing`).
- **Fds.** The budget is half the fd limit. An open directory holds one as long
  as something in it is ahead. Directories nested too deep for the budget are
  skipped with a diagnostic (`too_deep`), never silently. That depth is set
  before the walk, whatever the threads do: each has an eighth of the budget, all
  its own, and goes as deep as that allows. If that would be fewer than 64 levels,
  one thread walks with the whole budget.
- An entry listed as a symlink, FIFO, device or socket is skipped by that: it
  would not be opened whatever it is by now.
- A directory is pinned first, with `openat2(parent, name, O_PATH | O_NOFOLLOW)`
  and resolve flags `RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS |
  RESOLVE_NO_XDEV`, checked with `statx`, and only then opened, as `"."`
  relative to its pin. That needs search permission; a readable but unsearchable
  directory yields one diagnostic and loses nothing, because its entries
  couldn't be looked up anyway. The PATH arguments are pinned as they were
  resolved.
- **Regular files, root.** Nothing looks at them: the walk notes the name and
  the inode number, 24 bytes besides the name itself. Bringing the inode of each
  into memory would be most of the work of a walk.
- **Regular files, unprivileged.** Each is pinned like a directory, for `statx`
  and `name_to_handle_at`. (`statx` by name would follow a mount on it.) Whether
  the user may read it is asked, not tried: the owner's mode bit says so for
  one's own files, `faccessat2` on the pin for others.
- **Snapshot placeholders** (the empty stand-in directory left where a nested
  subvolume was, ino 2, no `STATX_SUBVOL`) are skipped silently.
- **Once.** A directory that was entered isn't entered again
  (`revisited`): otherwise, moving it ahead of the walk over and over could keep
  that busy forever.
- **Limits.** Files and directories are numbered in 32 bits. A walk that runs out
  ends there with an error, and coverage is incomplete. Which files it has by
  then depends on timing.
- **Read-only mounts** restrict only what is reached through them, as in the
  kernel. The same files may be deduped through a writable mount, though a
  read-only bind mount shows them too (`/nix/store`, say).
- `statmount` (Linux 6.8+) is a hard requirement. If it is unavailable (for
  example refused by a seccomp filter), the run exits 1 naming the syscall. A
  non-btrfs PATH is detected with `fstatfs` first, so it still exits 2.

### Admission

Turns the listing into the files that take part, each with its identity, role,
content marker and survey.

**Names (`src/walk/listing.rs`).**

- **Covered files (root).** A name with something mounted on it leads to what is
  mounted, not to the file listed. Even if that is the same file, it is on
  another mount, which may be read-only. Such names are left out
  (`mount_point`). They are found by the names of the mounts directly on the
  walked one: a listed file whose name is among them, wherever it is, has its
  directory opened again and is looked up under the walk's resolve flags, which
  fail with `EXDEV` on a mount. Comparing names rather than paths holds however
  directories are renamed meanwhile. If the kernel doesn't list the mounts, or
  give the path of one, every name is looked up. (Unprivileged, the pin has
  found that out.)
- **Hardlinks.** The names are sorted by inode, then in walk order. The first of
  each inode stays: it is the name the file is displayed
  under and whose mount decides its role. Covered names are removed first, so
  another name of the file still counts.
- **Excludes** count as reached if the listing has their inode.

**Items or inode (root).** One tree search per few hundred inodes returns their
inode and extent items, in the order they are stored. Before the sync,
`CLOCK_REALTIME_COARSE` is read. An inode item is trusted only if the sync
succeeded and the item's ctime is before that reading. The item then has that
change, and any later change has a later ctime, which shows when the file is
opened (see Kernel facts). Otherwise the file itself is looked at: opened by
handle with `O_PATH`, checked to be the regular file of that number, and asked
with `statx`. So are all files

- if the sync failed, or the clock couldn't be read;
- if there can be owners without a mapping (P6), as items have the owner on
  disk, not the one the mount shows.

An item needs to be that of a regular file with links; else the file itself is
looked at too, and found `vanished` if it is gone.

**Classification** is one pure function of what is known of a file
(`src/walk/classify.rs`), whether an item, `statx` or preflight told. What needs
the file open or its layout is marked †, and settled only for files that get
that far.

- **No role:**
  - excluded paths;
  - NOCOW files († unless an item tells: `statx` doesn't). Sharing makes the next
    write to each block COW, which is what the flag is there to prevent. It also
    marks every swapfile, active or not, and one with shared data can't be
    activated;
  - inline or unsupported extents †;
  - unreadable files (`unreadable`; another user's in unprivileged mode are
    `other_owner_denied`), files whose owner is unmapped (`unknown_owner`) and
    files that couldn't be classified. An open that is refused later counts as
    unreadable, too.
- **Source only:**
  - immutable, append-only and fs-verity files;
  - files reached through a read-only walked mount (no override: the kernel
    refuses with `EROFS`);
  - unprivileged mode: files not owned by and not writable by the user, and
    files with shared or preallocated data †.
- **Read-only subvolumes** don't limit a role. The flag promises contents, and
  dedupe doesn't change those: the kernel refuses writes, reflinks and
  defragmentation there, but lets dedupes through on purpose
  (`reflink.c:848`). The flag and the UUIDs that incremental sends go by stay,
  too. The kernel keeps a dedupe into a subvolume and a send that uses it, also as
  parent or clone source, apart: the later of the two gets `EAGAIN`.
- **Pair compatibility:** source and destination must agree on `NODATASUM` †,
  and must have the same owner unless `--cross-owner` is given. `NODATASUM`
  without NOCOW (files created under `-o nodatasum`) is invisible to
  `FS_IOC_GETFLAGS`; the inode item or `GET_CSUMS` tells.

**What is kept.** Files without a role are reported and dropped; empty ones and
those shorter than `--min-size`, so nearly all inline ones, are just dropped. Partial matching
wants all the rest. Without it they are grouped by size and owner, and one
alone in its group is dropped. The others get an entry in the inventory,
by subvolume and inode.

**Survey.** It takes, for each file kept, its `NODATASUM` flag and an outline of
its extents: a digest of them all, how much data they hold, how many there are.
No data and no csum is read.

- **Root mode** has it from the items above, and opens only the files whose
  items weren't trusted. For those, NOCOW is checked, writes are waited for, and
  their extent items read; the marker is checked before and after.
- **Unprivileged mode** opens each file, looks whether it is NOCOW, and only
  then asks `GET_CSUMS` and FIEMAP. It checks the marker before and after.
- **What goes on.** A group without a possible destination is reported unread.
  The others are split by `NODATASUM`, and their files into contents (see
  Concepts). A group goes on if it still has a possible destination and more
  than one content.
- **Amplified files.** A file whose data spans more than 64 times its size on
  disk plus 64 MiB (many references to the same allocations) is left out:
  reading it could take a time out of proportion to what it holds.

**Opening an admitted file.** Its inode is pinned with `O_PATH`: by handle as
root, else by its path from the root of the walk. If the pin holds a regular
file of the same identity, that is opened: `openat2` with `O_EMPTYPATH |
OPENAT2_REGULAR`, `O_RDONLY | O_NONBLOCK | O_NOATIME` (without `O_NOATIME` if
that is refused). Nothing else than regular files and directories is ever opened
for more than `O_PATH`.

- If its marker is no longer the admitted one, the file is left out as
  `changed`.
- That can also be a file whose inode is ahead of its item (see Kernel facts).
  It is left out until it is written again or leaves memory.
- When a file is opened to be read, or for its layout, root mode first waits for
  writes under way (a FIEMAP sync), which the marker doesn't tell of.

A file changed between the sync and its survey can have new extent items under
the old marker, and then for a moment pass for something else. It is opened
before it gets into the model, and is left out there. Whatever else came of it
is up to the kernel's comparison, like any wrong hint.

### Fingerprint

The block hashes of a content are read once, through the first of its files that
can be read. They go into the digest that whole files are compared by, into
partial matching's index, or both.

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
  - All-zero data blocks are ordinary data.
  - The EOF partial block counts as padded with zeros, which is how btrfs
    writes and checksums it. Shrinking a file can leave old bytes beyond EOF
    under the stored csum (`tests/vm/csum.rs`), and such a file doesn't match
    an equal one that wasn't shrunk. That saving is given up on purpose:
    ruling it out takes a disk read for every file, which on millions of small
    files is most of the scan. Equal csums still mean what they mean for any
    block.
- **Change bracketing.** The result is kept only if the content marker is
  unchanged since admission. Multigrain timestamps make this sound for ordinary
  writes. The inode transid is deliberately not part of the marker: tree search
  sees it only after btrfs flushes delayed inode updates, and our own dedupes
  change it. Known limit: a **direct-I/O overwrite** stamps ctime
  before its data is written (`fs/btrfs/direct-io.c:905`). A
  bracket that lands in that window can keep a stale fingerprint. Only files the
  racer can write are affected, and the kernel compare still protects content.

### Nominate

Nomination hands the planner equal content as classes: sets of files that are
equal as a whole, and pairs of equal ranges. The planner pairs files only within a
class; it never infers A = C from A = B in one class and B = C in another.

`--min-size` is the least length of either. What a match costs hardly depends on
its length: a call, extent items to rewrite and perhaps fragments. What
it frees does. And an allocation is freed only if matches cover all of it that is
referenced, so a short match helps only next to others.

**Whole-file.** Group by (size, `NODATASUM`, owner unless `--cross-owner`),
then by the sequence of block hashes.

**Extent-level (root mode, unless `--whole-files`).** The matcher is
`src/extent`, a pure module whose header states its rules, what it misses and
its bounds; `src/scan/read.rs` and `windows.rs` feed it, and `partial.rs` turns
what it finds into classes of files. In outline: of every *stretch*, that is any
run of so many written blocks, wherever it starts, one block is indexed
(stretches overlap, and neighbouring ones mostly agree on it); each indexed block is linked to the first and the
previous one with the same content; from a link, the two files are compared
block by block in both directions until they differ; and what is equal for
`--min-size` or more is a match.

#### What is indexed

- **A pick by content.** Of a stretch's pairs of neighbouring blocks, the one
  whose hashes mix to the lowest key is indexed. Two equal stretches pick the same
  one wherever they are, so a match at least a stretch long always has
  an indexed block in common, and finding it isn't left to chance. A stretch is
  `--min-size` long, or as much longer as memory requires.
- **Pairs of blocks**, because a 32-bit checksum doesn't tell enough blocks apart:
  blocks picked for a low hash collide far more often than others. On 10 TiB
  about a third of the entries would, and each costs lookups. So the
  shortest stretch is two blocks, also at a `--min-size` of one.
- **Never a pair of equal blocks**, so constant data such as zeros has no place in
  the index, where it would form a giant bucket. It is matched as part of a longer
  range; alone, only in files equal as a whole.

#### Memory

- **Memory budget.** A quarter of the smaller of RAM and the lowest `memory.max`
  of the process's cgroup and its ancestors, at most 16 GiB. The index costs 80 B
  per entry (`extent::BYTES_PER_ENTRY`). What the run holds per
  file (a few hundred bytes) comes on top. Layouts are read once the
  index is gone, and count against the budget at 256 B per extent, as the survey
  counted them, before they are read. Whole-file classes come first and take
  what they need; other files that don't fit are left out with a `memory_limit`
  warning.
- **Choosing the stretch.** That comes to about two indexed blocks per
  stretch's length of data. Once the files
  to match are surveyed, the run takes the shortest stretch from `--min-size` up
  that is expected to fill at most seven eighths of the index. Files with the same
  extents count once, and holes and preallocated space don't. `run_finished`
  reports it. It is not kept: deduping leaves less to match, so a later run can
  only choose a shorter one, unless the files or the memory change. It may then
  find more (P5).

#### Bounds

- **Work.** A file is compared with those before it in inode order, and with
  itself, for at most 32 times its *written* blocks (`work_limit` beyond), so
  holes and sparse files can't inflate the allowance.
- **Memory.** The blocks indexed, the matches found (two entries each) and the
  members of all partial classes (files with the same extents included) are each
  limited to the entries the budget holds (`memory_limit` beyond). Of one file, at
  most four times the expected number of blocks and 64 are indexed (`repeats_capped`
  beyond), so no single file made up to have more picked can fill the index.
- **Repeats.** At most 8 blocks of one content are indexed per file
  (`repeats_capped` beyond). However many files have it, each is linked: that takes
  two links for each block in the index.
- **Changes during a run.** A file that changes or vanishes during lookups
  loses its matches, and so do files that equal it, if it was read for them, until
  the next run. Others keep theirs.

#### Integration

1. Pick from every content whose compatibility has a possible destination among
   them, as its block hashes are read: only data spans; holes are recorded as block
   counts, never hashed.
2. Contents whose digests turn out equal are one to the matcher: all but one of
   them are taken out of the index.
3. Compare. Lookups go a window of 256 blocks at a time (one `GET_CSUMS` call, or
   reads for compressed, nodatasum and zero-csum blocks), bracketed by the
   content marker. Up to 32 MiB of windows are kept, and all dropped when there
   are more; keeping every csum would take 32 B per block with sha256, which small
   hosts don't have.
4. A class then stands for all files of its members' contents. Those with no
   possible destination are dropped. What members share already stays in: the
   planner finds nothing to retire there.

A file whose layout can't be read, or whose marker is no longer the admitted one
then, leaves every class, whole-file ones too.

Whole-file classes stay in the same model as an exact special case. They need no
index, and holes count as equal in them, so sparse copies stay whole however
short their pieces of data are. Retirement is counted per allocation, so a
twice-stated equality never double-counts.

### Equal checksums are taken for equal data

Classes go into the plan as nominated: nobody compares contents before the
kernel does, whatever the checksum algorithm. crc32c and xxhash64 can collide,
which costs a failed group, never data (P1).

- **By accident**, a false match needs two files of one size and owner whose
  blocks all have equal checksums. Files that differ in one block have a chance
  of 2^-32. A home directory with 4.8M files over 2 KiB had 8·10^8 same-size
  pairs, so it can expect 0.2 false matches at the very most. Partial matching
  also compares the blocks where near-copies start to differ, two for each match:
  a false one then makes the match a block too long.
- **By structure.** That chance assumes unrelated bytes. A format that ends in its
  own CRC32C defeats it: data followed by its CRC has the same CRC whatever the
  data, so files that differ only within such a block can have equal csums every
  time. Firefox's `.vlpset` files (URL classifier prefix sets) are an example
  found in practice. This gets no special case, as which formats do it can't be
  listed.
- **What a collision costs.** Every group that pairs the two is left off, on every
  run. If the plan prefers the odd file as a source, the real copies in its class
  aren't deduped either, until it changes or is excluded
  (`a_forged_file_costs_at_most_the_dedupe_of_real_copies`). A file can be
  crafted to do that. With the default same-owner rule, someone can only do so
  among files with their own owner.
- **What comparing first would cost** is reading every candidate, which the
  kernel then reads again: half of a cold run on that home directory.
- Damaged data is found only at apply, for the same reason (see Apply).

### Allocation identity

Root mode. Two extents share space only if they reference the same allocation. A
file extent item names it by address and size, but between reading that and
asking the extent tree, the allocation can be freed and the address used again,
without any change to the files' markers (a dedupe by someone else, a balance).
The extent item's *generation*, the transaction that allocated it, tells
(`src/scan/allocations.rs`):

> Let B be the filesystem's generation (`FS_INFO`), asked before the first layout
> is read. An extent item found later with a generation of at most B is that of
> the allocation which every layout with its key saw.

- An allocation that a layout saw was referenced at B or later, so if it lost its
  last reference, that was in a transaction D ≥ B.
- What it occupied is then pinned until D has committed: by
  `btrfs_update_block_group` (`block-group.c:3916`) when the extent item is
  removed, or by `cleanup_ref_head` (`extent-tree.c:1957`) if the reference was
  added and dropped before there was an item. `btrfs_finish_extent_commit`
  unpins it (`transaction.c:2627`), after D has stopped being the running
  transaction (`transaction.c:2575`).
- So whatever is allocated there next is allocated in a transaction after D, whose
  id is its item's generation (`alloc_reserved_file_extent`,
  `extent-tree.c:5041`): more than B. A block group is only removed, and its
  addresses given to another, when nothing in it is used or pinned
  (`block-group.h:294`).

B may be the running transaction, not only a committed one, so files written
right before the scan's own sync are identified. An item that is newer, or
missing, leaves the address *unidentified*: its extents may have seen different
allocations there. The planner neither retires such an allocation nor takes it as
a source. That a filesystem was mounted once
throughout is given, as the scope holds it.

This rests on btrfs accounting for its space correctly, as its own data does. It
decides what is planned, not what is safe (P1).

Each address is looked up once, neighbours in one search. A search that is to
skip most of its range reads about a leaf at a time.

### Plan

The planner is a pure function over the model the scan builds (see
Concepts): references from tree search, the census from `LOGICAL_INO_V2`.
It treats that input as untrusted: a malformed file or run is dropped, and a
malformed allocation is never retired. Each comes with a diagnostic, and always
means planning less, never failing.

Unprivileged mode models each file's data as one allocation of its own, of
unknown disk size; hence rule 1's whole-file condition, logical bytes in
rule 7, and root-only deferral (rule 3).

**Census input.** An allocation's census is one of four forms:

- `Listed`: root mode. The `LOGICAL_INO_V2` refs, resolved to (file, offset)
  or `Outside`. The planner derives completeness itself: the list must match
  the model's references exactly, with nothing `Outside`. (One `Outside` settles
  it, so the list is then just that.) Refs from roots the
  cleaner is already dropping are omitted; they disappear when the cleaner
  finishes, so retirement is only delayed. Deleted subvolumes the cleaner hasn't started on still appear as
  `Outside`, so their allocations are not planned (the safe direction).
- `Unknown`: the census was truncated or returned `ENOENT`, the allocation
  changed meanwhile, or the census wasn't taken because a
  reference can't be redirected anyway; in unprivileged mode, FIEMAP shows
  `SHARED` or `UNWRITTEN` somewhere in the file.
- `Unidentified`: root mode (see Allocation identity).
- `AssertedUnshared`: unprivileged mode, when FIEMAP shows neither anywhere
  in the file. Once a planned remap shares such an allocation, later rounds
  no longer treat it as complete.

**Rules.** The numbers are cited in code comments.

1. A destination allocation is planned only if:
   - its census is complete;
   - every reference is admitted, a permitted destination and pair-compatible;
   - every reference range is covered by equal runs, with no hole or
     prealloc range on either side of any action;
   - its sources pass the bounds of rule 3.

   Unprivileged whole-file mode also needs the whole file covered.
2. No allocation is both retired and used as a source within one round.
3. Source choice is greedy, not optimal.
   - **Retirement order.** The largest allocations are tried first, so that
     many small ones can't each keep a piece of a large one as their source.
     Ties: the one serving fewer logical blocks first, then the higher
     `disk_bytenr`, so the lower-address copy tends to stay. The order depends
     only on layout, never on walk order (ties in unprivileged mode,
     where layouts have no comparable addresses, go by inode).
   - Each round starts by marking kept allocations (see Concepts).
   - **Source preference.** At each block, the planner takes the source that
     reaches furthest, which gives the fewest pieces; then one in a kept
     allocation; then the one at the lowest address.
   - A block can still be remapped in two rounds. Avoiding that in general
     needs lookahead, which is not worth the cost.
   - **Whole sources** (`src/plan/holding.rs`). A file's first reference to an
     allocation holds on to all of it, and counts in full towards a quota. So a
     file takes a source that it doesn't reference yet only if it has equal data
     for at least half of that, by its size on disk. What it has equal data for
     counts even if it is never redirected, and blocks that are equal among themselves
     can count for more than it could use at once.
   - **Reservations.** An allocation of which some is preallocated is no source,
     for anyone. Its owner can write to the rest in place only while nobody else
     references any of it (`btrfs_cross_ref_exist`, by way of
     `can_nocow_file_extent`, inode.c); a dedupe would silently cost it the
     space it reserved.
   - **Metadata** (`src/plan/metadata.rs`). Snapshots share the leaves
     that hold their references, until one is redirected. So where the same
     inode references the allocation in n subvolumes, retiring it costs n - 1
     times the leaves its references are in. Each counts four times: the node above it
     may be copied as well, and btrfs by default stores metadata twice but data once.
     What a round retires with references in the same leaf shares its cost, by size: else a
     compressed file, whose allocations are small however long it is, would be refused
     from a few snapshots on. Each has to free more than its share, so a round
     frees more than all the leaves count for that snapshots shared. The shares are known only of a whole round: what
     isn't worth its own stays, and the round is planned again without it. That is greedy,
     too: another choice might have paid for it. A refusal gives the cost.
     How full leaves are isn't known; full ones are assumed.
   - **Fragmentation bound** (`src/plan/fragmentation.rs`). For each
     destination file, the blocks that reference the allocation being retired
     may end up in one more piece per full 128 KiB of them. That is what an
     ordinary compressed copy costs a contiguous file (btrfs's compressed
     extents are at most 128 KiB). It refuses a source shredded into small
     allocations, and since what frees less than 128 KiB may add no piece, it
     can't add up over many rounds either.
     - Pieces are counted *physically*: a run referencing consecutive bytes
       of one allocation is one piece, however many source files supply it.
     - The bound is evaluated before splitting into actions, so splitting
       can't bypass it. It also stops an attacker from steering victims onto a
       deliberately fragmented copy.
     - In root mode, a retirement that would add pieces to some file is
       deferred to the end of its round if the source allocations it would
       newly keep are, in disk size, at least as large as the allocation it
       retires, so the less fragmenting alternative goes first.
4. Ranges are block aligned, except a final range ending at both files' EOF.
5. Ranges whose source and destination already map the same disk bytes are not
   planned. This follows from rule 2.
6. **Fixed point.** The planner applies its plan to an in-memory model and
   replans until no new action appears, so a single run converges (P5).
7. **Predicted retired bytes** are the sum of planned destination allocation
   sizes. Unprivileged mode reports logical bytes, labelled as such, because
   compressed allocation sizes aren't observable there.

**Copying** (`src/plan/round/mixed.rs`, only with `--copy-rest`). One block
without a source keeps an allocation of up to 128 MiB. So once a round finds
nothing more to do, the planner tries the allocations that rule 1 refuses for
that alone, in the same order. The blocks without a source are to be written to
an unnamed file, *scratch*, and every reference redirected to sources and to
that. Then ordinary rounds go on.

- What it may cost is one sum. The allocation's size on disk has to be at least
  twice the bytes written, plus 128 KiB for each piece added over all files (what
  rule 3 has it for one file), plus four times the leaves that snapshots stop
  sharing: for each, the node above it may be copied as well, and btrfs by default
  stores metadata twice but data once. Leaves count in full, not shared as in
  rule 3: groups that copy are few and far between. A refusal gives the sum. Which sources a file may take is as in
  rule 3.
- The same sum decides where nothing has to be written, though rule 3 refused: so
  what is left of a group that ended early can be finished.
- Only blocks without any known equal copy are written, wherever it is and whether
  or not it may be used. ("Known" goes by what was compared, so not in files of
  other owners.) So no other group ever reads a copy or retires one, and copying
  can't undo or repeat itself. Every round lowers the sum of the
  sizes of referenced allocations, so it ends.
- Every reference to a written block moves to the copy; it is written once.
- A copy is in allocations of at most 16 MiB, which is what one call takes. One
  reference to a part of an allocation keeps all of it, so a long copy of which only
  the first call was made would mostly be waste, again with every interrupted run.
- A partial last block can be deduped only between the ends of two files, and
  scratch has one end: so there is at most one per group, of one length.
- Copying is done in at most 32 rounds, as a crafted filesystem could need one per
  allocation (`copy_rounds`).

**Linking classes** (`src/plan/edges.rs`). Linking every member of a class to
every other would be quadratic. Instead the members that may be paired are
grouped by layout (which allocation bytes each block references), so twins such
as a file and its reflink are always treated alike and file ids never enter a
choice. Every member takes every other group as a source, through one
representative each: as good as linking all pairs, since a group's members
reference the same bytes. Beyond 32 groups only 32 are sources, the *hubs*: those with
the most blocks that may be a source, then in the fewest pieces, then at the lowest
addresses, piece by piece.

Hubs are re-chosen every round, so a retirement in round 0 can't leave copies
sourceless. If a class still has more than 32 groups once the plan is done, it
is reported as `class_size_limit` (coverage `limited`), and P5 is not promised
for it.

Property tests (`tests/plan`) derive post-remap references independently, by
simulating the remap, and check retirement, P5 (plan → simulate → plan is
empty) and the rules. For copies, the simulator also derives what has to be
written, its cost, and which refusals were for the cost alone; and a run cut off
within a group has to be finished by the next, but for few exceptions.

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
     attributes (NOCOW, immutable, append-only, verity,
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
  2. Issue `FIDEDUPERANGE` for one action after the other, in chunks of at most
     16 MiB. The kernel compares page by page, and reads what isn't cached the same
     way, one page at a time, so nearly all of an apply would go to waiting for
     single reads. So both sides of the calls are first prefetched
     (`posix_fadvise(WILLNEED)`), as far as they start in the next 16 MiB that the
     group's calls cover. It is a hint, and changes neither the calls nor how
     their results are taken.
     With `--copy-rest`, first see Copying.
  3. On the first failure, stop the group. Earlier actions in the group stay
     `ok`, because their calls succeeded. Verify still observes the group's
     allocation (see Verify).
- Outcomes:
  - `FILE_DEDUPE_RANGE_DIFFERS` → reported as `different`, never as "file
    changed", because inequality doesn't reveal its cause. It is why the kernel
    compares, so the group counts as skipped, not as failed.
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
  report, exit 1. Interruption at any point is content-safe.
  - The handlers are installed before the walk. They only set a flag (polled
    by the scan between files and by apply before each call) and reset both
    signals to their default, so a second signal kills at once.
  - `SA_RESTART` keeps dedupe calls from failing with `EINTR`.

### Copying

`src/apply/scratch.rs`. For a group with blocks that have no source, between its
preflight and its calls:

1. See that the filesystem is in a state for it (`src/apply/room.rs`):
   - 1 GiB (the most that a chunk takes of a device) and the 128 MiB of the next
     point are free;
   - metadata has 128 MiB unused in its block groups besides the global reserve, more
     than a group can take by the cost sum. (Some of it may be reserved already, or
     freed only by the next commit. If there is too little after all, a write fails, and
     copying ends.) btrfs could make another, but whether it
     will isn't known until it has tried;
   - the same data takes the same space wherever it is stored: one profile, which
     isn't RAID5 or RAID6 (their parity depends on how many devices a chunk is on),
     and no seed device (nothing on it can be freed);
   - there are no simple quotas, which charge an extent to the subvolume it was
     written in for as long as it exists;
   - no balance, device removal or the like is running or paused (sysfs,
     `exclusive_operation`). They move extents, and one that is gone from its
     address would pass for freed.
2. See that what was written before did free something. Up to 128 MiB, the size
   of the largest extent, may be written without that; then a commit, and a look
   at the allocations that those copies were for, but for copies that no file uses.
   If one is still there, or a group that used its copy didn't complete, or any extent
   may have been moved since the run began to apply (see Verify), copying ends.
3. Write the blocks, read from the group's destinations, to an unnamed file
   (`O_TMPFILE|O_EXCL`) in the directory chosen at the start, and `fsync` it.
4. Read its extent items: each stretch has to be one uncompressed extent, as
   planned. btrfs may split it, for lack of contiguous space, and does with
   `compress-force` whatever the inode's flags say. Then files would
   get more pieces than were weighed.

Up to here no file was touched, and closing scratch gives everything back.
What is wrong with one group (3 and 4) skips that group; the wrong state, nothing
freed or no checksums ends copying for the run, and the other groups go on.

The calls redirect to the copy first, one allocation of it after the other, each
with all that refers to it: so an interruption leaves at most one in use for less
than all of it. Then they redirect to existing sources. If
the group ends in between, what was copied has a source, so the next run with
`--copy-rest` finishes it (but where files hold different parts of a copy, or may
not take a source that the group had, it can remain). In the other order, the allocation would be left
with only the blocks that nothing equals, which no run would ever look at again.

The directory is the one named, or else the first PATH that is a directory, can be
written to and isn't NOCOW. That is told without creating a file, so a report names
the directory that `--apply` would use. If there is none, both refuse to run: a
parent of a PATH might do, but is outside what the user gave.

At the start of an `--apply`, the first point and a trial file decide whether it
runs at all: such a filesystem is refused rather than worked around, and so is one
of which sysfs doesn't tell its state. A report-only run warns of it.

### Verify

- *Deduped* bytes come from the successful calls' request arithmetic. The kernel
  silently leaves out a partial last block if either file has grown, so such a
  block counts only if both files' content markers are unchanged right after the
  call; otherwise it is reported as `unknown_bytes`.
- *Retired* bytes (root only) are planned destination allocations whose extent
  item is gone, or whose generation changed because the address was reused. If
  anything may have been remapped, verify first commits with `syncfs`, which
  also writes back all dirty data on the filesystem. If that fails, retirement
  is unknown and the run ends as a fatal error (exit 1).
  An allocation that is still there remains, whoever references it. That includes
  subvolumes which were deleted, until btrfs has cleaned them up: how it tells of
  those is its own affair.
- **Moved or freed?** A balance, a device removal, shrinking and automatic reclaim move
  extents, and one that was moved is gone from its address, too. Normally
  nothing refers to it any more, but someone may have made a reflink or a snapshot after
  preflight. So if one of these ran at any time from the start of the first group until
  the last look, retirement is unknown (`may_have_moved`) for every allocation that is
  gone. `src/apply/moves.rs` keeps sysfs's `exclusive_operation` open: btrfs
  notifies its readers when an operation ends (`btrfs_exclop_finish`, fs.c), so one
  that starts and ends between two looks is seen as well. A paused balance counts, as it can
  resume. Two things remain: btrfs notifies just after it has
  ended the operation, so a look between the two misses it; and without sysfs, nothing
  that is gone is known to be freed.
- Failed and stopped groups that may have remapped something are observed too:
  their allocation may remain or be gone. In the last case it is
  not counted as retired by this run, which didn't redirect every reference: the
  amount is reported as unknown. Groups cancelled at preflight or never reached
  are not observed.
- Unprivileged mode reports retired bytes as unknown.
- Later observations are reported separately from the ioctl outcome. For
  example, a source rewritten after our remap does not turn a success into a
  failure.

## Coverage

Coverage says whether everything in scope was examined under the declared
policy: the options, so partial matching in root mode unless `--whole-files`.
The rule: a limit reason makes it
`limited`; any warning-level diagnostic emitted before apply (walk, scan, plan)
makes it `incomplete`, except
`exclude_unreached`; an interrupted scan adds `interrupted` to those reasons.
Info-level diagnostics that aren't limits, startup
warnings (`run_started.warnings`) and apply outcomes don't affect it. A reason code names one cause wherever it
appears: `memory_limit` always means the memory budget cost partial-matching
coverage.

- **limited** (exit 0 if no group failed): known and not actionable; the limits
  are listed.
  - `repeats_capped` and `work_limit` (partial matching), `class_size_limit` and
    `amplified`. A later run may still find more after these (see P5,
    which also excepts `memory_limit`);
  - in unprivileged mode, other users' entries closed to the user
    (`other_owner_denied`).
- **incomplete** (exit 3 if nothing worse happened): transient or actionable
  causes, where a rerun or a fix can help. Examples: an interruption, the user's
  own unreadable entries, root-mode permission errors, `too_deep`, a census
  too long to list, or `memory_limit`.

Files in use don't affect it. Policing other programs is out of scope: a file
that changes or vanishes during the scan is left out and counted (`changed`,
`vanished`), an allocation that does is not retired (`allocation_changed`), and
a group whose files or extents changed after the scan, or that the kernel finds
different, is skipped (`totals.groups_skipped`). None is a failure, and the next
run looks again.

## Cache

The cache holds hints only. It is never an input to correctness or
authorization. A wrong entry costs a wasted compare or a missed opportunity, on
every run until the file changes or the entry expires.

- **Location.** Root uses `/var/cache/clarified/`; users use
  `$XDG_CACHE_HOME/clarified/` when it is absolute, else
  `$HOME/.cache/clarified/`. There is one file per filesystem uuid, and no
  path flag (see Rejected alternatives); `--no-cache` disables it.
- **Protection.** The directory is created with mode 0700 and the files with
  0600, because root's cache holds hashes of other users' files. Beyond that the
  filesystem's permissions decide who may touch them, as for any
  program's files. Nothing in them can cause a wrong dedupe.
- **Locks.** `<uuid>.cache.lock` is held from before the scan until the cache is
  saved after it; another run by the same user meanwhile goes without a cache.
  `<uuid>.lock` is the run lock for apply. Both are taken with `LOCK_NB`, so a
  held lock fails immediately: an apply can run for hours, and waiting would
  just fail later. Runs that don't share the directory (another user's, or in a
  container) don't exclude each other, which costs wasted work, not safety.
- **Replacement.** A save writes `<uuid>.cache.tmp`, fsyncs it and renames it, so
  a crash leaves the old file or the new one.
- **Contents** (`src/cache/format.rs` is the byte-level contract). The cache keeps
  what took reading file data to find out. Stored checksums are not kept.
  They come from metadata, a thousandth of the size of the data. With that
  uncached on spinning disks, a cache on an SSD would be faster, but it would
  take 1 GiB per TiB of data to save some 30 s in a run. Each record is keyed by identity and content marker, and used only while both
  match. There is one per content, under the file it was read through, and of one
  kind:
  - **Block hashes**: the native csums of blocks that can only be hashed by
    reading them (compressed, nodatasum, missing stored csum), of files that
    partial matching indexes. They replace reads only: each run still asks for
    the file's structure and brackets with the marker, so the matcher sees the
    same sequence. A run keeps up to 256 MiB of them in memory. (When it runs
    short, which files get it depends on timing. That changes how much is read,
    not what is found.) Files past that are read again when needed, in every run.
  - **Fingerprints**: the digest of a file's block hash sequence, of files that
    are only compared whole (`--whole-files`, unprivileged mode).
- **Unusable files.** A BLAKE3 trailer catches corruption. A file that is
  corrupt, of another format version (older or newer), or made for another
  checksum algorithm or sector size (`btrfstune --csum` changes it under the same
  fsid without touching inode times) is reported and started over.
- **Size.** Capped at 1 GiB. When over it, fingerprints are evicted first, then
  block hashes, which say more and took as much reading; each oldest first.
- **Expiry.** An entry goes 30 days after it was learned, whether or not runs use
  it: the file is then read again. So nothing has to track which files still
  exist, and a wrong entry doesn't last. A run that learns nothing doesn't save.
- **Save timing.** The cache is saved and let go right after the scan, before any
  reporting: only the scan learns anything, and a broken output pipe doesn't
  discard it.
- **Its own files** get no special treatment. Deduping them is harmless, and a
  save replaces them anyway.

## Output

Options are in the [manual](manual.md), rules for the human output in
[src/events/rendering.md](../src/events/rendering.md), the JSONL records and
fields in [src/events/schema.md](../src/events/schema.md). Design rules:

- The default human output doesn't grow with the filesystem: lists are capped,
  with a count of what was left out; `-v` and `--json` give everything.
- The human output starts with a status block (mode, scope, policies, cache,
  matching) and warns about conditions that change what apply can do, such
  as qgroups being enabled (each dedupe has an accounting cost) or a
  read-only mount in scope. Progress goes to stderr; filenames are printed
  with control characters escaped.
- JSONL: one object per line; stdout carries nothing else. Integers are
  exact JSON numbers, not decimal strings: jq ≥1.7 and Python keep u64
  exactly, and strings would make every consumer convert.
- Routine info-level skips (symlinks, NOCOW files, …) are counted per reason
  and emitted as one aggregate diagnostic per reason; with `-v` each is an event of
  its own. Skips by the listing alone (symlinks, say) take no memory each then. A file
  left out at admission takes as much as one that takes part, until all are put in order.
- A missing `run_finished` means the outcome is unknown. Apply
  mode emits one `operation` per `candidate`, whatever happens.

## Code shape

A library crate plus a thin binary (`src/cli/`, which maps library values to
events in `report.rs`). The top-level modules follow the pipeline: `sys` (raw
ioctls, size-asserted against the kernel headers), `mode`, `walk`, `scan` (up to
the model), `plan`, `apply` (with verify), `events`. `extent` (the matcher) and
`plan` are pure. `layout` (readers of inode and extent items) and the walk's
classification are shared by `scan` and `apply`, so that what is checked before
acting is read the same way as what was planned from. `cache` and `lock` keep
state across runs.

## Testing

- **Host unit and property tests** cover the planner (against an independent
  simulator in `tests/plan`: fixed point, retirement), the matcher (equal
  stretches have an indexed block in common, matches are sound and maximal, caps,
  independence of order), the cache format (bounded parsing,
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
    with no writer as a hang tripwire, plus a structural guard: what is opened
    from a pin is refused if it isn't a regular file or directory, by `sys` and
    by the kernel. Open attempts that fail inside a driver, which inotify
    misses, are caught by tracing the open calls with `strace`
    (`tests/vm/hardening.rs`). Out-of-scope files' layouts and metadata must be
    unchanged.
- **Deterministic races:** test hooks (scan and apply options, and
  `src/cli/test_hooks.rs`, built only with the `vm-tests` feature) pause the
  run at known stages while the test mutates the filesystem. A concurrent
  writer alone doesn't guarantee that a particular race happened.

## Rejected alternatives

- *A least total per pair of files* instead of a least length per range, so that
  equal blocks between scattered rewrites count: on two real filesystems, with no
  least size for whole files either, it made 6 to 22 times as many groups for 5 to
  16% more space. It needed a sample of all
  blocks, rules for how large a gap to compare across, and sets of matches
  joined into classes. Such classes did worse than pairs on sets of near-copies, as large
  classes run into the planner's limit on layouts.
- *Counting all checksums first*, to leave out allocations with a block found
  nowhere else, which can't be freed: it would discard 80 to 90% of the data, but the index ignores
  data without a partner already, in one pass and with less memory.
- *A least size for allocations*: it rules out compressed data, whose extents
  are at most 128 KiB, and depends on how data happened to be written.
- *`--filesystem`, for every subvolume, mounted or not*: it needed a private copy
  of a mount, a second way to name files, and a listing of subvolumes to say what
  was missed. Mounting the top level does the same in the open.
- *Caching every fingerprint*: on a filesystem with 18.8M files, 695 MiB of
  cache saved 4% of a run, cost 1.6 GiB of memory, and was rewritten whole for 62
  new files. Nearly all of it was derived from stored checksums.
- *A walk by tree search alone*, directories too: it can't see what is mounted
  over a directory (P2), and a path is what makes a file part of the scope.
  Listing directories costs little beside looking at the files in them.
- *Telling covered files by the full paths of mount points*: a rename of a
  directory above one changes its path during the walk, and a mount over it
  hides it.
- *`--reference PATH` for source-only material*: a read-only bind mount given as
  PATH does it.
- *Remembering which ranges the kernel found different*, to plan around them: it
  took a third kind of cache record with an expiry of its own, a rule in the
  planner, and one more thing for every stage to pass along. All to save a
  failed call for each affected group, and the dedupe of real copies in the same class as a
  collision, which is rare.
- *Leaving read-only subvolumes alone*, with an option to change that: most of
  what snapshots hold on to can only be freed by redirecting them too, so on a
  filesystem of backups the tool did nothing without the option.
- *Copying for the rest without being asked*: it writes data, needs free space and
  shares a new extent among files, none of which the tool otherwise does.
- *Metadata shared by all of a file that could be retired*, rather than leaf by leaf by what a
  round does retire: some of that stays as the source for others, or is in other leaves, and
  then a small allocation is retired at the cost of a leaf in every snapshot.
- *What a source leaves unused, weighed against what is freed*, summed over the sources of
  a retirement: as much was freed on three of four real filesystems without it, and nobody could tell
  from a refusal what would have done.
- *An order of its own for copying*, by what is gained or by bytes written: of two extents that
  share some data and are otherwise in full use, retiring either gains the same, and the smaller
  writes less. But small ones retired first keep a large one, as in rule 3, and an order by
  gain differs from the ordinary one by no more than a random one does (docs/log.md, 2026-12-31).
- *A limit of its own for each cost of copying* (written, pieces per group and
  per file, metadata): one sum frees as much on two real filesystems, and can be shown.
- *`--files-from FILE --null`*: cut for minimalism; directory walking is the
  interface.
- *`--cache PATH` / `--rebuild-cache`*: a cache path flag would be a misuse
  vector (pointing the tool at an arbitrary file to overwrite), and
  rebuilding is `rm` of the printed path.
