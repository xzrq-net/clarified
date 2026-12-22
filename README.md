# clarified

Deduplicates identical files, and identical ranges inside files, on a btrfs
filesystem. It only reports unless you pass `--apply`.

Candidates are found from the checksums btrfs already stores, so mostly only
data that looks duplicated is read. Compressed data has no usable stored
checksums, so the first run reads it; later runs reuse the cache. Data is
shared only through the kernel's `FIDEDUPERANGE`, which compares the bytes
before sharing them: a bug in clarified can cost savings, but cannot change
file contents.

Status: 0.1.0. Design and reasoning: [docs/design.md](docs/design.md).

## Requirements

- **Linux 7.2 or later** (for `BTRFS_IOC_GET_CSUMS`; checked at startup).
- **Root for full features.** Without root, clarified runs in a reduced
  unprivileged mode, see [below](#root-and-unprivileged-modes).

Build with `cargo build --release` or `nix build`.

## Example

`/data`, on a filesystem with about 100 GiB in use, holds a `home` subvolume,
a read-only snapshot of it (`notes*.bin` were written after the snapshot),
and two VM images where `vm2.img` is mostly `vm1.img` shifted by 32 MiB.

```
# clarified /data
clarified 0.1.0 — REPORT ONLY: no dedupe will be applied (pass --apply to dedupe)
filesystem  ddacb290-4ebe-4503-ac6f-82d7473fb661 (crc32c)
mode        root: whole-file and partial matching
            counts every reference to the data (snapshots, reflinks) to predict the space freed
matching    ranges where two files share 128 KiB or more, at any block-aligned offset
sampling    1 in 4 blocks indexed: a 128 KiB match is found with ≥ 99.9% probability if its blocks differ from each other
            chosen to fit this run's 4 GiB memory budget (a quarter of physical memory); to be kept in the cache for later runs
scope       /data
cache       /var/cache/clarified/ddacb290-4ebe-4503-ac6f-82d7473fb661.cache (0 entries)
subvolume   256    /data
subvolume   257    /data/home
subvolume   259    /data/images
subvolume   258    /data/snap-before  read-only: source only

scanned 14 files, 896 MiB (520 MiB read)
plan: 2 file pairs in 3 groups would retire an estimated 264 MiB (260 MiB of file data)
  /data/images/vm2.img ← /data/images/vm1.img   252 MiB, estimated retirement 256 MiB
      32–100 MiB ← 0–68 MiB
      104–288 MiB ← 72–256 MiB
  /data/home/alice/notes-backup.bin ← /data/home/alice/notes.bin   8 MiB, estimated retirement 8 MiB (whole file)
not retired; checksums match, but no space could be freed, so contents were not compared:
  128 MiB in 4 allocations: also referenced by source-only files (read-only subvolume)
already shared: 1 set of equal files (40 MiB of copies that take no extra space)
```

- `A ← B` means A (the *destination*) would share B's (the *source's*) data;
  indented lines are the byte ranges.
- **Retire** means free a disk allocation: *retired* bytes are space actually
  freed, *deduped* bytes are file data remapped. clarified only acts where
  every reference to an allocation can be redirected; remapping some of them
  would fragment files and free nothing.
- That is why the 128 MiB of duplicates that predate the snapshot are left
  alone: the snapshot is source only. Duplicates stay pinned while any
  snapshot holds them, so with rotating snapshots (snapper, timeshift), run
  clarified before the next snapshot captures new duplicates.
- A **group** is the work that retires one allocation; one file pair can take
  several.
- crc32c (the default) and xxhash64 checksums can be forged, so on those
  filesystems candidates are read and compared before planning: the
  "520 MiB read".

`clarified --apply /data` then scans and plans again, because plans are not
saved; what it applies can differ from the report you read. The cache makes
the rescan cheap. Each group is rechecked just before it runs and skipped if
anything changed. Afterwards the freed space is observed, not assumed:

```
done: 3 groups applied, 260 MiB deduped, 264 MiB retired
```

Plan and results go to stdout, progress and diagnostics to stderr. `-v` lists
everything that summary lines aggregate.

## Safety

**File contents never change.** The only modifying operation is
`FIDEDUPERANGE`, which locks both files, compares, and remaps only if the
bytes are equal. An interrupted run or a crash leaves each range pointing at
either its old copy or an identical one.

**What may be modified.** A *destination* has its data replaced by a
reference to equal data elsewhere; a *source* is only read.

| file | role | override |
|---|---|---|
| reached by walking your PATHs | source and destination | |
| in a read-only subvolume (snapshot), or under a read-only mount of this filesystem elsewhere | source only | `--modify-readonly` |
| immutable, append-only or fs-verity | source only | |
| unprivileged: neither owned nor writable by you | source only | |
| different owners | never paired: sharing would show each owner that the other holds the same data | `--cross-owner` |
| NOCOW (`chattr +C`) | skipped | `--include-nocow` |
| swapfile, inline data, owner unmapped (idmapped mount, user namespace) | skipped | |
| `--exclude`d | never read | |

Owners are compared as the mount shows them, so PATHs on several mounts are
refused if one of those mounts is ID-mapped, even with `--cross-owner`.

If PATH itself is on a read-only mount, every file is source only. The walk
crosses subvolumes but not mounts, and doesn't follow symlinks below your
PATHs. clarified never deletes, hardlinks, defragments or recompresses files,
and never punches holes.

**Side effects, even when only reporting.** Report-only writes nothing but
its cache (and its lock file), but:

- Root mode runs `syncfs` after walking the tree (and after apply), which
  writes back all dirty data on the filesystem.
- Checksum lookups flush the file's dirty pages; opening a file breaks a
  write lease on it.
- An unprivileged run can update atime on other users' files.

**A deduped destination** keeps its mtime and ctime, but its inode is
rewritten: incremental `btrfs send` sees it as changed, and the NFS change
attribute is bumped. Writers to either file block while a call (≤ 16 MiB)
compares. With qgroups, a limit can refuse a dedupe (`EDQUOT`); the output
warns when qgroups are enabled.

## Root and unprivileged modes

| | root | unprivileged |
|---|---|---|
| matching | whole files, and ranges at any block-aligned offset | whole files only |
| destinations | as in [Safety](#safety) | also no shared or preallocated data |
| freed space | predicted, then observed | unknown |
| `--filesystem` | yes | no |

Root mode needs `CAP_SYS_ADMIN` and `CAP_DAC_READ_SEARCH` (root in a user
namespace usually gets unprivileged mode). Without them, clarified can't see
who else references data, so files in a snapshot or reflinked elsewhere can't
be destinations, and after `--apply` freed space is reported as unknown
(`knowledge incomplete`, which by itself doesn't affect the exit code).

## Usage

```
clarified [OPTIONS] PATH...
```

All PATHs must be on one btrfs filesystem.

| option | effect |
|---|---|
| `--apply` | perform the dedupe (default: report only) |
| `--json` | JSONL events on stdout instead of human output |
| `-v` | list every group, skipped file and read-only subvolume |
| `--exclude PATH` | leave a file or subtree out entirely; repeatable; must exist |
| `--whole-files` | whole identical files only, no partial matching |
| `--min-size SIZE` | least two files must share to match partially (default `128K`; a multiple of the block size) |
| `--filesystem` | the whole filesystem containing the one PATH, including unmounted subvolumes (root only) |
| `--modify-readonly` | allow files in read-only subvolumes, or under a read-only mount elsewhere, as destinations |
| `--cross-owner` | allow pairing files of different owners |
| `--include-nocow` | include NOCOW files |
| `--no-cache` | neither read nor write the cache |

- **`--whole-files`** where fragmentation matters, e.g. databases or VM images
  rewritten in place. Partial matching bounds the fragmentation it causes (at
  most double, or one piece more per 128 KiB) but doesn't avoid it.
- **`--include-nocow`**: sharing NOCOW data makes later in-place writes
  copy-on-write, which defeats the point of NOCOW.
- **`--modify-readonly`** leaves snapshot contents intact but rewrites their
  extents and inode items, so incremental sends from them change. A dedupe
  into a subvolume and a `btrfs send` of it exclude each other: one of them
  fails with `EAGAIN` (clarified skips the rest of the group; a failed send
  has to be started again).

Only one `--apply` per user per filesystem runs at a time; a second exits 1
at once. The lock is a file in `/run/clarified` (root) or `XDG_RUNTIME_DIR`
(required without root), so it doesn't stop another user's run, or one that
sees another runtime directory, such as in a container.

### Partial matching

In root mode, clarified also finds equal ranges inside files, at any
block-aligned offset: VM images, container layers, appended logs. Two files
match if they share at least `--min-size` at one offset; blocks that differ
in between don't matter, so a VM image and its long-diverged copy still do.
It indexes a
deterministic sample of block checksums, sized on the first run to a memory
budget (a quarter of RAM, or of the cgroup's `memory.max` if lower) and kept
across runs. The `sampling` line gives the chance that a `--min-size` match
is found; longer matches are likelier. To re-size after adding memory, delete
the cache.

### Cache

Root uses `/var/cache/clarified/<fs-uuid>.cache`; other users
`$XDG_CACHE_HOME/clarified/`, else `~/.cache/clarified/`. It lets later runs
reread only changed files.

The cache holds only hints: a wrong entry can cost savings, never data. If it
is unusable (bad permissions, newer format, in use by another run), the run
warns and continues without it. Entries expire 30 days after they were
last computed; using an entry doesn't renew it. To reset, delete the file
named at the top of the output.

## Exit codes

| code | meaning |
|---|---|
| 0 | success, including nothing to do, and coverage `limited` |
| 1 | fatal error or interrupted |
| 2 | usage error (bad flag or PATH, PATHs on two filesystems, …) |
| 3 | completed, but some groups failed or were skipped, or coverage `incomplete` |

**Coverage** says whether everything in scope was examined. Short of
`complete`, it is:

- `limited`: stable, expected gaps that a rerun won't change, e.g. very
  common content not indexed, a file still being written when the scan ended
  (an active log), another user's unreadable directory in unprivileged mode.
- `incomplete`: a warning from the scan or plan, e.g. a file that changed
  mid-scan and then settled, permission denied, the memory budget exceeded.
  A rerun may fix it.

The output names the reasons. SIGINT or SIGTERM finishes the current call,
verifies, saves the cache and exits 1; a second signal exits at once.

## JSON output

`--json` writes JSONL to stdout. A stream without a `run_finished` record
means the outcome is unknown; errors before the stream starts go to stderr
only, so check the exit code too. See [docs/scripting.md](docs/scripting.md)
for rules and jq recipes, and [src/events/schema.md](src/events/schema.md)
for the full contract.

## Known limitations

- **Partial matching is probabilistic**, and crafted content can evade it
  (costing savings, never safety).
- **Snapshot-heavy trees** cost memory and time for every file in every
  snapshot. If snapshots are only there to be left alone, `--exclude` them:
  their references still protect the data they hold.
- **Don't rely on `--exclude` against users who can move files during a
  run.** Scope is decided when the walk reaches an entry: a file moved out
  afterwards can still be deduped, and one moved in, even from an excluded
  directory, can be included.
- **Roles are checked just before each group, not atomically with the kernel
  call**, and read-only mounts elsewhere are taken as they were at startup,
  in this mount namespace. A file made immutable or a subvolume made read-only in
  between can still be a destination.
- **`--exclude` and read-only mounts elsewhere are only looked for between a
  PATH and the root of the mount it is on.** If a subtree of an excluded or
  read-only tree is bind-mounted writable elsewhere and you give that mount as
  PATH, its files can be destinations.
- One filesystem per run; no daemon or scheduler.

[docs/design.md](docs/design.md) covers the rest, including how the pipeline
works.

## Development

```
scripts/check [FILTER]     # fmt, clippy, docs, host tests, then VM tests
vm -- CMD ARGS...          # run CMD as root in a disposable KVM guest
```

The devshell (`nix develop` or direnv) provides the toolchain and `vm`; see
the header of [nix/vm/run.sh](nix/vm/run.sh).
