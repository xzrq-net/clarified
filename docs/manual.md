# clarified: manual

Reference for what the [README](../README.md) only touches on.

## Reading the output

- `A ← B`: A, the *destination*, will share the data of B, the *source*.
  Indented lines are byte ranges.
- An *allocation* is a data extent on disk. To *retire* one is to free it, by
  redirecting every reference to it. *Retired* bytes are space on disk that is
  freed, *deduped* bytes are file data that is remapped. clarified acts only
  where it expects to redirect every reference: redirecting some would fragment
  files and free nothing. (That can still happen if a group fails midway.)
- A *group* is the work that retires one allocation. One pair of files can take
  several groups, and one group can span several files.
- Duplicates stay as long as any snapshot holds them. With rotating snapshots
  (snapper, timeshift), run clarified before the next snapshot captures new
  duplicates.
- Files count as equal when their btrfs checksums are. Only the kernel compares
  the contents, just before it shares them, so a report-only run shows what
  should match, not what was compared.

Plan and results go to stdout; progress, and messages about single files, to
stderr. The default output shows the largest items of each kind and counts the
rest; `-v` lists every pair of files or group, skipped file and subvolume.

`--apply` scans and plans again, as plans are not saved, so what it applies can
differ from a report you read before. The cache makes that scan cheap. Each
group is checked again just before it runs, and skipped if anything changed.

## What may be modified

Only a *destination* is modified: its data is replaced by a reference to equal
data elsewhere. A *source* is only read.

| file | role | override |
|---|---|---|
| reached by walking your PATHs | source and destination | |
| in a read-only subvolume (snapshot) | source only | `--modify-readonly` |
| immutable, append-only or fs-verity | source only | |
| without root: neither owned nor writable by you | source only | |
| files of different owners | never paired: sharing would show each owner that the other holds the same data | `--cross-owner` |
| NOCOW (`chattr +C`) | skipped | `--include-nocow` |
| swapfile, inline data, owner unmapped (idmapped mount, user namespace) | skipped | |
| `--exclude`d | never read | |

- If PATH itself is on a read-only mount, every file is source only.
- The walk crosses subvolumes but not mounts, and doesn't follow symlinks below
  your PATHs. All PATHs must be on one btrfs filesystem.
- Owners are compared as the mount shows them, so PATHs on several mounts are
  refused if one of those mounts is ID-mapped, even with `--cross-owner`.
  `--filesystem` ignores the mapping and sees the real owners.
- An interrupted run or a crash leaves each range pointing at either its old
  copy or an identical one.

### Options that lift a restriction

- **`--include-nocow`**: sharing NOCOW data makes later in-place writes
  copy-on-write, which defeats the point of NOCOW.
- **`--modify-readonly`** leaves snapshot contents intact but rewrites their
  extents and inode items, so incremental sends from them change. A dedupe into
  a subvolume and a `btrfs send` of it exclude each other: whichever comes
  second fails. clarified then skips the rest of the group; a failed send has
  to be started again.
- **`--cross-owner`**: an owner can see that a file's data is shared, so that
  someone else has the same.

### Side effects

A deduped destination keeps its mtime and ctime, but its inode is rewritten:
incremental `btrfs send` can see it as changed, and the NFS change attribute is
bumped. Writers to either file block while a call (at most 16 MiB) compares.
With qgroups, a limit can refuse a dedupe; the output warns when they are
enabled.

Even a report writes its cache and a lock file, and:

- as root it runs `syncfs` after walking the tree (and after apply), which
  writes back all dirty data on the filesystem;
- checksum lookups write back a file's dirty pages, and opening a file breaks a
  write lease on it;
- without root, it can update the atime of other users' files.

## Root and unprivileged modes

| | root | unprivileged |
|---|---|---|
| matching | whole files, and ranges at any block-aligned offset | whole files only |
| destinations | as [above](#what-may-be-modified) | also no shared or preallocated data |
| freed space | predicted, then observed | unknown |
| `--filesystem` | yes | no |

Root mode needs `CAP_SYS_ADMIN` and `CAP_DAC_READ_SEARCH` (root in a user
namespace usually gets unprivileged mode). Without them, clarified can't see
who else references data, so files in a snapshot or reflinked elsewhere can't
be destinations, and after `--apply` freed space is reported as unknown
(`knowledge incomplete`, which by itself doesn't affect the exit code).

## Partial matching

As root, clarified also finds equal ranges inside files, at any block-aligned
offset: VM images, container layers, appended logs. Two files match if they
share at least `--min-size` (a multiple of the block size) at one offset from
each other. Blocks that differ in between don't matter, so a VM image and its
long-diverged copy still match.

It indexes a sample of the block checksums, sized on the first run to a memory
budget (a quarter of RAM, or of the cgroup's `memory.max` if lower) and kept
across runs. If the filesystem is small enough, that is every block. Otherwise
the `sampling` line gives the chance that a `--min-size` match is found; longer
matches are likelier. To choose again after adding memory, delete the cache.

A retirement may at most double the number of pieces that part of a file is in,
or add one per 128 KiB, whichever is more. Where any fragmentation matters, such
as for databases or VM images rewritten in place, use `--whole-files`.

## Failures and coverage

It is safe to run clarified on files in use, such as the image of a running VM:
one that changes between scan and dedupe is skipped, and a write during a dedupe
call waits for it.

Files in use are left alone: one that changes during the scan is left out, and a
group whose files changed after it is skipped. That is normal and not a failure.

Trouble with one file or group doesn't stop the run. A file that can't be read is
left out; a group that fails, because a
`btrfs send` is running, a quota is full or a block can't be read, say, is
reported, and the run goes on and exits 3. What was temporary is picked up by
the next run. A permanently damaged file can fail the same groups on every run;
`--exclude` it. Only a filesystem that has become read-only or has no space left
for metadata ends an apply early (exit 1), since every later group would fail.

**Coverage** says whether everything in scope was examined. Short of `complete`,
it is:

- `limited` (exit 0): expected gaps that a rerun won't change, e.g. very common
  content not indexed, another user's unreadable directory without root;
- `incomplete` (exit 3): a warning from the scan or plan, e.g. permission
  denied, the memory budget exceeded.

The output names the reasons. SIGINT or SIGTERM finishes the current call,
verifies, saves the cache and exits 1; a second signal exits at once.

## Cache and locks

Root uses `/var/cache/clarified/<fs-uuid>.cache`; other users
`$XDG_CACHE_HOME/clarified/`, else `~/.cache/clarified/`. It lets later runs
reread only changed files.

The cache holds only hints: a wrong entry can cost savings, never data. If it is
unusable (bad permissions, made by a newer version, in use by another run), the
run warns and continues without it; one made by an older version is started over. Entries expire 30 days after they were last
computed; using one doesn't renew it. To reset, delete the file named at the top
of the output.

Only one `--apply` per user per filesystem runs at a time; a second exits 1 at
once. The lock is a file in `/run/clarified` (root) or `XDG_RUNTIME_DIR`
(required without root), so it doesn't stop another user's run, or one that sees
another runtime directory, such as in a container. Such runs waste work at
worst.

## Known limitations

- **Partial matching is probabilistic** when it samples, and crafted content can
  evade it (costing savings, never safety).
- **A file that was shrunk with `truncate`** may not match an equal one that
  wasn't: btrfs can keep old bytes after its end and checksum them too.
- **Snapshot-heavy trees** cost memory and time for every file in every
  snapshot. If snapshots are only there to be left alone, `--exclude` them:
  their references still protect the data they hold.
- **Don't rely on `--exclude` against users who can move files during a run.**
  Scope is decided when the walk reaches an entry: a file moved out afterwards
  can still be deduped, and one moved in, even from an excluded directory, can
  be included.
- **Owners and roles are checked just before each group, not atomically with the
  kernel call.** A file made immutable or a subvolume made
  read-only in between can still be a destination.
- **`--exclude` is only looked for between a PATH and the root of the mount it is
  on.** If a subtree of an excluded tree is bind-mounted elsewhere and you give
  that mount as PATH, its files can be destinations.
- **A read-only mount protects only files reached through it**, as in the kernel.
  `/nix/store` is often a read-only bind mount over a writable directory:
  `--filesystem`, which walks the filesystem itself, can dedupe files in it.
  `--exclude` it to prevent that.
- One filesystem per run; no daemon or scheduler.
