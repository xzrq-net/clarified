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
- Duplicates that a snapshot holds, too, can only be freed if the snapshot is
  within your PATHs. (Without root, not at all.)
- Some duplicates are left alone because sharing them could cost more than it
  frees: a small file would hold on to a large allocation, a file would end up
  in too many pieces, a preallocated file would lose the space it reserved, or
  many snapshots would each need metadata of their own. `-v` gives the
  reason.
- Files count as equal when their btrfs checksums are. Only the kernel compares
  the contents, just before it shares them, so a report-only run shows what
  should match, not what was compared.

Plan and results go to stdout; progress, and messages about single files, to
stderr. The default output shows the largest items of each kind and counts the
rest; `-v` lists every pair of files or group, skipped file and subvolume.

`--apply` scans and plans again, as plans are not saved, so what it applies can
differ from a report you read before. Each
group is checked again just before it runs, and skipped if anything changed.

## What may be modified

Only a *destination* is modified: its data is replaced by a reference to equal
data elsewhere. A *source* is only read.

| file | role | override |
|---|---|---|
| reached by walking your PATHs, in read-only snapshots too | source and destination | |
| immutable, append-only or fs-verity | source only | |
| without root: neither owned nor writable by you | source only | |
| files of different owners | never paired: sharing would show each owner that the other holds the same data | `--cross-owner` |
| NOCOW (`chattr +C`), which includes every swapfile | skipped: sharing makes later in-place writes copy-on-write, which is what the flag prevents | |
| inline data | skipped | |
| owner not mapped by an ID-mapped mount or the user namespace | skipped | |
| `--exclude`d | never read | |

- Read-only snapshots stay read-only, with the same contents, and still work as
  either end or the parent of an incremental `btrfs send`. To leave them as they
  are, `--exclude` them; duplicates that they hold on to can't be freed then.
- If PATH itself is on a read-only mount, every file is source only.
- The walk crosses subvolumes but not mounts, and doesn't follow symlinks below
  your PATHs. What is mounted below a PATH, even a single file, takes a PATH of
  its own; all must be on one btrfs filesystem. `clarified / /home` covers both,
  for example.
- A subvolume that isn't mounted anywhere, `@snapshots` say, is out of reach until
  you mount it, or the top level that holds them all:
  `mount -o subvolid=5 DEVICE /mnt && clarified /mnt`. Even unmounted, what it
  shares with your files is known as root, and left alone if deduping it would
  free nothing.
- Owners are compared as the mount shows them, so PATHs on several mounts are
  refused if one of those mounts is ID-mapped, even with `--cross-owner`.
- An interrupted run or a crash leaves each range pointing at either its old
  copy or an identical one.

### Side effects

A deduped destination keeps its mtime and ctime, but its extents and inode item
are rewritten: incremental `btrfs send` can see it as changed, and the NFS
change attribute is bumped. Writers to either file block while a call (at most
16 MiB) compares. With quotas, a limit can refuse a dedupe, and a file counts in
full towards its subvolume's referenced data whatever it shares. Simple quotas
(`btrfs quota enable -s`) charge shared data to the subvolume it was first
written in, for as long as anything uses it. The output warns when quotas are
enabled.

A dedupe into a subvolume and a `btrfs send` that uses it, also as the parent or
a clone source, exclude each other, and whichever comes second fails. A group
that fails this way is picked up by the next run, but a send has to be started
again, so don't schedule the two together. And where `btrfs send -c` is left to
choose the parent itself, it can choose another one after a dedupe, as it goes
by how recently each snapshot was changed; `-p` settles it.

Even a report writes its cache and a lock file, and:

- as root it runs `syncfs` after walking the tree (and after apply), which
  writes back all dirty data on the filesystem;
- files that are compared are opened. That writes back their dirty pages, breaks
  a write lease on them (such a file is left out of the run), and without root,
  can update the atime of other users' files. The only file of its size isn't
  opened, unless it is itself a PATH or partial matching looks at it (as root,
  from `--min-size` up).

## Root and unprivileged modes

| | root | unprivileged |
|---|---|---|
| matching | whole files, and ranges at any block-aligned offset | whole files only |
| destinations | as [above](#what-may-be-modified) | also no shared or preallocated data |
| freed space | predicted, then observed | unknown |

Root mode needs `CAP_SYS_ADMIN` and `CAP_DAC_READ_SEARCH` (root in a user
namespace usually gets unprivileged mode). Without them, clarified can't see who
else references data, so files that share data with a snapshot or another file
can't be destinations, and after `--apply` freed space is reported as unknown.

## Partial matching

As root, clarified also finds equal ranges inside files, at any block-aligned
offset: VM images, container layers, appended logs. Two files match if they
share at least `--min-size` (a multiple of the block size) at one offset from
each other. Blocks that differ in between don't matter, so a VM image and its
long-diverged copy still match.

It indexes the block checksums of the files it matches, or a sample of them if
they don't fit its memory budget (a quarter of RAM, or of the cgroup's
`memory.max` if lower; the rest of the program needs memory besides, about 100
bytes per file, and up to 200 for a while after the walk; on trees of many
millions of files that leaves less for the index). When it samples, the output
ends with a `sampled` line: matches much shorter than it says can be missed, and
so can longer ones of data that is repeated often.

A retirement may add one piece per full 128 KiB to the part of a file that it
redirects, as compression would. `--whole-files` avoids most of that,
but not all: a file takes on the layout of the copy it shares, which can be in
more pieces. `--exclude` files whose layout must not change, such as databases or
VM images rewritten in place.

## Failures and coverage

It is safe to run clarified on files in use, such as the image of a running VM.
A file that changes during the scan is left out, and a group is skipped if its
files changed since, or left off if the kernel finds their data different. That
is normal and not a failure. A write during a dedupe call waits for it.

Trouble with one file or group doesn't stop the run. A file that can't be read
is left out; a group can fail because a `btrfs send` is running, a quota is full
or a block can't be read, say. Either is reported, and the run goes on and exits
3. What was temporary is picked up by the next run. A permanently damaged file
can fail the same groups on every run; `--exclude` it. Only a filesystem that
has become read-only or has no space left for metadata ends an apply early (exit
1), since every later group would fail.

**Coverage** says whether everything in scope was examined. Short of `complete`,
it is:

- `limited` (exit 0): expected gaps that a rerun won't change, e.g. very common
  content not indexed, another user's unreadable directory without root;
- `incomplete` (exit 3): a warning from the scan or plan, e.g. permission
  denied, the memory budget exceeded.

The output names the reasons. SIGINT or SIGTERM finishes the current call,
verifies and exits 1; a second signal exits at once.

## Cache and locks

Root's cache is `/var/cache/clarified/<fs-uuid>.cache`; other users'
is in `$XDG_CACHE_HOME/clarified/`, else `~/.cache/clarified/`. It keeps what
took reading file data: checksums of compressed data and of files without
checksums (`nodatasum`), so that later runs reread only changed ones. Other
files' checksums come from the filesystem on every run, so on an uncompressed
filesystem the cache stays nearly empty.

The cache holds only hints: a wrong entry can cost savings, never data. One that
is damaged or from another version is started over. What is known of a file goes
30 days after a run last saw it unchanged. To reset it, delete the file, which
the output names at the top.

Only one `--apply` per user per filesystem runs at a time; a second exits 1 at
once. Its lock is next to the cache, so it doesn't stop another user's run, or
one in a container with a `/var/cache` of its own. Such runs waste work at worst.

## Known limitations

- **Partial matching is probabilistic** when it samples, and crafted content can
  evade it (costing savings, never safety).
- **Different data can have equal checksums**, crafted or by accident of its
  format. The kernel notices, so it costs only savings: such files show up as
  `different` on every run, and can keep real copies of one of them from being
  deduped. `--exclude` the odd one.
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
  kernel call.** A file that is given to another owner in between can still be
  deduped with those of its old one.
- **`--exclude` is only looked for between a PATH and the root of the mount it is
  on.** If a subtree of an excluded tree is bind-mounted elsewhere and you give
  that mount as PATH, its files can be destinations.
- **A read-only mount protects only files reached through it**, as in the kernel.
  `/nix/store` is often a read-only bind mount over a writable directory:
  files in it can still be deduped through another mount, such as the top level's.
- One filesystem per run; no daemon or scheduler.
