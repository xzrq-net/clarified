# clarified: manual

Reference for what the [README](../README.md) only touches on.

## Reading the output

- `A ← B`: A, the *destination*, will share the data of B, the *source*, on
  disk. The contents of neither change. Several files on one side are listed one
  below the other; where only parts of the files are shared, their byte ranges
  follow.
- An *extent* is a piece of data as btrfs stores it, up to 128 MiB long. It is
  freed only as a whole, once nothing refers to any part of it. clarified acts
  only where it expects to *redirect* every reference to an extent: redirecting
  some would fragment files and free nothing. (That can still happen if a group
  fails midway.)
- *Freed* bytes are space on disk; before `--apply` they are an estimate, and
  after it, what was seen to be gone. *Redirected* bytes are file data, counted
  for every file and snapshot that it is in, so they can be more than what is
  freed, or less.
- A *group* is the work that frees one extent (without root: that shares one
  file). Some can fail while others succeed. One pair of files can take several
  groups, and one group can span several files.
- Duplicates that a snapshot holds, too, can only be freed if the snapshot is
  within your PATHs. (Without root, not at all.)
- *Written* bytes are those of new copies (`--copy-rest`), and the *net gain* is
  what is freed less what is written. Files are then listed with that.
- What is "duplicated, but left alone" counts every copy of an extent, also the
  one to keep: of two copies that are both listed, one could be freed at most.
- "Uncertain" is said of data for which the kernel reported an error midway, or
  whose file changed before the result could be checked. It may or may not be
  shared now; that makes no difference to its contents.
- Some duplicates are left alone because sharing them could cost more than it
  frees. `-v` gives the reason:
  - a file would hold on to an extent of which it has a use for less than half;
  - a file would get more than one new piece for each 128 KiB of the data;
  - snapshots would each need metadata of their own, which counts four times, and
    that is no less than what is freed. (Each has to be redirected, and then no longer
    shares the 16 KiB blocks that its references are in. Extents that are freed together
    share the cost of a block that they are both in.);
  - a preallocated file would lose the space it reserved.
- After an `--apply`, "space freed unknown" with a balance as the reason means that one may
  have run meanwhile (or that sysfs doesn't tell). It moves extents, and one that was moved
  looks as if it had been freed. The files are fine.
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
| immutable, append-only or fs-verity | source only: can be shared from, but not changed | |
| without root: neither owned nor writable by you | source only | |
| files of different owners | never paired: sharing would show each owner that the other holds the same data | `--cross-owner` |
| NOCOW (`chattr +C`), which includes every swapfile | skipped: sharing makes later in-place writes copy-on-write, which is what the flag prevents | |
| shorter than `--min-size` (128 KiB) | skipped: many small files free little for what they take | `--min-size` |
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
  for example. The start of the output names the mounts of the same filesystem that are
  skipped.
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
  can update the atime of other users' files. Files shorter than `--min-size`
  aren't opened, nor is the only one of its size unless partial matching looks at
  it, but a file that is itself a PATH always is.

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
offset: VM images, container layers, appended logs. A range has to be at least
`--min-size` long without a difference in it. An extent is freed if such ranges
cover all of it that is in use, so a VM image and a copy of it that has since
changed in places still share the extents without changes, and those where the
changes are far enough apart.

`--min-size` (a multiple of the block size) goes for whole files, too: shorter
ones are left alone. It is the one knob for how hard to look. Halving it doubles
the index that partial matching needs, and finds more, shorter matches, each of
which frees less for the time it takes to apply.

The index has to fit a memory budget of a quarter of RAM, or of the cgroup's
`memory.max` if lower. (The rest of the program needs memory besides, about 100
bytes per file, and up to 200 for a while after the walk.) If there is too much data for
it, the index gets coarser, and the output ends with a line saying which matches
can be missed: those shorter than it says, though not files that are equal as a
whole. (At a `--min-size` of one block it always says two, as the index holds
pairs of blocks.)

It also misses:

- ranges that are one block repeated, such as zeros, and nothing else;
- pieces of data shorter than `--min-size` between holes, even if the holes are equal too (files
  equal as a whole do match, holes and all);
- some of the matches among more than two copies that differ in places: at each
  indexed block, a copy is compared with only two of the others. The next run may
  find more;
- some repeats of data found in more than 8 places of a file, and
  repeats within a file that are closer together than `--min-size`.

Freeing an extent may add one piece per full 128 KiB to the part of a file that it
redirects, as compression would. `--whole-files` avoids most of that,
but not all: a file takes on the layout of the copy it shares, which can be in
more pieces. `--exclude` files whose layout must not change, such as databases or
VM images rewritten in place.

## Copying the rest

btrfs frees an extent only once nothing uses any part of it. So an extent that
is nearly all duplicated, with a few blocks found nowhere else, stays, and one
can take up to 128 MiB. `--copy-rest` writes such blocks anew, and has every
file that uses them share the new copy; then the old extent can go. `-v` shows
the copies as `← a new copy`.

It is the only thing for which clarified writes file data, so it is off unless
asked for. Contents are as safe as ever: the copy goes to an unnamed file, and
files share it by the same kernel call, which compares the bytes first.

An extent is copied from only if what it takes on disk is at least the sum of

- twice the bytes written;
- 128 KiB for every piece that files end up in more than before;
- the metadata that snapshots would no longer share (an estimate, rather too high
  than too low).

So at least as much is gained as is written. What fails this is listed as
"writing the part without a copy anew would cost more than it frees", with the sum
if `-v` is given.

The unnamed file is made in the first PATH that is a writable directory and not
NOCOW; the start of the output names it. Nothing is left there, also after a
crash. If no PATH will do, as when all are read-only snapshots, or if the one
chosen is at its quota, `--copy-rest=DIR` names another directory on the same
filesystem. That doesn't add DIR to what is scanned.

Copying takes:

- **root**;
- **1.1 GiB of free space**. The old extent goes only after the new copy is
  there, and a full btrfs is hard to get out of, so on a nearly full filesystem
  `--apply` refuses to start with this option. Run without it first: that frees
  space without writing any data. Metadata needs room as well: 128 MiB, free in
  the block groups that it has. If space runs low later, copying
  ends there, the output says so, and the rest of the run goes on;
- **no balance or conversion**, running, paused or left halfway (data in several
  profiles): what copying frees couldn't be told, or could be less than it takes;
- **checksums**: not a filesystem mounted with `nodatasum`;
- **no simple quotas** (`btrfs quota enable -s`), which would charge the copies to
  the subvolume they were written in for as long as anything uses them;
- **no RAID5 or RAID6 for data, and no seed device**, with which a copy could take
  more than it frees.

A report-only run warns if `--apply` would refuse, but it doesn't look at quota
limits, or whether an ID-mapped mount lets root create files. `--apply` finds
those out by creating one, before it scans.

If an extent isn't freed after all, say because someone made a snapshot
meanwhile, its copy has been written for nothing. At most 128 MiB are written
before clarified sees that such space did come free; if it doesn't, copying
ends. A group that is interrupted midway is normally finished by the next run with
`--copy-rest`; until then, up to 16 MiB for each interruption may be taken for
nothing.

With `compress-force`, btrfs compresses the copies that it can, which puts them
in more pieces than was weighed. Those are given up before anything is changed,
and the run exits 3.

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
is damaged or from another version is started over. An entry lasts for 30 days;
then a run reads the file again. To reset the cache, delete its file, which
the output names at the top.

Only one `--apply` per user per filesystem runs at a time; a second exits 1 at
once. Its lock is next to the cache, so it doesn't stop another user's run, or
one in a container with a `/var/cache` of its own. Such runs waste work at worst.

## Known limitations

- **Partial matching doesn't find everything**: see [above](#partial-matching).
  Crafted content can evade it (costing savings, never safety).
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
