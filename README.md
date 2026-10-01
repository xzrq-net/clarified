# clarified

Deduplicates identical files, and identical ranges inside files, on one btrfs
filesystem. It only reports unless you pass `--apply`. Data is shared only
through the kernel's `FIDEDUPERANGE`, which compares the bytes before it shares
them, so file contents cannot change.

Status: 0.1.0. The design and its reasoning are in
[docs/design.md](docs/design.md). The JSONL contract is in
[src/events/schema.md](src/events/schema.md).

## A first run

The example `/data` is a subvolume mount on a filesystem with about 41 GiB in
use. It holds three things:

- a `home` subvolume;
- `snap-before`, a read-only snapshot of `home`. The two `notes*.bin` copies
  were written after the snapshot was taken;
- `images`, holding two VM images. `vm2.img` is mostly `vm1.img` shifted by
  32 MiB.

Report first:

```
# clarified /data
clarified 0.1.0 — REPORT ONLY: no dedupe will be applied (pass --apply to dedupe)
filesystem  ddacb290-4ebe-4503-ac6f-82d7473fb661 (crc32c)
mode        root: exact reference census; whole-file and partial matching
matching    equal ranges of 128 KiB or more, at any offset
sampling    1 in 8 blocks indexed: a 128 KiB match of distinct blocks is found with ≥ 98.6% probability
            chosen to fit this run's 4 GiB memory budget (a quarter of physical memory); pinned when the cache is saved
scope       /data
cache       /var/cache/clarified/ddacb290-4ebe-4503-ac6f-82d7473fb661.cache (0 entries)
subvolume   256    /data
subvolume   257    /data/home
subvolume   258    /data/snap-before  read-only: source only
subvolume   259    /data/images

scanned 14 files, 896 MiB (520 MiB read)
plan: 2 file pairs in 3 groups would retire an estimated 264 MiB (260 MiB of file data)
  /data/images/vm2.img ← /data/images/vm1.img   252 MiB, estimated retirement 256 MiB
      32–100 MiB ← 0–68 MiB
      104–288 MiB ← 72–256 MiB
  /data/home/alice/notes-backup.bin ← /data/home/alice/notes.bin   8 MiB, estimated retirement 8 MiB (whole file)
not retired; checksums match, but nothing could be retired, so contents were not compared:
  128 MiB in 4 allocations: also referenced by source-only files (read-only subvolume)
already shared: 1 set of equal files (40 MiB of copies that take no extra space)
```

How to read it:

- `A ← B   252 MiB` means 252 MiB of A's data would be shared from B.
- The indented lines are byte ranges: destination ← source, each in one
  unit (`-v` shows exact bytes).
- A file pair can take several groups (one per allocation retired), so the
  plan line counts both.
- The `sampling` line describes partial matching. One block checksum in 8 is
  indexed, so a 128 KiB match (32 blocks) is found with at least 98.6%
  probability, on ordinary data. The second line says the rate was chosen now
  and is pinned in the cache for later runs. See [Usage](#usage).
- The 128 MiB of duplicates in `home` is left alone because the read-only
  snapshot also references it. Snapshots are never modified by default, so
  remapping only the live copies would free nothing.

Then apply:

```
# clarified --apply /data
clarified 0.1.0 — APPLYING
...
scanned 14 files, 896 MiB (16 cache hits)
plan: 2 file pairs in 3 groups to retire an estimated 264 MiB (260 MiB of file data)
...
done: 3 groups applied, 260 MiB deduped, 264 MiB retired
```

`--apply` scans and plans again from scratch, because plans are not saved.
What it applies is what that scan finds, which can differ from an earlier
report. Here it read nothing: the report's fingerprints and range
confirmations came from the cache. A second run plans nothing:

```
# clarified /data
...
scanned 14 files, 896 MiB (8 cache hits)
plan: nothing to dedupe
...
already shared: 2 sets of equal files (48 MiB of copies that take no extra space)
```

The plan and results go to stdout. Progress and per-file diagnostics go to
stderr. `-v` lists every group, every skipped file with its reason, the
files behind each summary line, and every read-only subvolume (without
`-v`, more than three are summarized on one line, as with a hundred
snapper snapshots):

```
subvolume   5      /data
subvolume   256    /data/home
subvolumes  100 read-only, source only: /data/.snapshots/1/snapshot … /data/.snapshots/100/snapshot (-v lists them)
```

## Safety model

**File contents never change.** clarified writes no file data. Its only
modifying operation is `FIDEDUPERANGE`. That call locks both files, compares
the bytes, and remaps the destination range only if they are equal. Otherwise
it fails and nothing changes. A bug in hashing, caching or planning can
therefore cost savings but cannot corrupt data. The same holds if the run is
interrupted or the machine crashes during apply: every range ends up pointing
at either its old copy or the new one, and both hold identical bytes.

**Report-only is the default.** Without `--apply`, the only file the tool
writes is its own cache. Scanning still has side effects, listed below.

**What can be modified.** A *destination* is a file whose data is replaced by
a reference to equal data elsewhere. A *source* is only read.

| | role | override |
|---|---|---|
| file reached by walking your PATHs, on the same mount | source and destination | |
| file in a read-only subvolume (snapshot) | source only | `--modify-readonly` |
| file on a read-only mount | source only | |
| file under the root of a read-only mount of this filesystem elsewhere | source only | `--modify-readonly` |
| immutable, append-only or fs-verity file | source only | |
| unprivileged mode: file you neither own nor can write | source only | |
| two files with different owners | never paired | `--cross-owner` |
| file whose owner is unmapped (idmapped mount, user namespace) | neither | |
| NOCOW file (`chattr +C`) | neither | `--include-nocow` |
| `--exclude`d file or subtree | neither, and never read | |
| swapfile, file with inline data | neither | |
| symlink, FIFO, device, socket | never opened or followed | |
| anything below another mount point | not crossed | |

More rules:

- Subvolume boundaries are crossed.
- Files bind-mounted into the tree are not admitted.
- Hardlinks count as one file, so excluding one path excludes all of its
  links.
- The tool's own cache and lock files are left out of the walk, but only while
  the run holds the cache. With `--no-cache`, or while another run holds it,
  they are ordinary files. Deduping them is still content-safe.

**Owners.** By default a source and its destination always have the same owner.
Shared extents are visible to each owner (FIEMAP reports them as `SHARED`),
which would tell a user that someone else holds identical content.
`--cross-owner` allows such pairs.

**What it never does.** It never deletes or hardlinks files, defragments,
recompresses, or turns zero-filled data into holes. It never turns holes or
preallocated space into shared references.

### Side effects worth knowing

These apply to every run, including report-only:

- **Root mode starts with `syncfs`.** This writes back all dirty data on the
  filesystem, like `sync`, so that recent writes appear in the reference
  census.
- **Checksum lookups flush the file.** `BTRFS_IOC_GET_CSUMS` and FIEMAP
  write back the file's dirty pages first.
- **Opening a file breaks a write lease on it.** The tool doesn't wait
  (`O_NONBLOCK`), but the lease holder is notified and must downgrade.
- **atime.** It is not updated on files the process owns, and root counts as
  owning everything. An unprivileged run can update atime on other users'
  files, depending on mount options.
- **Page cache.** Discovery reads use `POSIX_FADV_NOREUSE`, so they don't
  evict your working set.

Each successfully deduped destination changes like this:

- mtime and ctime are preserved;
- `i_version` (the NFS change attribute) is bumped;
- the inode item is rewritten, so its transid changes, and incremental
  `btrfs send` and `btrfs subvolume find-new` see the file as changed;
- writers to either file block on the inode locks while each call (at most
  16 MiB) is compared;
- a `btrfs send` running on the destination's subvolume at the same time
  makes that group fail with `EAGAIN`.

After apply, root mode runs `syncfs` again to observe what was freed. With
qgroups enabled, each dedupe has an accounting cost, and a qgroup limit can
refuse it with `EDQUOT`. The status block warns when qgroups are enabled.

**Resources.**

- **Memory.** Partial matching sizes its index and extent layouts from a
  budget: a quarter of the smaller of RAM and the cgroup's `memory.max`,
  clamped to 256 MiB–16 GiB.
- **Reads on crc32c and xxhash64.** These are the btrfs default and the other
  fast checksum, and both can be forged. On them, every candidate range is read
  on both sides to confirm equality before planning. That is the "520 MiB
  read" above.
- **Later runs.** Fingerprints, range confirmations and the checksums of
  compressed data are cached, so later runs reread only files that changed.

## Requirements

- **Linux 7.2 or later**, for `BTRFS_IOC_GET_CSUMS`. The tool checks for it at
  startup and refuses to run without it.
- **Root for full features.** In practice the process must be able to use
  both `CAP_SYS_ADMIN` (tree search, `LOGICAL_INO_V2`) and
  `CAP_DAC_READ_SEARCH` (`open_by_handle_at`).
  - Mode is chosen by probing those operations, not by reading the capability
    set. Root inside a user namespace therefore usually gets unprivileged mode.
  - The chosen mode is printed first.
- **Unprivileged `--apply`** needs `XDG_RUNTIME_DIR` set, for its run lock.

Build with `cargo build --release` (the binary lands in
`target/release/clarified`) or with `nix build`.

## Root and unprivileged modes

| | root | unprivileged |
|---|---|---|
| matching | whole files, and equal ranges at any offset | whole files only |
| knows who references an extent | yes: exact census (`LOGICAL_INO_V2`) | only FIEMAP's `SHARED` flag |
| destinations | admitted, same owner as the source | same, plus owned or writable by you, with no `SHARED` or preallocated range anywhere in the file |
| savings | predicted from allocation sizes, then observed | file bytes; freed space unknown |
| `--filesystem` | yes | no |

Without root, the tool can't see extent boundaries or who else references an
extent. It dedupes a file only when nothing else shares any of its data. So
files that are in a snapshot or have been reflinked can't be destinations:

```
$ clarified /data/home      # as alice, after deduping her own files
mode        unprivileged: whole-file matching
            destinations must be owned or writable, with no shared or unwritten ranges
            (partial matching needs root: allocations can't be observed)
...
plan: nothing to dedupe
already shared: 1 set of equal files (8 MiB of copies that take no extra space)
not compared: 1 set of same-size files (6 files): every one that may be a destination shares data with other files, so unprivileged mode can't tell what deduping would free
```

An unprivileged apply ends with `knowledge incomplete: unprivileged mode` and
exits 0. That is expected: the space it freed can't be observed without root.
So are other users' directories and files you can't read: they are skipped
as `other_owner_denied`, and coverage is `limited`, still exit 0. Your own
unreadable entries make it `incomplete` (exit 3), since they are yours to
fix.

## Candidate, deduped, retired

The tool keeps three byte counts apart:

- **candidate**: ranges found equal (by checksum, or read and compared), not
  yet acted on.
- **deduped**: ranges the kernel compared and remapped. The tool counts these
  from its own requests, not from the kernel's `bytes_deduped`, which can
  overstate.
- **retired**: disk allocations observed to be gone after apply. This is the
  space actually freed, and it is known only in root mode.

The tool plans for retirement, not for remapping. It acts on an allocation only
if it can redirect every reference to that allocation. Remapping one of three
references to an extent frees nothing and only fragments files, which is why
the snapshot copies above were left alone.

Retired can exceed deduped. In the example, an earlier 4 MiB overwrite inside
`vm2.img` had left part of an extent unreferenced but still allocated.
Retiring that extent freed the dead part too.

Something can still change between plan and apply: a file is rewritten,
reflinked or snapshotted. So every group is rechecked just before it runs,
skipped if anything moved, and never counted as savings unless observed.

## Usage

```
clarified [OPTIONS] PATH...
```

| option | effect |
|---|---|
| `--apply` | perform the dedupe (default: report only) |
| `--json` | JSONL events on stdout instead of human output |
| `-v` | list every group and skipped file; in JSONL, routine skips per file rather than one count per reason |
| `--exclude PATH` | leave a file or subtree out entirely (repeatable); it must exist |
| `--whole-files` | only whole identical files; no partial matching |
| `--min-size SIZE` | shortest partial match looked for (default `128K`; a multiple of the block size) |
| `--filesystem` | the whole filesystem containing the one PATH (root only) |
| `--modify-readonly` | allow files in read-only subvolumes, or under a read-only mount of this filesystem elsewhere, as destinations |
| `--cross-owner` | allow pairing files of different owners |
| `--include-nocow` | include NOCOW files |
| `--no-cache` | neither read nor write the cache |

Notes on the less obvious flags:

- **`--whole-files`** is the conservative choice where fragmentation matters,
  such as database or VM image files you rewrite in place. Partial matching
  remaps ranges inside files. The planner bounds the fragmentation that
  causes, but doesn't avoid it.
- **`--min-size`.** A smaller value finds shorter matches, at the cost of more
  memory and time.
- **`--include-nocow`.** NOCOW files are left out by default because sharing
  their data makes later in-place writes copy-on-write, which fragments the
  file and defeats the point of NOCOW.
- **`--modify-readonly`** leaves snapshot contents as they are but changes
  their extents and inode items. It also waives the protection of
  subvolumes mounted read-only somewhere else (but not of PATH's own
  read-only mount, where the kernel refuses).
- **`--exclude`** of a path that doesn't exist is a usage error (exit 2),
  not ignored: an exclusion protects what it names, and a typo must not
  leave that tree in scope. If there is nothing to exclude, drop the flag.

All PATHs must be on one btrfs filesystem. Symlinks in the PATHs you type are
resolved once. The walk itself never follows symlinks and never crosses mounts.

**Partial matching** runs in root mode unless you pass `--whole-files`. It finds
equal ranges of at least `--min-size`, at any offset: VM images, container
layers, appended logs, data repeated within one file. It indexes a
deterministic sample of block checksums, one in M. The first run picks M from
the memory budget and the filesystem's used space, then pins it in the cache,
so later runs sample the same way and converge.

The `sampling` status line states M and the chance that a match of
`--min-size` is found, `1 − (1 − 1/M)^(min-size / block size)`, for ordinary
data. Its second line says where M came from:

| wording | `sampling.pin` | meaning |
|---|---|---|
| pinned for this filesystem in the cache | `cached` | an earlier run chose it |
| chosen to fit this run's … memory budget (…); pinned when the cache is saved | `new` | chosen now, kept for later runs |
| chosen to fit this run's … memory budget (…), for this run only (no cache) | `none` | `--no-cache`, or the cache is unavailable; later runs may choose differently |

The budget is a quarter of physical memory, or of the cgroup's
`memory.max` when that is lower (a container, a systemd `MemoryMax=`), and
the status line says which. If a later run's budget can no longer hold the
pinned M, it pins the coarser M that fits, with a warning; plans converge
again under it after one more run. A larger budget never refines a pinned
M: to choose again, for example after adding memory, delete the cache
file.

**`--filesystem`** walks every subvolume, including unmounted ones and
directories hidden under other mounts. It does this through a private copy of
PATH's mount, so paths are shown from the top-level subvolume as `fs:/…`:

```
# clarified --filesystem --exclude /mnt/home/db /mnt/home
scope       entire filesystem of /mnt/home, including unmounted subvolumes
            (paths start at its top-level subvolume, fs:/)
            excluded /mnt/home/db
...
subvolume   5      fs:/
subvolume   256    fs:/@home
subvolume   257    fs:/@srv
subvolume   258    fs:/@scratch
...
plan: 3 groups would retire an estimated 48 MiB (48 MiB of file data)
  fs:/@home/a ← fs:/@home/locked   16 MiB, estimated retirement 16 MiB (whole file)
  fs:/@scratch/a ← fs:/@home/locked   16 MiB, estimated retirement 16 MiB (whole file)
  fs:/@srv/a ← fs:/@home/locked   16 MiB, estimated retirement 16 MiB (whole file)
```

Here `locked` is an immutable copy. It can only be a source, and it stays
allocated whatever happens, so the other three copies are shared from it.

This option grants authority over the whole filesystem, which is why a plain
PATH never expands to it. The read-only checks use the mounts as they were at
startup. If PATH's own mount is read-only, every file is source only. A
subvolume or directory that is the root of a read-only mount of this
filesystem somewhere else is source only too, with a warning, unless you pass
`--modify-readonly`.

## The cache

| user | file |
|---|---|
| root | `/var/cache/clarified/<fs-uuid>.cache` (`/var/cache` must exist) |
| others | `$XDG_CACHE_HOME/clarified/<fs-uuid>.cache` (default `~/.cache/clarified/`) |

**What it stores:**

- per-file content markers: identity, size, mtime, ctime;
- block-hash fingerprints;
- the native checksums of blocks that can only be hashed by reading them
  (compressed, nodatasum, the partial last block), so an unchanged compressed
  file is not decompressed again;
- confirmation digests for whole files and for ranges, and their key;
- the pinned sampling policy;
- ranges the kernel rejected as different.

This saves rereading unchanged files and retrying known mismatches.

**It holds hints only.** It never authorizes anything, and the kernel compare
makes a wrong entry harmless to data. A wrong entry costs at most a wasted
compare, a skipped retry, or a missed match. Using a record does not renew
it. A record that hasn't been derived from the file again within 30 days
expires.

**Trust check.** The cache contains hashes of other users' files, so its
directory chain, modes and ownership are checked before every read and write.
On failure the run warns and continues without the cache.

**Upgrades.** Caches in older formats are read and migrated. A cache whose
pinned sampling policy is older, or has different caps, is superseded: the
run chooses M again (with a notice) and pins it on save. A convergence
promise only holds within one policy.

**When it is skipped.** The run warns, continues without the cache, and leaves
the file untouched when:

- the file lacks the tool's header;
- the file was written by a *newer* clarified (format or sampling policy). The
  fix is to use that version, or to delete the file.

A second run by the same user while the cache is in use also runs uncached
(`cache_locked`), so it may also pick a different M.

There is no flag to choose the cache path, so the tool can't be pointed at an
arbitrary file to overwrite. `--no-cache` disables the cache. To reset it,
delete the file shown in the status block.

## Exit codes

| code | meaning |
|---|---|
| 0 | success, including nothing to do |
| 1 | fatal error, or interrupted |
| 2 | usage error, e.g. a bad flag, a PATH that doesn't exist or isn't on btrfs, PATHs on two filesystems, `--filesystem` without root |
| 3 | completed, but some groups failed or were skipped, or coverage was incomplete |

Groups an interrupted or stopped run left unfinished are not failures: they
are counted apart (`totals.groups_stopped`, "unfinished: …" in the output),
and the run exits 1 anyway.

Coverage is one of three states:

- **complete**: everything in scope was examined under the declared policy.
- **limited** (exit 0): something stable that rerunning won't change and
  nothing needs fixing for:
  - partial matching's fixed limits: `bucket_capped` (very common content),
    `work_limit` and `class_size_limit` (see
    [Known limitations](#known-limitations));
  - `busy`: a file that changed during the scan and was still changing when
    looked at again at its end, such as a log being written. It is left out;
  - `other_owner_denied`: in unprivileged mode, another user's directory or
    file that you may not read (their 0700 home, say). Expected without
    root.
- **incomplete** (exit 3): there was any warning-level diagnostic before
  apply. Common causes:
  - `changed`: a file was modified while it was scanned, then settled; a
    rerun includes it.
  - `permission_denied`, `unreadable` (as root, or your own entries without
    root), `too_deep`, `unreached_subvolume`.
  - `census_unknown`: an extent's references couldn't be listed completely.
  - `memory_limit`: the index or the extent layouts didn't fit the memory
    budget. Give the run more memory.
  - an interrupted scan (the run then exits 1).

`exclude_unreached` and info-level skips (symlinks, mount points, NOCOW,
excluded paths) don't count. `run_finished.coverage.reasons` names the causes,
and the human output prints them. Here is a file full of one repeated block
(an 0xFF-filled image), which runs into two limits on every run and exits 0:

```
# clarified /data/disks          # one 256 MiB file of 0xFF bytes
...
plan: 1 group would retire an estimated 128 MiB (128 MiB of file data)
  /data/disks/ff.img ← /data/disks/ff.img   128 MiB, estimated retirement 128 MiB
      128–128.1 MiB ← 0–128 KiB
      ...
coverage limited: partial matching skipped very common content; partial matching modelled some classes as stars
```

**Signals.** SIGINT or SIGTERM finishes the current kernel call, verifies what
was done, saves the cache, reports, and exits 1. A second signal kills the
process at once. Both are content-safe.

**Concurrent runs.** Two `--apply` runs by the same user on the same
filesystem exclude each other (`/run/clarified/<uuid>.lock` for root, under
`$XDG_RUNTIME_DIR` for anyone else): the second fails at once with exit 1.
Report-only runs take no run lock. Root's and a user's runs don't exclude
each other, which is still content-safe.

## JSONL for scripts and agents

`--json` writes one JSON object per line to stdout, and nothing else goes to
stdout. Each object has a `type`. The schema version (currently 5) is in
`run_started.schema_version`.

**Record order:**

1. `run_started`, perhaps followed by a cache notice (`diagnostic`);
2. `subvolume` and `progress` records while scanning;
3. `diagnostic` records for the scan and plan;
4. every `candidate` (a planned group) and `unretired` (duplicate data the
   plan leaves alone);
5. apply only: a `progress` record, perhaps a `run_stopped` diagnostic, then
   one `operation` per candidate group;
6. `run_finished`.

**Rules for consumers:**

- **No `run_finished` means the outcome is unknown**, whatever came before.
  The first recipe below checks for this. The others assume a complete
  stream.
- **Errors before the stream starts produce no JSON.** Usage errors, missing
  kernel support and a held run lock print `clarified: …` on stderr. Always
  check the exit code. Stderr can also carry a startup warning in `--json`
  mode.
- **Branch on `reason` codes, never on `message` text.** The codes are listed
  in `ReasonCode` in [src/events/mod.rs](src/events/mod.rs). New codes and
  fields may appear within a schema version.
- **Paths** are `{"path": …}`, or `{"path_b64": …}` for names that are not
  valid UTF-8. Use `.path // .path_b64`.
- **Integers are exact u64.** jq 1.7 or later and Python keep them exact when
  passing them through. Sums in jq are exact below 2^53 bytes (8 PiB).
- **Units differ by mode.** `predicted_retired_bytes.basis` is `allocation` in
  root mode and `logical` (file bytes) in unprivileged mode.
- **Don't combine the totals.** Never add or subtract candidate, deduped and
  retired bytes to infer savings.

### Recipes

Save the stream and the exit code first:

```sh
clarified --json /data > run.jsonl; echo $?
```

The outputs below come from three runs:

- the report in [A first run](#a-first-run);
- an apply on a subvolume whose qgroup limit refuses every dedupe;
- the 0xFF image from [Exit codes](#exit-codes).

**Did the run complete, and is its report complete?**

```sh
jq -nR '[inputs | fromjson? | select(.type == "run_finished")]
  | if length == 0 then {completion: "unknown (no run_finished)"}
    else .[0] | {completion, coverage: .coverage.status, knowledge: .knowledge.status,
                 why: ((.coverage.reasons // []) + (.knowledge.reasons // []) | unique)}
    end' run.jsonl
```
```json
{"completion":"completed","coverage":"complete","knowledge":"complete","why":[]}
{"completion":"completed","coverage":"complete","knowledge":"incomplete","why":["quota"]}
{"completion":"completed","coverage":"limited","knowledge":"complete","why":["bucket_capped","class_size_limit"]}
```

- `completion` is `completed`, `interrupted` or `fatal_error`.
- `coverage` is `complete`, `limited` or `incomplete` (see
  [Exit codes](#exit-codes)). `knowledge` is never `limited`.
- An interrupted scan plans nothing, so check `completion` before trusting any
  total.
- `knowledge: incomplete` with `why: ["unprivileged"]` is the normal result of
  an unprivileged apply.

**How much would be freed?** (report-only)

```sh
jq -c 'select(.type == "run_finished") | .totals.predicted_retired_bytes' run.jsonl
```
```json
{"bytes":276824064,"basis":"allocation"}
```

If coverage is limited or incomplete, this is a lower bound on what is there
to find.

**How much was deduped and freed?** (apply)

```sh
jq -c 'select(.type == "run_finished") | .totals' run.jsonl
```
```json
{"candidate_bytes":786432,"deduped_bytes":0,"retired_bytes":{"status":"known","bytes":0},"unknown_bytes":786432,"pending_retired_bytes":0,"predicted_retired_bytes":{"bytes":786432,"basis":"allocation"},"groups_failed":3,"groups_stopped":0}
```

- `retired_bytes.status` is `known`; `unknown` (unprivileged, or verification
  cut short), where `known_bytes` is a lower bound; or `not_applicable`
  (report-only).
- `unknown_bytes` counts bytes whose remap is unresolved. A failed call may
  have remapped part of its range, so these bytes are not zero.
- `pending_retired_bytes` is freed once the btrfs cleaner finishes dropping
  deleted subvolumes.
- `groups_failed` counts groups that went wrong; `groups_stopped` those an
  interrupted or stopped run didn't finish.

**What failed, and why?**

```sh
jq -n '[inputs] as $ev
  | ($ev | map(select(.type == "candidate") | {key: (.group_id | tostring), value: .}) | from_entries) as $cand
  | $ev[] | select(.type == "operation") | .group_id as $g
  | .actions[] | select(.outcome != "ok") | .action_id as $a
  | {group: $g, outcome, reason, errno,
     destination: ($cand[$g | tostring].actions[] | select(.action_id == $a)
                   | .destination.file | .path // .path_b64)}' run.jsonl
```
```json
{"group": 1, "outcome": "error", "reason": "quota", "errno": 122, "destination": "/data/q/f3"}
```

Action outcomes:

| outcome | meaning | example reasons |
|---|---|---|
| `different` | the kernel found the bytes unequal (the cause is unknown) | |
| `skipped` | not attempted | `changed` (the file changed since the scan); `interrupted`, `run_stopped` (the group counts as stopped, not failed) |
| `error` | the call failed | `quota`, `send_in_progress`, `no_space`, `io_error` |
| `partial` | this action remapped some bytes, then stopped | |

On the first non-ok action, the rest of its group is not attempted. Earlier
actions in the group stay `ok`.

Apply can also stop the whole run, after `ENOSPC`, `EIO` or `EROFS`. You then
get a `run_stopped` diagnostic and `completion: fatal_error`.

**Which groups succeeded but freed less than predicted?** (root) The usual
cause is a concurrent reflink or snapshot. This doesn't affect the exit code.

```sh
jq -n '[inputs] as $ev
  | ($ev | map(select(.type == "candidate") | {key: (.group_id | tostring), value: .predicted_retired_bytes.bytes}) | from_entries) as $pred
  | $ev[] | select(.type == "operation" and all(.actions[]; .outcome == "ok"))
  | select(.retirement.retired_bytes.status == "known"
           and .retirement.retired_bytes.bytes < $pred[.group_id | tostring])
  | {group: .group_id, predicted: $pred[.group_id | tostring], retired: .retirement.retired_bytes.bytes}' run.jsonl
```

**What did the scan skip or warn about?**

```sh
jq -c 'select(.type == "diagnostic" and .severity != "info")
  | {reason, severity, count, path: (.file | if . then .path // .path_b64 else null end), message}' run.jsonl
jq -c 'select(.type == "run_finished") | .reason_counts' run.jsonl   # authoritative counts
```

Limits (`bucket_capped`, `work_limit`, `class_size_limit`, `busy`,
`other_owner_denied`) are info-level, so the first command doesn't list them.
They show up in `reason_counts` and in `coverage.reasons`. Routine info-level
skips (symlinks, inline files, …) come as one diagnostic per reason with a
`count` and no file; pass `-v` to get one per file.

**What would be shared from where?**

```sh
jq -r 'select(.type == "candidate") | .actions[]
  | "\(.destination.file | .path // .path_b64) \(.destination.offset)+\(.destination.length) <- \(.source.file | .path // .path_b64) \(.source.offset)"' run.jsonl
```
```
/data/images/vm2.img 33554432+71303168 <- /data/images/vm1.img 0
/data/images/vm2.img 109051904+58720256 <- /data/images/vm1.img 75497472
/data/images/vm2.img 167772160+134217728 <- /data/images/vm1.img 134217728
/data/home/alice/notes-backup.bin 0+8388608 <- /data/home/alice/notes.bin 0
```

**Why is duplicate data left alone?**

```sh
jq -n '[inputs | select(.type == "unretired")] | group_by(.reason)
  | map({reason: .[0].reason, records: length, bytes: (map(.bytes.bytes) | add),
         duplicated: (map(.duplicated_bytes // 0) | add)})' run.jsonl
```
```json
[{"reason": "already_shared", "records": 1, "bytes": 41943040, "duplicated": 41943040},
 {"reason": "source_only", "records": 4, "bytes": 134217728, "duplicated": 134217728}]
```

`bytes` is the allocations' size on disk (root mode), or file data; `duplicated`
is how much of it actually has a copy elsewhere. With partial matching, an
allocation can be listed because a small part of it is still duplicated, so
the two can differ a lot.

## Known limitations

- **Snapshot-heavy trees cost memory and time per file entry.** Every file in
  every snapshot is an entry the walk keeps, at about 0.2 KiB of peak memory
  each today; 100 snapper snapshots of a 6,000-file tree peaked at about
  130 MiB, and took 4.5 s. If the snapshots are only there to be left alone,
  `--exclude` their directory: the run is much faster and the plan is safe,
  because the reference census
  still sees the snapshots' references and won't retire data they hold. It
  is the same plan except where a snapshot holds the only other copy of some
  data, which it can then no longer lend as a source.

- **Unprivileged mode is whole-file only.** It skips any destination that
  shows `SHARED` or preallocated ranges, and it can't observe freed space.
- **Partial matching is probabilistic.** One block hash in M is sampled. The
  status line gives the chance that a `--min-size` match of distinct blocks is
  found. Longer matches are likelier to be found. Crafted content gets no such
  guarantee.
- **Fixed limits make coverage `limited` (exit 0).** Each is listed in the
  output:
  - very common content (`bucket_capped`): a block found in more than 4096
    places, or more than 8 times in one file, isn't indexed beyond that;
  - a work budget (`work_limit`), proportional to the written data;
  - very large sets of equal ranges (`class_size_limit`). Sets with more than
    32 groups of copies are planned as one star around a single source, and a
    later run may find more to share among them.
- **The memory budget can make coverage `incomplete` (exit 3)** when the index
  fills anyway (very repetitive data) or extent layouts don't fit
  (`memory_limit`). A pinned M that no longer fits is re-pinned coarser
  instead (see [Usage](#usage)).
- **Convergence is conditional.** A second run plans nothing only when the
  options, the pinned sampling policy and the tree are all unchanged. Even
  then it is not promised:
  - after `class_size_limit` or `memory_limit`;
  - with `--no-cache`, which retries each known mismatch once per run.
- **Source choice is greedy, not optimal.** Some retirable allocations can be
  missed. Some blocks are remapped twice.
- **Paths are not a security boundary.** Scope is decided when the walk
  reaches an entry. A file renamed out of scope afterwards stays a candidate.
  An entry moved into a walked directory, even from an excluded one, can be
  admitted.
- **Preflight is not atomic with the ioctl.** Attributes are rechecked just
  before each group, but can change before the call itself.
- **Direct-IO writers** can make the tool keep a stale fingerprint.

Concurrent activity costs at most a failed compare or a missed retirement; the
kernel compare still protects the data. docs/design.md explains each case.

The tool handles one filesystem per run. It has no daemon, watch mode or
scheduler.

## How it works

```
walk → classify → fingerprint → nominate → confirm → plan ⟲ → [apply → verify] → report
```

1. **Walk and classify.** Each entry is pinned with
   `openat2(O_PATH | O_NOFOLLOW)` and classified with `statx` before anything
   opens it for I/O.
2. **Fingerprint.** Each block gets its native btrfs checksum, read from
   `GET_CSUMS` or computed by reading the data (compressed data, for example).
3. **Nominate.** Whole files are grouped by block-hash sequence. Partial
   matches grow from the sampled index.
4. **Confirm.** Weak-checksum candidates, and every partial match, are read
   and compared before planning.
5. **Plan.** This works over a model of allocations and all their references.
   It replans until nothing changes, and bounds fragmentation.
6. **Apply.** One group at a time: reopen and recheck every file, then call
   `FIDEDUPERANGE` in chunks of at most 16 MiB.
7. **Verify.** Run `syncfs`, then check which allocations are gone.

[docs/design.md](docs/design.md) has the properties, the kernel facts they rest
on (with source references), and the reasoning behind each rule.

## Development

```
scripts/check              # fmt, clippy -D warnings, docs, host tests, then VM tests
scripts/check csums        # extra arguments filter the VM tests
vm -- CMD ARGS...          # run CMD as root in a disposable KVM guest
```

The devshell (`nix develop`, or direnv) provides the toolchain and `vm`. The
guest sees `/nix/store` and the project directory, so host-built binaries run
unchanged. See the header of [nix/vm/run.sh](nix/vm/run.sh) and
[AGENTS.md](AGENTS.md).
