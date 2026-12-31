# clarified

Finds identical files, and identical ranges inside files, on a btrfs
filesystem and makes them share their storage. It only reports what it would
do unless you pass `--apply`.

- **File contents can't change.** Data is shared only through the kernel's
  `FIDEDUPERANGE`, which compares the bytes under lock first.
- **It only acts where it expects to free space.** btrfs frees data only when
  nothing refers to it any more, so clarified counts every reference, snapshots
  included, and leaves alone what it can't free.
- **Mostly it doesn't read your data.** Candidates come from the checksums
  btrfs already stores. Compressed data has none that help, so the first run
  reads it; later runs use a cache.

It needs **Linux 7.2** or later, and **root** for all of the above: without root
it only matches whole files and can't tell how much space is freed
([details](docs/manual.md#root-and-unprivileged-modes)).

```
cargo build --release     # Rust 1.95 or later; makes target/release/clarified
nix build                 # or this; makes result/bin/clarified
clarified /data           # report
clarified --apply /data   # scan again, and dedupe
```

## Example

`/data` holds a `home` subvolume, a read-only snapshot of it, and two VM images,
one of which is mostly the other shifted by 32 MiB.

```
# clarified /data
clarified 0.1.0 — REPORT ONLY: nothing is changed (pass --apply to dedupe)
filesystem  4b5be6e3-9074-43cb-a4ac-de52e6ed7fe6 (crc32c checksums)
mode        root
matching    whole files, and parts of files, of 128 KiB or more
scope       /data
cache       /var/cache/clarified/4b5be6e3-9074-43cb-a4ac-de52e6ed7fe6.cache (empty)
subvolume   5      /data
subvolume   256    /data/home
subvolume   257    /data/images
subvolume   258    /data/snap-before

scanned 16 files in 4 subvolumes, 944 MiB
plan: would free an estimated 264 MiB, redirecting 360 MiB of data in 8 files (6 groups)
     frees  files to change ← the file whose data on disk they will share (contents stay the same)
   160 MiB  /data/images/vm2.img
          ← /data/images/vm1.img
              128–288 MiB ← 96–256 MiB
    32 MiB  /data/home/alice/old1-copy.bin
            /data/snap-before/alice/old1-copy.bin
          ← /data/home/alice/old1.bin (whole file)
    32 MiB  /data/home/alice/old2-copy.bin
            /data/snap-before/alice/old2-copy.bin
          ← /data/home/alice/old2.bin (whole file)
    32 MiB  /data/home/alice/old3-copy.bin
            /data/snap-before/alice/old3-copy.bin
          ← /data/home/alice/old3.bin (whole file)
     8 MiB  /data/home/alice/notes-backup.bin
          ← /data/home/alice/notes.bin (whole file)
duplicated, but left alone:
  2 extents, 256 MiB on disk, with 184 MiB of duplicated data (counting every copy, originals included):
    part of each has no usable copy elsewhere, and an extent is only freed whole (--copy-rest can free some)
```

`A ← B` means that A will use B's copy of the data instead of its own. The first
figure is what that frees. btrfs frees an *extent*, the unit in which it stores
data, only as a whole and once nothing uses any part of it. So each `old` copy
is redirected in the snapshot, too; that keeps its contents, and it stays
read-only. A *group* is the work that frees one extent. More can be freed than
is redirected, as parts of an extent that files no longer use go with it.

The 184 MiB are in two extents of the images that also hold data found nowhere
else, so they can't be freed as they are. (Both copies are counted: at most half
of it could be gained.) [`--copy-rest`](docs/manual.md#copying-the-rest) can
write that other data anew where it is little, and free the rest.

After `--apply`, clarified checks what was really freed:

```
done: 264 MiB freed; 360 MiB of data redirected, 6 groups applied
```

The output stays a page or two however large the filesystem; `-v` lists
everything. It is safe to run on files in use. Those that change during the run,
or can't be read, are skipped and reported, and don't stop the rest.

## What it leaves alone

clarified uses immutable files only as sources, by default never pairs files of
different owners, skips NOCOW files (which swapfiles are) and files shorter than
`--min-size` (128 KiB), and doesn't cross mounts. It never deletes, hardlinks or defragments anything, and doesn't
recompress or punch holes. The [manual](docs/manual.md#what-may-be-modified) has
the full list, and the side effects.

| option | effect |
|---|---|
| `--apply` | perform the dedupe (default: report only) |
| `--exclude PATH` | leave a file or subtree out; repeatable; must exist |
| `--whole-files` | identical files only, no ranges |
| `--min-size SIZE` | the shortest file or range to match (default `128K`; `K`, `M` and `G` are binary); smaller finds more, and takes more time and memory |
| `--cross-owner` | share data between files of different owners, too, which shows each that the other has the same |
| `--copy-rest[=DIR]` | also free extents of which only a part has a copy, by writing the rest anew ([details](docs/manual.md#copying-the-rest)) |
| `--no-cache` | neither read nor write the cache |
| `-v`, `--json` | list everything; as JSONL events |

| exit code | meaning |
|---|---|
| 0 | done, including nothing to do |
| 1 | fatal error or interrupted |
| 2 | usage error |
| 3 | done, but some groups failed, or something in scope couldn't be examined; the output says what |

## More

- [docs/manual.md](docs/manual.md): modes, roles, side effects, matching, cache,
  coverage, known limitations
- [docs/scripting.md](docs/scripting.md): `--json` rules and jq recipes;
  [src/events/schema.md](src/events/schema.md) is the full contract
- [docs/design.md](docs/design.md): the reasoning, kernel facts and pipeline

To develop, enter the devshell (`nix develop` or direnv) and run
`scripts/check`: formatting, lints, docs and host tests, then tests on real
btrfs filesystems in a KVM guest.
