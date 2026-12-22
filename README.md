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
cargo build --release     # target/release/clarified; or nix build: result/bin/clarified
clarified /data           # report
clarified --apply /data   # scan again, and dedupe
```

## Example

`/data` holds a `home` subvolume, a read-only snapshot of it, and two VM images,
one of which is mostly the other shifted by 32 MiB.

```
# clarified /data
clarified 0.1.0 — REPORT ONLY: nothing is changed (pass --apply to dedupe)
filesystem  ddacb290-4ebe-4503-ac6f-82d7473fb661 (crc32c)
mode        root: whole-file and partial matching
matching    ranges where two files share 128 KiB or more, at any block-aligned offset
sampling    1 in 4 blocks indexed, to fit memory: a 128 KiB match is found with ≥ 99.9% probability if its blocks differ from each other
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

`A ← B` means that A will use B's copy of the data, and to *retire* is to free
an extent on disk. An extent is freed whole, with any part of it that files no
longer use, so more can be freed than is remapped. The 128 MiB are duplicates
that the snapshot holds on to: redirecting the other references would free
nothing. So with rotating snapshots, dedupe new data before the next snapshot
captures it.

After `--apply`, clarified checks what was really freed:

```
done: 3 groups applied, 260 MiB deduped, 264 MiB retired
```

The output stays a page or two however large the filesystem; `-v` lists
everything. It is safe to run on files in use. Those that change during the run,
or can't be read, are skipped and reported, and don't stop the rest.

## What it leaves alone

By default clarified uses files in read-only snapshots and immutable files only
as sources, never pairs files of different owners, skips NOCOW files and
swapfiles, and doesn't cross mounts. It never deletes, hardlinks or defragments
anything, and doesn't recompress or punch holes. The
[manual](docs/manual.md#what-may-be-modified) has the full list, and the side
effects.

| option | effect |
|---|---|
| `--apply` | perform the dedupe (default: report only) |
| `--exclude PATH` | leave a file or subtree out; repeatable; must exist |
| `--filesystem` | the whole filesystem of the one PATH, including unmounted subvolumes (root only) |
| `--whole-files` | identical files only, no ranges: for files where fragmentation matters |
| `--min-size SIZE` | the least two files must share to match partially (default `128K`) |
| `--modify-readonly`, `--cross-owner`, `--include-nocow` | lift [a default restriction](docs/manual.md#options-that-lift-a-restriction) |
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
