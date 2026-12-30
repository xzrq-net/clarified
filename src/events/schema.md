JSONL output contract
=====================

`clarified --json` writes one JSON object per line to stdout, and nothing else
goes there. This is the contract for consuming it. The schema version is in
`run_started.schema_version`, currently 10. Recipes:
[docs/scripting.md](../../docs/scripting.md).

Conventions
-----------

* Each record is an object with a `type` field (one of the eight below).
  Consume only complete LF-terminated lines: an I/O error can leave a
  truncated final line.
* All integers are exact JSON integers in `0..=u64::MAX`; preserve their
  precision (Python's `json.loads` does, and jq ≥1.7 when passing numbers
  through; arithmetic in jq, and a JavaScript `Number`, use doubles). No byte
  count passes through floating point.
* `null` means an optional field is absent.
* Branch on `reason` codes, never on `message` text. New codes and new
  fields may appear within a schema version; tolerate them. Changing a
  code's spelling or meaning requires a new version.
* A *path object* has exactly one key: `path` for valid UTF-8, otherwise
  `path_b64` (standard RFC 4648 base64, with padding); decode it to Unix
  bytes. A *file* has `identity` (or null) and the same path key, flattened.
  An *identity* has `subvolume`, `inode`, `generation`. A *range* has `file`,
  `offset`, `length`, and `size`, the file's size as scanned (the range ends
  within it; a range from 0 of that length is the whole file). An
  *allocation* is `{disk_bytenr, disk_num_bytes, generation}`.
* An *estimate* is `{bytes, basis}`, with `basis: allocation` (disk bytes,
  root mode) or `logical` (file bytes).
* An *observation* (a measured byte count) has `status: known` and `bytes`;
  or `status: unknown`, `known_bytes` (an observed lower bound) and `reason`;
  or `status: not_applicable` and `reason`.

Terms: an *allocation* (above) is a data extent on disk; to *retire* it is to free it
by redirecting every reference to it. Its *census* is the list of every
reference to it. A *destination* has its data replaced by a reference to
equal data in a *source*. A *group* is the set of actions that together
retire one allocation. The plan works in *rounds*: later rounds plan against
the result of earlier ones, so a logical range can be counted again.
*Preflight* re-checks a group's files just before it runs.

Stream
------

1. `run_started`;
2. `subvolume` and `progress` records while scanning (with `-v`, also
   per-file info-level `diagnostic` records);
3. `diagnostic` records for the scan and plan;
4. every `candidate` (a planned group) and `unretired` (duplicate data the
   plan leaves alone);
5. apply only: `apply` `progress` records, perhaps `run_stopped` and
   `verification_incomplete` diagnostics, then one `operation` per candidate
   group, each complete with its verified retirement. Operations are emitted after apply ends, not as
   each group runs;
6. `run_finished`, last.

Report-only runs emit no operations. A fatal or interrupted apply still
emits one operation per group; groups it didn't reach have actions
`skipped` with `run_stopped` or `interrupted`. **A missing
`run_finished` means the outcome is unknown**, whatever came before.

Outcome at a glance
-------------------

Read `run_finished` in this order:

| check | value | exit code | meaning |
|---|---|---|---|
| (record missing) | | 1 or 2; none if killed or crashed | outcome unknown; exit 1 or 2 with no `run_started` means the run never started (usage error, missing kernel support, held run lock, …), with the cause on stderr |
| `completion` | `interrupted`, `fatal_error` | 1 | a signal or fatal errno stopped the run, possibly after all work was done (committing it can fail); an interrupted scan plans nothing. Wins over everything below |
| `coverage.status` | `incomplete` | 3 | something in scope wasn't examined and a rerun or a fix may help; `coverage.reasons` say what |
| `totals.groups_failed` | > 0 | 3 | some planned groups failed; see the `operation` records. Groups whose files changed, or proved different, are in `totals.groups_skipped` instead |
| `coverage.status` | `limited` | 0 | known, expected gaps (see Coverage) |
| otherwise | | 0 | success, including nothing to do |

Space actually freed (root mode) is `totals.retired_bytes.bytes` when its
`status` is `known`; when `unknown`, `known_bytes` is a lower bound.
`totals.pending_retired_bytes` is freed on top once the btrfs cleaner
finishes. In unprivileged mode freed space is unknown;
`totals.deduped_bytes` is the data shared. With `--copy-rest`, subtract
`totals.written_bytes`: that much was written anew. A report-only run's estimate of
what it would free is `totals.predicted_retired_bytes.bytes`, less
`totals.predicted_written_bytes`.

**Where a file's fate is reported.** A file left out by the walk or scan
gets a `diagnostic` (kind `skip`): warning-level skips are never aggregated
(all but `census_unknown`, which is about an allocation, name the file);
info-level ones are aggregated per reason (`file: null`) unless `-v`. Files
partial matching dropped are only counted (`run_finished.sampling`).
Duplicate data the plan leaves alone is an `unretired` record (`files`,
`blocker`). A planned group that didn't complete has non-`ok` `operation`
actions; join on `group_id` and `action_id` with the `candidate` to find the
files.

Records
-------

Fields in serialization order:

| type | fields (in addition to `type`) |
|---|---|
| `run_started` | `schema_version`, `tool_version`, `intent`, `filesystem`, `mode`, `capabilities`, `scope`, `policies`, `cache`, `sampling`, `warnings` |
| `progress` | `phase`, `files_scanned`, `bytes_scanned`, `bytes_read`, `pass`, `allocations`, `cache_hits`, `groups_done` |
| `subvolume` | `id`, `location` |
| `diagnostic` | `reason`, `severity`, `kind`, `count`, `file`, `errno`, `message` |
| `candidate` | `group_id`, `round`, `actions`, `allocations`, `predicted_retired_bytes`, `predicted_written_bytes` |
| `unretired` | `reason`, `detail`, `equality`, `allocation`, `bytes`, `duplicated_bytes`, `files`, `blocker`, `copy_cost`, `metadata_bytes` |
| `operation` | `group_id`, `actions`, `written_bytes`, `retirement` |
| `run_finished` | `completion`, `coverage`, `totals`, `reason_counts`, `interruption`, `cache`, `sampling` |

### `run_started`

* `intent`: `report_only` or `apply`; `mode`: `root` or `unprivileged`.
* `filesystem`: `uuid`, `checksum` strings, and `block_size` (the sector
  size, a power of two: the block of checksums, matching and alignment).
* `capabilities`: `tree_search`, `logical_ino`, `open_by_handle`:
  booleans describing probe results, not inferred from uid.
* `scope`: `paths` and `exclusions`, absolute, as resolved at startup.
* `policies`: effective `whole_files`, `min_size` in bytes, `cross_owner`,
  `copy_rest` (the directory of `--copy-rest`, a path object, or null: nothing
  is copied). `whole_files` is false exactly when partial
  (extent-level) matching runs: root mode without `--whole-files`, unless a
  `memory_limit` warning in `run_started.warnings` says the memory budget
  can't hold any index. Such a run still declared partial matching, so a
  `memory_limit` diagnostic makes its coverage incomplete. `min_size` is the
  shortest file or range of one that is matched (`--min-size`).
* `cache`: one of
  - `status: disabled` (`--no-cache`);
  - `status: ready` with `location` (the cache file) and `entries` (records
    loaded; 0 for a new one, or one started over, which a warning names);
  - `status: unavailable` with a `reason` (see
    Reason codes), detailed by a warning. The run neither uses nor writes it.
* `sampling`: `status: disabled` exactly when `policies.whole_files`; or
  `status: enabled` with `memory_budget` (`bytes`, and `source`: `ram` for a
  quarter of physical memory, `cgroup` for a quarter of `memory.max` where
  that is lower, `bound` when capped at 16 GiB), `index_entries` (what fits in
  it), `bucket_limit` and `per_file_limit`, which describe the matching for
  diagnosis (see `docs/design.md`).
* `warnings`: startup notices with `reason`, `message` (see Reason codes).
  They never affect coverage or `reason_counts`; when partial
  matching can't start (`memory_limit`), a diagnostic reports the coverage
  loss too.

### `progress`

`phase` is `walk`, `scan`, `match` (root), `layout`, `identify` (root), `census`
(root) or `apply`, in this order, except that one more `scan` record gives the
totals once the scan is over. `pass` says how far the phase is: `files` of
`files_total` and `bytes` of `bytes_total`, by the files' sizes, whether or not
their data had to be read. It is null where the total isn't known (`walk`,
`match`, `apply`) and in phases that don't go over files.

- `scan` makes up to three passes, each starting again from 0: over all files as
  root, before their sizes are known (so `bytes_total` is 0); over those that
  have to be opened to see where their data is (without root, all that are worth
  comparing); then over those that have to be compared, one for all with the same
  extents.
- `match` compares the pairs that partial matching found.
- `layout` reads where the data is of the files that equal others, at least in
  part. How large they are has little to do with it, so `bytes_total` is 0.

`allocations` is how far a phase that goes over allocations is, `done` of
`total`, and null in the others:

- `identify` looks up those that the files of `layout` reference.
- `census` asks who references each one that could be retired.

The other counters are for the run so far. While `phase` is `walk`,
`files_scanned` counts the names it found, of which a file can have several, and
`bytes_scanned` is 0. From `scan` on they count, from 0 again, the files that
may take part. `cache_hits` counts cached hints used instead of reading data;
`groups_done` counts the groups apply is through with, whatever came of them.

### `subvolume`

One per subvolume the walk entered, once the walk is over, in the order of the
paths they were entered at (ids are unique within a run): `id`, `location` (a
path object: where the walk entered it).

### `diagnostic`

`severity: info|warning|error`, `kind: skip` (an entry or file left out) or
`notice` (anything else), positive occurrence `count`, nullable `file`,
nullable positive OS `errno`, and a human-readable `message`. Aggregates
have a null file; see Reason codes for which reasons aggregate.

### `candidate`

One planned group.

* `actions`: `action_id`, `source` and `destination` ranges (equal, positive
  lengths), whose checksums are equal; only the kernel compares the contents,
  when it dedupes. With `--copy-rest`, `source` can be null: the destination is
  to share a new copy of its own data, which the group writes first. Action IDs are unique within a group; group IDs within a run.
* `allocations`: the destination allocations: `status: known` and a list of
  allocations, or `status: unknown` with `reason` (unprivileged: allocation
  identity is unobservable). An allocation never occurs in two groups of a
  run.
* `predicted_retired_bytes`: an estimate (root: the sum of the known
  allocation sizes). Never a measured free-space delta.
* `predicted_written_bytes`: what those copies take on disk, once each however
  many actions share them. 0 exactly if every action has a source.

### `unretired`

Data that has an equal copy elsewhere (or may have: see `equality`) but that
the plan leaves duplicated, with a `reason` (see Reason codes). These records
describe the plan and precede operations. Each record is one of:

* one destination-side allocation the planner could not retire (root mode,
  `allocation` set);
* one file's data (unprivileged mode, `allocation` null);
* a set of files left out before planning.

Every allocation that still has equal data in another once the plan is done
is listed, including one others were retired onto. An allocation is never
both unretired and a candidate's, nor unretired twice. Only data found
equal to other data in scope is listed.

`files` are the candidate files referencing it once the plan is done (as
simulated, not observed), or the set's files. `blocker` is the file the
reason is about (`source_only`, `preallocated`), else null.

`copy_cost` is set exactly when the reason is `copy_cost`: what it would cost to
retire the allocation by copying the part that has no equal copy.
`total_bytes`, which is more than `bytes.bytes`, is the sum of twice
`written_bytes`, 128 KiB for each of `pieces` (those that files would gain), and
`metadata_bytes` (what snapshots would no longer share, as it is stored). The last two are null
where the first is too much by itself: then they weren't worked out.

`metadata_bytes` is set exactly when the reason is `metadata`: the allocation's share of the
metadata that snapshots would no longer share. It is an estimate: tree blocks count four times
(for those above them, and as metadata is stored twice), as if they were full and the
snapshots shared all of them. It is no less than `bytes.bytes`.

`equality` says how far the copies are known to be equal:

| `equality` | meaning | occurs |
|---|---|---|
| `extents` | they share extents | exactly the `already_shared` sets |
| `csum` | equal checksums; contents not compared | everything else |
| `size_only` | same size and owner, contents never compared; no allocation | `no_destination` or `shared` sets |

Sizes:

* `bytes` is an estimate: the allocation size (`allocation`, equal to
  `allocation.disk_num_bytes`), else logical bytes: the file's data, or for a
  set all copies but one (for `size_only`, what they would be if equal; for
  `already_shared`, copies that take no space of their own).
* `duplicated_bytes` is how much data actually has an equal copy elsewhere,
  in logical bytes counted once each (whole blocks). For an allocation it is
  the part still duplicated once the plan is done, which with partial
  matching can be far less than its size, and for a compressed one can exceed
  its disk size; for a set of files it equals `bytes.bytes`. It is positive,
  at most `bytes.bytes` when that is logical, and null exactly when
  `equality` is `size_only`.

### `operation`

One per candidate group in apply mode, accounting for every action,
including skipped and unattempted ones.

* `actions`: `action_id`, `outcome`, nullable `reason`, nullable `errno`,
  `deduped_bytes`, `unknown_bytes`.

  | `outcome` | meaning |
  |---|---|
  | `ok` | the remap succeeded; deduped plus unknown bytes account for the full requested length, and any unknown bytes have a reason |
  | `different` | the kernel comparison found the bytes unequal (nothing more is known); zero bytes remapped |
  | `skipped` | not attempted; zero bytes remapped |
  | `error` | the call failed; `unknown_bytes` may be nonzero (it may have remapped part of the range) |
  | `partial` | some bytes remapped, then stopped |

  Non-ok outcomes always have a reason. Actions are attempted in order; after
  the first that fails or differs, the rest of the group is not.
* `written_bytes`: what the group's copies take on disk, of those that a file
  shares now or may share. (Others are gone.) At most `predicted_written_bytes`.
* `retirement`: `retired_bytes` (an observation) and `pending_bytes`
  (allocation bytes held only by subvolumes pending deletion, freed once the
  btrfs cleaner drops them; not included in `retired_bytes`). Observations
  are separate from ioctl outcomes; a later race never rewrites the outcome.

Retirement is not applicable in report-only runs (`report_only`) and for a
group in which no action remapped or may have remapped anything
(`not_attempted`). Otherwise unprivileged retirement is unknown
(`unprivileged`, lower bound zero), including the run total even when no
work was found. Known retired plus pending bytes never exceed the group's
predicted allocation bytes.

### `run_finished`

* `completion`: `completed`, `fatal_error` or `interrupted`. `interruption`
  is null except for interrupted runs, where it has a numeric `signal`.
* `coverage`: see [Coverage](#coverage).
* `totals`:

  | field | meaning |
  |---|---|
  | `candidate_bytes` | destination lengths of all candidate actions |
  | `deduped_bytes` | logical bytes the kernel compared and remapped, from request arithmetic (never the kernel's `bytes_deduped`, which can overstate) |
  | `retired_bytes` | an observation: the sum of the operations' |
  | `unknown_bytes` | requested logical bytes whose remap is unresolved, e.g. a failed call that may have remapped part of its range; says nothing about physical retirement |
  | `pending_retired_bytes` | the sum of the operations' `pending_bytes` |
  | `predicted_retired_bytes` | an estimate: the candidates' predictions summed |
  | `written_bytes` | the sum of the operations' |
  | `predicted_written_bytes` | the sum of the candidates' |
  | `groups_stopped` | groups the run's stop left unfinished: every non-ok action has reason `interrupted` or `run_stopped` (some may have remapped part first); only an interrupted or fatal run has them |
  | `groups_skipped` | groups that no longer hold, which is not a failure. Either something they rest on changed after the scan: every action is `skipped`, without an `errno`, for a preflight reason other than `census_unknown`. Or the kernel found data different: every non-ok action has reason `different` or `group_stopped` (part may have been remapped) |
  | `groups_failed` | the other groups with any non-ok action |

  Rounds can count a logical range again. Never add or subtract candidate,
  deduped and retired bytes to infer savings (but do subtract what was written
  from what was retired). A retirement shortfall after
  successful remaps doesn't count as a failure.
* `reason_counts`: reason code → count, over each diagnostic (by its
  `count`, so aggregated and `-v` skips count alike), each `unretired`
  record, and each operation action with a reason (including `ok` actions
  with `changed`). Startup warnings and
  coverage reasons are not counted. A code that appears in
  several places (`changed` in the scan and in preflight, say) is counted
  under one key.
* `cache`: `status: unused` exactly when `run_started.cache` is not `ready`;
  `status: unchanged` with `entries` when the run learned nothing worth saving;
  `status: saved` with `entries` (records now in the file) and those dropped:
  `expired` (their files not seen unchanged for 30 days) and `evicted` (to fit
  1 GiB); or `status: failed` with `reason` and `message` (the cache file is
  unchanged). The cache only holds hints, so none of this affects coverage or the
  exit code.
* `sampling`: what partial matching did. `status: disabled` exactly when
  `run_started.sampling` is; `stopped` when it was enabled but didn't finish
  (interrupted, or failed: a diagnostic with reason `error` says so), so no
  partial match was planned; else `completed` with counters and `stretch`, in
  bytes: of every stretch of data this long, wherever it starts, a block was
  indexed, so matches of ranges shorter than that can be missed. It is `policies.min_size` (but at least
  two blocks), or more if the memory budget needs it. The counters that
  measure loss, with the reason that reports it:

  | field | meaning | reported as |
  |---|---|---|
  | `bucket_dropped` | blocks picked for the index, but over its limits for equal ones, or (content made up to fill the index) for one file | `bucket_capped` (limit) |
  | `memory_dropped` | blocks picked for the index, but over the memory budget | `memory_limit` |
  | `matches_dropped` | matches, and comparisons that could have found more, that the memory budget had no room for (a match takes some for every file sharing the extents of its two) | `memory_limit` |
  | `layouts_dropped` | files whose extents didn't fit the memory budget, left out | `memory_limit` |
  | `work_skipped` | comparisons of two files at one relative offset cut short: work limit | `work_limit` (limit) |

  The rest describe the work done: `files` (files read and streamed through the
  matcher), `mirrors` (files with exactly another's extents, matched through
  that one), `indexed` (blocks indexed), `matches` (pairs of equal ranges
  found), `bytes_read` (read to hash blocks without a usable stored checksum:
  mostly compressed or `NODATASUM` data).

Coverage
--------

`coverage` has `status: complete`, or `status: incomplete` and a nonempty
`reasons` list, or `status: limited` and a nonempty `reasons` list of limits
only. It says whether everything in scope was examined under the declared
policy (the options: partial matching in root mode unless `--whole-files`);
it doesn't claim to find every possible duplicate. A `stretch` longer than
`min_size` is not a coverage loss. The rule:

* a *limit* reason makes it `limited` (exit 0). Limits are known and need
  nothing fixed: caps (`bucket_capped`, `work_limit`, `class_size_limit`, `copy_rounds`, `amplified`), and in
  unprivileged mode another user's closed entries (`other_owner_denied`).
  Limits are info-level diagnostics, so a script that looks only at warnings
  misses them; read `coverage.reasons`;
* any warning-level diagnostic emitted before apply (from the walk, scan,
  plan, or partial matching being off for lack of memory) makes it `incomplete` (exit 3),
  except `exclude_unreached`. Its reasons include at least one
  that is not a limit, and may list limits too. An interrupted scan makes it
  `incomplete`, adding `interrupted` to the reasons of the diagnostics
  emitted;
* info-level diagnostics that aren't limits, `run_started.warnings`, and
  apply-phase diagnostics don't affect it.

The diagnostic tables under Reason codes give each code's effect.

Reason codes
------------

Grouped by where they appear. A code names one cause wherever it appears;
only `error` is generic (its place and message say what failed). In
particular:

* `memory_limit`: the memory budget cost partial-matching coverage, some of
  it (a diagnostic) or all of it (a `run_started` warning, together with a
  diagnostic).
* `readonly_mount` (a read-only mount; EROFS): the same code whether the
  cause kept a file from its role (a preflight skip)
  or made a dedupe call fail. The record says which (a `skip` diagnostic, or
  an action's `outcome`); `reason_counts` adds them all.
* `already_shared` (the copies reference the same extents: nothing to do)
  is not `shared` (unprivileged: the data shows FIEMAP `SHARED` with
  something unknown, so deduping it may free nothing).

### `diagnostic` records

Coverage column: see [Coverage](#coverage).

`file` is set for per-file diagnostics. Unless `-v` is given, routine skips
(severity `info`, kind `skip`) are aggregated: one record per
reason, with `file: null` and the total `count`. A reason seen only once keeps
its file.

#### Walk and admission (per entry)

| code | kind | severity | coverage | meaning |
|---|---|---|---|---|
| `symlink` | skip | info | none | A symlink; never followed. Nothing to do. This and the next four go by the type the directory lists, also if something is mounted on the entry. |
| `fifo` | skip | info | none | A FIFO; not opened. |
| `char_device` | skip | info | none | A character device; not opened. |
| `block_device` | skip | info | none | A block device; not opened. |
| `socket` | skip | info | none | A socket; not opened. |
| `unknown_type` | skip | warning | incomplete | statx reported a file type clarified doesn't know, so the entry wasn't examined. Investigate the entry. |
| `mount_point` | skip | info | none | Something is mounted here, on a directory or a file, so the walk didn't cross it. To include it, pass it as its own PATH (if it is the same btrfs). |
| `excluded` | skip | info | none | An `--exclude`d directory (not what is in it) or file. This is what you asked for. |
| `nested_root` | skip | info | none | This path is also a PATH argument, so it is walked once, as its own root. |
| `too_deep` | skip | warning | incomplete | The directory is deeper than the file-descriptor budget allows, so its subtree wasn't walked. Raise the hard `RLIMIT_NOFILE`. |
| `revisited` | skip | info | none | A directory moved during the walk and was reached again; not walked twice. |
| `vanished` | skip | info | none | Deleted or replaced during the walk (also used for a subvolume deleted during the run). |
| `permission_denied` | skip | warning | incomplete | A directory you own, or any directory when running as root, couldn't be opened (`errno` set). Fix the permissions or run as root. |
| `other_owner_denied` | skip | info | **limited** | Unprivileged mode: another user's directory is closed to you, or their file isn't readable by you. Expected for the mode; run as root to cover it. |
| `exclude_unreached` | notice | warning | none | An `--exclude` path was never reached by the walk, so it excluded nothing. Check the argument. |
| `error` | notice | warning | incomplete | A walk error (`errno` set when known; the message says what failed). It accompanies `unreadable` when the errno isn't EACCES/EPERM. |
| `nocow` | skip | info | none | A NOCOW file; left out. Where it takes opening the file to tell (always without root), only files worth comparing are reported. |
| `unreadable` | skip | warning | incomplete | Without root: the permissions of a file you own don't let you read it. Either mode: opening a file worth comparing was refused (`errno` set). Fix the permissions. Becomes `other_owner_denied` when it is another user's file in unprivileged mode. |
| `unclassified` | skip | warning | incomplete | The inode flags of a file worth comparing couldn't be read (`errno` set), so whether it is NOCOW isn't known. |
| `unknown_owner` | skip | info | none | The mount is ID-mapped, or the user namespace doesn't map every uid, and the owner reads as the overflow uid: it isn't mapped, so the file takes no part. This holds even under `--cross-owner`. |

#### Scan (per file, per allocation, filesystem)

Files that can't be part of a match (shorter than `--min-size`, or without partial
matching, the only one of their size and owner) are dropped without being opened
(unless they are a PATH), and what would have gone wrong is not reported.

| code | kind | severity | coverage | meaning |
|---|---|---|---|---|
| `vanished` | skip | info | none | The file was deleted or replaced before it could be read. |
| `changed` | skip | info | none | The file changed during the scan: it is in use, so it is left out. If partial matching was reading it on behalf of files equal to it, they lose their partial matches, too, until the next run. |
| `inline` | skip | info | none | Inline data. Dedupe would copy it rather than share it, so it is left out. Rare, as such files are nearly always shorter than `--min-size`, and dropped for that without a word. |
| `unsupported` | skip | warning | incomplete | An extent encoding clarified doesn't support; the file is left out. |
| `amplified` | skip | info | **limited** | The file's logical data spans far more than its disk footprint, so it wasn't read. |
| `io_error` | notice | warning | incomplete | Data or metadata couldn't be read (EIO: a damaged block or failing disk). The file, or the part a walk couldn't enter, is left out; the rest of the run is unaffected, but for files equal to it, as with `changed`. Also from the walk. |
| `error` | notice | warning | incomplete | Per file: another scan error (`errno` set), EAGAIN for one that has a write lease on it, say. With `file: null`: syncing the filesystem after the walk failed. |
| `census_unknown` | skip | warning | incomplete | `file: null`. The references to one allocation couldn't all be listed (too many, or an errno), so it won't be retired. Not reported where nothing is known to be duplicated, unless the allocation itself couldn't be looked up. |
| `allocation_changed` | skip | info | none | `file: null`. One allocation was written, freed or got other references during the scan: it is in use, so it won't be retired. |

#### Partial matching (root mode without `--whole-files`; aggregates with `file: null`, and a reason can repeat: sum `count` or use `reason_counts`)

| code | kind | severity | coverage | meaning |
|---|---|---|---|---|
| `memory_limit` | notice | warning | incomplete | The memory budget cost partial matches: the index, files' extents or the matches found didn't fit, so some are missed; or no index fit at all, so only whole files were matched (`run_started` has a `memory_limit` warning and `policies.whole_files: true`). More memory (RAM, or the cgroup's `memory.max`) fixes it. |
| `bucket_capped` | notice | info | **limited** | Blocks of very common content weren't indexed (over the bucket or per-file cap), or of content made up to fill the index. This is a fixed policy cap. |
| `work_limit` | notice | info | **limited** | `count` comparisons of two files at one relative offset were cut short: one of the files had already been compared for 32 times its data. This is a fixed policy cap. |
| `error` | notice | warning | incomplete | Partial matching failed (a bug); only whole files were matched. `run_finished.sampling.status` is `stopped`. |

#### Planner

| code | kind | severity | coverage | meaning |
|---|---|---|---|---|
| `class_size_limit` | notice | info | **limited** | `count` sets of equal data are stored in more than 32 different ways, too many to compare each with every other; each copy was compared with 32 of them. A later run may find more to retire. |
| `copy_rounds` | notice | info | **limited** | With `--copy-rest`: planning takes at most 32 rounds that copy, and there might have been more. A later run may find more to retire. |
| `error` | notice | warning | incomplete | The planner left out malformed input (a bug; `file` may be set). |

#### Apply

| code | kind | severity | coverage | meaning |
|---|---|---|---|---|
| `run_stopped` | notice | **error** | none | An errno stopped the whole run (see the rule under `operation.actions[].reason`; `errno` set). `completion` is `fatal_error`. |
| `verification_incomplete` | notice | **error** | none | Syncing the filesystem after apply, before verification, failed (`errno` set): the dedupe calls' outcomes stand, but the space freed is unknown and the filesystem needs a look. `completion` is `fatal_error`. |
| `verification_incomplete` | notice | warning | none | Observing the allocations of `count` groups failed with `errno`, so whether they were freed is unknown. No effect on the exit code. |

### `unretired.reason`

Planner reasons (one allocation in root mode, one file's data when
unprivileged):

| code | meaning |
|---|---|
| `source_only` | A file referencing this data may not be a destination (`blocker` names it, `detail` says why; see below). Lift the restriction to retire it. |
| `preallocated` | `blocker` references this data as preallocated (unwritten) space or past EOF. Such references are never redirected. |
| `referenced_elsewhere` | Root: the census lists references outside the candidates (another file or snapshot), so retiring it wouldn't free it; widening the scope may help. Unprivileged: an earlier round's planned remap leaves the data shared. |
| `census_unknown` | The references couldn't all be established (root: an unknown census; either mode: the census doesn't match the model). |
| `shared` | Unprivileged: FIEMAP shows the data shared with something unknown, so whether deduping frees anything can't be established. Also used for a set of files compared by size only, where every possible destination shows FIEMAP `SHARED`. |
| `no_source` | Some block has no usable copy to share from (its equal copies are holes, preallocated, incompatible, or this same allocation). With `--copy-rest`: and some of these blocks do have an equal copy, only not a usable one, which rules out writing another (or they include more than one partial last block of a file). |
| `copy_cost` | With `--copy-rest`: some blocks have no equal copy, and writing those anew would cost more than retiring the allocation frees. The record's `copy_cost` has the sum. |
| `unfit_source` | Every block has a usable copy, but some only in allocations that sharing would do harm to or with: partly preallocated ones, whose owner would lose the space reserved, ones allocated during the scan, or ones of which a file with this data would have a use for less than half: it would keep all of it on disk, were it the last to reference it. |
| `metadata` | The same file references this data in several snapshots, and the metadata they would no longer share takes as much as the data, or more. The record's `metadata_bytes` says how much. (What is retired together, and in the same tree blocks, shares the cost.) |
| `fragmentation` | Every block has a source, but the data would end up in too many pieces: in some file, more than one more for each full 128 KiB of it. |
| `error` | The planner treated the allocation's census as malformed (zero disk bytes, or inconsistent input). A bug, and an `error` diagnostic accompanies it. |

Sets of files left out before planning:

| code | meaning |
|---|---|
| `already_shared` | The files already reference the same extents (`equality: extents`). Nothing to do. |
| `no_destination` | None of the files may be a destination (source-only, preallocated, or unprivileged FIEMAP `SHARED` where contents were compared). |
| `shared` | See above (`equality: size_only` only). |

#### `unretired.detail`

`detail` is non-null exactly when the reason is `source_only`. It is the walk
reason that makes `blocker` source-only (the first in the table below when several
apply).

| code | meaning |
|---|---|
| `immutable` | The file has the immutable attribute. |
| `append_only` | The file has the append-only attribute. |
| `verity` | The file has fs-verity enabled. |
| `readonly_mount` | The file was reached through a read-only mount. |
| `not_writable` | Unprivileged: the file is neither owned by nor writable for you. |

### `operation.actions[].reason`

`reason` is null for `ok`, unless `unknown_bytes` is nonzero. Every non-`ok` outcome has a reason.
`partial` means some bytes were remapped before the action
ended.

Two errnos stop the whole run, because every later group would fail too:
EROFS and ENOSPC, from a dedupe call or from preflight. The run then finishes
with `completion: fatal_error` and exit 1; the remaining groups get
`run_stopped`. Any other errno ends only its group.

| code | outcome(s) | meaning |
|---|---|---|
| `different` | different, partial | The kernel's comparison found the data differs (it changed since the scan, or a weak-checksum collision). |
| `send_in_progress` | error, partial | EAGAIN from the dedupe call: a `btrfs send` is using the subvolume. Retry later. |
| `quota` | error, partial, skipped | EDQUOT: a qgroup limit refused the dedupe. |
| `io_error` | error, partial, skipped | EIO: data couldn't be read, so it couldn't be compared or remapped (a damaged block or failing disk). |
| `no_space` | error, partial, skipped | ENOSPC. Stops the run. |
| `readonly_mount` | error, partial, skipped | EROFS: the mount is read-only, or the filesystem went read-only after an error. Stops the run. Without an `errno`, a preflight skip: the file is under a read-only mount. |
| `error` | error, partial, skipped | Any other errno (`errno` set). In preflight, EAGAIN means another process holds a write lease on a file of the group (retry later), and EMFILE that the group has more files than the fd budget. |
| `interrupted` | skipped, partial | A signal stopped the run before or during this group. |
| `run_stopped` | skipped | An earlier fatal errno stopped the run before this group (a `run_stopped` diagnostic says which errno). |
| `group_stopped` | skipped | Another action in this group failed or differed, so the rest of the group wasn't attempted. |
| `vanished` | skipped | Preflight: a file of the group was deleted (or, when unprivileged, is no longer at its path). |
| `replaced` | skipped | Preflight, unprivileged: another file now sits at the admission path. |
| `changed` | skipped, ok | Preflight: a file's size, mtime or ctime changed since the scan, or its role changed for another reason. Rerun. With `ok`: a file changed during the call (or couldn't be checked after it), so whether its last, partial block was remapped is unknown (`unknown_bytes`). |
| `owner_changed` | skipped | Preflight: a file's owner changed. |
| `remapped` | skipped | Preflight: a range no longer maps what the plan expected, or the destination has references the group doesn't redirect, or (unprivileged) unusable extents. Rerun. |
| `shared` | skipped | Preflight, unprivileged: the destination's data now shows FIEMAP `SHARED`, so redirecting it may retire nothing. |
| `copy_no_room` | skipped | Copying: the filesystem has too little free space left, for data or metadata, or a quota on DIR's subvolume is full. Nothing more is copied in this run. |
| `copy_unsettled` | skipped | Copying: the filesystem's state rules it out: a balance or the like is running or paused, simple quotas are on, data is in several profiles or RAID5/6, there is a seed device, or sysfs doesn't tell. Nothing more is copied in this run. |
| `copy_unconfirmed` | skipped | Copying: what was written before hasn't freed enough yet. Nothing more is copied in this run. |
| `copy_stored` | skipped | Copying: btrfs stored the copy in more pieces than planned, or compressed (`compress-force` does that). It was given up, at no cost. |
| `copy_no_checksums` | skipped | Copying: new files have no checksums (mounted with `nodatasum`). Nothing more is copied in this run. |
| `allocation_changed` | skipped | Preflight, root: an allocation the group names was freed or reused. Rerun. |
| `census_changed` | skipped | Preflight, root: the allocation to retire has new references (a new reflink or snapshot). Rerun. |
| `census_unknown` | skipped | Preflight, root: the allocation's references couldn't all be listed. |
| `nocow`, `immutable`, `append_only`, `verity`, `readonly_mount`, `not_writable` | skipped | Preflight re-classified a file and it can no longer take its role (an attribute was set since the scan). The code is the limiting attribute. |

When a group is cancelled in preflight, every action in the group gets the
same reason and `errno`.

### `operation.retirement.retired_bytes.reason`

| code | status | meaning |
|---|---|---|
| `not_attempted` | not_applicable | No action in the group remapped anything, or might have. |
| `unprivileged` | unknown | Unprivileged apply: retirement can't be observed. `known_bytes` is 0. |
| `group_stopped` | unknown | Root: the allocation is gone, but the group didn't complete, so freeing it isn't attributed to this run. |
| `verification_incomplete` | unknown | Root: verification couldn't observe the allocation. A `verification_incomplete` diagnostic gives the errno, unless a signal cut verification short. |
| `may_have_moved` | unknown | Root: the allocation is gone from its address, or about to be, but a balance or another operation that moves extents ran after the group was checked. It was either freed or moved. The same if sysfs doesn't tell of such operations. |

### `candidate.allocations.reason`

| code | status | meaning |
|---|---|---|
| `unprivileged` | unknown | Unprivileged mode can't identify allocations. Predictions are logical bytes. |

### `run_started.cache.reason` (`status: unavailable`)

The run neither uses nor writes the cache. A `run_started.warnings` entry with
the same reason explains why.

| code | meaning |
|---|---|
| `cache_locked` | Another clarified run holds the cache. |
| `cache_location` | No cache location: `HOME` isn't an absolute path, and there is no usable `XDG_CACHE_HOME`. |
| `io_error` | An I/O error opening the cache or its lock. |

### `run_started.warnings[].reason`

These warnings have no severity, don't feed `reason_counts`, and never affect
coverage.

| code | meaning |
|---|---|
| `readonly_mount` | A PATH is on a read-only mount, so files under it are source-only. |
| `qgroups_enabled` | Quotas are on. Each dedupe has an accounting cost, and a qgroup limit can refuse it (`quota`). |
| `copy_no_room` | Report-only with `--copy-rest`: there is too little free space to copy, so `--apply` would refuse to run with it. |
| `copy_unsettled` | The same, for what else in the filesystem's state rules out copying (see the reason of that name for groups). |
| `memory_limit` | The memory budget can't hold a partial-matching index at all, so partial matching is **disabled** for this run (`policies.whole_files: true`, `sampling.status: disabled`). A `memory_limit` diagnostic makes coverage incomplete. |
| `cache_locked`, `cache_location`, `io_error` | Mirrors `run_started.cache.reason` when the cache is unavailable. |
| `cache_corrupt`, `cache_version` | The cache file was unusable and is being started over (`cache.entries` is 0). `cache_version`: another version of clarified wrote it, or it is for another checksum algorithm or block size than the filesystem's now. |

### `run_finished`

#### `coverage.reasons`

The diagnostic codes above marked limited or incomplete, and `interrupted`
when the scan was interrupted.

#### `totals.retired_bytes.reason`

| code | status | when |
|---|---|---|
| `report_only` | not_applicable | A run without `--apply`. Only appears here. |
| `unprivileged` | unknown | An unprivileged apply run. |
| `group_stopped`, `verification_incomplete`, `may_have_moved` | unknown | Root apply: the first of these that any operation has. Each operation has its own. |

#### `run_finished.cache.reason` (`status: failed`)

The cache wasn't saved. This never affects coverage or the exit code.

| code | meaning |
|---|---|
| `io_error` | An I/O error while writing or replacing the file. |
