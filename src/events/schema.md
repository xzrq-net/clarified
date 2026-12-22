JSONL output contract, version 6
================================

`clarified --json` writes one JSON object per line to stdout, and nothing
else goes there. This is the contract for consuming it. The schema version is
in `run_started.schema_version`. Recipes:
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

1. `run_started`, perhaps followed by a cache notice (`diagnostic`);
2. `subvolume` and `progress` records while scanning (with `-v`, also
   per-file info-level `diagnostic` records);
3. `diagnostic` records for the scan and plan;
4. every `candidate` (a planned group) and `unretired` (duplicate data the
   plan leaves alone);
5. apply only: an `apply` `progress` record, perhaps `run_stopped` and
   `verification_incomplete` diagnostics, then one `operation` per candidate group, each complete with
   its verified retirement. Operations are emitted after apply ends, not as
   each group runs;
6. `run_finished`, last.

Report-only runs emit no operations. A fatal or interrupted apply still
emits one operation per group; groups it didn't reach have actions
`skipped` with `run_stopped` or `interrupted` (`missing_operation` in
knowledge is a consistency check). **A missing
`run_finished` means the outcome is unknown**, whatever came before; the tool
validates its own stream, and a violation ends it without a finish.

Outcome at a glance
-------------------

Read `run_finished` in this order:

| check | value | exit code | meaning |
|---|---|---|---|
| (record missing) | | 1 or 2; none if killed or crashed | outcome unknown; exit 1 or 2 with no `run_started` means the run never started (usage error, missing kernel support, held run lock, …), with the cause on stderr |
| `completion` | `interrupted`, `fatal_error` | 1 | a signal or fatal errno stopped the run, possibly after all work was done (committing it can fail); an interrupted scan plans nothing. Wins over everything below |
| `coverage.status` | `incomplete` | 3 | something in scope wasn't examined and a rerun or a fix may help; `coverage.reasons` say what |
| `totals.groups_failed` | > 0 | 3 | some planned groups failed or were skipped; see the `operation` records. Preflight skips (`changed`, `vanished`, `remapped`, …) usually mean the tree changed under the run, and a rerun will likely succeed |
| `coverage.status` | `limited` | 0 | known, expected gaps (see Coverage) |
| otherwise | | 0 | success, including nothing to do |

`knowledge.status: incomplete` means some outcome is unknown; it never
affects the exit code. Its reasons `unprivileged` and `pending_deletion` are
normal; others are worth a look.

Space actually freed (root mode) is `totals.retired_bytes.bytes` when its
`status` is `known`; when `unknown`, `known_bytes` is a lower bound.
`totals.pending_retired_bytes` is freed on top once the btrfs cleaner
finishes. In unprivileged mode freed space is unknown;
`totals.deduped_bytes` is the data shared. A report-only run's estimate of
what it would free is `totals.predicted_retired_bytes.bytes`.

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
| `progress` | `phase`, `files_scanned`, `bytes_scanned`, `bytes_read`, `cache_hits` |
| `subvolume` | `id`, `location`, `access` |
| `diagnostic` | `reason`, `severity`, `kind`, `count`, `file`, `errno`, `message` |
| `candidate` | `group_id`, `round`, `actions`, `allocations`, `predicted_retired_bytes` |
| `unretired` | `reason`, `detail`, `equality`, `allocation`, `bytes`, `duplicated_bytes`, `files`, `blocker` |
| `operation` | `group_id`, `actions`, `retirement` |
| `run_finished` | `completion`, `coverage`, `knowledge`, `totals`, `reason_counts`, `interruption`, `cache`, `sampling` |

### `run_started`

* `intent`: `report_only` or `apply`; `mode`: `root` or `unprivileged`.
* `filesystem`: `uuid`, `checksum` strings, and `block_size` (the sector
  size, a power of two: the block of checksums, sampling and alignment).
* `capabilities`: `tree_search`, `logical_ino`, `open_by_handle`, `get_csums`
  booleans describing probe results, not inferred from uid.
* `scope`: `kind` (`paths` or `filesystem`), `paths`, `exclusions`, as
  resolved at startup.
  - `paths` runs use absolute paths throughout.
  - `filesystem` (root mode only) has exactly one path, the one naming the
    filesystem. Every other path of such a run (subvolume locations, files,
    diagnostics) is relative to the filesystem's top-level subvolume and
    written `fs:/a/b` (`fs:/` is the top level's root directory), since the
    subvolumes needn't be mounted anywhere. `fs:subvolid=N` names subvolume
    `N` when its location is unknown (diagnostics only). Neither form can be
    mistaken for an absolute path.
* `policies`: effective `whole_files`, `min_size` in bytes, `modify_readonly`,
  `cross_owner`, `include_nocow`. `whole_files` is false exactly when partial
  (extent-level) matching runs: root mode without `--whole-files`, unless a
  `memory_limit` warning in `run_started.warnings` says the memory budget
  can't hold any index. Such a run still declared partial matching, so a
  `memory_limit` diagnostic makes its coverage incomplete. `min_size` is the
  shortest equal range partial matching looks for (`--min-size`); 0 with
  whole files.
* `cache`: one of
  - `status: disabled` (`--no-cache`);
  - `status: ready` with `location` (the cache file) and `entries` (records
    loaded; 0 for a new one, or one started over, which a warning names);
  - `status: unavailable` with nullable `location` and a `reason` (see
    Reason codes), detailed by a warning. The run neither uses nor writes it.
* `sampling`: `status: disabled` exactly when `policies.whole_files`; or
  `status: enabled` with `memory_budget` (`bytes`, and `source`: `ram` for a
  quarter of physical memory, `cgroup` for a quarter of `memory.max` where
  that is lower, `bound` when clamped to 256 MiB–16 GiB), `pin` and
  `pinned`. `pin` is `cached` (the sampling rate came from the cache),
  `new` (chosen now, kept in the cache for later runs) or `none` (this run
  only, because `cache` is not `ready`); `pinned` is `pin == cached`. A plan
  converges (a second run plans nothing) only under an unchanged rate, so
  `pin: new` on a later run means results may still change once more. The
  other fields (`policy`, `modulus`, `bucket_limit`, `per_file_limit`,
  `index_entries`) describe the sampling for diagnosis; see
  `docs/design.md`.
* `warnings`: startup notices with `reason`, `message` (see Reason codes).
  They never affect coverage, knowledge or `reason_counts`; when partial
  matching can't start (`memory_limit`), a diagnostic reports the coverage
  loss too.

### `progress`

`phase` is `walk`, `scan`, `confirm` or `apply` (`plan`, `verify` and `cache`
are reserved). Counters are cumulative for the run. `cache_hits` counts
cached hints used instead of reading data.

### `subvolume`

One per subvolume the walk entered, as it is entered (ids are unique within
a run): `id`, `location` (a path object: where the walk entered it),
`access`, as of there (another PATH on another mount can reach the same
subvolume later). Access has `role: source_and_destination`, or `role: source_only`
plus a nonempty `reasons` list.

### `diagnostic`

`severity: info|warning|error`, `kind: skip` (an entry or file left out) or
`notice` (anything else), positive occurrence `count`, nullable `file`,
nullable positive OS `errno`, and a human-readable `message`. Aggregates
have a null file; see Reason codes for which reasons aggregate.

### `candidate`

One planned group.

* `actions`: `action_id`, `source` and `destination` ranges (equal, positive
  lengths), `evidence`: `csum` (equal checksums under a collision-resistant
  algorithm, not read; exactly on sha256 and blake2b filesystems) or
  `confirmed` (read and compared; exactly on crc32c and xxhash64). Action IDs
  are unique within a group; group IDs within a run.
* `allocations`: the destination allocations: `status: known` and a list of
  allocations, or `status: unknown` with `reason` (unprivileged: allocation
  identity is unobservable). An allocation never occurs in two groups of a
  run.
* `predicted_retired_bytes`: an estimate (root: the sum of the known
  allocation sizes). Never a measured free-space delta.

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
both unretired and a candidate's, nor unretired twice. Only data with a
same-size counterpart among the candidates is listed.

`files` are the candidate files referencing it once the plan is done (as
simulated, not observed), or the set's files. `blocker` is the file the
reason is about (`source_only`, `preallocated`), else null.

`equality` says how far the copies are known to be equal:

| `equality` | meaning | occurs |
|---|---|---|
| `extents` | they share extents | exactly the `already_shared` sets |
| `csum` | equal checksums, not read | sha256 or blake2b filesystems |
| `confirmed` | read and compared | crc32c or xxhash64 filesystems |
| `unconfirmed` | equal checksums, not read: every allocation of these copies is held by a source-only or preallocated reference or an incomplete census, so nothing could be retired even if they are equal | crc32c or xxhash64 filesystems |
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
  | `partial` | some bytes remapped, then stopped; can include successful actions of a stopped group |

  Non-ok outcomes always have a reason. After the first call in which an
  action fails or differs, the rest of the group is not attempted. One call
  can carry several actions (same source range), so actions after the first
  non-`ok` one can still be `ok`, and more than one can fail.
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
* `coverage`, `knowledge`: see [Coverage and knowledge](#coverage-and-knowledge).
* `totals`:

  | field | meaning |
  |---|---|
  | `candidate_bytes` | destination lengths of all candidate actions |
  | `deduped_bytes` | logical bytes the kernel compared and remapped, from request arithmetic (never the kernel's `bytes_deduped`, which can overstate) |
  | `retired_bytes` | an observation: the sum of the operations' |
  | `unknown_bytes` | requested logical bytes whose remap is unresolved, e.g. a failed call that may have remapped part of its range, or an unverified EOF tail; says nothing about physical retirement |
  | `pending_retired_bytes` | the sum of the operations' `pending_bytes` |
  | `predicted_retired_bytes` | an estimate: the candidates' predictions summed |
  | `groups_stopped` | groups the run's stop left unfinished: every non-ok action has reason `interrupted` or `run_stopped` (some may have remapped part first); only an interrupted or fatal run has them |
  | `groups_failed` | the other groups with any non-ok action, including skipped ones |

  Rounds can count a logical range again. Never add or subtract candidate,
  deduped and retired bytes to infer savings. A retirement shortfall after
  successful remaps doesn't count as a failure.
* `reason_counts`: reason code → count, over each diagnostic (by its
  `count`, so aggregated and `-v` skips count alike), each `unretired`
  record, and each operation action with a reason (including `ok` actions
  with `uncertain_tail`). Startup warnings, subvolume access reasons and
  coverage or knowledge reasons are not counted. A code that appears in
  several places (`changed` in the scan and in preflight, say) is counted
  under one key.
* `cache`: `status: unused` exactly when `run_started.cache` is not `ready`;
  `status: saved` with `entries` (records now in the file) and the records
  dropped before writing: `expired` (last derived, not merely used, 30 or
  more days ago), `invalid` (malformed) and `evicted` (the oldest, to fit
  1 GiB); or `status: failed` with `reason` and `message` (the cache file is
  unchanged, or, if the failure came after the atomic replacement, holds
  this run's records without a durability guarantee). The cache only holds
  hints, so neither outcome affects coverage, knowledge or the exit code.
* `sampling`: what partial matching did. `status: disabled` exactly when
  `run_started.sampling` is; `stopped` when it was enabled but didn't finish
  (interrupted, or failed: a diagnostic with reason `error` says so), so no
  partial match was planned; else `completed` with counters. The ones that
  measure loss, with the reason that reports it:

  | field | meaning | reported as |
  |---|---|---|
  | `bucket_dropped` | sampled blocks not indexed: over a hash's limits | `bucket_capped` (limit) |
  | `memory_dropped` | sampled blocks not indexed: over the memory budget | `memory_limit` |
  | `layouts_dropped` | files whose extents didn't fit the memory budget, left out | `memory_limit` |
  | `work_skipped` | candidate matches not compared: work limit | `work_limit` (limit) |
  | `uncertain_bytes` | written bytes of files whose matches may be incomplete for reasons other than sampling, or dropped because the file changed: a ceiling, not an estimate | `uncertain_matches` (info, no coverage effect) |
  | `mirrors_dropped` | files with another's extents that no longer matched when read again, left out | |

  The rest describe the work done: `files` (files streamed through the
  matcher), `mirrors` (files with exactly another's extents, matched through
  that one), `indexed` (sampled hashes indexed), `classes` (sets of equal
  ranges found), `confirmed` (runs confirmed into the plan), `bytes_read`
  (read to hash blocks without a usable stored checksum: compressed or
  `NODATASUM` data, the partial EOF block).

Coverage and knowledge
----------------------

`coverage` and `knowledge` each have `status: complete`, or
`status: incomplete` and a nonempty `reasons` list. Coverage may also be
`status: limited`, with a nonempty `reasons` list of limits only.

**Coverage** says whether everything in scope was examined under the declared
policy (the options: partial matching in root mode unless `--whole-files`);
it doesn't claim to find every possible duplicate. Sampling itself is not a
coverage loss. The rule:

* a *limit* reason makes it `limited` (exit 0). Limits are known and need
  nothing fixed: partial matching's caps (`bucket_capped`, `work_limit`,
  `class_size_limit`), a file still being written (`busy`), and in
  unprivileged mode another user's closed entries (`other_owner_denied`).
  Limits are info-level diagnostics, so a script that looks only at warnings
  misses them; read `coverage.reasons`;
* any warning-level diagnostic emitted before apply (from the walk, scan,
  plan, or the startup choice of sampling) makes it `incomplete` (exit 3),
  except `exclude_unreached`. Its reasons include at least one
  that is not a limit, and may list limits too. An interrupted scan makes it
  `incomplete`, adding `interrupted` to the reasons of the diagnostics
  emitted. A file still being written when the scan was interrupted stays
  `changed` (a finished scan would report it as `busy`);
* info-level diagnostics that aren't limits, `run_started.warnings`, and
  apply-phase diagnostics don't affect it.

The diagnostic tables under Reason codes give each code's effect.

**Knowledge** says whether the run knows the outcome of everything it
reports. It is never limited. It requires completed execution, coverage that
is complete or limited, all apply operations, and no unknown or pending
outcome bytes. Its reasons:

| reason | meaning |
|---|---|
| `interrupted`, `run_stopped` | the run didn't complete |
| `coverage_incomplete` | coverage is incomplete |
| `missing_operation` | some candidate groups have no operation |
| `pending_deletion` | some retirement waits on the btrfs cleaner |
| `unprivileged` | retirement can't be observed without root (the normal result of an unprivileged apply) |
| `verification_incomplete`, `group_stopped` | retirement couldn't be observed |
| an action's reason (`quota`, `uncertain_tail`, `io_error`, …) | that action left unknown bytes |

Report-only can have complete knowledge of its report, without predicting
that the kernel will accept candidates or claiming to have measured savings.

Reason codes
------------

Grouped by where they appear. A code names one cause wherever it appears;
only `error` is generic (its place and message say what failed). In
particular:

* `memory_limit`: the memory budget cost partial-matching coverage, some of
  it (a diagnostic) or all of it (a `run_started` warning, together with a
  diagnostic).
* `swapfile` (an active swapfile; ETXTBSY) and `readonly_mount` (a
  read-only mount; EROFS): the same code whether the cause kept a file from
  its role (an admission skip, a source-only subvolume, a preflight skip) or
  made a dedupe call fail. The record says which (a `skip` diagnostic, or
  an action's `outcome`); `reason_counts` adds them all.
* `already_shared` (the copies reference the same extents: nothing to do)
  is not `shared` (unprivileged: the data shows FIEMAP `SHARED` with
  something unknown, so deduping it may free nothing).

### `diagnostic` records

Coverage column: see [Coverage and knowledge](#coverage-and-knowledge).

`file` is set for per-file diagnostics. Unless `-v` is given, routine skips
(severity `info`, kind `skip`, with a file) are aggregated: one record per
reason, with `file: null` and the total `count`. A reason seen only once keeps
its file.

#### Walk and admission (per entry)

| code | kind | severity | coverage | meaning |
|---|---|---|---|---|
| `symlink` | skip | info | none | A symlink; never followed. Nothing to do. |
| `fifo` | skip | info | none | A FIFO; not opened. |
| `char_device` | skip | info | none | A character device; not opened. |
| `block_device` | skip | info | none | A block device; not opened. |
| `socket` | skip | info | none | A socket; not opened. |
| `unknown_type` | skip | warning | incomplete | statx reported a file type clarified doesn't know, so the entry wasn't examined. Investigate the entry. |
| `mount_point` | skip | info | none | Something is mounted here, so the walk didn't cross it. To include it, pass it as its own PATH (if it is the same btrfs). |
| `excluded` | skip | info | none | Under an `--exclude`: a directory entry, a subvolume linked under an exclusion, or an excluded file. This is what you asked for. |
| `nested_root` | skip | info | none | This path is also a PATH argument, so it is walked once, as its own root. |
| `too_deep` | skip | warning | incomplete | The directory is deeper than the file-descriptor budget allows, so its subtree wasn't walked. Raise the hard `RLIMIT_NOFILE`. |
| `revisited` | skip | info | none | A directory moved during the walk and was reached again; not walked twice. |
| `vanished` | skip | info | none | Deleted during the walk or before it could be read (also used for a subvolume deleted during the run). |
| `permission_denied` | skip | warning | incomplete | A directory you own, or any directory when running as root, couldn't be opened (`errno` set). Fix the permissions or run as root. |
| `other_owner_denied` | skip | info | **limited** | Unprivileged mode: another user's directory is closed to you, or their file isn't readable by you. Expected for the mode; run as root to cover it. |
| `exclude_unreached` | notice | warning | none | An `--exclude` path was never reached by the walk, so it excluded nothing. Check the argument. |
| `error` | notice | warning | incomplete | A walk error (`errno` set when known; the message says what failed). It accompanies `unclassified`, and `unreadable` when the errno isn't EACCES/EPERM. |
| `pending_deletion` | skip | info | none | A deleted subvolume waiting for the btrfs cleaner; not walked. |
| `unreached_subvolume` | skip | warning | incomplete | A subvolume the walk didn't reach (not linked from the top level, or under a directory that wasn't walked), so its files weren't examined. |
| `swapfile` | skip | info | none | An active swapfile; left out. |
| `cache_file` | skip | info | none | clarified's own cache or lock file; left out. |
| `nocow` | skip | info | none | A NOCOW file; left out. `--include-nocow` includes it. |
| `unreadable` | skip | warning | incomplete | A file you own (or, as root, any file) couldn't be opened for reading. Fix the permissions. Becomes `other_owner_denied` when it is another user's file in unprivileged mode. |
| `unclassified` | skip | warning | incomplete | A check needed to classify the file failed (reading its inode flags). A separate `error` diagnostic for the same path gives the errno. |
| `unknown_owner` | skip | info | none | The owner isn't mapped by the mount's idmapping or the user namespace (the overflow uid), so the file takes no part. This holds even under `--cross-owner`. |

#### Scan (per file, per allocation, filesystem)

| code | kind | severity | coverage | meaning |
|---|---|---|---|---|
| `vanished` | skip | info | none | The file was deleted before it could be read. |
| `busy` | skip | info | **limited** | The file changed during the scan and was still changing at the end (it is being written); left out. Nothing to fix. |
| `changed` | skip | warning | incomplete | The file changed during the scan, then settled; left out. A rerun may include it. |
| `inline` | skip | info | none | Inline data. Dedupe would copy it rather than share it, so it is left out. |
| `unsupported` | skip | warning | incomplete | An extent encoding clarified doesn't support; the file is left out. |
| `amplified` | skip | warning | incomplete | The file's logical data spans far more than its disk footprint, so it wasn't read. |
| `error` | notice | warning | incomplete | Per file: a scan error (`errno` set). With `file: null`: syncing the filesystem after the walk failed. |
| `census_unknown` | skip | warning | incomplete | `file: null`. The references to one allocation couldn't all be listed (too many, recent uncommitted writes, reused, changed, or an errno), so it won't be retired. A later run may succeed. |

#### Partial matching (root mode without `--whole-files`; aggregates with `file: null`, and a reason can repeat: sum `count` or use `reason_counts`)

| code | kind | severity | coverage | meaning |
|---|---|---|---|---|
| `memory_limit` | notice | warning | incomplete | The memory budget cost partial matches: the index or the extents didn't fit, or extending a match didn't fit, so some are missed; or no index fit at all, so only whole files were matched (`run_started` has a `memory_limit` warning and `policies.whole_files: true`). More memory (RAM, or the cgroup's `memory.max`) fixes it. |
| `bucket_capped` | notice | info | **limited** | Sampled blocks of very common content weren't indexed (over the bucket or per-file cap). This is a fixed policy cap. |
| `work_limit` | notice | info | **limited** | Candidate matches weren't compared, or match extensions stopped, at the work limit. This is a fixed policy cap. |
| `class_size_limit` | notice | info | **limited** | Sets of equal ranges had too many copies to pair exhaustively and were paired through two hub copies. A later run may find more among them. |
| `uncertain_matches` | notice | info | none | Matches among `count` files may be incomplete; the message gives a byte bound. This is informational only. |
| `error` | notice | warning | incomplete | Partial matching failed (a bug); only whole files were matched. `run_finished.sampling.status` is `stopped`. |

#### Planner

| code | kind | severity | coverage | meaning |
|---|---|---|---|---|
| `error` | notice | warning | incomplete | The planner left out malformed input (a bug; `file` may be set). |

#### Cache (emitted right after `run_started`)

| code | kind | severity | coverage | meaning |
|---|---|---|---|---|
| `cache_derived_dropped` | notice | info | none | The cached content hashes were dropped (the filesystem's checksum algorithm or sector size is no longer the one they were made for), so files are read again to rebuild them. Expect more I/O this run. |

#### Apply

| code | kind | severity | coverage | meaning |
|---|---|---|---|---|
| `run_stopped` | notice | **error** | none | An errno stopped the whole run (see the rule under `operation.actions[].reason`; `errno` set). `completion` is `fatal_error`. |
| `verification_incomplete` | notice | **error** | none | Syncing the filesystem after apply, before verification, failed (`errno` set): the dedupe calls' outcomes stand, but the space freed is unknown and the filesystem needs a look. `completion` is `fatal_error`. |
| `verification_incomplete` | notice | warning | none | Observing the allocations of `count` groups failed with `errno`, so whether they were freed is unknown. No effect on the exit code. |

### `subvolume.access.reasons` (`role: source_only`)

| code | meaning |
|---|---|
| `readonly_mount` | The walk entered the subvolume through a read-only mount (its PATH's), so the kernel would refuse with EROFS. Always listed first. `--modify-readonly` does not waive it. |
| `readonly_subvolume` | The subvolume is read-only (a `-r` snapshot, say). `--modify-readonly` waives it. |
| `readonly_mount_elsewhere` | The place where the walk entered the subvolume is also visible through a read-only mount elsewhere in this mount namespace (or may be, if such a mount's root couldn't be identified), and clarified respects that. `--modify-readonly` waives it. Not listed with `readonly_mount`. |
| `error` | The subvolume's read-only flag couldn't be read, so it is treated as source-only. `--modify-readonly` waives it, like `readonly_subvolume`. |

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
| `no_source` | Some block has no usable copy to share from (its equal copies are holes, preallocated, incompatible, or this same allocation). |
| `fragmentation` | Every block has a source, but no choice of sources keeps a destination within the fragmentation bound. |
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
| `readonly_subvolume` | The file is in a read-only subvolume (`--modify-readonly` waives this). |
| `readonly_mount` | The file was reached through a read-only mount. |
| `readonly_mount_elsewhere` | The file is under a read-only mount of this filesystem elsewhere (`--modify-readonly` waives this). |
| `not_writable` | Unprivileged: the file is neither owned by nor writable for you. |

### `operation.actions[].reason`

`reason` is null for a plain `ok`. Every non-`ok` outcome has a reason.
`partial` means some bytes were remapped before the action
ended.

Which errnos stop the whole run: a failed dedupe call stops it on every
errno except EAGAIN, EPERM, ETXTBSY, EINVAL and EDQUOT (those skip the rest
of the group only); a preflight error stops it on EIO, ENOMEM or EUCLEAN.
A stopped run finishes with `completion: fatal_error` and exit 1; the
remaining groups get `run_stopped`.

| code | outcome(s) | meaning |
|---|---|---|
| `uncertain_tail` | ok | The action succeeded, but sharing of the file's last partial block couldn't be verified (`unknown_bytes` > 0). This makes knowledge incomplete. |
| `different` | different, partial | The kernel's comparison found the data differs (it changed since the scan, or a weak-checksum collision). The run records it as a rejection. |
| `send_in_progress` | error, partial | EAGAIN from the dedupe call: a `btrfs send` is using the subvolume. Retry later. |
| `quota` | error, partial, skipped | EDQUOT: a qgroup limit refused the dedupe. |
| `swapfile` | error, partial, skipped | ETXTBSY: the file is an active swapfile. |
| `io_error` | error, partial, skipped | EIO. Stops the run. |
| `no_space` | error, partial, skipped | ENOSPC. Stops the run when a call fails with it. |
| `readonly_mount` | error, partial, skipped | EROFS: the mount is read-only. Stops the run when a call fails with it; also a preflight skip (below). |
| `error` | error, partial, skipped | Any other errno (`errno` set). From a call, stops the run unless the errno is EPERM or EINVAL; from preflight, only ENOMEM and EUCLEAN stop it. In preflight, EAGAIN means another process holds a write lease on a file of the group (retry later), and EMFILE that the group has more files than the fd budget. |
| `interrupted` | skipped, partial | A signal stopped the run before or during this group. |
| `run_stopped` | skipped | An earlier fatal errno stopped the run before this group (a `run_stopped` diagnostic says which errno). |
| `group_stopped` | skipped, partial | Another action in this group failed or differed, so the rest of the group wasn't attempted. |
| `file_size_limit` | skipped, partial | The next call would pass the soft `RLIMIT_FSIZE`; the group stopped. |
| `vanished` | skipped | Preflight: a file of the group was deleted (or, when unprivileged, is no longer at its path). |
| `replaced` | skipped | Preflight, unprivileged: another file now sits at the admission path. |
| `changed` | skipped | Preflight: a file's size, mtime or ctime changed since the scan, or its role changed for another reason. Rerun. |
| `owner_changed` | skipped | Preflight: a file's owner changed. |
| `remapped` | skipped | Preflight: a range no longer maps what the plan expected, or the destination has references the group doesn't redirect, or (unprivileged) unusable extents. Rerun. |
| `shared` | skipped | Preflight, unprivileged: the destination's data now shows FIEMAP `SHARED`, so redirecting it may retire nothing. |
| `allocation_changed` | skipped | Preflight, root: an allocation the group names was freed or reused. Rerun. |
| `census_changed` | skipped | Preflight, root: the allocation to retire has new references (a new reflink or snapshot). Rerun. |
| `census_unknown` | skipped | Preflight, root: the allocation's references couldn't all be listed. |
| `nocow`, `immutable`, `append_only`, `verity`, `readonly_subvolume`, `readonly_mount`, `not_writable` | skipped | Preflight re-classified a file and it can no longer take its role (an attribute was set since the scan). The code is the limiting attribute. |

When a group is cancelled in preflight, every action in the group gets the
same reason and `errno`.

### `operation.retirement.retired_bytes.reason`

| code | status | meaning |
|---|---|---|
| `not_attempted` | not_applicable | No action in the group remapped anything, or might have. |
| `unprivileged` | unknown | Unprivileged apply: retirement can't be observed. `known_bytes` is 0. |
| `group_stopped` | unknown | Root: the allocation is gone, but the group didn't complete, so freeing it isn't attributed to this run. |
| `verification_incomplete` | unknown | Root: verification couldn't observe the allocation. A `verification_incomplete` diagnostic gives the errno, unless a signal cut verification short. |

### `candidate.allocations.reason`

| code | status | meaning |
|---|---|---|
| `unprivileged` | unknown | Unprivileged mode can't identify allocations. Predictions are logical bytes. |

### `run_started.cache.reason` (`status: unavailable`)

The run neither uses nor writes the cache. A `run_started.warnings` entry with
the same reason explains why.

| code | meaning |
|---|---|
| `cache_untrusted` | The cache directory or file failed its ownership or permission trust check. |
| `cache_locked` | Another clarified run holds the cache. |
| `cache_foreign` | The file isn't a clarified cache, or belongs to another filesystem. It is left alone. |
| `cache_version` | The cache is from a newer clarified version (format, section or policy). It is left alone; use that version, or delete the file. |
| `cache_too_large` | The cache file is over 1 GiB. It is left alone. |
| `cache_location` | No cache location: `HOME` isn't an absolute path, and there is no usable `XDG_CACHE_HOME`. |
| `io_error` | An I/O error opening the cache or its lock. |
| `error` | An unexpected failure; the warning says what. |

### `run_started.warnings[].reason`

These warnings have no severity, don't feed `reason_counts`, and never affect
coverage.

| code | meaning |
|---|---|
| `readonly_mount` | A PATH (or the `--filesystem` path) is on a read-only mount, so files under it are source-only. |
| `readonly_mount_elsewhere` | This filesystem is mounted read-only elsewhere (at a located root, or at one that couldn't be identified, in which case every file is source-only). The message says whether `--modify-readonly` waives it. |
| `qgroups_enabled` | Quotas are on. Each dedupe has an accounting cost, and a qgroup limit can refuse it (`quota`). |
| `sampling_repinned` | The cache's pinned sampling rate needs more index memory than this run's budget, so a coarser one is used (and pinned if the cache is ready). Expect new matches on the next run, then results settle. |
| `memory_limit` | The memory budget can't hold a partial-matching index at all, so partial matching is **disabled** for this run (`policies.whole_files: true`, `sampling.status: disabled`). A `memory_limit` diagnostic makes coverage incomplete. |
| `cache_untrusted`, `cache_locked`, `cache_foreign`, `cache_too_large`, `cache_location`, `io_error`, `error` | Mirrors `run_started.cache.reason` when the cache is unavailable. |
| `cache_corrupt` | The cache file was corrupt and is being started over. `cache.status` is `ready` with `entries: 0`. |
| `cache_version` | With `cache.status: unavailable`: as `run_started.cache.reason`. With `ready`: the cache's format is from an older clarified, so it is started over (`entries: 0`), or only its partial-matching policy is, so a new one is chosen. |

### `run_finished`

#### `coverage.reasons`

The diagnostic codes above marked limited or incomplete, and `interrupted`
when the scan was interrupted.

#### `totals.retired_bytes.reason`

| code | status | when |
|---|---|---|
| `report_only` | not_applicable | A run without `--apply`. Only appears here. |
| `unprivileged` | unknown | An unprivileged apply run. |
| `group_stopped`, `verification_incomplete` | unknown | Root apply: `group_stopped` if any operation has it, else `verification_incomplete`. `knowledge.reasons` lists them all. |

#### `run_finished.cache.reason` (`status: failed`)

The cache wasn't saved. This never affects coverage, knowledge or the exit
code.

| code | meaning |
|---|---|
| `cache_untrusted` | The trust check failed at save time. |
| `cache_foreign`, `cache_version`, `cache_too_large` | The file on disk changed into something clarified won't replace (it is preserved). |
| `io_error` | An I/O error while writing or replacing the file. |
| `error` | An unexpected failure, such as a clock before 1970. |
