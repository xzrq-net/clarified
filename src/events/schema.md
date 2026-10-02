JSONL output contract, version 5
================================

`clarified --json` writes one JSON object per line to stdout, and nothing
else goes there. This is the contract for consuming it. The schema version is
in `run_started.schema_version`; [Changes](#changes) lists what each version
changed. Recipes: `docs/scripting.md`.

Conventions
-----------

* Each record is an object with a `type` field (one of the eight below).
  Consume only complete LF-terminated lines: an I/O error can leave a
  truncated final line.
* All integers are exact JSON integers in `0..=u64::MAX`; preserve their
  precision (Python's `json.loads` and jq ≥1.7 do, a JavaScript `Number`
  parser doesn't). No byte count passes through floating point.
* `null` means an optional field is absent. Unknown measurements instead
  carry an explicit `status` and `reason`.
* Branch on `reason` codes, never on `message` text. New codes and new
  fields may appear within a schema version; tolerate them. Changing a
  code's spelling or meaning requires a new version.
* A *path object* has exactly one key: `path` for valid UTF-8, otherwise
  `path_b64` (standard RFC 4648 base64, with padding); decode it to Unix
  bytes. A *file* has `identity` (or null) and the same path key, flattened.
  An *identity* has `subvolume`, `inode`, `generation`. A *range* has `file`,
  `offset`, `length`, and `size`, the file's size as scanned (the range ends
  within it; a range from 0 of that length is the whole file).

Terms: an *allocation* is a data extent on disk; to *retire* it is to free it
by redirecting every reference to it. A *destination* has its data replaced
by a reference to equal data in a *source*. A *group* is the set of actions
that together retire one allocation. The plan works in *rounds*: later rounds
plan against the model as changed by earlier ones, so a logical range can be
counted again. A *limit* is a stable consequence of the declared policy (see
Coverage).

Stream
------

1. `run_started`, perhaps followed by a cache notice (`diagnostic`);
2. `subvolume` and `progress` records while scanning (with `-v`, also
   per-file info-level `diagnostic` records);
3. `diagnostic` records for the scan and plan;
4. every `candidate` (a planned group) and `unretired` (duplicate data the
   plan leaves alone);
5. apply only: an `apply`/`verify` `progress` record, perhaps a
   `run_stopped` diagnostic, then one `operation` per candidate group,
   each complete with its verified retirement;
6. `run_finished`, last.

Report-only runs emit no operations. A fatal or interrupted run may finish
with missing operations; its knowledge is then incomplete. **A missing
`run_finished` means the outcome is unknown**, whatever came before; the tool
validates its own stream, and a violation ends it without a finish.

Exit codes: 0 success (including limited coverage); 1 fatal error or
interrupted; 2 usage error; 3 completed, but some groups failed or coverage
is incomplete. Exit 1 or 2 with no `run_started` means the run never
started (usage error, missing kernel support, held run lock, …); the cause is
on stderr. Unknown retirement alone never fails a run.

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
  resolved at startup. Scope is not an authorization token or a promise that
  attributes cannot change.
  - `paths` runs use absolute paths throughout.
  - `filesystem` (root mode only) has exactly one path, the one naming the
    filesystem. Every other path of such a run (subvolume locations, files,
    diagnostics) is relative to the filesystem's top-level subvolume and
    written `fs:/a/b` (`fs:/` is the top level's root directory), since the
    subvolumes needn't be mounted anywhere. `fs:subvolid=N` names subvolume
    `N` when its location is unknown (diagnostics only). Neither form can be
    mistaken for an absolute path. Each subvolume the walk doesn't reach gets
    a diagnostic: `pending_deletion` (deleted, waiting for the cleaner),
    `vanished` (deleted during the run), `excluded` (its links put it under
    an exclusion), or `unreached_subvolume` (a warning: not linked from the
    top level, or under a directory not walked).
* `policies`: effective `whole_files`, `min_size` in bytes, `modify_readonly`,
  `cross_owner`, `include_nocow`. `whole_files` is false exactly when partial
  (extent-level) matching runs: root mode without `--whole-files`, unless a
  `memory_limit` warning in `run_started.warnings` says the memory budget
  can't hold any index. Unprivileged mode requires whole files. `min_size` is
  the shortest maximal equal range partial matching looks for
  (`--min-size`); 0 with whole files, which have no minimum.
* `cache`: one of
  - `status: disabled` (`--no-cache`);
  - `status: ready` with `location` (the cache file) and `entries` (records
    loaded; 0 for a new or a corrupt one, which a warning names);
  - `status: unavailable` with nullable `location` and `reason`
    (`cache_untrusted`, `cache_locked`, `cache_foreign`, `cache_version`,
    `cache_too_large`, `cache_location`, `io_error`, `error`), detailed by a
    warning. The run neither uses nor writes it.
* `sampling`: `status: disabled` exactly when `policies.whole_files`; or
  `status: enabled` with:

  | field | meaning |
  |---|---|
  | `policy` | names and versions the sampling algorithm (never exposes a private key) |
  | `modulus` | M, positive: one block hash in M is indexed |
  | `bucket_limit`, `per_file_limit` | positive: occurrences of one hash indexed in all, and per file |
  | `index_entries` | positive: what this run's memory budget holds |
  | `memory_budget` | `bytes`, and `source`: `ram` (a quarter of physical memory), `cgroup` (a quarter of `memory.max`, where lower), or `bound` (clamped to 256 MiB–16 GiB) |
  | `pin` | `cached`: M came from the cache, pinned by the first run that sampled this filesystem; `new`: chosen now from the memory budget and used space, kept in the cache for later runs; `none`: this run only, because `cache` is not `ready` |
  | `pinned` | `pin == cached` |

  A cached M the budget no longer holds is replaced by the coarser M it does
  (`pin: new`, never a finer one), with a `sampling_repinned` warning. A plan
  converges (a second run plans nothing) only under an unchanged M.
* `warnings`: startup notices with `reason`, `message` (qgroups enabled,
  read-only mounts, cache problems, sampling changes). They never affect
  coverage or knowledge.

### `progress`

`phase` is `walk`, `scan`, `confirm`, `plan`, `apply`, `verify` or `cache`.
Counters are cumulative for the run. `cache_hits` counts cached hints used
instead of reading: a file's fingerprint, its confirmation digest, a range's
confirmation digest, and a file's block hashes count once each.

### `subvolume`

One per subvolume the walk entered, as it is entered (ids are unique within
a run): `id`, `location` (a path object: where the walk entered it),
`access`. Access has `role: source_and_destination`, or `role: source_only`
plus a nonempty `reasons` list.

### `diagnostic`

`severity: info|warning|error`, `kind: skip|notice`, positive occurrence
`count`, nullable `file`, nullable positive OS `errno`, and a human-readable
`message`. Aggregate diagnostics have a null file. Routine per-file skips
(info severity: symlinks, inline files, excluded entries, …) are aggregated
into one diagnostic per reason with its `count` when a reason has more than
one, unless `-v`, which streams them per file during the scan. Warnings and
errors about a file are always reported per file. The human output hides per-file skips unless
verbose.

### `candidate`

One planned group.

* `actions`: `action_id`, `source` and `destination` ranges (equal, positive
  lengths), `evidence`: `csum` (equal checksums under a collision-resistant
  algorithm; no separate confirmation read) or `confirmed` (read and
  compared). Action IDs are unique within a group; group IDs within a run.
* `allocations`: the destination allocations: `status: known` and a list of
  `{disk_bytenr, disk_num_bytes, generation}`, or `status: unknown` with
  `reason` (unprivileged: allocation identity is unobservable). An allocation
  never occurs in two groups of a run.
* `predicted_retired_bytes`: `bytes`, `basis: allocation` (root: the sum of
  the known allocation sizes) or `logical` (unprivileged). Always an
  estimate, never a measured free-space delta.

### `unretired`

Data that has an equal copy elsewhere (or may have: see `equality`) but that
the plan leaves duplicated, with a `reason`. These records describe the plan
and precede operations. Each record is one of:

* one destination-side allocation the planner could not retire (root mode,
  `allocation` set);
* one file's data (unprivileged mode, `allocation` null);
* a set of files left out before planning.

Every allocation that still has equal data in another once the plan is done
is listed, including one others were retired onto. An allocation is never
both unretired and a candidate's, nor unretired twice. Data that is not even
the same size as another candidate's is never listed.

The reasons, and `detail`, are listed under
[Reason codes](#reason-codes).

`files` are the candidate files referencing it once the plan is done (as
simulated, not observed), or the set's files.

`equality` says how far the copies are known to be equal:

| `equality` | meaning | occurs |
|---|---|---|
| `extents` | they share extents | exactly the `already_shared` sets |
| `csum` | equal checksums, not read | sha256 or blake2b filesystems |
| `confirmed` | read and compared | crc32c or xxhash64 filesystems |
| `unconfirmed` | equal checksums, not read: every allocation of these copies is pinned by a source-only or preallocated reference or an incomplete census, so nothing could be retired even if they are equal | crc32c or xxhash64 filesystems |
| `size_only` | same size and owner, contents never compared; no allocation | `no_destination` or `shared` sets |

Sizes:

* `bytes` is the allocation size (`basis: allocation`, equal to
  `allocation.disk_num_bytes`), else logical bytes (`basis: logical`): the
  file's data, or for a set all copies but one (for `size_only`, what they
  would be if equal; for `already_shared`, copies that take no space of
  their own).
* `duplicated_bytes` is how much data actually has an equal copy elsewhere,
  in logical bytes counted once each (whole blocks). For an allocation it is
  the part still duplicated once the plan is done, which with partial
  matching can be far less than its size, and for a compressed one can exceed
  its disk size; for a set of files it equals `bytes`. It is positive, at most
  `bytes` when that is logical, and null exactly when `equality` is
  `size_only`.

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
  | `error` | the call failed |
  | `partial` | some bytes remapped, then stopped; can include successful actions of a stopped group |

  Non-ok outcomes always have a reason. After the first non-ok action, the
  rest of the group is not attempted.
* `retirement`: `retired_bytes` (an observation) and `pending_bytes` (known
  allocation bytes held by subvolumes pending deletion). Observations are
  separate from ioctl outcomes; a later race never rewrites the outcome.

An *observation* has `status: known` and `bytes`; or `status: unknown`,
`known_bytes` (an observed lower bound) and `reason`; or
`status: not_applicable` and `reason`. Retirement is not applicable in
report-only runs (`report_only`) and for a group in which no action remapped
or may have remapped anything (`not_attempted`). Otherwise unprivileged
retirement is unknown (`unprivileged`, lower bound zero), including the run
total even when no work was found. Known retired plus pending bytes never
exceed the group's predicted allocation bytes.

### `run_finished`

* `completion`: `completed`, `fatal_error` or `interrupted`. `interruption`
  is null except for interrupted runs, where it has a numeric `signal`.
* `coverage`, `knowledge`: see [Coverage and knowledge](#coverage-and-knowledge).
* `totals`:

  | field | meaning |
  |---|---|
  | `candidate_bytes` | destination lengths of all candidate actions |
  | `deduped_bytes` | logical bytes the kernel compared and remapped, from request arithmetic (never the kernel's `bytes_deduped`) |
  | `retired_bytes` | an observation: the sum of the operations' |
  | `unknown_bytes` | requested logical bytes whose remap is unresolved, e.g. a failed call that may have remapped part of its range, or an unverified EOF tail; says nothing about physical retirement |
  | `pending_retired_bytes` | freed once the btrfs cleaner finishes dropping deleted subvolumes |
  | `predicted_retired_bytes` | `bytes`, `basis`: the candidates' predictions summed, in the mode's basis (so consumers needn't) |
  | `groups_stopped` | groups the run's stop left unfinished: every non-ok action has reason `interrupted` or `run_stopped` (some may have remapped part first); only an interrupted or fatal run has them |
  | `groups_failed` | the other groups with any non-ok action, including skipped ones |

  Rounds can count a logical range again. Never add or subtract candidate,
  deduped and retired bytes to infer savings. A retirement shortfall after
  successful remaps doesn't count as a failure.
* `reason_counts`: reason code → count, over each diagnostic (by its
  `count`), each `unretired` record, and each operation action with a reason
  (including `ok` actions with `uncertain_tail`). Startup warnings,
  subvolume access reasons and coverage or knowledge reasons are not
  counted.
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
  (interrupted, or failed: an `error` diagnostic says so), so no partial
  match was planned; else `completed` with:

  | field | meaning | loss reported as |
  |---|---|---|
  | `files` | files matched | |
  | `mirrors` | files with exactly another's extents, matched through that one | |
  | `indexed` | sampled block hashes indexed | |
  | `classes`, `confirmed` | sets of equal ranges found; those confirmed into the plan | |
  | `bucket_dropped` | sampled blocks not indexed: over a hash's limits | `bucket_capped` (limit) |
  | `memory_dropped` | sampled blocks not indexed: over the memory budget | `memory_limit` (warning) |
  | `work_skipped` | candidate matches not compared: work limit | `work_limit` (limit) |
  | `star_classes` | sets with more than 32 groups of copies referencing distinct bytes, planned around a single source; a later run may find more | `class_size_limit` (limit) |
  | `layouts_dropped` | files whose extents didn't fit the memory budget, left out | `memory_limit` (warning) |
  | `mirrors_dropped` | files with another's extents that no longer matched when read again, left out | |
  | `uncertain_bytes` | written bytes of files whose matches may be incomplete for reasons other than sampling, or dropped because the file changed: a ceiling, not an estimate | `uncertain_matches` (info) |
  | `bytes_read` | read to hash blocks without a usable stored checksum: compressed or `NODATASUM` data, the partial EOF block | |

  Extending a match past differing blocks can also stop at the work limit
  (`work_limit`) or the memory budget (`memory_limit`). Sampling itself is
  not a coverage loss: coverage is relative to the declared policy. Nor is
  `uncertain_matches` (ordinary repeated data and random collisions of a
  weak checksum trigger it); the human output shows it only if verbose.

Coverage and knowledge
----------------------

`coverage` and `knowledge` each have `status: complete`, or
`status: incomplete` and a nonempty `reasons` list. Coverage may also be
`status: limited`, with a nonempty `reasons` list of limits only.

**Coverage** says whether everything in scope was examined under the declared
policy; it doesn't claim to find every possible duplicate. The rule:

* a *limit* reason makes it `limited` (exit 0). Limits are stable
  consequences of the declared policy or the mode, which rerunning won't
  change and nothing needs fixing for: `bucket_capped`, `work_limit`,
  `class_size_limit`, `busy` and `other_owner_denied`;
* any warning- or error-level diagnostic from the scan or plan makes it
  `incomplete` (exit 3), except `exclude_unreached`. Its reasons include at
  least one that is not a limit, and may list limits too;
* info-level diagnostics that aren't limits, `run_started.warnings`, and
  apply outcomes don't affect it.

| cause | reason | coverage |
|---|---|---|
| a file changed during the scan, then settled | `changed` | incomplete |
| a file still changing at the end of the scan | `busy` | limited |
| unprivileged: another user's closed directory or unreadable file | `other_owner_denied` | limited |
| your own (or, as root, any) closed directory or unreadable file | `permission_denied`, `unreadable` | incomplete |
| a directory deeper than the descriptor budget | `too_deep` | incomplete |
| a subvolume the walk didn't reach | `unreached_subvolume` | incomplete |
| an allocation's references couldn't all be listed | `census_unknown` | incomplete |
| partial matching's fixed caps | `bucket_capped`, `work_limit`, `class_size_limit` | limited |
| partial matching's memory budget | `memory_limit` | incomplete |
| any other scan or plan warning (`error`, `unsupported`, …) | see Reason codes | incomplete |
| an interrupted scan | `interrupted` (listed alone) | incomplete |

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

Grouped by where they appear; a code can appear in several places. Codes
not listed here (`cross_owner`, `hole`, `outside_scope`, `unconfirmed`,
`get_csums_unavailable`, `not_implemented`) are reserved and never emitted.
Some codes are reused with different meanings in different places; the
tables say which. In particular `memory_limit` as a `run_started` warning
means partial matching was switched off for the run (`policies.whole_files`
is then true and coverage is unaffected), while as a diagnostic it means
some partial matches were missed. Limits are info-level diagnostics, so a
script that looks only at warnings misses them; read `coverage.reasons`.

### `diagnostic` records

Coverage column: see [Coverage and knowledge](#coverage-and-knowledge).
Diagnostics emitted during apply never reach `coverage.reasons`.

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
| `exclude_unreached` | notice | warning | none (special-cased) | An `--exclude` path was never reached by the walk, so it excluded nothing. Check the argument. |
| `error` | notice | warning | incomplete | A walk error (`errno` set; the message says what failed). It accompanies `unclassified`, and `unreadable` when the errno isn't EACCES/EPERM. |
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

#### Partial matching (root mode without `--whole-files`; one aggregate each, `file: null`)

| code | kind | severity | coverage | meaning |
|---|---|---|---|---|
| `memory_limit` | notice | warning | incomplete | The index or the extents didn't fit the memory budget, or extending a match didn't fit. Some partial matches are missed. More memory (RAM, or the cgroup's `memory.max`) fixes it. |
| `bucket_capped` | notice | info | **limited** | Sampled blocks of very common content weren't indexed (over the bucket or per-file cap). This is a fixed policy cap. |
| `work_limit` | notice | info | **limited** | Candidate matches weren't compared, or match extensions stopped, at the work limit. This is a fixed policy cap. |
| `class_size_limit` | notice | info | **limited** | Sets of equal ranges had too many copies to pair exhaustively and were paired through a few hub copies. A later run may find more among them. |
| `uncertain_matches` | notice | info | none | Matches among `count` files may be incomplete; the message gives a byte bound. This is informational only. |
| `error` | notice | warning | incomplete | Partial matching failed (a bug); only whole files were matched. `run_finished.sampling.status` is `stopped`. |

#### Planner

| code | kind | severity | coverage | meaning |
|---|---|---|---|---|
| `error` | notice | warning | incomplete | The planner left out malformed input (a bug; `file` may be set). |

#### Cache (emitted right after `run_started`)

| code | kind | severity | coverage | meaning |
|---|---|---|---|---|
| `cache_derived_dropped` | notice | info | none | The cached content hashes were dropped (an older format, or another checksum algorithm or sector size), so files are read again to rebuild them. Expect more I/O this run. |

#### Apply

| code | kind | severity | coverage | meaning |
|---|---|---|---|---|
| `run_stopped` | notice | **error** | none (emitted after coverage is fixed) | An errno stopped the whole run (EIO, ENOMEM or EUCLEAN; `errno` set). `completion` is `fatal_error`. This is the only diagnostic with `error` severity. |

### `subvolume.access.reasons` (`role: source_only`)

| code | meaning |
|---|---|
| `readonly_mount` | The scope's own mount is read-only, so the kernel would refuse with EROFS. Always listed first. `--modify-readonly` does not waive it. |
| `readonly_subvolume` | The subvolume is read-only (a `-r` snapshot, say). `--modify-readonly` waives it. |
| `readonly_mount_elsewhere` | The subvolume is also mounted read-only elsewhere in this mount namespace, and clarified respects that. `--modify-readonly` waives it. Not listed when the scope's own mount is read-only. |
| `error` | The subvolume's read-only flag couldn't be read, so it is treated as source-only. `--modify-readonly` waives it, like `readonly_subvolume`. |

### `unretired.reason`

Planner reasons (one allocation in root mode, one file's data when
unprivileged):

| code | meaning |
|---|---|
| `source_only` | A file referencing this data may not be a destination (`blocker` names it, `detail` says why; see below). Lift the restriction to retire it. |
| `preallocated` | `blocker` references this data as preallocated (unwritten) space or past EOF. Such references are never redirected. |
| `referenced_elsewhere` | Root: the census lists references outside the candidates (another file or snapshot), so retiring it wouldn't free it. Widening the scope may help. |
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
reason that makes `blocker` source-only (the first in walk order when several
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
`partial` means some bytes were remapped (or may have been) before the action
ended.

| code | outcome(s) | meaning |
|---|---|---|
| `uncertain_tail` | ok | The action succeeded, but sharing of the file's last partial block couldn't be verified (`unknown_bytes` > 0). This makes knowledge incomplete. |
| `different` | different, partial | The kernel's comparison found the data differs (it changed since the scan, or a weak-checksum collision). The run records it as a rejection. |
| `send_in_progress` | error, partial, skipped | EAGAIN: a `btrfs send` is using the subvolume. Retry later. |
| `quota` | error, partial, skipped | EDQUOT: a qgroup limit refused the dedupe. |
| `swapfile` | error, partial, skipped | ETXTBSY: the file is an active swapfile. |
| `io_error` | error, partial, skipped | EIO. This also stops the run (the remaining groups get `run_stopped`). |
| `no_space` | error, partial, skipped | ENOSPC. |
| `readonly_mount` | error, partial, skipped | EROFS: the mount is read-only. |
| `error` | error, partial, skipped | Any other errno (`errno` set). For example, EMFILE skips a group with more files than the fd budget. ENOMEM and EUCLEAN also stop the run. |
| `interrupted` | skipped, partial | A signal stopped the run before or during this group. |
| `run_stopped` | skipped | An earlier fatal errno stopped the run before this group (a `run_stopped` diagnostic says which errno). |
| `group_stopped` | skipped, partial | Another action in this group failed or differed, so the rest of the group wasn't attempted. |
| `file_size_limit` | skipped, partial | The next call would pass the soft `RLIMIT_FSIZE`; the group stopped. |
| `vanished` | skipped | Preflight: a file of the group was deleted (or, when unprivileged, is no longer at its path). |
| `replaced` | skipped | Preflight, unprivileged: another file now sits at the admission path. |
| `changed` | skipped | Preflight: a file's size, mtime or ctime changed since the scan. Rerun. |
| `owner_changed` | skipped | Preflight: a file's owner changed. |
| `remapped` | skipped | Preflight: a range no longer maps what the plan expected, or the destination has references the group doesn't redirect, or (unprivileged) unusable extents. Rerun. |
| `already_shared` | skipped | Preflight, unprivileged: the destination's data now shows FIEMAP `SHARED`, so redirecting it would retire nothing. |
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
| `verification_incomplete` | unknown | Root: verification couldn't observe the allocation. |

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
| `cache_version` | The cache is from another clarified version (format, section or policy). It is left alone; use that version, or delete the file. |
| `cache_too_large` | The cache file is over 1 GiB. It is left alone. |
| `cache_location` | No cache location: `HOME` isn't an absolute path, and there is no usable `XDG_CACHE_HOME`. |
| `io_error` | An I/O error opening the cache or its lock. |
| `error` | Anything else: no runtime directory for the lock, or the lock is held at the trust check. |

### `run_started.warnings[].reason`

These warnings have no severity, don't feed `reason_counts`, and never affect
coverage.

| code | meaning |
|---|---|
| `readonly_mount` | A PATH (or the `--filesystem` path) is on a read-only mount, so files under it are source-only. |
| `readonly_mount_elsewhere` | This filesystem is mounted read-only elsewhere (at a located root, or at one that couldn't be identified, in which case every file is source-only). The message says whether `--modify-readonly` waives it. |
| `qgroups_enabled` | Quotas are on. Each dedupe has an accounting cost, and a qgroup limit can refuse it (`quota`). |
| `sampling_repinned` | The cache's pinned sampling rate needs more index memory than this run's budget, so a coarser one is used (and pinned if the cache is ready). Expect new matches on the next run, then results settle. |
| `memory_limit` | The memory budget can't hold a partial-matching index at all, so partial matching is **disabled** for this run (`policies.whole_files: true`, `sampling.status: disabled`). |
| `cache_untrusted`, `cache_locked`, `cache_foreign`, `cache_version`, `cache_too_large`, `cache_location`, `io_error`, `error` | Mirrors `run_started.cache.reason` when the cache is unavailable. |
| `cache_corrupt` | The cache file was corrupt and is being started over. `cache.status` is `ready` with `entries: 0`. |
| `cache_version` | Also with `cache.status: ready`: the cache's partial-matching policy is from an older clarified, so a new one is chosen. |

### `run_finished`

#### `coverage.reasons`

The diagnostic codes above marked limited or incomplete, or exactly
`[interrupted]` when the scan was interrupted (earlier warnings then stay in
the diagnostics and `reason_counts` only).

#### `totals.retired_bytes.reason`

| code | status | when |
|---|---|---|
| `report_only` | not_applicable | A run without `--apply`. Only appears here. |
| `unprivileged` | unknown | An unprivileged apply run. |
| `group_stopped`, `verification_incomplete` | unknown | Root apply: the first (in code order) of the operations' unknown reasons. `knowledge.reasons` lists them all. |

#### `run_finished.cache.reason` (`status: failed`)

The cache wasn't saved. This never affects coverage, knowledge or the exit
code.

| code | meaning |
|---|---|
| `cache_untrusted` | The trust check failed at save time. |
| `cache_foreign`, `cache_version`, `cache_too_large` | The file on disk changed into something clarified won't replace (it is preserved). |
| `io_error` | An I/O error while writing or replacing the file. |
| `error` | The clock predates 1970, or another lock problem. |

Changes
-------

* **Version 5.** Breaking: `totals.groups_failed` no longer counts groups the
  run's stop left unfinished; they are in the new `totals.groups_stopped`.
  `busy` and `other_owner_denied` are limits (coverage `limited`, exit 0;
  previously `incomplete`, exit 3). Added `totals.predicted_retired_bytes`
  and `sampling.memory_budget`; additively, the `sampling_repinned` and
  `cache_derived_dropped` notices and `unretired.duplicated_bytes`.
* **Version 4.** Breaking: coverage `status: limited`, which `bucket_capped`
  and `work_limit` now produce instead of `incomplete`. Added the
  `class_size_limit` reason; additively, `filesystem.block_size`,
  `sampling.pin`, and `run_finished.sampling`'s `star_classes`,
  `layouts_dropped` and `mirrors_dropped`.
* **Version 3.** Added `unretired.equality` (so `unretired` also describes
  copies whose equality was not established) and `run_finished.cache`;
  additively, partial matching: `sampling.per_file_limit` and
  `sampling.index_entries`, range `size`, `run_finished.sampling`, and the
  `work_limit` and `uncertain_matches` reasons.
* **Version 2.** Subvolumes moved out of `run_started` into `subvolume`
  records (so the status comes before the scan); added `unretired` records.
