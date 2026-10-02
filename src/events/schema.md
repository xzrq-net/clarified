Version 5 output contract
=========================

Version 2 moved subvolumes out of `run_started` into `subvolume` records
(so the status comes before the scan) and added `unretired` records.
Version 3 added `unretired.equality`, so that `unretired` also describes
copies whose equality was not established (not read to confirm, or never
compared), and `run_finished.cache`. Partial (extent-level) matching then
added, within version 3: `sampling.per_file_limit` and
`sampling.index_entries`, range `size`, `run_finished.sampling`, and the
`work_limit` and `uncertain_matches` reasons. Version 4 added coverage
`status: limited` (the stable limits of the declared policy, listed, exit
0), which `bucket_capped` and `work_limit` now mean instead of `incomplete`,
and the `class_size_limit` reason; and, additively, `filesystem.block_size`,
`sampling.pin`, and `run_finished.sampling`'s `star_classes`,
`layouts_dropped` and `mirrors_dropped`. Version 5 split `totals.groups_failed`
from the new `totals.groups_stopped` (groups the run's stop left unfinished
are no longer failures), added `totals.predicted_retired_bytes` and
`sampling.memory_budget`, and made `busy` and `other_owner_denied` limits
(coverage `limited`); additively, the `sampling_repinned` and
`cache_derived_dropped` notices, and `unretired.duplicated_bytes`.

`Event` is an internally tagged JSON object (`type`). All integer fields are
exact JSON integers in `0..=u64::MAX`; consumers must preserve integer precision
(for example Python's `json.loads`, not a JavaScript `Number` parser). No byte
count passes through floating point. `null` means an optional field is absent;
unknown measurements instead carry an explicit status and reason.

The eight records, in serialization order:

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

Nested records
--------------

* `intent`: `report_only` or `apply`; `mode`: `root` or `unprivileged`.
* `filesystem`: `uuid`, `checksum` strings, and `block_size` (the sector
  size, a power of two: the block of checksums, sampling and alignment).
* `capabilities`: `tree_search`, `logical_ino`, `open_by_handle`, `get_csums`
  booleans describing probe results, not inferred from uid.
* `scope`: `kind` (`paths` or `filesystem`), `paths`, `exclusions`. Paths are
  resolved paths. Scope describes the arguments at startup; it is not an
  authorization token or a promise that attributes cannot change.
  `filesystem` (root mode only) has exactly one path, the one naming the
  filesystem. Every other path of such a run (subvolume locations, files,
  diagnostics) is relative to the filesystem's top-level subvolume and
  written `fs:/a/b` (`fs:/` is the top level's root directory), since the
  subvolumes needn't be mounted anywhere. `fs:subvolid=N` names subvolume
  `N` when its location is unknown (diagnostics only). Paths of `paths`
  runs are absolute, so neither form can be mistaken for one. The walk
  starts at the top level and reaches subvolumes by path; each subvolume
  it doesn't reach gets a diagnostic: `pending_deletion` (deleted, waiting
  for the cleaner), `vanished` (deleted during the run), `excluded` (its
  links put it under an exclusion), or `unreached_subvolume` (a warning:
  not linked from the top level, or under a directory not walked).
* `subvolume`: one per subvolume the walk entered, as it is entered (ids are
  unique within a run): `id`, `location` (a path object: where the walk
  entered it), `access`. Access has `role: source_and_destination`, or
  `role: source_only` plus a nonempty `reasons` list.
* `unretired`: data that has an equal copy elsewhere (or may have: see
  `equality`) but that the plan leaves duplicated, with a `reason`. Either
  one destination-side allocation the planner could not retire
  (`allocation` set in root mode; unprivileged: one file's data,
  `allocation` null), or a set of files left out before planning
  (`already_shared`: they reference the same extents; `no_destination`:
  none may be a destination; `shared`, for a set compared by size only:
  every file that may be a destination by its role shows FIEMAP `SHARED`,
  so unprivileged mode can't establish retirement). Planner reasons:
  `source_only` (with `detail`, the walk reason of `blocker`),
  `preallocated` (`blocker` references it as unwritten space or past EOF),
  `referenced_elsewhere` (the census lists references outside the
  candidates), `census_unknown`, `no_source`, `fragmentation`, and
  unprivileged `shared` (FIEMAP shows the file's data shared with something
  unknown, possibly the other copies listed, so whether separate copies
  remain is not established). Each allocation that still has equal data in
  another one once the plan is done is listed, including one others were
  retired onto. `files` are the candidate files referencing it once the
  plan is done (as simulated, not observed), or the set's files.
  `equality` says how far the copies are known to be equal: `extents`
  (exactly the `already_shared` sets), `csum` (equal checksums under a
  collision-resistant algorithm, not read), `confirmed` (read and
  compared), `unconfirmed` (equal checksums under a weak algorithm, not
  read: every allocation of these copies is pinned by a source-only or
  preallocated reference or an incomplete census, so nothing could be
  retired even if they are equal), or `size_only` (same size and owner,
  contents never compared: no file of the set may be a destination; only
  with `no_destination` or `shared`, and no allocation). `csum` occurs
  only when `filesystem.checksum` is sha256 or blake2b, `confirmed` and
  `unconfirmed` only when it is crc32c or xxhash64; the same holds for
  candidate `evidence`. Data that is not even the same size as another
  candidate's is never listed.
  `bytes` is the allocation size (`basis: allocation`, equal to
  `allocation.disk_num_bytes`), else logical bytes (`basis: logical`): the
  file's data, or for a set all copies but one (for `size_only`, what
  they would be if equal; for `already_shared`, copies that take no
  space of their own). An allocation is never both unretired and a
  candidate's, nor unretired twice. `duplicated_bytes` is how much data
  actually has an equal copy elsewhere, in logical bytes counted once each
  (whole blocks): for an allocation, the part still duplicated once the
  plan is done, which with partial matching can be far less than its
  size, and for a compressed one can exceed its disk size; for a set of
  files, `bytes`. It is positive, at most `bytes` when that is logical,
  and null exactly when `equality` is `size_only`. Human output leads with
  it where it differs from the size: "1 MiB duplicated, in 3 allocations
  (172 MiB on disk)". These records describe the plan: they precede
  operations.
* A path object has exactly one key: `path` for valid UTF-8, otherwise
  `path_b64` (standard RFC 4648 base64, with padding). Decode it to Unix bytes.
  A file has `identity` (or null) and the same path key, flattened. An identity
  has `subvolume`, `inode`, `generation`. A range has `file`, `offset`,
  `length`, and `size`, the file's size as scanned (the range ends within it;
  a range from 0 of that length is the whole file).
* `policies`: effective `whole_files`, `min_size` in bytes, `modify_readonly`,
  `cross_owner`, `include_nocow`. `whole_files` is false exactly when partial
  (extent-level) matching runs: root mode without `--whole-files`.
  Unprivileged mode requires whole files. `min_size` is the shortest maximal
  equal range partial matching looks for (`--min-size`); 0 with whole files,
  which have no minimum.
* `cache`: `status: disabled` (`--no-cache`); `status: ready` with
  `location` (the cache file) and `entries` (records loaded; 0 for a new or
  a corrupt one, which a warning names); or `status: unavailable` with
  nullable `location` and `reason` (`cache_untrusted`, `cache_locked`,
  `cache_foreign`, `cache_version`, `cache_too_large`, `cache_location`,
  `io_error`, `error`), detailed by a warning. Unavailable means the run
  neither uses nor writes it. `progress.cache_hits` counts cached
  hints used instead of reading: a file's fingerprint, its confirmation
  digest, a range's confirmation digest, and a file's block hashes (all
  that partial matching would otherwise read) count once each.
* `sampling`: `status: disabled` (exactly when `policies.whole_files`); or
  `status: enabled` with `policy`, `modulus` (M, positive: one block hash in M
  is indexed), `bucket_limit` and `per_file_limit` (positive: occurrences of
  one hash indexed in all, and per file), `index_entries` (positive: what
  this run's memory budget holds), `memory_budget` (`bytes`, and `source`:
  `ram` for a quarter of physical memory, `cgroup` for a quarter of the
  cgroup's `memory.max` where that is lower, `bound` where the budget's
  fixed bounds, 256 MiB to 16 GiB, apply), `pin` and `pinned`. `pin` is
  `cached` (M came from the cache, where the first run that sampled this
  filesystem pinned it), `new` (chosen now from the memory budget and the
  filesystem's used space; pinned when the cache is saved) or `none`
  (chosen for this run only: the cache is disabled or unavailable). A
  cached M the budget no longer holds is replaced by the coarser M it does
  (`pin: new`, never a finer one), with a `sampling_repinned` warning in
  `run_started.warnings`: plans converge again under the new M. `pin` is `none` exactly
  when `cache` is not `ready`; `pinned` is `pin == cached`. A plan converges
  (a second run plans nothing) only under an unchanged M. Human output
  shows M with the chance that a `min_size` match is found, `1 − (1 −
  1/M)^(min_size / block_size)` for non-adversarial data, rounded down. The
  policy name versions the algorithm; it never exposes a private hashing key.
* `warnings`: notices with `reason`, `message`.
* `phase`: `walk`, `scan`, `confirm`, `plan`, `apply`, `verify`, `cache`.
  Progress counters are cumulative for the run. Producers rate-limit events;
  renderers never use wall-clock throttling or hide JSON events.
* Diagnostics use `severity: info|warning|error`, `kind: skip|notice`, positive
  occurrence `count`, nullable `file`, nullable positive OS `errno`, and a
  human-readable `message`. Consumers branch on `reason`, never on prose.
  Aggregate diagnostics use a null file. Do not emit individual occurrences
  and then count them a second time in aggregates. The CLI aggregates
  routine per-file skips (info severity: symlinks, inline files, excluded
  entries, …) into one diagnostic per reason with their `count`, where a
  reason has more than one, unless `-v`, counting them as they happen (in
  constant memory, after the scan's other diagnostics); with `-v` they are
  streamed per file as they happen, during the scan. Warnings stay per
  file. Final `reason_counts` is authoritative. Human output hides only per-file skips unless verbose.
* Candidate actions have `action_id`, `source`, `destination`, `evidence`
  (`csum` or `confirmed`). IDs are unique within a group; group IDs are unique
  within a run. Source and destination lengths are equal and positive.
  `csum` means no separate confirmation read, not a kernel comparison.
* `allocations` describes destination allocations: `status: known` and an
  `allocations` list of `{disk_bytenr, disk_num_bytes, generation}`, or
  `status: unknown` with `reason` (unprivileged allocation identity is unknown).
* `predicted_retired_bytes`: `bytes`, `basis: allocation|logical`. This is
  always an estimate. Root uses allocation bytes; unprivileged uses logical
  bytes. Neither is a measured filesystem free-space delta.
* Operation actions have `action_id`, `outcome: ok|different|partial|skipped|error`,
  nullable `reason`, nullable `errno`, `deduped_bytes`, `unknown_bytes`.
  Non-ok outcomes require a reason. Different/skipped actions have zero remapped
  bytes. An `ok` action accounts for its full requested length in deduped plus
  unknown bytes; any unknown bytes require a reason. `different` says only
  that the kernel comparison found inequality.
  `partial` can include successful actions of a stopped retirement group.
* `retirement` has `retired_bytes` (an observation below) and `pending_bytes`
  (known allocation bytes held by subvolumes pending deletion). Observations
  are separate from ioctl outcomes; a later race never rewrites the outcome.
* An observed byte count has `status: known, bytes`; or
  `status: unknown, known_bytes, reason`, where `known_bytes` is an observed
  lower bound; or `status: not_applicable, reason`. Report-only retirement is
  not applicable (`report_only`), and so is the retirement of an operation
  group in which no action remapped or may have remapped anything
  (`not_attempted`: zero deduped and unknown bytes). Otherwise unprivileged
  apply retirement is unknown (`unprivileged`, lower bound zero), including
  the run total even when no work was found.
* `completion`: `completed`, `fatal_error`, `interrupted`. `interruption` is
  null except for interrupted runs, when it contains a numeric `signal`.
* `run_finished.sampling`: what partial matching did. `status: disabled`
  exactly when `run_started.sampling` is; `stopped` when it was enabled but
  didn't finish (interrupted, or failed: an `error` diagnostic says so), so
  no partial match was planned; else `completed` with `files` (streamed
  through the matcher), `mirrors` (files with exactly another's extents,
  matched through that one), `indexed` (sampled block hashes indexed),
  `classes` and `confirmed` (classes of equal ranges found; runs confirmed
  into the plan's model), `bucket_dropped` and `memory_dropped` (sampled
  blocks not indexed: over a hash's limits, over the memory budget),
  `work_skipped` (candidate matches not compared: work limit),
  `star_classes` (classes with more than 32 groups of copies referencing
  distinct bytes, planned as one star run, for which a later run may find
  more: no convergence promise), `layouts_dropped` (files whose extents
  didn't fit the memory budget, left out) and `mirrors_dropped` (files with
  another's extents that no longer matched them when read again, left
  out). Each loss has a diagnostic: the policy limits `bucket_capped`,
  `work_limit` and `class_size_limit` are info notices that make coverage
  `limited`; `memory_limit` (index full, extents over budget, or a bridge
  across differing blocks whose segments didn't fit: actionable, with more
  memory) is a warning that makes it `incomplete`. A bridge stopped at the
  work limit is a `work_limit` notice. `uncertain_bytes`
  (written bytes of files whose matches may be incomplete for reasons other
  than sampling, or were dropped because the file changed: a ceiling, not
  an estimate) and `bytes_read` (read to hash blocks without a usable
  stored checksum: compressed or `NODATASUM` data, the partial EOF block).
  Sampling itself is not a coverage loss: coverage is relative to the
  declared policy. Nor is the matcher's selection and closure uncertainty
  (ordinary repeated data, and random collisions of a weak checksum,
  trigger it): an info notice `uncertain_matches` gives the number of files
  and the `uncertain_bytes` bound. Human output shows it only if verbose.
* `run_finished.cache`: `status: unused` exactly when `run_started.cache`
  is not `ready`; otherwise `status: saved` with `entries` (records now in
  the file) and the records dropped before writing, `expired` (last
  derived, not merely used, 30 or more days ago), `invalid` (malformed) and
  `evicted` (the oldest, to fit 1 GiB); or `status: failed` with `reason` and `message` (the cache file is
  unchanged, or if the failure came after the atomic replacement, holds
  this run's records without a durability guarantee). The cache only holds
  hints, so neither outcome affects coverage, knowledge or the exit code.
* `coverage` and `knowledge` each have `status: complete`, or
  `status: incomplete` and a nonempty `reasons` list; coverage may also be
  `status: limited` with a nonempty `reasons` list of limits only: stable
  consequences of the declared policy or the mode, which rerunning won't
  change and nothing needs fixing for. They are `bucket_capped`,
  `work_limit`, `class_size_limit`; `busy` (a file that changed during the
  scan and was still changing at its end: being written); and
  `other_owner_denied` (unprivileged mode: an entry owned by another user
  that this user may not enter or read). Coverage reasons by cause:

  | cause | reason | coverage |
  |---|---|---|
  | a file changed during the scan, then settled | `changed` | incomplete |
  | a file still changing at the end of the scan | `busy` | limited |
  | unprivileged: another user's closed directory or unreadable file | `other_owner_denied` | limited |
  | your own (or, as root, any) closed directory or unreadable file | `permission_denied`, `unreadable` | incomplete |
  | partial matching's fixed caps | `bucket_capped`, `work_limit`, `class_size_limit` | limited |
  | partial matching's memory budget | `memory_limit` | incomplete |
 Incomplete reasons
  include at least one that is not a limit (and may list limits too).
  Coverage is relative to the requested scope and declared sampling policy,
  not a claim to find every possible duplicate. Knowledge is never limited;
  it also requires completed execution, coverage that is complete or
  limited, all apply operations, and no unknown or pending outcome bytes.
  Thus unprivileged apply can complete successfully with incomplete knowledge.
  Report-only can have complete knowledge of its report, without predicting
  that the kernel will accept candidates or claiming to have measured savings.
* `totals`: `candidate_bytes`, `deduped_bytes`, `retired_bytes` (observation),
  `unknown_bytes`, `pending_retired_bytes`, `predicted_retired_bytes`,
  `groups_failed`, `groups_stopped`. `predicted_retired_bytes` (`bytes`,
  `basis`) sums the candidates' predictions, in the mode's basis: the
  would-free estimate, without summing candidates. Candidate bytes
  sum destination lengths of emitted candidate actions. Deduped bytes sum
  confirmed logical remaps from operations (request arithmetic, never the
  kernel's `bytes_deduped`). Unknown bytes sum requested logical bytes whose
  remap is unresolved, e.g. unverified EOF tails; they do **not** quantify
  unknown physical retirement. Multiple rounds can count a logical range
  again. Deduped, retired and candidate bytes are never equated or subtracted
  to infer savings. Retired and pending totals sum operation observations.
  `groups_stopped` counts operation groups the run's stop left unfinished:
  every non-`ok` action has reason `interrupted` or `run_stopped` (some may
  have remapped part first); only an interrupted or fatal run has them.
  `groups_failed` counts the other groups with any non-`ok` action,
  including skipped ones. A retirement shortfall after successful remaps is
  reported independently and does not alone count as an action failure.
* `reason_counts`: object mapping stable reason codes to occurrence counts.
  Codes are defined in `ReasonCode`; additions are allowed within a schema
  version. Consumers must tolerate new codes and object fields.

Stream and renderer contract
----------------------------

One `run_started` comes first, before the scan; `subvolume` and `progress`
records follow while it runs. All candidates and unretired records precede
operations. There is one
terminal `operation` per candidate group in apply mode, accounting for every
action, including skipped/unattempted actions. Producers buffer ioctl outcomes
until verification can populate the independent retirement observation. A
fatal/interrupted run may finish with missing operations, but knowledge must
be incomplete. Report-only emits no operations. `run_finished` comes last.
A missing finish means knowledge is incomplete regardless of prior records.

Both renderers check lifecycle, IDs, range arithmetic, aggregate byte totals,
estimate units, and complete-knowledge claims. They cannot check that a producer
actually observed the filesystem facts it asserts. A renderer error is fatal:
do not retry the event or emit a finish through that renderer. I/O can leave a
truncated final line; consume only complete LF-terminated JSON records and treat
the absence of a valid finish as incomplete. Renderers flush every event and
never synthesize a successful finish on drop.

Root candidate estimates must equal the sum of their known allocation sizes;
known retired plus pending bytes cannot exceed that sum. Unprivileged
candidates carry unknown allocation identity and a logical estimate.
The same destination allocation (address and generation) cannot occur twice
within a run, even in different groups; this prevents double-counted savings.

`RunFinished::exit_code()` gives 1 for fatal/interrupted, 3 for completed with
failed groups or incomplete coverage, otherwise 0 (limited coverage included). Unknown retirement alone
does not make unprivileged operation fail. Usage errors (2) precede this stream.

Human output prints status first, then a line per subvolume as it is
entered (source-only ones once the scan is done: one line each if verbose
or if there are at most three, else one summary line per reason), then a
scan summary and plan before the first apply-phase progress, operation or
finish, then results. The plan line counts file pairs as well as groups
where the two differ ("21 file pairs in 173 groups"). Unretired data is
summarized by reason, largest first; if verbose, each set of files and its
blocker follows on one line, however many allocations it holds. Results
keep failed groups ("failed: N groups (reasons)") apart from those the run
stopped ("unfinished: N groups, the run stopped first"). Apply-phase progress
(`apply`, `verify`) is apply-only and ends the candidates. Byte quantities use
IEC units with at most one decimal, calculated using integer arithmetic. Lower bounds round downward.
Complete/zero/default status lines are omitted. Report-only has no apply results.

The default plan lists the ten groups with the largest prediction, descending,
with group ID breaking ties. Predictions use allocation bytes in root mode and
logical bytes in unprivileged mode; unprivileged physical savings are shown as
unknown. Verbose output lists all groups, every supplied per-file skip, and the
`uncertain_matches` notice.
With partial matching (`policies.whole_files` false), groups whose actions
all redirect one destination file to one source file are listed by that
pair instead: its data and predicted retirement, then its destination ranges
and their sources, merged where contiguous (four unless verbose; none when
the pair is a whole file). Each range is shown in one IEC unit, the largest
that still tells its ends apart; exact bytes if verbose. Notices give sizes
in IEC units too; JSON fields carry the exact counts. The ten pairs with the largest prediction come
first; groups spanning several pairs follow as groups.
Skip summaries count `kind: skip` diagnostics (inline files only if verbose:
they are routine, tiny and can't be shared); general reason counts may also
include notices and failures and are not all labelled as skips. A run whose
scan was interrupted says so instead of "nothing to dedupe".

`HumanOptions::stderr_is_tty` enables a single updating progress line using CR
and ANSI erase-line sequences. It defaults to false: redirected stderr has no
progress or terminal controls. Progress is cleared before diagnostics or plan/
results output. Diagnostics still go to stderr in both modes.

Safe paths print bare; other paths use shell-style `$'…'` quoting. Nonprinting
characters and invalid UTF-8 are escaped as their original bytes (`\xNN`).
Classification uses the Rust toolchain's Unicode tables through `escape_debug`:
Cc/Cf/Co/Cn/Zl/Zp, non-ASCII spaces, grapheme extenders and default-ignorable
characters. Blank Hangul fillers and BRAILLE PATTERN BLANK are also explicitly
escaped, including in the bare-path shortcut. Backslashes and single quotes
escape themselves within quoted paths. Thus raw `0x80`, UTF-8 U+0080
(`\xc2\x80`) and literal text `\x80` remain distinct.

Prose escapes nonprinting characters without quoting spaces or doubling literal
backslashes. Producers embedding paths in messages must first render them with
`EventPath`/`escape`, never lossy `Path::display()`. The human renderer preserves
those path escapes exactly once; it cannot recover bytes lost by a producer.

Host golden fixtures under `testdata/` show a small apply run in both formats.
They form part of the versioned field-name and rendering contract.

A verified retirement shortfall after successful requests does not cause exit
3. Human results report the shortfall separately from action failures. The
current known-retirement record has no cause field: when no cause is available,
human output says the allocation remains present and its cause is unknown; it
does not infer a race. Unknown/pending retirement makes knowledge incomplete.
