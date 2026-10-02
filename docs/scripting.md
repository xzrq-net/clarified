# Scripting with `--json`

`--json` writes one JSON object per line to stdout, and nothing else goes to
stdout. Each object has a `type`. The schema version (currently 5) is in
`run_started.schema_version`; the full contract is
[src/events/schema.md](../src/events/schema.md).

**Record order:**

1. `run_started`, perhaps followed by a cache notice (`diagnostic`);
2. `subvolume` and `progress` records while scanning (with `-v`, also
   per-file info-level `diagnostic` records);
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
  check the exit code. Stderr can also carry a startup warning.
- **Branch on `reason` codes, never on `message` text.** The codes are listed
  in `ReasonCode` in [src/events/mod.rs](../src/events/mod.rs). New codes and
  fields may appear within a schema version.
- **Paths** are `{"path": …}`, or `{"path_b64": …}` for names that are not
  valid UTF-8. Use `.path // .path_b64`.
- **Integers are exact u64.** jq 1.7 or later and Python keep them exact when
  passing them through. Sums in jq are exact below 2^53 bytes (8 PiB).
- **Units differ by mode.** `predicted_retired_bytes.basis` is `allocation` in
  root mode and `logical` (file bytes) in unprivileged mode.
- **Don't combine the totals.** Never add or subtract these to infer savings:
  - *candidate*: destination bytes the plan would remap, whether or not
    apply ran or succeeded;
  - *deduped*: ranges the kernel compared and remapped, counted from
    clarified's own requests (the kernel's `bytes_deduped` can overstate);
  - *retired*: disk allocations observed to be gone after apply, i.e. space
    actually freed. Known only in root mode.

## Recipes

Save the stream and the exit code first:

```sh
clarified --json /data > run.jsonl; echo $?
```

The sample outputs are real, from three runs on `/data`, in this order:

- the report in the [README example](../README.md#example);
- an apply on a filesystem with three 256 KiB copies of a file in subvolume
  `q`, whose qgroup limit refuses every dedupe;
- a report on a single 256 MiB file of 0xFF bytes, which runs into partial
  matching's fixed limits.

**Did the run complete, and is its report complete?**

```sh
jq -cnR '[inputs | fromjson? | select(.type == "run_finished")]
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

- `completion` is `completed`, `interrupted` or `fatal_error`. An interrupted
  scan plans nothing, so check it before trusting any total.
- `coverage` is `complete`, `limited` or `incomplete` (see
  [Exit codes](../README.md#exit-codes)). `knowledge` is never `limited`.
- `knowledge: incomplete` with `why: ["unprivileged"]` is the normal result of
  an unprivileged apply, which can't observe freed space.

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
- `unknown_bytes` counts bytes whose remap is unresolved: a failed call may
  have remapped part of its range.
- `pending_retired_bytes` is freed once the btrfs cleaner finishes dropping
  deleted subvolumes.
- `groups_failed` counts groups that went wrong; `groups_stopped` those an
  interrupted or stopped run didn't finish (not failures).

**What failed, and why?**

```sh
jq -cn '[inputs] as $ev
  | ($ev | map(select(.type == "candidate") | {key: (.group_id | tostring), value: .}) | from_entries) as $cand
  | $ev[] | select(.type == "operation") | .group_id as $g
  | .actions[] | select(.outcome != "ok") | .action_id as $a
  | {group: $g, outcome, reason, errno,
     destination: ($cand[$g | tostring].actions[] | select(.action_id == $a)
                   | .destination.file | .path // .path_b64)}' run.jsonl
```
```json
{"group":1,"outcome":"error","reason":"quota","errno":122,"destination":"/data/q/f3"}
{"group":2,"outcome":"error","reason":"quota","errno":122,"destination":"/data/q/f2"}
{"group":3,"outcome":"error","reason":"quota","errno":122,"destination":"/data/q/f1"}
```

| outcome | meaning | example reasons |
|---|---|---|
| `different` | the kernel found the bytes unequal (the cause is unknown) | |
| `skipped` | not attempted | `changed` (the file changed since the scan); `interrupted`, `run_stopped` (the group counts as stopped, not failed) |
| `error` | the call failed | `quota`, `send_in_progress`, `no_space`, `io_error` |
| `partial` | this action remapped some bytes, then stopped | |

After the first non-ok action, the rest of its group is not attempted.
Apply can also stop the whole run after `ENOSPC`, `EIO` or `EROFS`: you then
get a `run_stopped` diagnostic and `completion: fatal_error`.

**Which groups succeeded but freed less than predicted?** (root) The usual
cause is a concurrent reflink or snapshot. This doesn't affect the exit code.

```sh
jq -cn '[inputs] as $ev
  | ($ev | map(select(.type == "candidate") | {key: (.group_id | tostring), value: .predicted_retired_bytes.bytes}) | from_entries) as $pred
  | $ev[] | select(.type == "operation" and all(.actions[]; .outcome == "ok"))
  | select(.retirement.retired_bytes.status == "known"
           and .retirement.retired_bytes.bytes < $pred[.group_id | tostring])
  | {group: .group_id, predicted: $pred[.group_id | tostring], retired: .retirement.retired_bytes.bytes}' run.jsonl
```

**What did the scan skip or warn about?**

```sh
jq -c 'select(.type == "run_started") | .warnings[]' run.jsonl   # about the setup
jq -c 'select(.type == "diagnostic" and .severity != "info")
  | {reason, severity, count, path: (.file | if . then .path // .path_b64 else null end), message}' run.jsonl
jq -c 'select(.type == "run_finished") | .reason_counts' run.jsonl   # authoritative counts
```
```json
{"reason":"qgroups_enabled","message":"qgroups enabled: each dedupe has an accounting cost, and a qgroup limit can refuse it"}
{"already_shared":1,"source_only":4}
{"quota":3}
{"bucket_capped":2040,"uncertain_matches":1,"class_size_limit":1}
```

The first line is from the qgroup run; none of the three runs has a
warning-level diagnostic. The `reason_counts` lines are one per run.
`reason_counts` also counts reasons that are not diagnostics: `quota` here
counts failed actions, `already_shared` and `source_only` count `unretired`
records.

Limits (`bucket_capped`, `work_limit`, `class_size_limit`, `busy`,
`other_owner_denied`) are info-level, so the diagnostic command doesn't list them;
they show up in `reason_counts` and `coverage.reasons`. Routine info-level
skips (symlinks, inline files, …) come as one diagnostic per reason (with a
`count` and no file when there are several); pass `-v` to get one per file.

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
jq -cn '[inputs | select(.type == "unretired")] | group_by(.reason)
  | map({reason: .[0].reason, records: length, bytes: (map(.bytes.bytes) | add),
         duplicated: (map(.duplicated_bytes // 0) | add)})' run.jsonl
```
```json
[{"reason":"already_shared","records":1,"bytes":41943040,"duplicated":41943040},{"reason":"source_only","records":4,"bytes":134217728,"duplicated":134217728}]
```

`bytes` is the allocations' size on disk (root mode), or file data;
`duplicated` is how much of it actually has a copy elsewhere. With partial
matching, an allocation can be listed because a small part of it is still
duplicated, so the two can differ a lot.
