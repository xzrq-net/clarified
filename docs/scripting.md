# Scripting with `--json`

`--json` writes one JSON object per line to stdout, and nothing else goes to
stdout. Each object has a `type`. The schema version is in
`run_started.schema_version`; the full contract is
[src/events/schema.md](../src/events/schema.md).

Records arrive in a fixed order: `run_started`, then `subvolume` and
`progress` while scanning, diagnostics, every `candidate` and `unretired`,
then (apply only) one `operation` per candidate, and `run_finished` last.
Details in the contract's [Stream](../src/events/schema.md#stream) section.

**Rules for consumers:**

- **No `run_finished` means the outcome is unknown**, whatever came before.
  The first recipe below checks for this. The others assume a complete
  stream.
- **Errors before the stream starts produce no JSON.** Usage errors, missing
  kernel support and a held run lock print `clarified: …` on stderr. Always
  check the exit code. Stderr can also carry a startup warning.
- **Branch on `reason` codes, never on `message` text.** The codes are listed
  in the contract's [Reason codes](../src/events/schema.md#reason-codes)
  section. New codes and fields may appear within a schema version.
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
- an apply on a filesystem with a 256 KiB file and three copies of it in
  subvolume `q`, whose qgroup limit refuses every dedupe;
- a report on a single 256 MiB file that repeats the same 64 KiB, which runs into
  partial matching's fixed limits.

**Did the run complete, and did it examine everything?**

```sh
jq -cnR '[inputs | fromjson? | select(.type == "run_finished")]
  | if length == 0 then {completion: "unknown (no run_finished)"}
    else .[0] | {completion, coverage: .coverage.status, why: (.coverage.reasons // []),
                 failed: .totals.groups_failed}
    end' run.jsonl
```
```json
{"completion":"completed","coverage":"complete","why":[],"failed":0}
{"completion":"completed","coverage":"complete","why":[],"failed":3}
{"completion":"completed","coverage":"limited","why":["bucket_capped"],"failed":0}
```

- `completion` is `completed`, `interrupted` or `fatal_error`. An interrupted
  scan plans nothing, so check it before trusting any total.
- `coverage` is `complete`, `limited` or `incomplete` (see
  [Outcome at a glance](../src/events/schema.md#outcome-at-a-glance)).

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
{"candidate_bytes":786432,"deduped_bytes":0,"retired_bytes":{"status":"known","bytes":0},"unknown_bytes":786432,"pending_retired_bytes":0,"predicted_retired_bytes":{"bytes":786432,"basis":"allocation"},"written_bytes":0,"predicted_written_bytes":0,"groups_failed":3,"groups_skipped":0,"groups_stopped":0}
```

- `retired_bytes.status` is `known`; `unknown` (unprivileged, or verification
  cut short), where `known_bytes` is a lower bound; or `not_applicable`
  (report-only).
- `written_bytes` is what `--copy-rest` wrote: subtract it from what was freed.
- `unknown_bytes` counts bytes whose remap is unresolved: a failed call may
  have remapped part of its range.
- `pending_retired_bytes` is freed once the btrfs cleaner finishes dropping
  deleted subvolumes.
- `groups_failed` counts groups that went wrong; `groups_skipped` those whose
  files changed after the scan or proved different (not failures); `groups_stopped` those an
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

After the first call that fails or differs, the rest of its group is not attempted.
A full or read-only filesystem stops the whole run (see the contract's
[errno rule](../src/events/schema.md#operationactionsreason)): you then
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
{"no_source":2}
{"quota":3}
{"bucket_capped":4087,"no_source":4}
```

The first line is from the qgroup run; none of the three runs has a
warning-level diagnostic. The `reason_counts` lines are one per run.
`reason_counts` also counts reasons that are not diagnostics: `quota` here
counts failed actions, `no_source` counts `unretired` records.

Limits (`bucket_capped`, `work_limit`, `class_size_limit`,
`other_owner_denied`) are info-level, so the diagnostic command doesn't list them;
they show up in `reason_counts` and `coverage.reasons`. Routine info-level
skips (symlinks, NOCOW files, …) come as one diagnostic per reason (with a
`count` and no file when there are several); pass `-v` to get one per file.

**What would be shared from where?**

```sh
jq -r 'select(.type == "candidate") | .actions[]
  | "\(.destination.file | .path // .path_b64) \(.destination.offset)+\(.destination.length) <- \(.source.file | .path // .path_b64) \(.source.offset)"' run.jsonl
```
```
/data/images/vm2.img 268435456+33554432 <- /data/images/vm1.img 234881024
/data/home/alice/old3-copy.bin 0+33554432 <- /data/home/alice/old3.bin 0
/data/snap-before/alice/old3-copy.bin 0+33554432 <- /data/home/alice/old3.bin 0
/data/home/alice/old2-copy.bin 0+33554432 <- /data/home/alice/old2.bin 0
/data/snap-before/alice/old2-copy.bin 0+33554432 <- /data/home/alice/old2.bin 0
/data/home/alice/old1-copy.bin 0+33554432 <- /data/home/alice/old1.bin 0
/data/snap-before/alice/old1-copy.bin 0+33554432 <- /data/home/alice/old1.bin 0
/data/home/alice/notes-backup.bin 0+8388608 <- /data/home/alice/notes.bin 0
/data/images/vm2.img 134217728+33554432 <- /data/images/vm1.img 100663296
/data/images/vm2.img 167772160+100663296 <- /data/images/vm1.img 134217728
```

**Why is duplicate data left alone?**

```sh
jq -cn '[inputs | select(.type == "unretired")] | group_by(.reason)
  | map({reason: .[0].reason, records: length, bytes: (map(.bytes.bytes) | add),
         duplicated: (map(.duplicated_bytes // 0) | add)})' run.jsonl
```
```json
[{"reason":"no_source","records":2,"bytes":268435456,"duplicated":192937984}]
```

`bytes` is the allocations' size on disk (root mode), or file data;
`duplicated` is how much of it actually has a copy elsewhere. With partial
matching, an allocation can be listed because a small part of it is still
duplicated, so the two can differ a lot.
