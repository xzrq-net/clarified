Producer and renderer rules
===========================

The consumer-facing contract is [`schema`](crate::events::schema). These are the
rules producers and the two renderers follow to keep it.

Producers and validation
------------------------

* Producers rate-limit progress events; renderers never use wall-clock
  throttling or hide JSON events.
* Do not emit individual diagnostics and then count them a second time in
  aggregates. Routine per-file skips are counted as they happen, in constant
  memory, and emitted after the scan's other diagnostics, unless `-v`.
* Producers buffer ioctl outcomes until verification can populate the
  independent retirement observation, so each `operation` arrives complete.
* Both renderers check lifecycle, IDs, range arithmetic, aggregate byte totals,
  estimate units, and complete-knowledge claims. They cannot check that a
  producer actually observed the filesystem facts it asserts. A renderer error
  is fatal: do not retry the event or emit a finish through that renderer.
  Renderers flush every event and never synthesize a successful finish on
  drop.
* Root candidate estimates must equal the sum of their known allocation sizes;
  known retired plus pending bytes cannot exceed that sum. The same
  destination allocation (address and generation) cannot occur twice within a
  run, even in different groups.
* `RunFinished::exit_code()` maps the finish to the process exit code.
* Producers embedding paths in messages must first render them with
  `EventPath`/`escape`, never lossy `Path::display()`. The human renderer
  preserves those path escapes exactly once; it cannot recover bytes lost by
  a producer.
* Host golden fixtures under `src/events/testdata/` show small runs in both
  formats. They form part of the versioned field-name and rendering contract.

Human output
------------

* Status first, then a line per subvolume as it is entered (source-only ones
  once the scan is done: one line each if verbose or if there are at most
  three, else one summary line per reason), then a scan summary and plan
  before the first apply-phase progress, operation or finish, then results.
  Report-only has no apply results. Complete/zero/default status lines are
  omitted.
* The plan line counts file pairs as well as groups where the two differ
  ("21 file pairs in 173 groups"). The default plan lists the ten groups with
  the largest prediction, descending, with group ID breaking ties; verbose
  lists all groups, every per-file skip, and the `uncertain_matches` notice.
* With partial matching, groups whose actions all redirect one destination
  file to one source file are listed by that pair instead: its data and
  predicted retirement, then its destination ranges and their sources, merged
  where contiguous (four unless verbose; none when the pair is a whole file).
  Each range is shown in one IEC unit, the largest that still tells its ends
  apart; exact bytes if verbose. The ten pairs with the largest prediction
  come first; groups spanning several pairs follow as groups.
* Predictions use allocation bytes in root mode and logical bytes in
  unprivileged mode; unprivileged physical savings are shown as unknown.
* Unretired data is summarized by reason, largest first, leading with the
  duplicated bytes where they differ from the size ("1 MiB duplicated, in 3
  allocations (172 MiB on disk)"); if verbose, each set of files and its
  blocker follows on one line, however many allocations it holds.
* Results keep failed groups ("failed: N groups (reasons)") apart from those
  the run stopped ("unfinished: N groups, the run stopped first"). A
  retirement shortfall after successful requests is reported separately
  from action failures and does not cause exit 3. With no cause available,
  it says the allocations remain present and the cause is unknown; it does
  not infer a race.
* Skip summaries count `kind: skip` diagnostics (inline files only if
  verbose: they are routine, tiny and can't be shared); general reason counts
  may also include notices and failures and are not all labelled as skips. A
  run whose scan was interrupted says so instead of "nothing to dedupe".
* The sampling line shows M with the chance that a `min_size` match is
  found, `1 − (1 − 1/M)^(min_size / block_size)` for non-adversarial data,
  rounded down.
* Byte quantities use IEC units with at most one decimal, calculated using
  integer arithmetic; lower bounds round downward. Notices give sizes in IEC
  units too; JSON fields carry the exact counts.
* `HumanOptions::stderr_is_tty` enables a single updating progress line using
  CR and ANSI erase-line sequences. It defaults to false: redirected stderr
  has no progress or terminal controls. Progress is cleared before
  diagnostics or plan/results output. Diagnostics go to stderr in both modes.

Path escaping
-------------

Safe paths print bare; other paths use shell-style `$'…'` quoting. Nonprinting
characters and invalid UTF-8 are escaped as their original bytes (`\xNN`).
Classification uses the Rust toolchain's Unicode tables through `escape_debug`:
Cc/Cf/Co/Cn/Zl/Zp, non-ASCII spaces, grapheme extenders and default-ignorable
characters. Blank Hangul fillers and BRAILLE PATTERN BLANK are also explicitly
escaped, including in the bare-path shortcut. Backslashes and single quotes
escape themselves within quoted paths. Thus raw `0x80`, UTF-8 U+0080
(`\xc2\x80`) and literal text `\x80` remain distinct.

Prose escapes nonprinting characters without quoting spaces or doubling
literal backslashes.
