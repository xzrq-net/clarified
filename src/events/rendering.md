Producer and renderer rules
===========================

The consumer-facing contract is [schema.md](schema.md). These are the
rules producers and the two renderers follow to keep it.

Producers and validation
------------------------

* Producers rate-limit progress events; renderers never use wall-clock
  throttling or hide JSON events.
* Do not emit individual diagnostics and then count them a second time in
  aggregates. Routine per-file skips are counted as they are found, in constant
  memory, and emitted after the scan's other diagnostics, unless `-v`.
* Producers buffer ioctl outcomes until verification can populate the
  independent retirement observation, so each `operation` arrives complete.
* `Checker` checks a stream against the contract: lifecycle, IDs, range
  arithmetic, aggregate byte totals and estimate units. Tests and debug builds
  of the binary run every event through it; release builds don't, as it keeps
  every group. It cannot check that a producer actually observed the filesystem
  facts it asserts.
* A renderer error (failed output) is fatal: do not retry the event or emit a
  finish through that renderer. Renderers flush every event and never
  synthesize a successful finish on drop.
* An action without a source, and bytes written, need `policies.copy_rest`.
* Root candidate estimates must equal the sum of their known allocation sizes;
  known retired bytes cannot exceed that sum. The same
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

* By default the output doesn't grow with the filesystem: whatever there is
  one of per subvolume, file, range or group is capped, and what was left out
  is counted in a line that names `-v`, which lists it
  (`the_default_output_does_not_grow_with_the_filesystem`).
* It says things in the words of someone who knows btrfs, but not clarified:
  space is *freed* (in JSON and the code, *retired*), of *extents*
  (*allocations*), by *redirecting* data (*remapping*), in files that can be
  *changed* (*destinations*).
* Status first, then, once the scan is done, the subvolumes (one line each if
  verbose or if there are at most five; the scan summary counts them), then a
  scan summary and plan before the first apply-phase progress, operation or
  finish, then results. Report-only has no apply results. Complete/zero/default
  status lines are omitted.
* Mounts of the same filesystem that the walk will skip are named under the scope,
  before the scan: that is when it is cheapest to start over with another PATH.
  Five at most, or four and a count of the rest, unless verbose.
* The plan lists what it does by the files involved: groups with the same
  destinations and sources are one entry. The ten that gain the most come first;
  verbose lists all, and every skip. An entry has the space it frees, less what
  it writes (unprivileged: the data it redirects), then the files, each in full
  on a line of its own, so that paths can be compared and pasted. Three on a
  side are shown, or two and a count of the rest, the shortest path first: that
  is mostly the file itself rather than its namesakes in snapshots. No file that
  changes goes unmentioned: it is named or counted.
* If all destinations of an entry share the same ranges of one source, those
  follow, merged where contiguous (four unless verbose; none for whole files).
  Each is shown in one IEC unit, the largest that still tells its ends apart;
  exact bytes if verbose. Otherwise verbose lists each action.
* What is written is shown wherever what is retired is, with the difference, so
  that no figure claims more than is gained. A refusal for its cost gives the sum
  if verbose, so that it can be worked out by hand.
* Diagnostics that name a file: ten per reason, then a count of the rest. Skips
  at info level are only counted, by reason; others are what the run exits 3
  for, so they are named too.
* A message that stands for several things says how many itself: the renderer
  doesn't add `count`.
* Predictions use allocation bytes in root mode and logical bytes in
  unprivileged mode; unprivileged physical savings are shown as unknown.
* Unretired data is summarized by reason, largest first, with the duplicated
  bytes where they differ from the size ("3 extents, 172 MiB on disk, with 1 MiB
  of duplicated data"), and a note that every copy is counted; if verbose, each
  set of files and its blocker follows once, however many allocations it holds,
  naming the first four files of the set.
* Results keep failed groups ("failed: N groups (reasons)") apart from those
  the run stopped ("unfinished: N groups, the run stopped first"), and name the
  first ten of them by the first range that failed, with the number of other files
  that failed for the same reason. What may or may not have been redirected is said not to
  affect contents. A
  retirement shortfall after successful requests is reported separately
  from action failures and does not cause exit 3. It says that something
  still references the rest, and that this may be a deleted subvolume; what it is
  isn't known, and no race is inferred.
* Skip summaries count `kind: skip` diagnostics (inline files only if
  verbose: they can't be shared); general reason counts
  may also include notices and failures and are not all labelled as skips. A
  run whose scan was interrupted says so instead of "nothing to dedupe".
* The line on a coarser index, at the end and only when it is coarser than
  `--min-size` asks (for lack of memory, or as it takes at least two blocks), says how short a match has to be to be missed.
* Byte quantities use IEC units with at most one decimal, calculated using
  integer arithmetic; lower bounds round downward. Notices give sizes in IEC
  units too; JSON fields carry the exact counts.
* `HumanOptions::stderr_is_tty` enables a single updating progress line using
  CR and ANSI erase-line sequences. Where the phase knows its extent, the line
  says how many of its files and bytes are done ("scan: 41509 of 80452 files,
  45.9 MiB of 411.4 MiB (16.8 MiB read)"): most data is covered by its checksums
  and never read. Bytes are omitted where they say nothing. Phases that go over
  allocations count those ("census: 120 of 3400 extents"). It defaults to
  false: redirected stderr has no progress or terminal controls. Progress is
  cleared before diagnostics or plan/results output. Diagnostics go to stderr in
  both modes.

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
