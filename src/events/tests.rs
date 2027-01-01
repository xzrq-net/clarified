use std::io::{self, Write};

use base64::{Engine, engine::general_purpose::STANDARD};
use proptest::prelude::*;
use serde_json::{Value, json};

use super::*;

fn path(bytes: &[u8]) -> EventPath {
    EventPath(bytes.to_vec())
}

fn started() -> RunStarted {
    RunStarted {
        schema_version: SCHEMA_VERSION,
        tool_version: "0.1.0".into(),
        intent: Intent::Apply,
        filesystem: Filesystem {
            uuid: "11111111-2222-3333-4444-555555555555".into(),
            checksum: "crc32c".into(),
            block_size: 4096,
        },
        mode: Mode::Root,
        capabilities: Capabilities {
            tree_search: true,
            logical_ino: true,
            open_by_handle: true,
        },
        scope: Scope {
            paths: vec![path(b"/data")],
            exclusions: vec![path(b"/data/tmp")],
            skipped_mounts: vec![path(b"/data/backup")],
        },
        policies: Policies {
            whole_files: true,
            min_size: 131_072,
            cross_owner: false,
            copy_rest: None,
        },
        cache: Cache::Ready {
            location: path(b"/var/cache/clarified/11111111-2222-3333-4444-555555555555"),
            entries: 12,
        },
        sampling: Sampling::Disabled,
        warnings: vec![Notice {
            reason: ReasonCode::QgroupsEnabled,
            message: "qgroups enabled; each dedupe has an accounting cost".into(),
        }],
    }
}

fn subvolumes() -> [Event; 2] {
    [
        Event::Subvolume(Subvolume {
            id: 256,
            location: path(b"/data/vm"),
        }),
        Event::Subvolume(Subvolume {
            id: 257,
            location: path(b"/data/.snapshots/base"),
        }),
    ]
}

fn candidate() -> Candidate {
    Candidate {
        group_id: 1,
        round: 0,
        actions: vec![Action {
            action_id: 0,
            source: Some(FileRange {
                file: File {
                    identity: Some(Identity {
                        subvolume: 257,
                        inode: 300,
                        generation: 9,
                    }),
                    location: path(b"/data/.snapshots/base/disk.img"),
                },
                offset: 0,
                length: 131_072,
                size: 131_072,
            }),
            destination: FileRange {
                file: File {
                    identity: Some(Identity {
                        subvolume: 256,
                        inode: 301,
                        generation: 10,
                    }),
                    location: path(b"/data/vm/disk-\xff.img"),
                },
                offset: 0,
                length: 131_072,
                size: 131_072,
            },
        }],
        allocations: Allocations::Known {
            allocations: vec![Allocation {
                disk_bytenr: 1_048_576,
                disk_num_bytes: 65_536,
                generation: 10,
            }],
        },
        predicted_retired_bytes: Estimate {
            bytes: 65_536,
            basis: ByteBasis::Allocation,
        },
        predicted_written_bytes: 0,
    }
}

fn operation() -> Operation {
    Operation {
        group_id: 1,
        actions: vec![ActionOutcome {
            action_id: 0,
            outcome: Outcome::Ok,
            reason: None,
            errno: None,
            deduped_bytes: 131_072,
            unknown_bytes: 0,
        }],
        written_bytes: 0,
        retirement: Retirement {
            retired_bytes: ObservedBytes::Known { bytes: 65_536 },
        },
    }
}

fn finished() -> RunFinished {
    RunFinished {
        completion: Completion::Completed,
        coverage: Completeness::Complete,
        totals: Totals {
            candidate_bytes: 131_072,
            deduped_bytes: 131_072,
            retired_bytes: ObservedBytes::Known { bytes: 65_536 },
            unknown_bytes: 0,
            predicted_retired_bytes: Estimate {
                bytes: 65_536,
                basis: ByteBasis::Allocation,
            },
            written_bytes: 0,
            predicted_written_bytes: 0,
            groups_failed: 0,
            groups_skipped: 0,
            groups_stopped: 0,
        },
        reason_counts: BTreeMap::from([(ReasonCode::Symlink, 1)]),
        interruption: None,
        cache: CacheSave::Saved {
            entries: 14,
            expired: 0,
            evicted: 0,
        },
        sampling: SamplingSummary::Disabled,
    }
}

fn skip() -> Diagnostic {
    Diagnostic {
        reason: ReasonCode::Symlink,
        severity: Severity::Info,
        kind: DiagnosticKind::Skip,
        count: 1,
        file: Some(File {
            identity: None,
            location: path(b"/data/latest"),
        }),
        errno: None,
        message: "symlink not followed".into(),
    }
}

fn example() -> Vec<Event> {
    let [vm, base] = subvolumes();
    vec![
        Event::RunStarted(started()),
        vm,
        base,
        Event::Progress(Progress {
            phase: Phase::Scan,
            files_scanned: 2,
            bytes_scanned: 262_144,
            bytes_read: 262_144,
            pass: None,
            allocations: None,
            cache_hits: 0,
            groups_done: 0,
        }),
        Event::Diagnostic(skip()),
        Event::Candidate(candidate()),
        Event::Operation(operation()),
        Event::RunFinished(finished()),
    ]
}

/// `events` with `run_finished.totals.predicted_retired_bytes` derived
/// from the candidates and mode, as a producer must: tests about other
/// totals needn't restate it. (Its own checks build streams directly.)
fn predicted(events: &[Event]) -> Vec<Event> {
    let mut events = events.to_vec();
    let mut basis = ByteBasis::Allocation;
    let mut bytes = 0;
    for event in &mut events {
        match event {
            Event::RunStarted(start) if start.mode == Mode::Unprivileged => {
                basis = ByteBasis::Logical
            }
            Event::Candidate(c) => bytes += c.predicted_retired_bytes.bytes,
            Event::RunFinished(finish) => {
                finish.totals.predicted_retired_bytes = Estimate { bytes, basis }
            }
            _ => {}
        }
    }
    events
}

/// `events`, which must keep the contract as far as they go.
fn checked(events: &[Event]) -> Vec<Event> {
    let events = predicted(events);
    let mut checker = Checker::default();
    for event in &events {
        checker.accept(event).unwrap();
    }
    events
}

fn json_output(events: &[Event]) -> String {
    let events = checked(events);
    let mut renderer = Jsonl::new(Vec::new());
    for event in &events {
        renderer.emit(event).unwrap();
    }
    String::from_utf8(renderer.into_inner()).unwrap()
}

fn human_output(events: &[Event], verbose: bool) -> (String, String) {
    human_with_options(
        events,
        HumanOptions {
            verbose,
            ..HumanOptions::default()
        },
    )
}

fn human_with_options(events: &[Event], options: HumanOptions) -> (String, String) {
    let events = checked(events);
    let mut renderer = Human::new(Vec::new(), Vec::new(), options);
    for event in &events {
        renderer.emit(event).unwrap();
    }
    let (out, err) = renderer.into_inner();
    (
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

#[test]
fn small_run_goldens() {
    let events = example();
    assert_eq!(json_output(&events), include_str!("testdata/apply.jsonl"));
    let (stdout, stderr) = human_output(&events, false);
    assert_eq!(stdout, include_str!("testdata/apply.stdout"));
    assert_eq!(stderr, include_str!("testdata/apply.stderr"));
    let (_, verbose) = human_output(&events, true);
    assert_eq!(verbose, "skipped: /data/latest: symlink not followed\n");
}

fn report_example() -> Vec<Event> {
    example()
        .into_iter()
        .filter_map(|mut event| {
            match &mut event {
                Event::RunStarted(start) => start.intent = Intent::ReportOnly,
                Event::Operation(_) => return None,
                Event::RunFinished(finish) => {
                    finish.totals.deduped_bytes = 0;
                    finish.totals.retired_bytes = ObservedBytes::NotApplicable {
                        reason: ReasonCode::ReportOnly,
                    };
                }
                _ => {}
            }
            Some(event)
        })
        .collect()
}

#[test]
fn report_only_golden_and_default_noise_are_absent() {
    let (out, err) = human_output(&report_example(), false);
    assert_eq!(out, include_str!("testdata/report.stdout"));
    assert!(err.is_empty());
    for redundant in ["0 B", "exceptions", "sampling", "complete", "exit", "done:"] {
        assert!(!out.contains(redundant), "{redundant}");
    }
}

#[test]
fn iec_units_round_without_overflow_or_spurious_decimals() {
    for (value, expected) in [
        (0, "0 B"),
        (1, "1 B"),
        (1023, "1023 B"),
        (1024, "1 KiB"),
        (1075, "1 KiB"),
        (1076, "1.1 KiB"),
        (1536, "1.5 KiB"),
        (1024 * 1024 - 1, "1 MiB"),
        (1024 * 1024, "1 MiB"),
        (u64::MAX, "16 EiB"),
    ] {
        assert_eq!(human_format::bytes(value), expected);
    }
}

#[test]
fn only_paths_needing_quotes_are_quoted() {
    assert_eq!(escape(b"/data/vm/disk.img"), "/data/vm/disk.img");
    assert_eq!(escape("/data/café".as_bytes()), "/data/café");
    for input in [
        b"".as_slice(),
        b"a b",
        b"a'b",
        b"$HOME",
        b"a;b",
        b"\\xff",
        b"\xff",
        b"a\nb",
    ] {
        let display = escape(input);
        assert!(display.starts_with("$'"));
        assert_eq!(decode_display(&display), input);
    }
    assert_eq!(escape(b"a'b"), "$'a\\'b'");
    assert_ne!(escape(b"\\xff"), escape(b"\xff"));
    assert_ne!(escape("\u{0080}".as_bytes()), escape(b"\x80"));
}

#[test]
fn tty_progress_updates_one_line_and_clears_before_other_output() {
    let mut events = example();
    let matching = Progress {
        phase: Phase::Match,
        files_scanned: 2,
        bytes_scanned: 262_144,
        bytes_read: 524_288,
        pass: Some(Pass {
            files: 1,
            files_total: 2,
            bytes: 131_072,
            bytes_total: 262_144,
        }),
        allocations: None,
        cache_hits: 0,
        groups_done: 0,
    };
    // Sizes aren't known yet.
    let admitting = Progress {
        phase: Phase::Scan,
        bytes_read: 0,
        pass: Some(Pass {
            files: 1,
            files_total: 3,
            bytes: 0,
            bytes_total: 0,
        }),
        ..matching.clone()
    };
    events.insert(4, Event::Progress(admitting));
    let census = Progress {
        phase: Phase::Census,
        pass: None,
        allocations: Some(Tally { done: 3, total: 7 }),
        ..matching.clone()
    };
    events.insert(5, Event::Progress(matching));
    events.insert(6, Event::Progress(census));
    let (out, tty) = human_with_options(
        &events,
        HumanOptions {
            verbose: true,
            stderr_is_tty: true,
        },
    );
    assert_eq!(
        tty,
        concat!(
            "\r\x1b[2Kscan: 2 files, 256 KiB (256 KiB read)",
            "\r\x1b[2Kscan: 1 of 3 files",
            "\r\x1b[2Kmatch: 1 of 2 files, 128 KiB of 256 KiB (512 KiB read)",
            "\r\x1b[2Kcensus: 3 of 7 extents (512 KiB read)",
            "\r\x1b[2Kskipped: /data/latest: symlink not followed\n",
        )
    );
    assert!(out.contains("scanned 2 files in 2 subvolumes, 256 KiB (512 KiB read)"));
    assert!(!out.contains('\r'));
    let (_, quiet) = human_with_options(&events, HumanOptions::default());
    assert!(quiet.is_empty());
    let (_, tty) = human_with_options(
        &example(),
        HumanOptions {
            stderr_is_tty: true,
            ..HumanOptions::default()
        },
    );
    assert_eq!(
        tty,
        "\r\x1b[2Kscan: 2 files, 256 KiB (256 KiB read)\r\x1b[2K"
    );
}

#[test]
fn plan_keeps_the_ten_largest_groups_and_verbose_lists_every_group() {
    let mut events = report_example();
    events.retain(|event| matches!(event, Event::RunStarted(_)));
    let mut total = 0;
    // Deliberately interleave large and small groups; ties use ascending ID.
    for id in [3, 12, 5, 1, 9, 7, 11, 2, 10, 8, 6, 4] {
        let mut group = candidate();
        group.group_id = id;
        group.predicted_retired_bytes.bytes = id * 4096;
        group.actions[0].destination.file.location = path(format!("/data/group-{id}").as_bytes());
        if let Allocations::Known { allocations } = &mut group.allocations {
            allocations[0].disk_bytenr = id * 1_048_576;
            allocations[0].disk_num_bytes = id * 4096;
        }
        total += group.actions[0].destination.length;
        events.push(Event::Candidate(group));
    }
    let mut finish = finished();
    finish.totals.candidate_bytes = total;
    finish.totals.deduped_bytes = 0;
    finish.totals.retired_bytes = ObservedBytes::NotApplicable {
        reason: ReasonCode::ReportOnly,
    };
    events.push(Event::RunFinished(finish));
    let (out, _) = human_output(&events, false);
    let rows: Vec<_> = (out.lines())
        .filter(|line| line.contains("/data/group-"))
        .collect();
    assert_eq!(rows.len(), 10);
    for (row, id) in rows.iter().zip((3..=12).rev()) {
        assert_eq!(
            *row,
            format!("{:>10}  /data/group-{id}", format!("{} KiB", 4 * id))
        );
    }
    assert!(out.contains("            … and 2 more (-v for all)\n"));
    let (verbose, err) = human_output(&events, true);
    assert_eq!(
        (verbose.lines())
            .filter(|line| line.contains("/data/group-"))
            .count(),
        12
    );
    assert!(!verbose.contains("more (-v"));
    assert!(err.is_empty());
}

#[test]
fn multiple_ranges_share_one_retirement_estimate() {
    let mut events = report_example();
    for event in &mut events {
        match event {
            Event::RunStarted(start) => partial(start),
            Event::RunFinished(finish) => finish.sampling = SamplingSummary::Stopped,
            Event::Candidate(group) => {
                group.actions[0].source.as_mut().unwrap().length = 65_536;
                group.actions[0].destination.length = 65_536;
                let mut action = group.actions[0].clone();
                action.action_id = 1;
                action.source.as_mut().unwrap().offset = 65_536;
                // Another destination: the group spans two pairs of files.
                action.destination.offset = 65_536;
                action.destination.file.location = path(b"/data/vm/other.img");
                group.actions.push(action);
            }
            _ => {}
        }
    }
    let (out, _) = human_output(&events, false);
    let files = "    64 KiB  /data/vm/other.img\n            $'/data/vm/disk-\\xff.img'\n\
                 \x20         ← /data/.snapshots/base/disk.img\n";
    let summed_up = files.replace("disk.img\n", "disk.img (parts; -v lists them)\n");
    assert!(out.contains(&summed_up), "{out}");
    let (out, _) = human_output(&events, true);
    let listed = format!(
        "{}              $'/data/vm/disk-\\xff.img' 0–65536 ← \
         /data/.snapshots/base/disk.img 0–65536\n\
         \x20             /data/vm/other.img 65536–131072 ← \
         /data/.snapshots/base/disk.img 65536–131072\n",
        files.replace("disk.img\n", "disk.img (parts)\n")
    );
    assert!(out.contains(&listed), "{out}");
}

/// Partial matching on, as a root run would start it.
fn partial(start: &mut RunStarted) {
    start.policies.whole_files = false;
    start.policies.min_size = 131_072;
    start.sampling = Sampling::Enabled {
        per_file_limit: 8,
        index_entries: 1 << 20,
        memory_budget: MemoryBudget {
            bytes: 512 << 20,
            source: BudgetSource::Ram,
        },
    };
}

#[test]
fn groups_with_the_same_files_are_one_entry_with_merged_ranges() {
    let mut start = started();
    start.intent = Intent::ReportOnly;
    partial(&mut start);
    let range = |name: &[u8], offset, length, size| FileRange {
        file: File {
            identity: None,
            location: path(name),
        },
        offset,
        length,
        size,
    };
    const MIB: u64 = 1 << 20;
    // vm2 = 64 MiB of its own, then vm1's first 192 MiB, retired in three
    // allocations planned out of order; then a whole-file copy.
    let group = |id: u64, at: u64, len: u64, src: &[u8], dst: &[u8], sizes: (u64, u64)| {
        let (src_offset, dst_offset) = if sizes.0 == sizes.1 {
            (0, 0)
        } else {
            (at, at + 64 * MIB)
        };
        Event::Candidate(Candidate {
            group_id: id,
            round: 0,
            actions: vec![Action {
                action_id: 0,
                source: Some(range(src, src_offset, len, sizes.0)),
                destination: range(dst, dst_offset, len, sizes.1),
            }],
            allocations: Allocations::Known {
                allocations: vec![Allocation {
                    disk_bytenr: id * 1024 * MIB,
                    disk_num_bytes: len,
                    generation: 7,
                }],
            },
            predicted_retired_bytes: Estimate {
                bytes: len,
                basis: ByteBasis::Allocation,
            },
            predicted_written_bytes: 0,
        })
    };
    let vm = (192 * MIB, 256 * MIB);
    let mut finish = finished();
    finish.totals.candidate_bytes = 193 * MIB;
    finish.totals.deduped_bytes = 0;
    finish.totals.retired_bytes = ObservedBytes::NotApplicable {
        reason: ReasonCode::ReportOnly,
    };
    finish.reason_counts.clear();
    finish.sampling = SamplingSummary::Completed {
        stretch: 131_072,
        files: 4,
        mirrors: 0,
        indexed: 1000,
        matches: 2,
        repeats_dropped: 0,
        memory_dropped: 0,
        work_skipped: 0,
        layouts_dropped: 0,
        matches_dropped: 0,
        bytes_read: 0,
    };
    let events = [
        Event::RunStarted(start),
        group(1, 128 * MIB, 64 * MIB, b"/v/vm1.img", b"/v/vm2.img", vm),
        group(2, 0, 64 * MIB, b"/v/vm1.img", b"/v/vm2.img", vm),
        group(3, 64 * MIB, 64 * MIB, b"/v/vm1.img", b"/v/vm2.img", vm),
        group(4, 0, MIB, b"/v/a", b"/v/b", (MIB, MIB)),
        Event::RunFinished(finish),
    ];
    let (out, _) = human_output(&events, false);
    assert!(
        out.contains(
            "matching    whole files, and parts of files, of 128 KiB or more\n\
             scope"
        ),
        "{out}"
    );
    assert!(
        out.contains("plan: would free an estimated 193 MiB, redirecting 193 MiB of data in 2 files (4 groups)\n"),
        "{out}"
    );
    let pair =
        "   192 MiB  /v/vm2.img\n          ← /v/vm1.img\n              64–256 MiB ← 0–192 MiB\n";
    assert!(out.contains(pair), "{out}");
    assert!(
        out.contains("     1 MiB  /v/b\n          ← /v/a (whole file)\n"),
        "{out}"
    );
}

#[test]
fn retirement_shortfall_is_reported_without_changing_success() {
    let mut events = example();
    for event in &mut events {
        match event {
            Event::Operation(operation) => {
                operation.retirement.retired_bytes = ObservedBytes::Known { bytes: 0 }
            }
            Event::RunFinished(finish) => {
                finish.totals.retired_bytes = ObservedBytes::Known { bytes: 0 };
                assert_eq!(finish.exit_code(), 0);
            }
            _ => {}
        }
    }
    let (out, _) = human_output(&events, false);
    assert!(out.contains("done: 128 KiB of data redirected, 1 group applied\n"));
    assert!(out.contains(
        "freed 64 KiB less than estimated for the groups applied (something still uses \
             the rest, if only a deleted subvolume that btrfs hasn't cleaned up yet)"
    ));
    assert!(!out.contains("failed:"));
    assert!(!out.contains("0 B"));
    assert!(json_output(&events).contains("\"groups_failed\":0"));
}

#[test]
fn unknown_remaps_are_not_counted_as_applied_groups() {
    let mut events = example();
    for event in &mut events {
        match event {
            Event::Operation(operation) => {
                operation.actions[0].deduped_bytes = 0;
                operation.actions[0].unknown_bytes = 131_072;
                operation.actions[0].reason = Some(ReasonCode::Changed);
                operation.retirement.retired_bytes = ObservedBytes::Unknown {
                    known_bytes: 0,
                    reason: ReasonCode::VerificationIncomplete,
                };
            }
            Event::RunFinished(finish) => {
                finish.totals.deduped_bytes = 0;
                finish.totals.unknown_bytes = 131_072;
                finish.totals.retired_bytes = ObservedBytes::Unknown {
                    known_bytes: 0,
                    reason: ReasonCode::VerificationIncomplete,
                };
                assert_eq!(finish.exit_code(), 0);
            }
            _ => {}
        }
    }
    let (out, _) = human_output(&events, false);
    assert!(!out.contains("group applied"));
    assert!(out.contains(
        "uncertain: up to 128 KiB of data may have been redirected (files changed during the run); file \
         contents are not affected\n"
    ));
    assert!(!out.contains("failed:"));
}

#[test]
fn displayed_bounds_round_the_safe_way() {
    for (value, expected) in [(1076, "1 KiB"), (u64::MAX, "15.9 EiB")] {
        assert_eq!(human_format::lower_bound_bytes(value), expected);
    }
    for (value, expected) in [
        (1024, "1 KiB"),
        (1025, "1.1 KiB"),
        (1_052_672, "1.1 MiB"),
        ((1 << 20) - 1, "1 MiB"),
    ] {
        assert_eq!(human_format::upper_bound_bytes(value), expected);
    }
    let mut events = example();
    let unknown = ObservedBytes::Unknown {
        known_bytes: 1076,
        reason: ReasonCode::VerificationIncomplete,
    };
    for event in &mut events {
        match event {
            Event::Operation(operation) => operation.retirement.retired_bytes = unknown.clone(),
            Event::RunFinished(finish) => {
                finish.totals.retired_bytes = unknown.clone();
            }
            _ => {}
        }
    }
    let (out, _) = human_output(&events, false);
    assert!(out.contains("at least 1 KiB freed, space freed unknown (verification incomplete)"));
    assert!(!out.contains("at least 1.1 KiB"));
}

#[test]
fn report_only_does_not_claim_retirement_or_require_operations() {
    let mut start = started();
    start.intent = Intent::ReportOnly;
    let candidate = candidate();
    let mut finish = finished();
    finish.totals.deduped_bytes = 0;
    finish.totals.retired_bytes = ObservedBytes::NotApplicable {
        reason: ReasonCode::ReportOnly,
    };
    let events = [
        Event::RunStarted(start),
        Event::Candidate(candidate),
        Event::RunFinished(finish),
    ];
    let (out, _) = human_output(&events, false);
    assert!(out.starts_with("clarified 0.1.0 — REPORT ONLY:"));
    assert!(!out.contains("freed"));
    let json = json_output(&events);
    assert!(!json.contains("\"type\":\"operation\""));
    assert!(
        json.contains(
            "\"retired_bytes\":{\"status\":\"not_applicable\",\"reason\":\"report_only\"}"
        )
    );
}

#[test]
fn unprivileged_completed_run_has_unknown_retirement_and_logical_estimate() {
    let mut start = started();
    start.mode = Mode::Unprivileged;
    start.capabilities.tree_search = false;
    start.capabilities.logical_ino = false;
    start.capabilities.open_by_handle = false;
    let mut candidate = candidate();
    candidate.allocations = Allocations::Unknown {
        reason: ReasonCode::Unprivileged,
    };
    candidate.predicted_retired_bytes = Estimate {
        bytes: 131_072,
        basis: ByteBasis::Logical,
    };
    let unknown = ObservedBytes::Unknown {
        known_bytes: 0,
        reason: ReasonCode::Unprivileged,
    };
    let mut operation = operation();
    operation.retirement.retired_bytes = unknown.clone();
    let mut finish = finished();
    finish.totals.retired_bytes = unknown;
    assert_eq!(finish.exit_code(), 0);
    let events = [
        Event::RunStarted(start),
        Event::Candidate(candidate),
        Event::Operation(operation),
        Event::RunFinished(finish),
    ];
    let (out, _) = human_output(&events, false);
    assert!(out.contains(
        "plan: redirect 128 KiB of data in 1 file (1 group); what that frees can't be told without \
         root\n  to share  files to change ← "
    ));
    assert!(out.contains(
        "done: space freed unknown (unprivileged mode); 128 KiB of data redirected, 1 group applied"
    ));
    assert!(json_output(&events).contains(
        "\"retired_bytes\":{\"status\":\"unknown\",\"known_bytes\":0,\"reason\":\"unprivileged\"}"
    ));
}

#[test]
fn interrupted_run_may_leave_candidates_without_operations() {
    let mut finish = finished();
    finish.completion = Completion::Interrupted;
    finish.interruption = Some(Interruption { signal: 2 });
    finish.totals.deduped_bytes = 0;
    finish.totals.retired_bytes = ObservedBytes::Unknown {
        known_bytes: 0,
        reason: ReasonCode::VerificationIncomplete,
    };
    assert_eq!(finish.exit_code(), 1);
    let events = [
        Event::RunStarted(started()),
        Event::Candidate(candidate()),
        Event::RunFinished(finish),
    ];
    assert!(json_output(&events).contains("\"interruption\":{\"signal\":2}"));
    assert!(
        human_output(&events, false)
            .0
            .contains("interrupted by signal 2")
    );
}

#[test]
fn partial_ioctl_and_later_observation_stay_separate() {
    let mut operation = operation();
    operation.actions[0] = ActionOutcome {
        action_id: 0,
        outcome: Outcome::Partial,
        reason: Some(ReasonCode::IoError),
        errno: None,
        deduped_bytes: 126_976,
        unknown_bytes: 4096,
    };
    operation.retirement = Retirement {
        retired_bytes: ObservedBytes::Unknown {
            known_bytes: 0,
            reason: ReasonCode::VerificationIncomplete,
        },
    };
    let mut finish = finished();
    finish.totals.deduped_bytes = 126_976;
    finish.totals.unknown_bytes = 4096;
    finish.totals.retired_bytes = operation.retirement.retired_bytes.clone();
    finish.totals.groups_failed = 1;
    assert_eq!(finish.exit_code(), 3);
    let events = [
        Event::RunStarted(started()),
        Event::Candidate(candidate()),
        Event::Operation(operation),
        Event::RunFinished(finish),
    ];
    let out = json_output(&events);
    assert!(out.contains("\"deduped_bytes\":126976,\"unknown_bytes\":4096"));
    assert!(
        human_output(&events, false)
            .0
            .contains("uncertain: up to 4 KiB of data may have been redirected (I/O error)")
    );
}

#[test]
fn paths_are_lossless_and_have_exactly_one_representation() {
    for bytes in [
        b"plain".as_slice(),
        "café/\u{0085}".as_bytes(),
        b"/bad\xff\x00\x1b\n",
        b"",
    ] {
        let value = serde_json::to_value(path(bytes)).unwrap();
        assert_eq!(value.as_object().unwrap().len(), 1);
        match std::str::from_utf8(bytes) {
            Ok(text) => assert_eq!(value, json!({ "path": text })),
            Err(_) => assert_eq!(
                STANDARD
                    .decode(value["path_b64"].as_str().unwrap())
                    .unwrap(),
                bytes
            ),
        }
    }
    let file = File {
        identity: None,
        location: path(b"\xff"),
    };
    assert_eq!(
        serde_json::to_value(file).unwrap(),
        json!({"identity": null, "path_b64": "/w=="})
    );
}

#[test]
fn exact_u64_numbers_are_never_floats_or_strings() {
    let numbers = [9_007_199_254_740_993_u64, i64::MAX as u64 + 1, u64::MAX];
    for n in numbers {
        let progress = Event::Progress(Progress {
            phase: Phase::Scan,
            files_scanned: n,
            bytes_scanned: n,
            bytes_read: n,
            pass: None,
            allocations: None,
            cache_hits: n,
            groups_done: 0,
        });
        let out = json_output(&[Event::RunStarted(started()), progress]);
        let value: Value = serde_json::from_str(out.lines().last().unwrap()).unwrap();
        assert_eq!(value["bytes_scanned"].as_u64(), Some(n));
        assert!(out.contains(&format!("\"bytes_scanned\":{n},")));
    }
}

#[test]
fn human_escape_distinguishes_invalid_utf8_controls_and_literal_escapes() {
    assert_eq!(
        escape(b"\x00\n\r\t\x1b\x7f\x80\xff\\x80\""),
        "$'\\x00\\x0a\\x0d\\x09\\x1b\\x7f\\x80\\xff\\\\x80\"'"
    );
    assert_eq!(
        escape("café/\u{0080}\u{009f}\u{202e}".as_bytes()),
        "$'café/\\xc2\\x80\\xc2\\x9f\\xe2\\x80\\xae'"
    );
    let controls: String = (0..=0x9f)
        .filter_map(char::from_u32)
        .filter(|c| c.is_control())
        .collect();
    let out = escape(controls.as_bytes());
    assert!(!out.chars().any(char::is_control));
    assert_eq!(decode_display(&out), controls.as_bytes());
}

#[test]
fn nonprinting_unicode_paths_golden() {
    use std::fmt::Write;

    // Representatives of each requested category, the format-character
    // families, invisible fillers, and default-ignorable non-Cf characters.
    let codepoints = [
        0x0000, 0x007f, 0x0085, 0x00ad, 0x034f, 0x0378, 0x0600, 0x061c, 0x115f, 0x1160, 0x17b4,
        0x180f, 0x200b, 0x200c, 0x200d, 0x2028, 0x2029, 0x202e, 0x2060, 0x2061, 0x2062, 0x2063,
        0x2064, 0x2800, 0x3164, 0xe000, 0xfdd0, 0xfe0f, 0xfeff, 0xffa0, 0xe0000, 0xe0001, 0xe0020,
        0xe007f, 0xe0100, 0xf0000, 0x100000, 0x10ffff,
    ];
    let mut output = String::new();
    for codepoint in codepoints {
        let c = char::from_u32(codepoint).unwrap();
        let original = format!("/data/a{c}b");
        let displayed = escape(original.as_bytes());
        // In particular, alphanumeric fillers must not take the bare path.
        assert!(displayed.is_ascii(), "U+{codepoint:04X}");
        assert_eq!(decode_display(&displayed), original.as_bytes());
        writeln!(output, "U+{codepoint:04X} {displayed}").unwrap();
    }
    assert_eq!(output, include_str!("testdata/nonprinting-paths.txt"));
    // Tags include both assigned format characters and unassigned scalars.
    for c in '\u{e0000}'..='\u{e007f}' {
        assert!(escape(format!("a{c}b").as_bytes()).is_ascii());
    }
}

#[test]
fn paths_embedded_in_notices_are_escaped_exactly_once() {
    let readonly = b"/data/line\nliteral\\x0a-\xff";
    let cache = path(b"/cache/non-utf8-\xff\n\\x0a");
    let mut start = started();
    start.cache = Cache::Ready {
        location: cache.clone(),
        entries: 12,
    };
    start.warnings = vec![
        Notice {
            reason: ReasonCode::ReadonlyMount,
            // Same composition as the CLI's read-only-mount warning.
            message: format!(
                "{} is on a read-only mount: files under it are source only",
                escape(readonly)
            ),
        },
        Notice {
            reason: ReasonCode::CacheCorrupt,
            message: format!("cache {cache}: invalid header; starting it over"),
        },
        Notice {
            reason: ReasonCode::Error,
            // Raw controls in prose must still be escaped, even beside a path
            // whose display form already contains literal backslashes.
            message: format!("{cache}: diagnostic\nwith\u{200b}format\u{3164}characters"),
        },
    ];
    let (out, err) = human_output(&[Event::RunStarted(start)], false);
    assert_eq!(out, include_str!("testdata/notice-paths.stdout"));
    assert!(err.is_empty());
}

// Independent decoder for the documented display grammar, used to detect
// collisions/loss across arbitrary invalid byte sequences and valid Unicode.
fn decode_display(text: &str) -> Vec<u8> {
    let Some(contents) = text.strip_prefix("$'") else {
        return text.as_bytes().to_vec();
    };
    let mut chars = contents.strip_suffix('\'').unwrap().chars();
    let mut bytes = Vec::new();
    while let Some(c) = chars.next() {
        if c != '\\' {
            bytes.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
            continue;
        }
        match chars.next().unwrap() {
            '\\' => bytes.push(b'\\'),
            '\'' => bytes.push(b'\''),
            'x' => {
                let hex: String = chars.by_ref().take(2).collect();
                bytes.push(u8::from_str_radix(&hex, 16).unwrap());
            }
            other => panic!("unexpected escape {other}"),
        }
    }
    bytes
}

proptest! {
    #[test]
    fn arbitrary_path_bytes_round_trip(bytes in proptest::collection::vec(any::<u8>(), 0..1024)) {
        let escaped = escape(&bytes);
        prop_assert!(!escaped.chars().any(char::is_control));
        let decoded = decode_display(&escaped);
        prop_assert_eq!(decoded.as_slice(), bytes.as_slice());
        let value = serde_json::to_value(path(&bytes)).unwrap();
        let recovered = if let Some(text) = value["path"].as_str() {
            text.as_bytes().to_vec()
        } else {
            STANDARD.decode(value["path_b64"].as_str().unwrap()).unwrap()
        };
        prop_assert_eq!(recovered, bytes);
    }

    #[test]
    fn unicode_paths_round_trip_through_display_and_prose(chars in proptest::collection::vec(any::<char>(), 0..100)) {
        let original: String = chars.into_iter().collect();
        let displayed = escape(original.as_bytes());
        prop_assert_eq!(decode_display(&displayed), original.as_bytes());
        prop_assert_eq!(super::path::escape_text(&displayed), displayed);
    }
}

#[test]
fn all_external_human_strings_are_escaped() {
    let hostile = "bad\n\r\u{001b}\u{009b}\u{2028}\u{202e}";
    let mut start = started();
    start.filesystem.uuid = hostile.into();
    start.filesystem.checksum = hostile.into();
    start.scope.paths = vec![path(hostile.as_bytes())];
    start.scope.exclusions = vec![path(b"\xff\x1b")];
    start.cache = Cache::Unavailable {
        reason: ReasonCode::IoError,
    };
    start.policies.whole_files = false;
    start.sampling = Sampling::Enabled {
        per_file_limit: 8,
        index_entries: 1024,
        memory_budget: MemoryBudget {
            bytes: 512 << 10,
            source: BudgetSource::Cgroup,
        },
    };
    start.warnings[0].message = hostile.into();
    let mut diagnostic = skip();
    diagnostic.kind = DiagnosticKind::Notice;
    diagnostic.message = hostile.into();
    diagnostic.file.as_mut().unwrap().location = path(hostile.as_bytes());
    let subvolume = Event::Subvolume(Subvolume {
        id: 300,
        location: path(hostile.as_bytes()),
    });
    let (out, err) = human_output(
        &[
            Event::RunStarted(start),
            subvolume,
            Event::Diagnostic(diagnostic),
        ],
        false,
    );
    for stream in [out, err] {
        assert!(!stream.chars().any(|c| c.is_control() && c != '\n'));
        assert!(!stream.contains(hostile));
        assert!(stream.contains("\\x1b\\xc2\\x9b\\xe2\\x80\\xa8\\xe2\\x80\\xae"));
    }
}

fn rejected(events: &[Event]) {
    let events = &predicted(events)[..];
    let mut checker = Checker::default();
    let (last, before) = events.split_last().unwrap();
    for event in before {
        checker.accept(event).unwrap();
    }
    assert!(checker.accept(last).is_err());
}

#[test]
fn lifecycle_and_operation_coverage_are_checked() {
    rejected(&[Event::Candidate(candidate())]);
    rejected(&[Event::RunStarted(started()), Event::RunStarted(started())]);
    rejected(&[
        Event::RunStarted(started()),
        Event::Candidate(candidate()),
        Event::Candidate(candidate()),
    ]);
    rejected(&[Event::RunStarted(started()), Event::Operation(operation())]);
    rejected(&[
        Event::RunStarted(started()),
        Event::Candidate(candidate()),
        Event::Operation(operation()),
        Event::Operation(operation()),
    ]);
    let mut later = candidate();
    later.group_id = 2;
    rejected(&[
        Event::RunStarted(started()),
        Event::Candidate(candidate()),
        Event::Operation(operation()),
        Event::Candidate(later),
    ]);
    let mut incomplete = operation();
    incomplete.actions.clear();
    rejected(&[
        Event::RunStarted(started()),
        Event::Candidate(candidate()),
        Event::Operation(incomplete),
    ]);
    let mut wrong_id = operation();
    wrong_id.actions[0].action_id = 9;
    rejected(&[
        Event::RunStarted(started()),
        Event::Candidate(candidate()),
        Event::Operation(wrong_id),
    ]);
    let mut missing = finished();
    missing.totals.deduped_bytes = 0;
    missing.totals.retired_bytes = ObservedBytes::Known { bytes: 0 };
    rejected(&[
        Event::RunStarted(started()),
        Event::Candidate(candidate()),
        Event::RunFinished(missing),
    ]);
    let mut events = example();
    events.push(Event::Diagnostic(skip()));
    rejected(&events);
    let mut report = started();
    report.intent = Intent::ReportOnly;
    rejected(&[
        Event::RunStarted(report),
        Event::Candidate(candidate()),
        Event::Operation(operation()),
    ]);
}

#[test]
fn apply_progress_shows_the_plan_first_and_ends_the_candidates() {
    let apply = Event::Progress(Progress {
        phase: Phase::Apply,
        files_scanned: 2,
        bytes_scanned: 262_144,
        bytes_read: 262_144,
        pass: None,
        allocations: None,
        cache_hits: 0,
        groups_done: 0,
    });
    let mut events = example();
    events.insert(6, apply.clone());
    let mut human = Human::new(
        Vec::new(),
        Vec::new(),
        HumanOptions {
            verbose: false,
            stderr_is_tty: true,
        },
    );
    for event in &events {
        human.emit(event).unwrap();
    }
    let (out, err) = human.into_inner();
    let (out, err) = (
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    );
    assert_eq!(out, include_str!("testdata/apply.stdout"));
    assert_eq!(
        err,
        "\r\x1b[2Kscan: 2 files, 256 KiB (256 KiB read)\r\x1b[2K\r\x1b[2Kapply: 0 of 1 groups\r\x1b[2K"
    );
    // The plan is out once applying starts, before any operation.
    let mut human = Human::new(Vec::new(), Vec::new(), HumanOptions::default());
    for event in &events[..7] {
        human.emit(event).unwrap();
    }
    let (out, _) = human.into_inner();
    assert!(String::from_utf8(out).unwrap().contains("plan: free"));

    rejected(&[
        Event::RunStarted(started()),
        apply.clone(),
        Event::Candidate(candidate()),
    ]);
    let mut report = started();
    report.intent = Intent::ReportOnly;
    rejected(&[Event::RunStarted(report), apply]);
}

#[test]
fn retirement_is_not_applicable_only_when_nothing_was_remapped() {
    let not_attempted = ObservedBytes::NotApplicable {
        reason: ReasonCode::NotAttempted,
    };
    let mut skipped = operation();
    skipped.actions[0] = ActionOutcome {
        action_id: 0,
        outcome: Outcome::Skipped,
        reason: Some(ReasonCode::Changed),
        errno: None,
        deduped_bytes: 0,
        unknown_bytes: 0,
    };
    skipped.retirement.retired_bytes = not_attempted.clone();
    let mut finish = finished();
    finish.totals.deduped_bytes = 0;
    finish.totals.retired_bytes = ObservedBytes::Known { bytes: 0 };
    finish.totals.groups_skipped = 1;
    for mode in [Mode::Root, Mode::Unprivileged] {
        let mut start = started();
        start.mode = mode;
        let mut candidate = candidate();
        let mut finish = finish.clone();
        if mode == Mode::Unprivileged {
            candidate.allocations = Allocations::Unknown {
                reason: ReasonCode::Unprivileged,
            };
            candidate.predicted_retired_bytes = Estimate {
                bytes: 131_072,
                basis: ByteBasis::Logical,
            };
            finish.totals.retired_bytes = ObservedBytes::Unknown {
                known_bytes: 0,
                reason: ReasonCode::Unprivileged,
            };
        }
        let (out, _) = human_output(
            &[
                Event::RunStarted(start),
                Event::Candidate(candidate),
                Event::Operation(skipped.clone()),
                Event::RunFinished(finish),
            ],
            false,
        );
        assert!(
            out.contains("skipped: 1 group, no longer as scanned (files changed during the run)")
        );
    }
    // Remapped bytes need an observation (or an explicit unknown).
    let mut partial = operation();
    partial.actions[0].outcome = Outcome::Partial;
    partial.actions[0].reason = Some(ReasonCode::GroupStopped);
    partial.actions[0].deduped_bytes = 4096;
    partial.retirement.retired_bytes = not_attempted.clone();
    rejected(&[
        Event::RunStarted(started()),
        Event::Candidate(candidate()),
        Event::Operation(partial),
    ]);
    // Other not-applicable reasons stay report-only.
    let mut report_reason = skipped.clone();
    report_reason.retirement.retired_bytes = ObservedBytes::NotApplicable {
        reason: ReasonCode::ReportOnly,
    };
    rejected(&[
        Event::RunStarted(started()),
        Event::Candidate(candidate()),
        Event::Operation(report_reason),
    ]);
}

#[test]
fn overflowing_or_inconsistent_arithmetic_is_rejected() {
    let mut bad = candidate();
    bad.actions[0].source.as_mut().unwrap().offset = u64::MAX;
    rejected(&[Event::RunStarted(started()), Event::Candidate(bad)]);
    let mut bad = candidate();
    bad.actions[0].source.as_mut().unwrap().length = 1;
    rejected(&[Event::RunStarted(started()), Event::Candidate(bad)]);
    let mut past_eof = candidate();
    past_eof.actions[0].destination.offset = 4096;
    rejected(&[Event::RunStarted(started()), Event::Candidate(past_eof)]);
    let mut huge = candidate();
    let action = &mut huge.actions[0];
    for side in [action.source.as_mut().unwrap(), &mut action.destination] {
        side.length = u64::MAX;
        side.size = u64::MAX;
    }
    let mut second = candidate();
    second.group_id = 2;
    if let Allocations::Known { allocations } = &mut second.allocations {
        allocations[0].disk_bytenr += 65_536;
    }
    rejected(&[
        Event::RunStarted(started()),
        Event::Candidate(huge),
        Event::Candidate(second),
    ]);
    let mut bad = operation();
    bad.actions[0].deduped_bytes = u64::MAX;
    bad.actions[0].unknown_bytes = 1;
    rejected(&[
        Event::RunStarted(started()),
        Event::Candidate(candidate()),
        Event::Operation(bad),
    ]);
    let mut bad = operation();
    bad.actions[0].outcome = Outcome::Different;
    bad.actions[0].reason = Some(ReasonCode::Different);
    rejected(&[
        Event::RunStarted(started()),
        Event::Candidate(candidate()),
        Event::Operation(bad),
    ]);
    let mut events = example();
    let Event::RunFinished(finish) = events.last_mut().unwrap() else {
        unreachable!()
    };
    finish.totals.deduped_bytes += 1;
    rejected(&events);
}

#[test]
fn unknowns_and_policy_constraints_cannot_be_reported_as_complete() {
    let mut start = started();
    start.mode = Mode::Unprivileged;
    start.policies.whole_files = false;
    rejected(&[Event::RunStarted(start)]);
    let [vm, _] = subvolumes();
    rejected(&[Event::RunStarted(started()), vm.clone(), vm]);
    let mut events = example();
    let Event::RunFinished(finish) = events.last_mut().unwrap() else {
        unreachable!()
    };
    finish.totals.retired_bytes = ObservedBytes::Unknown {
        known_bytes: 65_536,
        reason: ReasonCode::VerificationIncomplete,
    };
    rejected(&events);
    let mut events = example();
    let Event::RunFinished(finish) = events.last_mut().unwrap() else {
        unreachable!()
    };
    finish.coverage = Completeness::Incomplete {
        reasons: vec![ReasonCode::RepeatsCapped],
    };
    assert_eq!(finish.exit_code(), 3);
    rejected(&events);
}

#[test]
fn successful_actions_cannot_lose_requested_bytes() {
    let mut operation = operation();
    operation.actions[0].deduped_bytes = 0;
    rejected(&[
        Event::RunStarted(started()),
        Event::Candidate(candidate()),
        Event::Operation(operation),
    ]);
}

#[test]
fn failures_are_counted_even_when_all_outcomes_are_known() {
    for outcome in [
        Outcome::Different,
        Outcome::Partial,
        Outcome::Skipped,
        Outcome::Error,
    ] {
        let mut operation = operation();
        operation.actions[0] = ActionOutcome {
            action_id: 0,
            outcome,
            reason: Some(ReasonCode::GroupStopped),
            errno: None,
            deduped_bytes: 0,
            unknown_bytes: 0,
        };
        operation.retirement.retired_bytes = ObservedBytes::Known { bytes: 0 };
        let mut finish = finished();
        finish.totals.deduped_bytes = 0;
        finish.totals.retired_bytes = ObservedBytes::Known { bytes: 0 };
        let mut events = vec![
            Event::RunStarted(started()),
            Event::Candidate(candidate()),
            Event::Operation(operation),
            Event::RunFinished(finish.clone()),
        ];
        rejected(&events);
        finish.totals.groups_failed = 1;
        assert_eq!(finish.exit_code(), 3);
        *events.last_mut().unwrap() = Event::RunFinished(finish);
        assert!(
            human_output(&events, false)
                .0
                .contains("failed: 1 group (group stopped before completion)")
        );
        assert!(json_output(&events).contains("\"groups_failed\":1"));
    }
}

#[test]
fn completed_run_must_account_for_all_groups() {
    let mut finish = finished();
    finish.totals.deduped_bytes = 0;
    finish.totals.retired_bytes = ObservedBytes::Unknown {
        known_bytes: 0,
        reason: ReasonCode::VerificationIncomplete,
    };
    rejected(&[
        Event::RunStarted(started()),
        Event::Candidate(candidate()),
        Event::RunFinished(finish),
    ]);
}

#[test]
fn retirement_cannot_exceed_known_candidate_allocations() {
    let mut bad = candidate();
    bad.predicted_retired_bytes.bytes += 1;
    rejected(&[Event::RunStarted(started()), Event::Candidate(bad)]);
    let mut bad = candidate();
    if let Allocations::Known { allocations } = &mut bad.allocations {
        allocations.push(allocations[0].clone());
    }
    bad.predicted_retired_bytes.bytes *= 2;
    rejected(&[Event::RunStarted(started()), Event::Candidate(bad)]);
    let mut bad = operation();
    bad.retirement.retired_bytes = ObservedBytes::Unknown {
        known_bytes: 65_537,
        reason: ReasonCode::VerificationIncomplete,
    };
    rejected(&[
        Event::RunStarted(started()),
        Event::Candidate(candidate()),
        Event::Operation(bad),
    ]);
}

#[test]
fn one_allocation_cannot_be_retired_twice_but_address_reuse_is_distinct() {
    let mut second = candidate();
    second.group_id = 2;
    rejected(&[
        Event::RunStarted(started()),
        Event::Candidate(candidate()),
        Event::Candidate(second.clone()),
    ]);
    if let Allocations::Known { allocations } = &mut second.allocations {
        allocations[0].generation += 1;
    }
    let events = [
        Event::RunStarted(started()),
        Event::Candidate(candidate()),
        Event::Candidate(second),
    ];
    assert_eq!(json_output(&events).lines().count(), 3);
}

#[test]
fn no_work_is_a_complete_success_in_root_mode() {
    let mut finish = finished();
    finish.totals.candidate_bytes = 0;
    finish.totals.deduped_bytes = 0;
    finish.totals.retired_bytes = ObservedBytes::Known { bytes: 0 };
    finish.reason_counts.clear();
    let events = [Event::RunStarted(started()), Event::RunFinished(finish)];
    assert_eq!(json_output(&events).lines().count(), 2);
    let (out, err) = human_output(&events, false);
    assert!(out.contains("plan: nothing to dedupe"));
    assert!(out.contains("done: nothing to dedupe"));
    assert!(err.is_empty());
}

#[test]
fn aggregate_skips_are_summarized_and_notices_are_visible_without_verbose() {
    let mut aggregate = skip();
    aggregate.file = None;
    aggregate.count = 7;
    let mut notice = skip();
    notice.kind = DiagnosticKind::Notice;
    notice.severity = Severity::Warning;
    let mut events = vec![
        Event::RunStarted(started()),
        Event::Diagnostic(aggregate),
        Event::Diagnostic(notice),
    ];
    events.extend(example().into_iter().skip(5));
    if let Some(Event::RunFinished(finish)) = events.last_mut() {
        // Seven skips and one notice; only the skips belong in the summary.
        finish.reason_counts.insert(ReasonCode::Symlink, 8);
    }
    let (out, err) = human_output(&events, false);
    assert!(out.contains("skipped: 7 symlinks (-v for details)"));
    assert_eq!(err, "warning: /data/latest: symlink not followed\n");
}

/// A skip about an allocation names no file; verbose output lists it too.
#[test]
fn verbose_lists_skips_without_a_file() {
    let mut census = skip();
    census.reason = ReasonCode::CensusUnknown;
    census.file = None;
    census.message = "allocation at 4096 (8 KiB): not retired".into();
    let events = [Event::RunStarted(started()), Event::Diagnostic(census)];
    assert_eq!(human_output(&events, false).1, "");
    assert_eq!(
        human_output(&events, true).1,
        "skipped: allocation at 4096 (8 KiB): not retired\n"
    );
}

struct FailingWriter {
    remaining: usize,
    bytes: Vec<u8>,
    fail_flush: bool,
}

impl Write for FailingWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.remaining == 0 {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let count = bytes.len().min(self.remaining);
        self.bytes.extend_from_slice(&bytes[..count]);
        self.remaining -= count;
        Ok(count)
    }
    fn flush(&mut self) -> io::Result<()> {
        if self.fail_flush {
            Err(io::ErrorKind::BrokenPipe.into())
        } else {
            Ok(())
        }
    }
}

#[test]
fn write_and_flush_errors_poison_both_renderers() {
    for fail_flush in [false, true] {
        let limit = if fail_flush { usize::MAX } else { 10 };
        let writer = || FailingWriter {
            remaining: limit,
            bytes: vec![],
            fail_flush,
        };
        let mut json = Jsonl::new(writer());
        assert_eq!(
            json.emit(&Event::RunStarted(started())).unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(
            json.emit(&Event::RunStarted(started())).unwrap_err().kind(),
            io::ErrorKind::Other
        );
        let mut human = Human::new(writer(), Vec::new(), HumanOptions::default());
        assert_eq!(
            human
                .emit(&Event::RunStarted(started()))
                .unwrap_err()
                .kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(
            human
                .emit(&Event::RunStarted(started()))
                .unwrap_err()
                .kind(),
            io::ErrorKind::Other
        );
    }
}

#[test]
fn truncated_run_never_gets_an_implicit_finish() {
    let mut bytes = Vec::new();
    {
        let mut json = Jsonl::new(&mut bytes);
        json.emit(&Event::RunStarted(started())).unwrap();
        json.emit(&Event::Candidate(candidate())).unwrap();
    }
    assert_eq!(bytes.iter().filter(|byte| **byte == b'\n').count(), 2);
    assert!(!String::from_utf8(bytes).unwrap().contains("run_finished"));
}

/// An applied group that redirects 128 KiB to a source and 4 KiB, in two files, to
/// a new copy; and one that copying would cost too much for.
fn copying_example() -> Vec<Event> {
    let mut start = started();
    start.policies.copy_rest = Some(path(b"/data/spare"));
    let mut group = candidate();
    let Allocations::Known { allocations } = &mut group.allocations else {
        unreachable!()
    };
    allocations[0].disk_num_bytes = 135_168;
    group.predicted_retired_bytes.bytes = 135_168;
    group.predicted_written_bytes = 4096;
    for id in 1..3 {
        let mut action = group.actions[0].clone();
        action.action_id = id;
        action.source = None;
        action.destination.offset = 131_072 * id;
        action.destination.length = 4096;
        action.destination.size = 1 << 20;
        group.actions.push(action);
    }
    let mut result = operation();
    for action_id in 1..3 {
        let deduped_bytes = 4096;
        result.actions.push(ActionOutcome {
            action_id,
            deduped_bytes,
            ..result.actions[0]
        });
    }
    result.written_bytes = 4096;
    result.retirement.retired_bytes = ObservedBytes::Known { bytes: 135_168 };
    let refused = Unretired {
        reason: ReasonCode::CopyCost,
        detail: None,
        blocker: None,
        copy_cost: Some(CopyCost {
            total_bytes: 2 * 8192 + 131_072 + 16_384,
            written_bytes: 8192,
            pieces: Some(1),
            metadata_bytes: Some(16_384),
        }),
        ..unretired_example()
    };
    let mut finish = finished();
    finish.totals.candidate_bytes += 8192;
    finish.totals.deduped_bytes += 8192;
    finish.totals.retired_bytes = ObservedBytes::Known { bytes: 135_168 };
    finish.totals.predicted_retired_bytes.bytes = 135_168;
    finish.totals.written_bytes = 4096;
    finish.totals.predicted_written_bytes = 4096;
    vec![
        Event::RunStarted(start),
        Event::Candidate(group),
        Event::Unretired(refused),
        Event::Operation(result),
        Event::RunFinished(finish),
    ]
}

#[test]
fn copies_are_shown_with_what_they_cost() {
    let events = copying_example();
    let (out, _) = human_output(&events, true);
    for line in [
        "copying     the part of an extent that has no copy, if that frees at least twice what it \
         writes\n            (through temporary files in /data/spare)\n",
        "plan: free an estimated 132 KiB and write 4 KiB: 128 KiB net, redirecting 136 KiB of \
         data in 1 file (1 group)\n",
        "  net gain  files to change ← ",
        "   128 KiB  $'/data/vm/disk-\\xff.img'\n",
        "          ← a new copy: writes 4 KiB\n",
        "              $'/data/vm/disk-\\xff.img' 131072–135168 ← a new copy\n",
        "  1 extent, 128 KiB (counting every copy, originals included):\n    writing the part without a copy anew would \
         cost more than it frees\n",
        ", copying costs 160 KiB (2 × 8 KiB written, 1 × 128 KiB for more pieces, 16 KiB of \
         metadata)\n",
        "done: 132 KiB freed, 4 KiB written: 128 KiB net; 136 KiB of data redirected, 1 group \
         applied\n",
    ] {
        assert!(out.contains(line), "{line}{out}");
    }
    let lines: Vec<Value> = (json_output(&events).lines())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(
        lines[0]["policies"]["copy_rest"],
        json!({"path": "/data/spare"})
    );
    assert_eq!(lines[1]["actions"][1]["source"], Value::Null);
    assert_eq!(lines[1]["predicted_written_bytes"], 4096);
    assert_eq!(lines[2]["copy_cost"]["total_bytes"], 163_840);
    assert_eq!(lines[3]["written_bytes"], 4096);
    assert_eq!(lines[4]["totals"]["written_bytes"], 4096);

    // Only what was worked out is claimed.
    let mut events = copying_example();
    let Event::Unretired(refused) = &mut events[2] else {
        unreachable!()
    };
    refused.copy_cost = Some(CopyCost {
        total_bytes: 2 * 69_632,
        written_bytes: 69_632,
        pieces: None,
        metadata_bytes: None,
    });
    let (out, _) = human_output(&events, true);
    let line = ", copying costs at least 136 KiB (2 × 68 KiB written)\n";
    assert!(out.contains(line), "{out}");
}

/// A run that was stopped after it wrote, but before anything was freed.
#[test]
fn a_loss_is_shown_as_one() {
    let mut events = copying_example();
    let Event::RunFinished(finish) = &mut events[4] else {
        unreachable!()
    };
    finish.totals.retired_bytes = ObservedBytes::Known { bytes: 0 };
    let Event::Operation(result) = &mut events[3] else {
        unreachable!()
    };
    result.retirement.retired_bytes = ObservedBytes::Known { bytes: 0 };
    let (out, _) = human_output(&events, false);
    let line = "4 KiB written: 4 KiB more than was freed; ";
    assert!(out.contains(line), "{out}");
}

/// The option isn't suggested to those who gave it.
#[test]
fn copying_is_not_suggested_when_it_is_done() {
    let mut events = copying_example();
    let Event::Unretired(refused) = &mut events[2] else {
        unreachable!()
    };
    refused.reason = ReasonCode::NoSource;
    refused.copy_cost = None;
    let (out, _) = human_output(&events, false);
    assert!(
        out.contains("no usable copy elsewhere, and an extent is only freed whole\n"),
        "{out}"
    );
}

#[test]
fn what_is_said_of_copies_has_to_add_up() {
    let accept = |events: &[Event]| {
        let mut checker = Checker::default();
        events.iter().try_for_each(|e| checker.accept(e))
    };
    accept(&copying_example()).unwrap();
    type Change = fn(&mut [Event]);
    let wrong: [Change; 9] = [
        |e| {
            let Event::RunStarted(start) = &mut e[0] else {
                unreachable!()
            };
            start.policies.copy_rest = None;
        },
        |e| {
            let Event::Candidate(group) = &mut e[1] else {
                unreachable!()
            };
            group.predicted_written_bytes = 0;
        },
        |e| {
            let Event::Candidate(group) = &mut e[1] else {
                unreachable!()
            };
            group.predicted_written_bytes = 69_632;
        },
        |e| {
            let Event::Unretired(refused) = &mut e[2] else {
                unreachable!()
            };
            refused.copy_cost.as_mut().unwrap().total_bytes += 1;
        },
        |e| {
            let Event::Unretired(refused) = &mut e[2] else {
                unreachable!()
            };
            refused.copy_cost = None;
        },
        |e| {
            let Event::Unretired(refused) = &mut e[2] else {
                unreachable!()
            };
            let cost = refused.copy_cost.as_mut().unwrap();
            (cost.pieces, cost.total_bytes) = (Some(0), cost.total_bytes - 131_072);
        },
        |e| {
            let Event::Operation(result) = &mut e[3] else {
                unreachable!()
            };
            result.written_bytes = 8192;
        },
        |e| {
            let Event::RunFinished(finish) = &mut e[4] else {
                unreachable!()
            };
            finish.totals.written_bytes = 0;
        },
        |e| {
            let Event::RunFinished(finish) = &mut e[4] else {
                unreachable!()
            };
            finish.totals.predicted_written_bytes = 0;
        },
    ];
    for (i, change) in wrong.into_iter().enumerate() {
        let mut events = copying_example();
        change(&mut events);
        assert!(accept(&events).is_err(), "{i}");
    }
}

fn unretired_example() -> Unretired {
    Unretired {
        reason: ReasonCode::SourceOnly,
        detail: Some(ReasonCode::Immutable),
        equality: Equality::Csum,
        allocation: Some(Allocation {
            disk_bytenr: 2_097_152,
            disk_num_bytes: 131_072,
            generation: 8,
        }),
        bytes: Estimate {
            bytes: 131_072,
            basis: ByteBasis::Allocation,
        },
        duplicated_bytes: Some(131_072),
        files: vec![
            File {
                identity: None,
                location: path(b"/data/vm/a"),
            },
            File {
                identity: None,
                location: path(b"/data/.snapshots/base/a"),
            },
        ],
        blocker: Some(File {
            identity: None,
            location: path(b"/data/.snapshots/base/a"),
        }),
        copy_cost: None,
        metadata_bytes: None,
    }
}

#[test]
fn unretired_data_is_summarized_by_reason_and_listed_if_verbose() {
    let shared = Unretired {
        reason: ReasonCode::AlreadyShared,
        detail: None,
        equality: Equality::Extents,
        allocation: None,
        bytes: Estimate {
            bytes: 4096,
            basis: ByteBasis::Logical,
        },
        duplicated_bytes: Some(4096),
        files: unretired_example().files,
        blocker: None,
        copy_cost: None,
        metadata_bytes: None,
    };
    let mut finish = finished();
    finish.totals = Totals {
        candidate_bytes: 0,
        deduped_bytes: 0,
        retired_bytes: ObservedBytes::NotApplicable {
            reason: ReasonCode::ReportOnly,
        },
        unknown_bytes: 0,
        predicted_retired_bytes: Estimate {
            bytes: 0,
            basis: ByteBasis::Allocation,
        },
        written_bytes: 0,
        predicted_written_bytes: 0,
        groups_failed: 0,
        groups_skipped: 0,
        groups_stopped: 0,
    };
    finish.cache = CacheSave::Saved {
        entries: 14,
        expired: 1,
        evicted: 2,
    };
    let mut start = started();
    start.intent = Intent::ReportOnly;
    let mut uncompared = shared.clone();
    uncompared.reason = ReasonCode::NoDestination;
    uncompared.detail = Some(ReasonCode::Immutable);
    uncompared.equality = Equality::SizeOnly;
    uncompared.duplicated_bytes = None;
    let events = [
        Event::RunStarted(start),
        Event::Unretired(uncompared),
        Event::Unretired(unretired_example()),
        Event::Unretired(shared),
        Event::RunFinished(finish),
    ];
    let (out, _) = human_output(&events, false);
    assert!(
        out.ends_with(concat!(
            "plan: nothing to dedupe\n",
            "duplicated, but left alone:\n",
            "  1 extent, 128 KiB (counting every copy, originals included):\n",
            "    also used by files that can't be changed (immutable)\n",
            "already shared: 1 set of equal files (4 KiB of copies that take no extra space)\n",
            "not compared: 1 set of same-size files (2 files): none can be changed (immutable)\n",
            "cache: 14 entries saved; dropped 1 older than 30 days, 2 oldest, to fit 1 GiB\n",
        )),
        "{out}"
    );
    let (out, _) = human_output(&events, true);
    assert!(
        out.contains(concat!(
            "    2 files, 1 extent, 128 KiB, held by /data/.snapshots/base/a\n",
            "      /data/vm/a\n      /data/.snapshots/base/a\n",
            "already shared: 1 set of equal files (4 KiB of copies that take no extra space)\n",
            "    2 files, 4 KiB\n",
            "      /data/vm/a\n      /data/.snapshots/base/a\n",
            "not compared: 1 set of same-size files (2 files): none can be changed (immutable)\n",
            "    2 files of 4 KiB\n",
            "      /data/vm/a\n      /data/.snapshots/base/a\n",
        )),
        "{out}"
    );
    let json = json_output(&events);
    assert!(json.contains(
        r#""type":"unretired","reason":"source_only","detail":"immutable","equality":"csum""#
    ));
    assert!(
        json.contains(r#""reason":"no_destination","detail":"immutable","equality":"size_only""#)
    );
}

#[test]
fn cache_outcome_must_match_how_the_cache_began() {
    let mut events = example();
    let Event::RunFinished(finish) = events.last_mut().unwrap() else {
        unreachable!()
    };
    finish.cache = CacheSave::Unused;
    rejected(&events);
    let mut events = example();
    let Event::RunStarted(start) = &mut events[0] else {
        unreachable!()
    };
    start.cache = Cache::Disabled;
    rejected(&events);
}

#[test]
fn unretired_data_is_checked() {
    let with = |u: Unretired| [Event::RunStarted(started()), Event::Unretired(u)];
    // Not the allocation a candidate retires, nor listed twice.
    let mut same = unretired_example();
    same.allocation.as_mut().unwrap().disk_bytenr = 1_048_576;
    same.allocation.as_mut().unwrap().generation = 10;
    rejected(&[
        Event::RunStarted(started()),
        Event::Candidate(candidate()),
        Event::Unretired(same),
    ]);
    rejected(&[
        Event::RunStarted(started()),
        Event::Unretired(unretired_example()),
        Event::Unretired(unretired_example()),
    ]);
    let mut bytes = unretired_example();
    bytes.bytes.bytes = 1;
    rejected(&with(bytes));
    let mut basis = unretired_example();
    basis.allocation = None;
    rejected(&with(basis));
    let mut detail = unretired_example();
    detail.reason = ReasonCode::NoSource;
    rejected(&with(detail));
    // The cost in metadata: exactly with that reason, and no less than is freed.
    let metadata = |reason, cost| {
        let mut u = unretired_example();
        (u.reason, u.metadata_bytes) = (reason, cost);
        (u.detail, u.blocker) = (None, None);
        with(u)
    };
    rejected(&metadata(ReasonCode::NoSource, Some(131_072)));
    rejected(&metadata(ReasonCode::Metadata, None));
    rejected(&metadata(ReasonCode::Metadata, Some(131_071)));
    let mut empty = unretired_example();
    empty.files.clear();
    rejected(&with(empty));
    // Equal by extents means already shared, and only that; a set compared
    // by size alone is not an allocation's shortfall.
    let mut extents = unretired_example();
    extents.equality = Equality::Extents;
    rejected(&with(extents));
    let mut uncompared = unretired_example();
    uncompared.equality = Equality::SizeOnly;
    uncompared.duplicated_bytes = None;
    rejected(&with(uncompared));
    let mut start = started();
    start.mode = Mode::Unprivileged;
    rejected(&[
        Event::RunStarted(start),
        Event::Unretired(unretired_example()),
    ]);
    // Plan-time records: not after operations.
    let mut late = example();
    late.insert(7, Event::Unretired(unretired_example()));
    rejected(&late[..8]);
}

/// An index coarser than `--min-size` is told of, with what that can miss.
#[test]
fn a_coarse_index_states_what_can_be_missed() {
    let text = |indexed| {
        let mut start = started();
        start.intent = Intent::ReportOnly;
        partial(&mut start);
        let mut finish = report_only_finish();
        finish.sampling = SamplingSummary::Completed {
            stretch: indexed,
            files: 1,
            mirrors: 0,
            indexed: 1,
            matches: 0,
            repeats_dropped: 0,
            memory_dropped: 0,
            work_skipped: 0,
            layouts_dropped: 0,
            matches_dropped: 0,
            bytes_read: 0,
        };
        human_output(
            &[Event::RunStarted(start), Event::RunFinished(finish)],
            true,
        )
        .0
    };
    let line = "the index is coarser than --min-size: matches shorter than 256 KiB can be missed\n";
    assert!(text(256 << 10).contains(line));
    assert!(!text(128 << 10).contains("the index"));
}

/// The finish of a report-only run that found nothing.
fn report_only_finish() -> RunFinished {
    let mut finish = finished();
    finish.totals.candidate_bytes = 0;
    finish.totals.deduped_bytes = 0;
    finish.totals.predicted_retired_bytes.bytes = 0;
    finish.totals.retired_bytes = ObservedBytes::NotApplicable {
        reason: ReasonCode::ReportOnly,
    };
    finish.reason_counts.clear();
    finish
}

#[test]
fn short_ranges_print_exact_endpoints() {
    let mut start = started();
    start.intent = Intent::ReportOnly;
    partial(&mut start);
    let range = |name: &[u8], offset| FileRange {
        file: File {
            identity: None,
            location: path(name),
        },
        offset,
        length: 4096,
        size: 1 << 30,
    };
    let candidate = Candidate {
        group_id: 1,
        round: 0,
        actions: vec![Action {
            action_id: 0,
            source: Some(range(b"/v/a", 3 << 20)),
            destination: range(b"/v/b", 1 << 20),
        }],
        allocations: Allocations::Known {
            allocations: vec![Allocation {
                disk_bytenr: 1 << 20,
                disk_num_bytes: 4096,
                generation: 7,
            }],
        },
        predicted_retired_bytes: Estimate {
            bytes: 4096,
            basis: ByteBasis::Allocation,
        },
        predicted_written_bytes: 0,
    };
    let mut finish = finished();
    finish.totals.candidate_bytes = 4096;
    finish.totals.deduped_bytes = 0;
    finish.totals.retired_bytes = ObservedBytes::NotApplicable {
        reason: ReasonCode::ReportOnly,
    };
    finish.reason_counts.clear();
    finish.sampling = SamplingSummary::Stopped;
    let events = [
        Event::RunStarted(start),
        Event::Candidate(candidate),
        Event::RunFinished(finish),
    ];
    // One unit per range, as large as still tells the ends apart; exact
    // bytes if verbose.
    let (out, _) = human_output(&events, false);
    assert!(
        out.contains("              1024–1028 KiB ← 3072–3076 KiB\n"),
        "{out}"
    );
    let (out, _) = human_output(&events, true);
    assert!(
        out.contains("              1048576–1052672 ← 3145728–3149824\n"),
        "{out}"
    );
}

#[test]
fn groups_the_run_stopped_are_not_failures() {
    // Interrupted after part of the group: stopped, not failed.
    let mut op = operation();
    op.actions[0] = ActionOutcome {
        action_id: 0,
        outcome: Outcome::Partial,
        reason: Some(ReasonCode::Interrupted),
        errno: None,
        deduped_bytes: 65_536,
        unknown_bytes: 0,
    };
    op.retirement.retired_bytes = ObservedBytes::Known { bytes: 0 };
    assert_eq!(op.outcome(), GroupOutcome::Stopped);
    let mut finish = finished();
    finish.completion = Completion::Interrupted;
    finish.interruption = Some(Interruption { signal: 2 });
    finish.totals.deduped_bytes = 65_536;
    finish.totals.retired_bytes = ObservedBytes::Known { bytes: 0 };
    finish.totals.groups_stopped = 1;
    assert_eq!(finish.exit_code(), 1);
    let events = [
        Event::RunStarted(started()),
        Event::Candidate(candidate()),
        Event::Operation(op.clone()),
        Event::RunFinished(finish.clone()),
    ];
    let (out, _) = human_output(&events, false);
    assert!(
        out.contains("stopped: 64 KiB of data redirected\n"),
        "{out}"
    );
    assert!(
        out.contains("unfinished: 1 group, the run stopped first (1 partly applied)\n"),
        "{out}"
    );
    assert!(!out.contains("failed:"), "{out}");
    // Counted as failed instead: rejected.
    let mut wrong = finish.clone();
    wrong.totals.groups_stopped = 0;
    wrong.totals.groups_failed = 1;
    rejected(&[
        Event::RunStarted(started()),
        Event::Candidate(candidate()),
        Event::Operation(op.clone()),
        Event::RunFinished(wrong),
    ]);
    // A completed run can't leave groups stopped.
    let mut completed = finish;
    completed.completion = Completion::Completed;
    completed.interruption = None;
    rejected(&[
        Event::RunStarted(started()),
        Event::Candidate(candidate()),
        Event::Operation(op.clone()),
        Event::RunFinished(completed),
    ]);
    // A real failure stays one, even next to an interruption.
    let mut failed = op;
    failed.actions[0].outcome = Outcome::Error;
    failed.actions[0].reason = Some(ReasonCode::Quota);
    failed.actions[0].errno = Some(122);
    assert_eq!(failed.outcome(), GroupOutcome::Failed);
}

#[test]
fn predicted_total_is_the_candidates_sum() {
    let mut events = example();
    let Some(Event::RunFinished(finish)) = events.last_mut() else {
        unreachable!()
    };
    finish.totals.predicted_retired_bytes.bytes += 1;
    let mut checker = Checker::default();
    let (last, rest) = events.split_last().unwrap();
    for event in rest {
        checker.accept(event).unwrap();
    }
    assert!(checker.accept(last).is_err());
    assert!(json_output(&example()).contains(
        r#""predicted_retired_bytes":{"bytes":65536,"basis":"allocation"},"written_bytes":0,"predicted_written_bytes":0,"groups_failed":0"#
    ));
}

#[test]
fn many_subvolumes_are_only_counted_unless_verbose() {
    let mut events = vec![Event::RunStarted(started())];
    events.push(Event::Subvolume(Subvolume {
        id: 256,
        location: path(b"/data/vm"),
    }));
    for i in 0..100u64 {
        events.push(Event::Subvolume(Subvolume {
            id: 300 + i,
            location: path(format!("/data/.snapshots/{}", i + 1).as_bytes()),
        }));
    }
    let mut finish = finished();
    finish.totals.candidate_bytes = 0;
    finish.totals.deduped_bytes = 0;
    finish.totals.retired_bytes = ObservedBytes::NotApplicable {
        reason: ReasonCode::ReportOnly,
    };
    let Event::RunStarted(start) = &mut events[0] else {
        unreachable!()
    };
    start.intent = Intent::ReportOnly;
    let progress = |e: &Event| matches!(e, Event::Progress(_));
    events.push(example().into_iter().find(progress).unwrap());
    events.push(Event::RunFinished(finish));
    let (out, _) = human_output(&events, false);
    assert!(
        out.contains("scanned 2 files in 101 subvolumes, 256 KiB"),
        "{out}"
    );
    assert_eq!(out.matches("subvolume").count(), 1, "{out}");
    let (out, _) = human_output(&events, true);
    assert_eq!(out.matches("subvolume ").count(), 101, "{out}");
    // Also if there is nothing in them.
    for event in &mut events {
        if let Event::Progress(progress) = event {
            (progress.files_scanned, progress.bytes_scanned) = (0, 0);
            progress.bytes_read = 0;
        }
    }
    let (out, _) = human_output(&events, false);
    assert!(out.contains("scanned 0 files in 101 subvolumes"), "{out}");
}

/// One was mounted over the other, say.
#[test]
fn files_with_the_same_path_are_told_apart() {
    let events = report_example();
    let at = (events.iter())
        .position(|e| matches!(e, Event::Candidate(_)))
        .unwrap();
    let Event::Candidate(group) = &events[at] else {
        unreachable!()
    };
    let half = |id: u64| {
        let mut group = group.clone();
        group.group_id = id;
        let action = &mut group.actions[0];
        for range in [&mut action.destination, action.source.as_mut().unwrap()] {
            range.length = range.size / 2;
            range.offset = (id - 1) * range.length;
        }
        action.destination.file.identity = Some(Identity {
            subvolume: 5,
            inode: 256 + id,
            generation: 7,
        });
        if let Allocations::Known { allocations } = &mut group.allocations {
            allocations[0].disk_bytenr += id << 20;
        }
        Event::Candidate(group)
    };
    let mut finish = finished();
    finish.totals.deduped_bytes = 0;
    finish.totals.retired_bytes = ObservedBytes::NotApplicable {
        reason: ReasonCode::ReportOnly,
    };
    let start = events[0].clone();
    let events = [start, half(1), half(2), Event::RunFinished(finish)];
    let (out, _) = human_output(&events, false);
    assert!(out.contains(" in 2 files (2 groups)"), "{out}");
    assert!(!out.contains("whole file)"), "{out}");
    assert_eq!(out.matches("disk-\\xff.img").count(), 2, "{out}");
}

#[test]
fn verbose_unretired_lists_each_file_set_once() {
    let mut start = started();
    start.intent = Intent::ReportOnly;
    let mut events = vec![Event::RunStarted(start)];
    for i in 0..64 {
        let mut u = unretired_example();
        let allocation = u.allocation.as_mut().unwrap();
        allocation.disk_bytenr += i * 131_072;
        events.push(Event::Unretired(u));
    }
    let mut finish = finished();
    finish.totals.candidate_bytes = 0;
    finish.totals.deduped_bytes = 0;
    finish.totals.retired_bytes = ObservedBytes::NotApplicable {
        reason: ReasonCode::ReportOnly,
    };
    events.push(Event::RunFinished(finish));
    let (out, _) = human_output(&events, true);
    assert!(
        out.contains(
            "  64 extents, 8 MiB (counting every copy, originals included):\n\
             \x20   also used by files that can't be changed (immutable)\n\
             \x20   2 files, 64 extents, 8 MiB, held by /data/.snapshots/base/a\n\
             \x20     /data/vm/a\n\
             \x20     /data/.snapshots/base/a\n"
        ),
        "{out}"
    );
}

#[test]
fn verbose_unretired_tells_what_metadata_would_cost() {
    let mut start = started();
    start.intent = Intent::ReportOnly;
    let mut events = vec![Event::RunStarted(start)];
    for i in 0..2 {
        let mut u = unretired_example();
        u.allocation.as_mut().unwrap().disk_bytenr += i * 131_072;
        (u.reason, u.metadata_bytes) = (ReasonCode::Metadata, Some(196_608));
        (u.detail, u.blocker) = (None, None);
        events.push(Event::Unretired(u));
    }
    let mut finish = finished();
    finish.totals.candidate_bytes = 0;
    finish.totals.deduped_bytes = 0;
    finish.totals.retired_bytes = ObservedBytes::NotApplicable {
        reason: ReasonCode::ReportOnly,
    };
    events.push(Event::RunFinished(finish));
    let (out, _) = human_output(&events, true);
    let line = "2 extents, 256 KiB, metadata 384 KiB\n";
    assert!(out.contains(line), "{out}");
}

#[test]
fn verbose_unretired_sets_differing_past_the_shown_files_stay_apart() {
    let mut start = started();
    start.intent = Intent::ReportOnly;
    let mut events = vec![Event::RunStarted(start)];
    for (i, last) in [b"/x", b"/y"].iter().enumerate() {
        let mut u = unretired_example();
        u.allocation.as_mut().unwrap().disk_bytenr += i as u64 * 131_072;
        u.files = [&b"/a"[..], b"/b", b"/c", b"/d", *last]
            .iter()
            .map(|p| File {
                identity: None,
                location: path(p),
            })
            .collect();
        events.push(Event::Unretired(u));
    }
    let mut finish = finished();
    finish.totals.candidate_bytes = 0;
    finish.totals.deduped_bytes = 0;
    finish.totals.retired_bytes = ObservedBytes::NotApplicable {
        reason: ReasonCode::ReportOnly,
    };
    events.push(Event::RunFinished(finish));
    let (out, _) = human_output(&events, true);
    assert_eq!(
        out.matches("      /a\n      /b\n      /c\n      /d\n      … and 1 more\n")
            .count(),
        2,
        "{out}"
    );
}

#[test]
fn inline_skips_are_summarized_only_if_verbose() {
    let mut inline = skip();
    inline.reason = ReasonCode::Inline;
    inline.file = None;
    inline.count = 5643;
    let mut events = example();
    events.insert(5, Event::Diagnostic(inline));
    let (out, _) = human_output(&events, false);
    assert!(
        out.contains("skipped: 1 symlink (-v for details)\n"),
        "{out}"
    );
    assert!(!out.contains("inline"), "{out}");
    let (out, _) = human_output(&events, true);
    assert!(out.contains("5643 entries (inline data)"), "{out}");
}

#[test]
fn partly_duplicated_allocations_lead_with_the_duplicated_bytes() {
    let mut start = started();
    start.intent = Intent::ReportOnly;
    let mut events = vec![Event::RunStarted(start)];
    for i in 0..3u64 {
        let mut u = unretired_example();
        u.reason = ReasonCode::NoSource;
        u.detail = None;
        u.blocker = None;
        let allocation = u.allocation.as_mut().unwrap();
        allocation.disk_bytenr += i * (128 << 20);
        allocation.disk_num_bytes = 128 << 20;
        u.bytes.bytes = 128 << 20;
        u.duplicated_bytes = Some(1 << 20);
        events.push(Event::Unretired(u));
    }
    let mut finish = finished();
    finish.totals.candidate_bytes = 0;
    finish.totals.deduped_bytes = 0;
    finish.totals.retired_bytes = ObservedBytes::NotApplicable {
        reason: ReasonCode::ReportOnly,
    };
    events.push(Event::RunFinished(finish));
    let (out, _) = human_output(&events, false);
    assert!(
        out.contains(
            "  3 extents, 384 MiB on disk, with 3 MiB of duplicated data (counting every copy, originals included):\n    \
             part of each has no usable copy elsewhere, and an extent is only freed whole \
             (--copy-rest can free some)\n"
        ),
        "{out}"
    );
    assert!(json_output(&events).contains(r#""duplicated_bytes":1048576"#));

    let with = |u: Unretired| [Event::RunStarted(started()), Event::Unretired(u)];
    let mut zero = unretired_example();
    zero.duplicated_bytes = Some(0);
    rejected(&with(zero));
    let mut uncompared = unretired_example();
    uncompared.equality = Equality::SizeOnly;
    uncompared.reason = ReasonCode::NoDestination;
    uncompared.detail = None;
    uncompared.allocation = None;
    uncompared.bytes.basis = ByteBasis::Logical;
    rejected(&with(uncompared.clone()));
    uncompared.duplicated_bytes = None;
    let mut logical = unretired_example();
    logical.allocation = None;
    logical.bytes.basis = ByteBasis::Logical;
    logical.duplicated_bytes = Some(logical.bytes.bytes + 1);
    rejected(&with(logical));
}

/// By default a routine skip is only counted; one that makes the run exit 3
/// names its file.
#[test]
fn a_skip_to_look_at_names_its_file() {
    let mut unreadable = skip();
    unreadable.reason = ReasonCode::Unreadable;
    unreadable.severity = Severity::Warning;
    unreadable.file.as_mut().unwrap().location = path(b"/data/closed");
    unreadable.message = "not readable".into();
    let mut events = report_example();
    let end = events.len() - 1;
    events.insert(end, Event::Diagnostic(unreadable));
    let (out, err) = human_output(&events, false);
    assert_eq!(err, "skipped: /data/closed: not readable\n");
    assert!(
        out.contains("skipped: 1 symlink, 1 entry (unreadable)"),
        "{out}"
    );
}

/// A run that applies `n` of everything that grows with a filesystem, each
/// group failing.
fn large_run(n: u64) -> Vec<Event> {
    let mut start = started();
    partial(&mut start);
    start.scope.skipped_mounts = (0..n)
        .map(|i| path(format!("/data/mount{i}").as_bytes()))
        .collect();
    let mut events = vec![Event::RunStarted(start)];
    for i in 0..n {
        events.push(Event::Subvolume(Subvolume {
            id: i + 1000,
            location: path(format!("/data/sub{i}").as_bytes()),
        }));
        let mut unreadable = skip();
        unreadable.reason = ReasonCode::IoError;
        unreadable.severity = Severity::Warning;
        unreadable.kind = DiagnosticKind::Notice;
        unreadable.file.as_mut().unwrap().location = path(format!("/data/bad{i}").as_bytes());
        events.extend([Event::Diagnostic(skip()), Event::Diagnostic(unreadable)]);
    }
    let mut operations = Vec::new();
    // Groups within one pair of files, and groups of many files.
    for i in 0..2 * n {
        let mut group = candidate();
        group.group_id = i;
        let Allocations::Known { allocations } = &mut group.allocations else {
            unreachable!()
        };
        allocations[0].disk_bytenr += i * 65536;
        let action = group.actions[0].clone();
        group.actions = (0..if i % 2 == 0 { 1 } else { n })
            .map(|k| {
                let mut action = action.clone();
                action.action_id = k;
                action.destination.file.location = path(format!("/data/dst{i}-{k}").as_bytes());
                action
            })
            .collect();
        let failed = |action_id| ActionOutcome {
            action_id,
            outcome: Outcome::Error,
            reason: Some(ReasonCode::IoError),
            errno: Some(5),
            deduped_bytes: 0,
            unknown_bytes: 0,
        };
        operations.push(Event::Operation(Operation {
            group_id: i,
            actions: (0..group.actions.len() as u64).map(failed).collect(),
            written_bytes: 0,
            retirement: Retirement {
                retired_bytes: ObservedBytes::NotApplicable {
                    reason: ReasonCode::NotAttempted,
                },
            },
        }));
        events.push(Event::Candidate(group));
        let mut left = unretired_example();
        left.allocation.as_mut().unwrap().disk_bytenr = (1 << 40) + i * 65536;
        events.push(Event::Unretired(left));
    }
    events.extend(operations);
    events
}

/// However large the filesystem, the default output is a page or two; `-v`
/// lists everything.
#[test]
fn the_default_output_does_not_grow_with_the_filesystem() {
    let lines = |n, verbose| {
        let events = large_run(n);
        let mut human = Human::new(
            Vec::new(),
            Vec::new(),
            HumanOptions {
                verbose,
                ..HumanOptions::default()
            },
        );
        for event in &events {
            human.emit(event).unwrap();
        }
        let mut finish = finished();
        finish.totals.groups_failed = 2 * n;
        human.emit(&Event::RunFinished(finish)).unwrap();
        let (out, err) = human.into_inner();
        let text = [out, err].map(|b| String::from_utf8(b).unwrap());
        (text.concat().lines().count(), text)
    };
    let (small, _) = lines(20, false);
    let (large, [out, err]) = lines(200, false);
    assert_eq!(small, large, "{out}{err}");
    assert!(large < 100, "{large} lines:\n{out}{err}");
    for line in [
        "            skipped 196 more mounts (-v lists them)",
        "            … and 390 more (-v for all)",
        "    64 KiB  /data/dst1-0",
        "            /data/dst1-1",
        "            … and 198 more files",
        "failed: 400 groups (I/O error)",
        "  /data/dst0-0",
        "    ← /data/.snapshots/base/disk.img: I/O error",
        "  /data/dst1-0 and 199 more files",
        "  … and 390 more (-v for all)",
    ] {
        assert!(out.lines().any(|l| l == line), "{line}\n{out}");
    }
    assert!(
        err.contains("190 more files: I/O error (-v lists them)"),
        "{err}"
    );
    assert!(lines(200, true).0 > 200 * 200);
}
