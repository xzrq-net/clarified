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
            get_csums: true,
        },
        scope: Scope {
            kind: ScopeKind::Paths,
            paths: vec![path(b"/data")],
            exclusions: vec![path(b"/data/tmp")],
        },
        policies: Policies {
            whole_files: true,
            min_size: 131_072,
            modify_readonly: false,
            cross_owner: false,
            include_nocow: false,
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
            access: Access::SourceAndDestination,
        }),
        Event::Subvolume(Subvolume {
            id: 257,
            location: path(b"/data/.snapshots/base"),
            access: Access::SourceOnly {
                reasons: vec![ReasonCode::ReadonlySubvolume],
            },
        }),
    ]
}

fn candidate() -> Candidate {
    Candidate {
        group_id: 1,
        round: 0,
        actions: vec![Action {
            action_id: 0,
            source: FileRange {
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
            },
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
            evidence: Evidence::Confirmed,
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
        retirement: Retirement {
            retired_bytes: ObservedBytes::Known { bytes: 65_536 },
            pending_bytes: 0,
        },
    }
}

fn finished() -> RunFinished {
    RunFinished {
        completion: Completion::Completed,
        coverage: Completeness::Complete,
        knowledge: Completeness::Complete,
        totals: Totals {
            candidate_bytes: 131_072,
            deduped_bytes: 131_072,
            retired_bytes: ObservedBytes::Known { bytes: 65_536 },
            unknown_bytes: 0,
            pending_retired_bytes: 0,
            predicted_retired_bytes: Estimate {
                bytes: 65_536,
                basis: ByteBasis::Allocation,
            },
            groups_failed: 0,
            groups_stopped: 0,
        },
        reason_counts: BTreeMap::from([(ReasonCode::Symlink, 1)]),
        interruption: None,
        cache: CacheSave::Saved {
            entries: 14,
            expired: 0,
            invalid: 0,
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
    events.insert(
        4,
        Event::Progress(Progress {
            phase: Phase::Confirm,
            files_scanned: 2,
            bytes_scanned: 262_144,
            bytes_read: 524_288,
            pass: Some(Pass {
                files: 1,
                files_total: 2,
                bytes: 131_072,
                bytes_total: 262_144,
            }),
            cache_hits: 0,
            groups_done: 0,
        }),
    );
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
            "\r\x1b[2Kconfirm: 1 of 2 ranges, 128 KiB of 256 KiB (512 KiB read)",
            "\r\x1b[2Kskipped: /data/latest: symlink not followed\n",
        )
    );
    assert!(out.contains("scanned 2 files, 256 KiB (512 KiB read)"));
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
    let rows: Vec<_> = out.lines().filter(|line| line.contains('←')).collect();
    assert_eq!(rows.len(), 10);
    for (row, id) in rows.iter().zip((3..=12).rev()) {
        assert!(row.starts_with(&format!("  /data/group-{id} ←")), "{row}");
    }
    assert!(out.contains("… and 2 more (-v for all)"));
    let (verbose, err) = human_output(&events, true);
    assert_eq!(
        verbose.lines().filter(|line| line.contains('←')).count(),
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
                group.actions[0].source.length = 65_536;
                group.actions[0].destination.length = 65_536;
                let mut action = group.actions[0].clone();
                action.action_id = 1;
                action.source.offset = 65_536;
                // Another destination: the group spans two pairs of files.
                action.destination.offset = 65_536;
                action.destination.file.location = path(b"/data/vm/other.img");
                group.actions.push(action);
            }
            _ => {}
        }
    }
    let (out, _) = human_output(&events, false);
    assert!(out.contains(".img at 0 B and 1 more range   128 KiB, estimated retirement 64 KiB\n"));
    let (out, _) = human_output(&events, true);
    assert!(out.contains("group 1: estimated retirement 64 KiB (2 ranges together)"));
    assert!(out.contains(".img at 0 B"));
    assert!(out.contains(".img at 64 KiB"));
    assert_eq!(out.matches("estimated retirement 64 KiB").count(), 1);
}

/// Partial matching on, as a root run would start it.
fn partial(start: &mut RunStarted) {
    start.policies.whole_files = false;
    start.sampling = Sampling::Enabled {
        modulus: 1,
        bucket_limit: 4096,
        per_file_limit: 8,
        index_entries: 1 << 20,
        memory_budget: MemoryBudget {
            bytes: 512 << 20,
            source: BudgetSource::Ram,
        },
        pinned: false,
        pin: Pin::New,
    };
}

#[test]
fn partial_plans_are_listed_by_pair_of_files_with_merged_ranges() {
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
                source: range(src, src_offset, len, sizes.0),
                destination: range(dst, dst_offset, len, sizes.1),
                evidence: Evidence::Confirmed,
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
        files: 4,
        mirrors: 0,
        indexed: 1000,
        classes: 2,
        confirmed: 2,
        bucket_dropped: 0,
        memory_dropped: 0,
        work_skipped: 0,
        layouts_dropped: 0,
        mirrors_dropped: 0,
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
"matching    ranges where two files share 128 KiB or more, at any block-aligned offset\n\
             scope"
        ),
        "{out}"
    );
    assert!(
        out.contains("plan: 2 file pairs in 4 groups would retire an estimated 193 MiB"),
        "{out}"
    );
    let pair = "  /v/vm2.img ← /v/vm1.img   192 MiB, estimated retirement 192 MiB\n      64–256 MiB ← 0–192 MiB\n";
    assert!(out.contains(pair), "{out}");
    assert!(
        out.contains("  /v/b ← /v/a   1 MiB, estimated retirement 1 MiB (whole file)\n"),
        "{out}"
    );
    assert!(!out.contains("group "), "{out}");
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
    assert!(out.contains("done: 1 group applied, 128 KiB deduped\n"));
    assert!(
        out.contains(
            "retired 64 KiB less than estimated (allocations still present; cause unknown)"
        )
    );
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
                operation.actions[0].reason = Some(ReasonCode::UncertainTail);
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
                finish.knowledge = Completeness::Incomplete {
                    reasons: vec![ReasonCode::UncertainTail],
                };
                assert_eq!(finish.exit_code(), 0);
            }
            _ => {}
        }
    }
    let (out, _) = human_output(&events, false);
    assert!(!out.contains("group applied"));
    assert!(
        out.contains("uncertain: 128 KiB of file data (sharing of a file's last partial block could not be verified)")
    );
    assert!(!out.contains("failed:"));
}

#[test]
fn displayed_lower_bounds_never_round_up() {
    for (value, expected) in [(1076, "1 KiB"), (u64::MAX, "15.9 EiB")] {
        assert_eq!(human_format::lower_bound_bytes(value), expected);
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
                finish.knowledge = Completeness::Incomplete {
                    reasons: vec![ReasonCode::VerificationIncomplete],
                };
            }
            _ => {}
        }
    }
    let (out, _) = human_output(&events, false);
    assert!(out.contains("at least 1 KiB retired, retirement unknown (verification incomplete)"));
    assert!(!out.contains("at least 1.1 KiB"));
}

#[test]
fn report_only_does_not_claim_retirement_or_require_operations() {
    let mut start = started();
    start.intent = Intent::ReportOnly;
    start.filesystem.checksum = "sha256".into();
    let mut candidate = candidate();
    candidate.actions[0].evidence = Evidence::Csum;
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
    assert!(out.contains("1 range matched by checksum only; not confirmed by reading\n"));
    assert!(!out.contains("retired"));
    assert!(!out.contains("knowledge"));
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
    finish.knowledge = Completeness::Incomplete {
        reasons: vec![ReasonCode::Unprivileged],
    };
    assert_eq!(finish.exit_code(), 0);
    let events = [
        Event::RunStarted(start),
        Event::Candidate(candidate),
        Event::Operation(operation),
        Event::RunFinished(finish),
    ];
    let (out, _) = human_output(&events, false);
    assert!(out.contains("128 KiB of file data; retirement unknown (unprivileged mode)"));
    assert!(out.contains(
        "done: 1 group applied, 128 KiB deduped, retirement unknown (unprivileged mode)"
    ));
    assert!(out.contains("knowledge incomplete: unprivileged mode"));
    assert!(json_output(&events).contains(
        "\"retired_bytes\":{\"status\":\"unknown\",\"known_bytes\":0,\"reason\":\"unprivileged\"}"
    ));
}

#[test]
fn interrupted_run_may_leave_candidates_without_operations() {
    let mut finish = finished();
    finish.completion = Completion::Interrupted;
    finish.interruption = Some(Interruption { signal: 2 });
    finish.knowledge = Completeness::Incomplete {
        reasons: vec![ReasonCode::Interrupted, ReasonCode::MissingOperation],
    };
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
        reason: Some(ReasonCode::UncertainTail),
        errno: None,
        deduped_bytes: 126_976,
        unknown_bytes: 4096,
    };
    operation.retirement = Retirement {
        retired_bytes: ObservedBytes::Unknown {
            known_bytes: 0,
            reason: ReasonCode::VerificationIncomplete,
        },
        pending_bytes: 65_536,
    };
    let mut finish = finished();
    finish.totals.deduped_bytes = 126_976;
    finish.totals.unknown_bytes = 4096;
    finish.totals.retired_bytes = operation.retirement.retired_bytes.clone();
    finish.totals.pending_retired_bytes = 65_536;
    finish.totals.groups_failed = 1;
    finish.knowledge = Completeness::Incomplete {
        reasons: vec![ReasonCode::UncertainTail, ReasonCode::PendingDeletion],
    };
    assert_eq!(finish.exit_code(), 3);
    let events = [
        Event::RunStarted(started()),
        Event::Candidate(candidate()),
        Event::Operation(operation),
        Event::RunFinished(finish),
    ];
    let out = json_output(&events);
    assert!(out.contains("\"deduped_bytes\":126976,\"unknown_bytes\":4096"));
    assert!(out.contains("\"pending_bytes\":65536"));
    assert!(
        human_output(&events, false)
            .0
            .contains("uncertain: 4 KiB of file data (sharing of a file's last partial block could not be verified)")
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
        location: Some(path(hostile.as_bytes())),
        reason: ReasonCode::CacheUntrusted,
    };
    start.policies.whole_files = false;
    start.sampling = Sampling::Enabled {
        modulus: 16,
        bucket_limit: 64,
        per_file_limit: 8,
        index_entries: 1024,
        memory_budget: MemoryBudget {
            bytes: 512 << 10,
            source: BudgetSource::Cgroup,
        },
        pinned: false,
        pin: Pin::None,
    };
    start.warnings[0].message = hostile.into();
    let mut diagnostic = skip();
    diagnostic.kind = DiagnosticKind::Notice;
    diagnostic.message = hostile.into();
    diagnostic.file.as_mut().unwrap().location = path(hostile.as_bytes());
    let subvolume = Event::Subvolume(Subvolume {
        id: 300,
        location: path(hostile.as_bytes()),
        access: Access::SourceAndDestination,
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
    assert!(
        String::from_utf8(out)
            .unwrap()
            .contains("plan: 1 group to retire")
    );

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
    finish.totals.groups_failed = 1;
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
            finish.knowledge = Completeness::Incomplete {
                reasons: vec![ReasonCode::Unprivileged],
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
        assert!(out.contains("failed: 1 group (files changed during the run)"));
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
    bad.actions[0].source.offset = u64::MAX;
    rejected(&[Event::RunStarted(started()), Event::Candidate(bad)]);
    let mut bad = candidate();
    bad.actions[0].source.length = 1;
    rejected(&[Event::RunStarted(started()), Event::Candidate(bad)]);
    let mut past_eof = candidate();
    past_eof.actions[0].destination.offset = 4096;
    rejected(&[Event::RunStarted(started()), Event::Candidate(past_eof)]);
    let mut huge = candidate();
    let action = &mut huge.actions[0];
    for side in [&mut action.source, &mut action.destination] {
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
    rejected(&[
        Event::RunStarted(started()),
        Event::Subvolume(Subvolume {
            id: 257,
            location: path(b"/x"),
            access: Access::SourceOnly { reasons: vec![] },
        }),
    ]);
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
        reasons: vec![ReasonCode::BucketCapped],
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
fn completed_run_must_account_for_all_groups_even_with_incomplete_knowledge() {
    let mut finish = finished();
    finish.knowledge = Completeness::Incomplete {
        reasons: vec![ReasonCode::MissingOperation],
    };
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
    bad.retirement.pending_bytes = 1;
    rejected(&[
        Event::RunStarted(started()),
        Event::Candidate(candidate()),
        Event::Operation(bad),
    ]);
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

fn unretired_example() -> Unretired {
    Unretired {
        reason: ReasonCode::SourceOnly,
        detail: Some(ReasonCode::ReadonlySubvolume),
        equality: Equality::Confirmed,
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
    };
    let mut finish = finished();
    finish.totals = Totals {
        candidate_bytes: 0,
        deduped_bytes: 0,
        retired_bytes: ObservedBytes::NotApplicable {
            reason: ReasonCode::ReportOnly,
        },
        unknown_bytes: 0,
        pending_retired_bytes: 0,
        predicted_retired_bytes: Estimate {
            bytes: 0,
            basis: ByteBasis::Allocation,
        },
        groups_failed: 0,
        groups_stopped: 0,
    };
    finish.cache = CacheSave::Saved {
        entries: 14,
        expired: 1,
        invalid: 0,
        evicted: 2,
    };
    let mut start = started();
    start.intent = Intent::ReportOnly;
    let mut unconfirmed = unretired_example();
    unconfirmed.equality = Equality::Unconfirmed;
    unconfirmed.allocation.as_mut().unwrap().disk_bytenr = 3 << 20;
    let mut uncompared = shared.clone();
    uncompared.reason = ReasonCode::NoDestination;
    uncompared.equality = Equality::SizeOnly;
    uncompared.duplicated_bytes = None;
    let events = [
        Event::RunStarted(start),
        Event::Unretired(uncompared),
        Event::Unretired(unretired_example()),
        Event::Unretired(shared),
        Event::Unretired(unconfirmed),
        Event::RunFinished(finish),
    ];
    let (out, _) = human_output(&events, false);
    assert!(
        out.ends_with(concat!(
            "plan: nothing to dedupe\n",
            "not retired, though equal data exists:\n",
            "  128 KiB in 1 allocation: also referenced by source-only files (read-only subvolume)\n",
            "not retired; checksums match, but no space could be freed, so contents were not compared:\n",
            "  128 KiB in 1 allocation: also referenced by source-only files (read-only subvolume)\n",
            "already shared: 1 set of equal files (4 KiB of copies that take no extra space)\n",
            "not compared: 1 set of same-size files (2 files): none may be a destination (source-only, preallocated or shared)\n",
            "cache: 14 entries saved; dropped 1 expired (last computed 30 or more days ago), 2 oldest, to fit 1 GiB\n",
        )),
        "{out}"
    );
    let (out, _) = human_output(&events, true);
    assert!(
        out.contains(concat!(
            "    /data/vm/a, /data/.snapshots/base/a  128 KiB, held by /data/.snapshots/base/a\n",
            "already shared: 1 set of equal files (4 KiB of copies that take no extra space)\n",
            "    /data/vm/a, /data/.snapshots/base/a  4 KiB\n",
            "not compared: 1 set of same-size files (2 files): none may be a destination (source-only, preallocated or shared)\n",
            "    /data/vm/a, /data/.snapshots/base/a\n",
        )),
        "{out}"
    );
    let json = json_output(&events);
    assert!(json.contains(
        r#""type":"unretired","reason":"source_only","detail":"readonly_subvolume","equality":"confirmed""#
    ));
    assert!(json.contains(r#""reason":"no_destination","detail":null,"equality":"size_only""#));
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
    // Evidence must fit the filesystem's checksum (crc32c here).
    let mut strong = unretired_example();
    strong.equality = Equality::Csum;
    rejected(&with(strong));
    let mut csum = candidate();
    csum.actions[0].evidence = Evidence::Csum;
    rejected(&[Event::RunStarted(started()), Event::Candidate(csum)]);
    let mut start = started();
    start.filesystem.checksum = "sha256".into();
    rejected(&[
        Event::RunStarted(start),
        Event::Unretired(unretired_example()),
    ]);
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

#[test]
fn filesystem_scope_names_one_path_and_explains_the_fs_prefix() {
    let mut start = started();
    start.scope = Scope {
        kind: ScopeKind::Filesystem,
        paths: vec![path(b"/")],
        exclusions: vec![],
    };
    let subvolume = Event::Subvolume(Subvolume {
        id: 256,
        location: path(b"fs:/@home"),
        access: Access::SourceAndDestination,
    });
    let (out, _) = human_output(&[Event::RunStarted(start.clone()), subvolume], true);
    assert!(
        out.contains(
            "scope       entire filesystem of /, including unmounted subvolumes\n\
             \x20           (paths start at its top-level subvolume, fs:/)\n"
        ),
        "{out}"
    );
    // The prefix is safe to print bare.
    assert!(out.contains("subvolume   256    fs:/@home\n"), "{out}");

    let mut two = start.clone();
    two.scope.paths.push(path(b"/home"));
    rejected(&[Event::RunStarted(two)]);
    start.mode = Mode::Unprivileged;
    rejected(&[Event::RunStarted(start)]);
}

/// The sampling line says how likely a --min-size match is found, rounded
/// down, and whether (and how) the policy stays.
#[test]
fn sampling_status_states_the_detection_chance_and_the_pin() {
    let line = |modulus, pin, cache: Cache| {
        let mut start = started();
        start.intent = Intent::ReportOnly;
        partial(&mut start);
        start.cache = cache;
        if let Sampling::Enabled {
            modulus: m,
            pin: p,
            pinned,
            ..
        } = &mut start.sampling
        {
            (*m, *p, *pinned) = (modulus, pin, pin == Pin::Cached);
        }
        let (out, _) = human_output(&[Event::RunStarted(start)], true);
        out
    };
    let ready = || Cache::Ready {
        location: path(b"/var/cache/clarified/x.cache"),
        entries: 0,
    };
    let unused = Cache::Disabled;
    // 128 KiB is 32 blocks: 1 − (3/4)^32 = 99.99%, shown as at least 99.9%;
    // 1 − (511/512)^32 = 6.06%, at least 6.0%.
    let out = line(4, Pin::Cached, ready());
    assert!(
        out.contains(
            "1 in 4 blocks indexed, to fit memory: a 128 KiB match is found with ≥ 99.9% probability if its blocks differ from each other"
        ),
        "{out}"
    );
    assert!(out.contains(
        "kept from an earlier run (in the cache); delete the cache file to choose again"
    ));
    let out = line(512, Pin::New, ready());
    assert!(out.contains("found with ≥ 6.0% probability"), "{out}");
    assert!(
        out.contains("to be kept in the cache for later runs"),
        "{out}"
    );
    let out = line(512, Pin::None, unused);
    assert!(out.contains("for this run only (no cache)"), "{out}");
    assert!(!out.contains("pinned"), "{out}");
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
            source: range(b"/v/a", 3 << 20),
            destination: range(b"/v/b", 1 << 20),
            evidence: Evidence::Confirmed,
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
        out.contains("      1024–1028 KiB ← 3072–3076 KiB\n"),
        "{out}"
    );
    let (out, _) = human_output(&events, true);
    assert!(
        out.contains("      1048576–1052672 ← 3145728–3149824\n"),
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
    finish.knowledge = Completeness::Incomplete {
        reasons: vec![ReasonCode::Interrupted],
    };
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
    assert!(out.contains("stopped: 64 KiB deduped\n"), "{out}");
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
        r#""predicted_retired_bytes":{"bytes":65536,"basis":"allocation"},"groups_failed":0"#
    ));
}

#[test]
fn many_read_only_subvolumes_collapse_unless_verbose() {
    let mut events = vec![Event::RunStarted(started())];
    events.push(Event::Subvolume(Subvolume {
        id: 256,
        location: path(b"/data/vm"),
        access: Access::SourceAndDestination,
    }));
    for i in 0..100u64 {
        events.push(Event::Subvolume(Subvolume {
            id: 300 + i,
            location: path(format!("/data/.snapshots/{}", i + 1).as_bytes()),
            access: Access::SourceOnly {
                reasons: vec![ReasonCode::ReadonlySubvolume],
            },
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
    events.push(Event::RunFinished(finish));
    let (out, _) = human_output(&events, false);
    assert!(out.contains("subvolume   256    /data/vm\n"), "{out}");
    assert!(
        out.contains(
            "subvolumes  100 read-only, source only: /data/.snapshots/1 … \
             /data/.snapshots/100 (-v lists them)\n"
        ),
        "{out}"
    );
    assert_eq!(out.matches("subvolume").count(), 2, "{out}");
    let (out, _) = human_output(&events, true);
    assert_eq!(out.matches("read-only: source only").count(), 100, "{out}");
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
            "  8 MiB in 64 allocations: also referenced by source-only files (read-only subvolume)\n\
             \x20   /data/vm/a, /data/.snapshots/base/a  8 MiB in 64 allocations, held by \
             /data/.snapshots/base/a\n"
        ),
        "{out}"
    );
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
        out.matches("    /a, /b, /c, /d, … 1 more  128 KiB, held by")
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
            "  3 MiB duplicated, in 3 allocations (384 MiB on disk): no usable copy to share from\n"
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

/// A run that applies `n` of everything that grows with a filesystem, each
/// group failing.
fn large_run(n: u64) -> Vec<Event> {
    let mut start = started();
    partial(&mut start);
    let mut events = vec![Event::RunStarted(start)];
    for i in 0..n {
        for (id, access) in [
            (2 * i + 1000, Access::SourceAndDestination),
            (
                2 * i + 1001,
                Access::SourceOnly {
                    reasons: vec![ReasonCode::ReadonlySubvolume],
                },
            ),
        ] {
            events.push(Event::Subvolume(Subvolume {
                id,
                location: path(format!("/data/sub{id}").as_bytes()),
                access,
            }));
        }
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
            retirement: Retirement {
                retired_bytes: ObservedBytes::NotApplicable {
                    reason: ReasonCode::NotAttempted,
                },
                pending_bytes: 0,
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
    assert!(large < 80, "{large} lines:\n{out}{err}");
    for line in [
        "subvolumes  200: /data/sub1000 … /data/sub1398 (-v lists them)",
        "subvolumes  200 read-only, source only: /data/sub1001 … /data/sub1399 (-v lists them)",
        "  … and 190 more pairs of files (-v for all)",
        "  /data/dst1-0 at 0 B ← /data/.snapshots/base/disk.img at 0 B and 199 more ranges   \
         25 MiB, estimated retirement 64 KiB",
        "failed: 400 groups (io error)",
        "  /data/dst0-0 ← /data/.snapshots/base/disk.img: io error",
        "  /data/dst1-0 ← /data/.snapshots/base/disk.img and 199 more ranges: io error",
        "  … and 390 more (-v for all)",
    ] {
        assert!(out.lines().any(|l| l == line), "{line}\n{out}");
    }
    assert!(
        err.contains("190 more files: io error (-v lists them)"),
        "{err}"
    );
    assert!(lines(200, true).0 > 200 * 200);
}
