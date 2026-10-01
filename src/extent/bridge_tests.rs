//! Anchored gap recovery, including the physical allocation cost of omitting
//! a small unchanged fragment after a clone has been modified by CoW.
use super::*;
use crate::plan::{self, AllocId, Allocation, Census, CensusRef, Extent, ExtentKind, Model, Role};
use std::collections::BTreeSet;

const BLOCK: u64 = 4096;
const COMPAT: Compat = Compat {
    owner: None,
    nodatasum: false,
};

fn hash(value: u64) -> BlockHash {
    BlockHash::Data(Checksum::from_stored(&value.to_le_bytes()))
}
fn file(id: usize, size: u64) -> FileInfo {
    FileInfo {
        id: FileId(id),
        size,
        compat: COMPAT,
    }
}
fn options(min_blocks: u64) -> Options {
    Options {
        block_size: BLOCK,
        min_size: min_blocks * BLOCK,
        policy: SamplingPolicy::new(1).unwrap(),
        max_entries: 1_000_000,
    }
}
fn find_all<S: BlockSource>(
    files: &[FileInfo],
    options: Options,
    source: &mut S,
) -> (Vec<Candidate>, Coverage)
where
    S::Error: std::fmt::Debug,
{
    let mut candidates = Vec::new();
    let coverage = find(files, options, source, |c| candidates.push(c)).unwrap();
    (candidates, coverage)
}

/// Checksums stand for deterministic distinct fixture block contents. The
/// native hash is not used as the confirmation digest: the verifier hashes the
/// complete requested token sequence, including each block's visible length.
fn digest(
    pos: FilePos,
    len: u64,
    size: u64,
    mut get: impl FnMut(FileId, u64) -> BlockHash,
) -> [u8; 32] {
    assert!(pos.offset.is_multiple_of(BLOCK));
    assert!(pos.offset + len <= size);
    let mut digest = blake3::Hasher::new();
    let end = pos.offset + len;
    for offset in (pos.offset..end).step_by(BLOCK as usize) {
        digest.update(&(end - offset).min(BLOCK).to_le_bytes());
        match get(pos.file, offset / BLOCK) {
            BlockHash::Data(hash) => {
                digest.update(&[1]);
                digest.update(hash.as_bytes());
            }
            BlockHash::Zero => {
                digest.update(&[0]);
            }
            BlockHash::Unwritten => panic!("candidate crosses unwritten data"),
        }
    }
    *digest.finalize().as_bytes()
}

#[derive(Clone)]
struct Small {
    files: [FileInfo; 2],
    blocks: [Vec<BlockHash>; 2],
    reads: u128,
}
impl Small {
    fn new(a: Vec<BlockHash>, b: Vec<BlockHash>) -> Self {
        Self {
            files: [
                file(0, a.len() as u64 * BLOCK),
                file(1, b.len() as u64 * BLOCK),
            ],
            blocks: [a, b],
            reads: 0,
        }
    }
    fn run(&mut self, options: Options) -> (Vec<Candidate>, Coverage) {
        let files = self.files;
        let (candidates, coverage) = find_all(&files, options, self);
        assert_eq!(coverage.counts.neighbor_lookups, self.reads);
        assert!(coverage.counts.neighbor_lookups <= coverage.counts.neighbor_lookup_limit);
        for candidate in &candidates {
            let verified = confirm(candidate.clone(), |pos, len| {
                Ok::<_, ()>(digest(pos, len, self.files[pos.file.0].size, |f, i| {
                    self.blocks[f.0][i as usize]
                }))
            })
            .unwrap();
            assert!(verified.is_some(), "reported class is unequal");
        }
        (candidates, coverage)
    }
}
impl BlockSource for Small {
    type Error = ();
    fn visit(
        &mut self,
        file: FileInfo,
        each: &mut dyn FnMut(HashSpan),
    ) -> Result<(), ReadError<()>> {
        for &hash in &self.blocks[file.id.0] {
            each(HashSpan { hash, blocks: 1 });
        }
        Ok(())
    }
    fn block(&mut self, file: FileId, index: u64) -> Result<BlockHash, ReadError<()>> {
        self.reads += 1;
        Ok(self.blocks[file.0][index as usize])
    }
}

fn single_anchor_values() -> (Options, BlockHash, Vec<BlockHash>) {
    let options = Options {
        policy: SamplingPolicy::new(8).unwrap(),
        max_entries: 1000,
        ..options(4)
    };
    let sampled = (1..)
        .map(hash)
        .find(|h| matches!(*h, BlockHash::Data(h) if options.policy.samples(h)))
        .unwrap();
    let others = (1..)
        .map(hash)
        .filter(|h| matches!(*h, BlockHash::Data(h) if !options.policy.samples(h)))
        .take(16)
        .collect();
    (options, sampled, others)
}

/// The closure sweep may split adjacent full-block/EOF pieces. Join their
/// coverage for assertions about a maximal equal segment in these two files.
fn pair_intervals(candidates: &[Candidate]) -> Vec<(u64, u64)> {
    let mut intervals = Vec::new();
    for candidate in candidates {
        let members: Vec<_> = candidate.members().collect();
        assert_eq!(members.len(), 2);
        assert_eq!(members[0].file, FileId(0));
        assert_eq!(members[1].file, FileId(1));
        assert_eq!(members[0].offset, members[1].offset);
        intervals.push((members[0].offset, members[0].offset + candidate.len_bytes()));
    }
    intervals.sort_unstable();
    let mut joined: Vec<(u64, u64)> = Vec::new();
    for (start, end) in intervals {
        if let Some(last) = joined.last_mut()
            && start <= last.1
        {
            last.1 = last.1.max(end);
        } else {
            joined.push((start, end));
        }
    }
    joined
}

#[test]
fn one_anchor_recovers_short_equal_segments_in_both_directions() {
    let (options, selected, n) = single_anchor_values();
    let a = vec![
        n[0], n[1], n[2], selected, selected, selected, selected, n[3], n[4], n[5],
    ];
    let mut b = a.clone();
    b[2] = n[6];
    b[7] = n[7];
    let (candidates, coverage) = Small::new(a, b).run(options);
    assert_eq!(
        coverage.counts.indexed_occurrences, 2,
        "all output must derive from the sole anchor"
    );
    assert_eq!(
        pair_intervals(&candidates),
        vec![
            (0, 2 * BLOCK),
            (3 * BLOCK, 7 * BLOCK),
            (8 * BLOCK, 10 * BLOCK)
        ]
    );
    assert_eq!(coverage.counts.bridge_anchors, 1);
    assert_eq!(coverage.counts.bridge_short_segments, 2);
}

#[test]
fn short_seeded_matches_do_not_authorize_gap_bridging_without_an_anchor() {
    let (options, selected, n) = single_anchor_values();
    let a = vec![selected, n[0], n[1], n[2], n[3]];
    let mut b = a.clone();
    b[2] = n[4];
    let (candidates, coverage) = Small::new(a, b).run(options);
    assert!(candidates.is_empty());
    assert_eq!(coverage.counts.bridge_anchors, 0);
    assert_eq!(coverage.counts.bridge_lookups, 0);
}

#[test]
fn a_later_anchor_recovers_an_earlier_seeded_segment_previously_below_minimum() {
    let a: Vec<_> = (1..=10).map(hash).collect();
    let mut b = a.clone();
    b[2] = hash(100);
    b[7] = hash(101);
    // M=1 first visits the two-block prefix. Rejecting it as an anchor must
    // not prevent the later four-block run from recovering it on its left wing.
    let (candidates, coverage) = Small::new(a, b).run(options(4));
    assert!(coverage.counts.below_min_size_segments > 0);
    assert_eq!(
        pair_intervals(&candidates),
        vec![
            (0, 2 * BLOCK),
            (3 * BLOCK, 7 * BLOCK),
            (8 * BLOCK, 10 * BLOCK)
        ]
    );
}

#[test]
fn written_mismatch_limit_is_inclusive_and_then_stops_the_wing() {
    let (options, selected, n) = single_anchor_values();
    let limit = options.min_size.div_ceil(BLOCK) as usize;
    for mismatches in [limit, limit + 1] {
        for reverse in [false, true] {
            let mut a = vec![selected; 4];
            let mut b = a.clone();
            a.extend(std::iter::repeat_n(n[0], mismatches));
            b.extend(std::iter::repeat_n(n[1], mismatches));
            a.extend([n[2], n[3]]);
            b.extend([n[2], n[3]]);
            let mut expected = vec![(0, 4 * BLOCK)];
            if mismatches == limit {
                expected.push((
                    (4 + mismatches) as u64 * BLOCK,
                    (6 + mismatches) as u64 * BLOCK,
                ));
            }
            if reverse {
                a.reverse();
                b.reverse();
                let size = a.len() as u64 * BLOCK;
                expected = expected
                    .into_iter()
                    .map(|(start, end)| (size - end, size - start))
                    .collect();
                expected.sort_unstable();
            }
            let (candidates, coverage) = Small::new(a, b).run(options);
            assert_eq!(pair_intervals(&candidates), expected);
            assert_eq!(
                coverage.counts.bridge_gap_stops,
                u128::from(mismatches > limit)
            );
            assert_eq!(
                coverage.counts.bridge_short_segments,
                u128::from(mismatches == limit)
            );
            if mismatches > limit {
                assert_eq!(coverage.bridge_stops.len(), 1);
                let stop = &coverage.bridge_stops[0];
                assert_eq!(stop.reason, BridgeStopReason::GapLimit);
                assert_eq!(
                    stop.direction,
                    if reverse {
                        BridgeDirection::Left
                    } else {
                        BridgeDirection::Right
                    }
                );
                let at = if reverse { 2 } else { (4 + limit) as u64 };
                assert_eq!(stop.next_blocks, [at, at]);
                assert_eq!(stop.pending_blocks, 0);
            } else {
                assert!(coverage.bridge_stops.is_empty());
            }
        }
    }
}

#[test]
fn bridge_gap_stop_is_a_promise_boundary_without_uncertainty_or_loss() {
    let a: Vec<_> = (1..=11).map(hash).collect();
    let mut b = a.clone();
    for (i, block) in b[4..9].iter_mut().enumerate() {
        *block = hash(100 + i as u64);
    }
    let (candidates, coverage) = Small::new(a, b).run(options(4));
    assert_eq!(pair_intervals(&candidates), vec![(0, 4 * BLOCK)]);
    assert_eq!(coverage.policy.modulus(), 1);
    assert!(!coverage.capped());
    assert_eq!(coverage.counts.spacing_dropped_occurrences, 0);
    assert_eq!(coverage.counts.bridge_gap_stops, 1);
    assert!(coverage.files.iter().all(|f| !f.bridge_uncertain));
    assert!(
        coverage
            .files
            .iter()
            .all(|f| { !f.selection_uncertain && !f.closure_uncertain && f.invalidated.is_none() })
    );
    assert!(!coverage.incomplete());
    assert_eq!(coverage.counts.written_blocks, 22);
    assert_eq!(coverage.counts.retirement_loss_bound_blocks, 0);
}

#[test]
fn one_retained_anchor_bounds_storage_even_across_many_unsampled_segments() {
    let (options, selected, n) = single_anchor_values();
    let mut a = vec![selected; 4];
    let mut b = a.clone();
    for _ in 0..12 {
        a.extend([n[0], n[2]]);
        b.extend([n[1], n[2]]);
    }
    let (candidates, coverage) = Small::new(a, b).run(options);
    assert_eq!(coverage.counts.indexed_occurrences, 2);
    assert_eq!(coverage.files[1].bridge_limit, 4);
    assert_eq!(coverage.files[1].bridge_segments, 4);
    assert_eq!(coverage.counts.bridge_short_segments, 4);
    assert_eq!(coverage.counts.bridge_capacity_stops, 1);
    assert_eq!(pair_intervals(&candidates).len(), 5);
    assert_eq!(coverage.bridge_stops.len(), 1);
    assert_eq!(coverage.bridge_stops[0].reason, BridgeStopReason::Capacity);
    assert_eq!(coverage.bridge_stops[0].next_blocks, [13, 13]);
    assert_eq!(coverage.bridge_stops[0].pending_blocks, 0);
    assert!(coverage.incomplete());
}

#[test]
fn bridge_budget_exhaustion_reports_and_discards_an_unclosed_equal_segment() {
    let (options, selected, n) = single_anchor_values();
    let a = vec![
        selected, selected, selected, selected, n[0], n[1], n[2], n[3],
    ];
    let mut b = a.clone();
    b[4] = n[4];
    let mut source = Small::new(a, b);
    let mut coverage = Coverage::new(&source.files, options);
    let index = index::build(source.files.to_vec(), options, &mut source, &mut coverage).unwrap();
    // Ten reads finish the four-block anchor; four more observe the mismatch
    // and the first equal bridge block. Stop before the next equal block so
    // the pending prefix has neither a proven mismatch nor an EOF boundary.
    coverage.files[1].lookup_limit = 14;
    coverage.counts.neighbor_lookup_limit = coverage.files.iter().map(|f| f.lookup_limit).sum();
    let pairs = search::search(&index, options, &mut source, &mut coverage).unwrap();
    let mut candidates = Vec::new();
    classes::emit(&index.files, pairs, options, &mut coverage, |c| {
        candidates.push(c)
    });
    assert_eq!(pair_intervals(&candidates), vec![(0, 4 * BLOCK)]);
    assert_eq!(source.reads, 14);
    assert_eq!(coverage.counts.neighbor_lookups, 14);
    assert_eq!(coverage.counts.bridge_lookups, 4);
    assert_eq!(coverage.counts.bridge_segments, 0);
    assert_eq!(coverage.counts.bridge_budget_stops, 1);
    assert_eq!(coverage.counts.budget_skipped_seed_pairs, 0);
    assert!(coverage.files.iter().all(|f| f.bridge_uncertain));
    assert!(coverage.incomplete());
    assert!(coverage.skipped.is_empty());
    assert_eq!(
        coverage.bridge_stops,
        vec![BridgeStop {
            anchor: [
                FilePos {
                    file: FileId(0),
                    offset: 0
                },
                FilePos {
                    file: FileId(1),
                    offset: 0
                }
            ],
            next_blocks: [6, 6],
            direction: BridgeDirection::Right,
            reason: BridgeStopReason::Budget,
            pending_blocks: 1,
        }]
    );
}

#[test]
fn bridge_file_failure_discards_the_anchor_and_pending_segment_with_exact_accounting() {
    struct Failing {
        memory: Small,
        file: FileId,
        issue: FileIssue,
    }
    impl BlockSource for Failing {
        type Error = ();
        fn visit(
            &mut self,
            file: FileInfo,
            each: &mut dyn FnMut(HashSpan),
        ) -> Result<(), ReadError<()>> {
            self.memory.visit(file, each)
        }
        fn block(&mut self, file: FileId, index: u64) -> Result<BlockHash, ReadError<()>> {
            let hash = self.memory.block(file, index)?;
            if file == self.file && index == 6 {
                Err(ReadError::File(self.issue))
            } else {
                Ok(hash)
            }
        }
    }
    let (options, selected, n) = single_anchor_values();
    for issue in [FileIssue::Changed, FileIssue::Unavailable] {
        for failed_file in [FileId(0), FileId(1)] {
            let a = vec![
                selected, selected, selected, selected, n[0], n[1], n[2], n[3],
            ];
            let mut b = a.clone();
            b[4] = n[4];
            let memory = Small::new(a, b);
            let files = memory.files;
            let mut source = Failing {
                memory,
                file: failed_file,
                issue,
            };
            let (candidates, coverage) = find_all(&files, options, &mut source);
            assert!(
                candidates.is_empty(),
                "the earlier completed anchor depends on the failed file"
            );
            assert_eq!(coverage.files[failed_file.0].invalidated, Some(issue));
            assert_eq!(coverage.files[1 - failed_file.0].invalidated, None);
            assert_eq!(coverage.counts.discarded_candidates, 1);
            assert_eq!(coverage.counts.bridge_segments, 0);
            assert_eq!(coverage.counts.bridge_file_stops, 1);
            assert!(coverage.files.iter().all(|f| f.bridge_uncertain));
            assert!(coverage.incomplete());
            // A first-endpoint failure consumes one read; a second-endpoint
            // failure also includes the first endpoint's successful read.
            let bridge_reads = 5 + failed_file.0 as u128;
            assert_eq!(coverage.counts.bridge_lookups, bridge_reads);
            assert_eq!(coverage.counts.neighbor_lookups, 10 + bridge_reads);
            assert_eq!(source.memory.reads, 10 + bridge_reads);
            assert!(coverage.skipped.is_empty());
            assert_eq!(
                coverage.bridge_stops,
                vec![BridgeStop {
                    anchor: [
                        FilePos {
                            file: FileId(0),
                            offset: 0
                        },
                        FilePos {
                            file: FileId(1),
                            offset: 0
                        }
                    ],
                    next_blocks: [6, 6],
                    direction: BridgeDirection::Right,
                    reason: BridgeStopReason::File {
                        file: failed_file,
                        issue
                    },
                    pending_blocks: 1,
                }]
            );
        }
    }
}

#[test]
fn unwritten_blocks_stop_gap_bridging() {
    let (options, selected, n) = single_anchor_values();
    let a = vec![
        n[0],
        n[1],
        BlockHash::Unwritten,
        selected,
        selected,
        selected,
        selected,
        n[2],
        n[3],
        n[4],
    ];
    for only_one_hole in [false, true] {
        let mut b = a.clone();
        if only_one_hole {
            b[2] = n[6];
        }
        b[7] = n[5];
        let (candidates, _) = Small::new(a.clone(), b).run(options);
        assert_eq!(
            pair_intervals(&candidates),
            vec![(3 * BLOCK, 7 * BLOCK), (8 * BLOCK, 10 * BLOCK)]
        );
    }
}

#[test]
fn a_bridged_short_suffix_includes_only_compatible_visible_eof_bytes() {
    let (options, selected, n) = single_anchor_values();
    for same_eof in [true, false] {
        let a = vec![selected, selected, selected, selected, n[0], n[1], n[2]];
        let mut b = a.clone();
        b[4] = n[3];
        let mut source = Small::new(a, b);
        source.files[0].size = 6 * BLOCK + 17;
        source.files[1].size = 6 * BLOCK + if same_eof { 17 } else { 19 };
        let (candidates, _) = source.run(options);
        let end = 6 * BLOCK + if same_eof { 17 } else { 0 };
        assert_eq!(
            pair_intervals(&candidates),
            vec![(0, 4 * BLOCK), (5 * BLOCK, end)]
        );
    }
}

const IMAGE_BLOCKS: u64 = 512 * 1024 * 1024 / BLOCK;
const ALLOCATION_BLOCKS: u64 = 128 * 1024 * 1024 / BLOCK;

struct Images {
    edited: BTreeSet<u64>,
    repeated: u64,
    reads: u128,
}
impl Images {
    fn new() -> Self {
        let wanted = IMAGE_BLOCKS.div_ceil(100) as usize;
        let mut edited = BTreeSet::new();
        let mut state = 0x4d59_5df4_d0f3_3173u64;
        while edited.len() < wanted {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            // Keep a known long initial anchor, then scatter single-block writes.
            edited.insert(128 + state % (IMAGE_BLOCKS - 256));
        }
        // Two far-apart blocks share a sampled hash in both files. This
        // four-member bucket previously marked the entire clone pair uncertain
        // even though bridging emitted its omitted pair on the main diagonal.
        let policy = SamplingPolicy::new(64).unwrap();
        let repeated = (3 * IMAGE_BLOCKS..)
            .find(|&value| matches!(hash(value), BlockHash::Data(h) if policy.samples(h)))
            .unwrap();
        Self {
            edited,
            repeated,
            reads: 0,
        }
    }
    fn get(&self, file: FileId, at: u64) -> BlockHash {
        assert!(at < IMAGE_BLOCKS);
        if at == 0 || at == 96 {
            return hash(self.repeated);
        }
        hash(
            1 + at
                + if file.0 == 1 && self.edited.contains(&at) {
                    IMAGE_BLOCKS
                } else {
                    0
                },
        )
    }
    fn equal_runs(&self) -> Vec<(u64, u64)> {
        let mut runs = Vec::new();
        let mut start = 0;
        for end in self.edited.iter().copied().chain([IMAGE_BLOCKS]) {
            if start < end {
                runs.push((start, end));
            }
            start = end + 1;
        }
        runs
    }
    fn model(&self) -> Model {
        let mut model = Model {
            block_size: BLOCK,
            ..Model::default()
        };
        let mut base = Vec::new();
        let mut clone = Vec::new();
        // The base has private 128-MiB extents. The clone initially had its
        // own such extents; CoW now leaves multiple references to each old one.
        for chunk in (0..IMAGE_BLOCKS).step_by(ALLOCATION_BLOCKS as usize) {
            add_allocation(
                &mut model,
                &mut base,
                FileId(0),
                chunk,
                chunk + ALLOCATION_BLOCKS,
                &[(chunk, chunk + ALLOCATION_BLOCKS)],
            );
        }
        for chunk in (0..IMAGE_BLOCKS).step_by(ALLOCATION_BLOCKS as usize) {
            let end = chunk + ALLOCATION_BLOCKS;
            let mut fragments = Vec::new();
            let mut start = chunk;
            for edit in self.edited.range(chunk..end).copied().chain([end]) {
                if start < edit {
                    fragments.push((start, edit));
                }
                start = edit + 1;
            }
            add_allocation(&mut model, &mut clone, FileId(1), chunk, end, &fragments);
        }
        for &edit in &self.edited {
            add_allocation(
                &mut model,
                &mut clone,
                FileId(1),
                edit,
                edit + 1,
                &[(edit, edit + 1)],
            );
        }
        model.files = vec![
            plan::File {
                size: IMAGE_BLOCKS * BLOCK,
                role: Role::Both,
                compat: COMPAT,
                extents: base,
            },
            plan::File {
                size: IMAGE_BLOCKS * BLOCK,
                role: Role::Both,
                compat: COMPAT,
                extents: clone,
            },
        ];
        model
    }
}
impl BlockSource for Images {
    type Error = ();
    fn visit(
        &mut self,
        file: FileInfo,
        each: &mut dyn FnMut(HashSpan),
    ) -> Result<(), ReadError<()>> {
        for at in 0..IMAGE_BLOCKS {
            each(HashSpan {
                hash: self.get(file.id, at),
                blocks: 1,
            });
        }
        Ok(())
    }
    fn block(&mut self, file: FileId, index: u64) -> Result<BlockHash, ReadError<()>> {
        self.reads += 1;
        Ok(self.get(file, index))
    }
}

fn add_allocation(
    model: &mut Model,
    extents: &mut Vec<Extent>,
    file: FileId,
    allocation_start: u64,
    allocation_end: u64,
    references: &[(u64, u64)],
) {
    assert!(!references.is_empty());
    let alloc = AllocId(model.allocations.len());
    model.allocations.push(Allocation {
        disk_bytes: Some((allocation_end - allocation_start) * BLOCK),
        census: Census::Listed(
            references
                .iter()
                .map(|&(start, _)| CensusRef::File {
                    file,
                    offset: start * BLOCK,
                })
                .collect(),
        ),
    });
    for &(start, end) in references {
        extents.push(Extent {
            offset: start * BLOCK,
            len: (end - start) * BLOCK,
            kind: ExtentKind::Data,
            alloc,
            alloc_offset: (start - allocation_start) * BLOCK,
        });
    }
}
fn retired_bytes(model: &Model) -> u64 {
    let planned = plan::plan(model).expect("complete, well-shaped synthetic filesystem");
    assert!(planned.diagnostics.is_empty(), "{:?}", planned.diagnostics);
    planned
        .groups
        .iter()
        .map(|g| g.retired_bytes.unwrap())
        .sum()
}

#[test]
fn scattered_one_percent_cow_edits_in_a_512_mib_image_match_block_minimum_retirement() {
    let mut source = Images::new();
    assert_eq!(source.edited.len(), 1311);
    let files = [file(0, IMAGE_BLOCKS * BLOCK), file(1, IMAGE_BLOCKS * BLOCK)];
    let equal_runs = source.equal_runs();
    assert!(equal_runs.iter().any(|&(a, b)| b - a < 32));
    let original = source.model();
    let mut legacy = original.clone();
    legacy.equal = equal_runs
        .iter()
        .filter(|&&(a, b)| b - a >= 32)
        .map(|&(a, b)| EqualRun {
            members: vec![
                FilePos {
                    file: FileId(0),
                    offset: a * BLOCK,
                },
                FilePos {
                    file: FileId(1),
                    offset: a * BLOCK,
                },
            ],
            len: (b - a) * BLOCK,
        })
        .collect();
    let legacy_bytes = retired_bytes(&legacy);
    // The 323 short fragments pin all four original 128-MiB clone allocations.
    assert_eq!(legacy_bytes, 0);
    let mut totals = Vec::new();
    for (minimum, modulus) in [(1, 1), (32, 1), (32, 64)] {
        source.reads = 0;
        let options = Options {
            policy: SamplingPolicy::new(modulus).unwrap(),
            ..options(minimum)
        };
        let (candidates, coverage) = find_all(&files, options, &mut source);
        assert!(!coverage.capped());
        assert_eq!(coverage.counts.neighbor_lookups, source.reads);
        assert!(source.reads <= 8 * coverage.counts.written_blocks);
        if minimum == 32 {
            assert_eq!(coverage.counts.divergent_buckets, 0);
            assert!(coverage.files.iter().all(|f| !f.selection_uncertain));
            assert!(!coverage.incomplete());
            assert!(coverage.bridge_stops.is_empty());
            assert_eq!(coverage.counts.bridge_gap_stops, 0);
            assert_eq!(coverage.counts.bridge_short_segments, 323);
        }
        let mut model = original.clone();
        for candidate in candidates {
            let verified = confirm(candidate, |pos, len| {
                Ok::<_, ()>(digest(pos, len, IMAGE_BLOCKS * BLOCK, |f, i| {
                    source.get(f, i)
                }))
            })
            .unwrap()
            .expect("nomination must match the fixture's contents");
            model.equal.push(verified.into_equal_run());
        }
        totals.push(retired_bytes(&model));
    }
    assert_eq!(
        totals[0],
        IMAGE_BLOCKS * BLOCK,
        "the block-minimum baseline retires every old clone allocation"
    );
    assert_eq!(
        totals[1], totals[0],
        "anchored 128 KiB nomination must preserve 4 KiB retirement"
    );
    assert_eq!(
        totals[2], totals[0],
        "sampling one in 64 hashes must preserve retirement in this anchored fixture"
    );
    assert!(
        legacy_bytes < totals[1],
        "discarding short fragments must reproduce physical-retirement loss"
    );
}
