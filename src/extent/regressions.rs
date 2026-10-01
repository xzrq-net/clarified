//! Work, output, and failure-isolation regressions through the public API.
use super::*;
use std::collections::BTreeMap;

const BLOCK: u64 = 4096;
const COMPAT: Compat = Compat {
    owner: None,
    nodatasum: false,
};

#[derive(Clone)]
enum Content {
    Blocks(Vec<BlockHash>),
    Repeated { hash: BlockHash, blocks: u64 },
}
impl Content {
    fn len(&self) -> u64 {
        match self {
            Self::Blocks(v) => v.len() as u64,
            Self::Repeated { blocks, .. } => *blocks,
        }
    }
    fn block(&self, at: u64) -> BlockHash {
        assert!(at < self.len());
        match self {
            Self::Blocks(v) => v[at as usize],
            Self::Repeated { hash, .. } => *hash,
        }
    }
}

#[derive(Clone, Default)]
struct Store {
    contents: BTreeMap<FileId, Content>,
    reads: BTreeMap<FileId, u128>,
    fail: Option<(FileId, u128, FileIssue)>,
    fail_visit: Option<(FileId, u64, FileIssue)>,
}
impl Store {
    fn insert(&mut self, id: usize, content: Content) -> FileInfo {
        let id = FileId(id);
        let file = FileInfo {
            id,
            size: content.len() * BLOCK,
            compat: COMPAT,
        };
        assert!(self.contents.insert(id, content).is_none());
        file
    }
    fn data(&mut self, id: usize, values: impl IntoIterator<Item = u32>) -> FileInfo {
        self.insert(id, Content::Blocks(values.into_iter().map(data).collect()))
    }
}
impl BlockSource for Store {
    type Error = ();
    fn visit(
        &mut self,
        file: FileInfo,
        each: &mut dyn FnMut(HashSpan),
    ) -> Result<(), ReadError<()>> {
        let failure = self.fail_visit.filter(|(id, _, _)| *id == file.id);
        if let Some((_, 0, issue)) = failure {
            return Err(ReadError::File(issue));
        }
        match &self.contents[&file.id] {
            Content::Blocks(blocks) => {
                for (i, &hash) in blocks.iter().enumerate() {
                    each(HashSpan { hash, blocks: 1 });
                    if let Some((_, at, issue)) = failure
                        && i as u64 + 1 == at
                    {
                        return Err(ReadError::File(issue));
                    }
                }
            }
            Content::Repeated { hash, blocks } => {
                let visible = failure.map_or(*blocks, |(_, at, _)| at.min(*blocks));
                each(HashSpan {
                    hash: *hash,
                    blocks: visible,
                });
                if let Some((_, at, issue)) = failure
                    && at <= *blocks
                {
                    return Err(ReadError::File(issue));
                }
            }
        }
        Ok(())
    }
    fn block(&mut self, file: FileId, index: u64) -> Result<BlockHash, ReadError<()>> {
        let count = self.reads.entry(file).or_default();
        *count += 1;
        if let Some((target, at, issue)) = self.fail
            && file == target
            && *count == at
        {
            return Err(ReadError::File(issue));
        }
        Ok(self.contents[&file].block(index))
    }
}
fn data(value: u32) -> BlockHash {
    BlockHash::Data(Checksum::from_stored(&value.to_le_bytes()))
}
fn options(min_blocks: u64) -> Options {
    Options {
        block_size: BLOCK,
        min_size: min_blocks * BLOCK,
        policy: SamplingPolicy::new(1).unwrap(),
        max_entries: 200_000,
    }
}
fn run(files: &[FileInfo], source: &mut Store, options: Options) -> (Vec<Candidate>, Coverage) {
    let mut candidates = Vec::new();
    let coverage = find(files, options, source, |c| candidates.push(c)).unwrap();
    assert_eq!(
        coverage.counts.neighbor_lookups,
        source.reads.values().sum::<u128>()
    );
    (candidates, coverage)
}
fn connects(candidate: &Candidate, a: FileId, b: FileId) -> bool {
    candidate.members().any(|p| p.file == a) && candidate.members().any(|p| p.file == b)
}

fn assert_output_bound(candidates: &[Candidate], coverage: &Coverage) {
    let bytes: u128 = candidates
        .iter()
        .map(|c| u128::from(c.member_count()) * u128::from(c.len_bytes()))
        .sum();
    assert!(bytes <= coverage.counts.neighbor_lookups * u128::from(BLOCK));
}

fn retirements(files: &[FileInfo], source: &Store, candidates: &[Candidate]) -> usize {
    use crate::plan::{
        self, AllocId, Allocation, Census, CensusRef, Extent, ExtentKind, Model, Role,
    };
    let count = files.iter().map(|f| f.id.0 + 1).max().unwrap_or(0);
    let empty = plan::File {
        size: 0,
        role: Role::Both,
        compat: COMPAT,
        extents: Vec::new(),
    };
    let mut model = Model {
        block_size: BLOCK,
        files: vec![empty; count],
        ..Model::default()
    };
    for file in files {
        let content = &source.contents[&file.id];
        let mut extents = Vec::new();
        for block in 0..content.len() {
            if content.block(block) == BlockHash::Unwritten {
                continue;
            }
            let offset = block * BLOCK;
            let alloc = AllocId(model.allocations.len());
            model.allocations.push(Allocation {
                disk_bytes: Some(BLOCK),
                census: Census::Listed(vec![CensusRef::File {
                    file: file.id,
                    offset,
                }]),
            });
            extents.push(Extent {
                offset,
                len: BLOCK,
                kind: ExtentKind::Data,
                alloc,
                alloc_offset: 0,
            });
        }
        model.files[file.id.0] = plan::File {
            size: file.size,
            role: Role::Both,
            compat: file.compat,
            extents,
        };
    }
    for candidate in candidates {
        let confirmed = confirm(candidate.clone(), |pos, len| {
            assert!(len.is_multiple_of(BLOCK));
            let mut digest = blake3::Hasher::new();
            for block in pos.offset / BLOCK..(pos.offset + len) / BLOCK {
                match source.contents[&pos.file].block(block) {
                    BlockHash::Data(hash) => {
                        digest.update(&[1]);
                        digest.update(hash.as_bytes());
                    }
                    BlockHash::Zero => {
                        digest.update(&[0]);
                    }
                    BlockHash::Unwritten => panic!("candidate includes unwritten data"),
                }
            }
            Ok::<_, ()>(*digest.finalize().as_bytes())
        })
        .unwrap()
        .expect("fixture candidate content must confirm");
        model.equal.push(confirmed.into_equal_run());
    }
    let planned = plan::plan(&model).expect("valid planner model");
    assert!(planned.diagnostics.is_empty(), "{:?}", planned.diagnostics);
    planned.groups.len()
}

#[test]
fn nested_prefixes_link_and_retire_all_duplicate_blocks_with_linear_lookup_work() {
    for count in [5, 64] {
        let mut source = Store::default();
        let files: Vec<_> = (0..count)
            .map(|i| source.data(i, 1..=i as u32 + 1))
            .collect();
        let (candidates, coverage) = run(&files, &mut source, options(1));
        assert!(!coverage.capped());
        assert!(coverage.counts.neighbor_lookups <= 8 * coverage.counts.written_blocks);
        assert_eq!(coverage.counts.budget_skipped_seed_pairs, 0);
        assert_output_bound(&candidates, &coverage);
        let expected = count * (count + 1) / 2 - count;
        assert_eq!(retirements(&files, &source, &candidates), expected);
    }
}

#[test]
fn opposite_phase_periodic_files_do_not_exhaust_the_lookup_allowance() {
    let mut source = Store::default();
    let files = [
        source.data(0, (0..64).map(|i| 1 + i % 2)),
        source.data(1, (0..576).map(|i| 2 - i % 2)),
    ];
    let (candidates, coverage) = run(&files, &mut source, options(2));
    assert!(
        candidates
            .iter()
            .any(|c| connects(c, files[0].id, files[1].id))
    );
    assert_eq!(coverage.counts.budget_skipped_seed_pairs, 0);
    assert!(coverage.counts.neighbor_lookups <= coverage.counts.neighbor_lookup_limit);
}

#[test]
fn a_four_pib_hole_does_not_increase_any_written_file_allowance() {
    let mut source = Store::default();
    let mut files = vec![source.data(10, 1..=128), source.data(11, 1..=128)];
    let (before, baseline) = run(&files, &mut source.clone(), options(2));
    let sparse = source.insert(
        0,
        Content::Repeated {
            hash: BlockHash::Unwritten,
            blocks: (4 * (1u64 << 50)) / BLOCK,
        },
    );
    files.push(sparse);
    let (after, coverage) = run(&files, &mut source, options(2));
    assert_eq!(before, after);
    assert_eq!(baseline.counts, coverage.counts);
    assert_eq!(coverage.files[0].file, sparse.id);
    assert_eq!(coverage.files[0].written_blocks, 0);
    assert_eq!(coverage.files[0].lookup_limit, 0);
    assert_eq!(coverage.files[1..], baseline.files);
}

#[test]
fn million_block_repetition_has_linear_work_and_aggregate_confirmation_bytes() {
    const BLOCKS: u64 = 1_000_000;
    let mut source = Store::default();
    let files = [source.insert(
        0,
        Content::Repeated {
            hash: data(1),
            blocks: BLOCKS,
        },
    )];
    let (candidates, coverage) = run(&files, &mut source, options(1));
    assert!(!candidates.is_empty());
    assert_eq!(coverage.counts.indexed_occurrences, PER_FILE_CAP as u128);
    assert_eq!(
        coverage.counts.file_dropped_occurrences,
        u128::from(BLOCKS) - PER_FILE_CAP as u128
    );
    assert_eq!(coverage.counts.budget_skipped_seed_pairs, 0);
    assert!(coverage.counts.neighbor_lookups <= 16 * u128::from(BLOCKS));
    assert_output_bound(&candidates, &coverage);
    assert!(candidates.iter().any(|c| c.member_count() > 2));
}

#[test]
fn one_thousand_constant_blocks_retire_to_one_allocation() {
    let mut source = Store::default();
    let files = [source.insert(
        0,
        Content::Repeated {
            hash: data(1),
            blocks: 1000,
        },
    )];
    let (candidates, coverage) = run(&files, &mut source, options(1));
    assert_output_bound(&candidates, &coverage);
    assert_eq!(retirements(&files, &source, &candidates), 999);
}

#[test]
fn a_short_period_still_seeds_at_the_default_thirty_two_block_minimum() {
    let mut source = Store::default();
    let files = [source.data(0, (0..1000).map(|i| 1 + i % 2))];
    let (candidates, coverage) = run(&files, &mut source, options(32));
    assert!(!candidates.is_empty());
    assert_eq!(coverage.counts.distance_skipped_seed_pairs, 0);
    assert!(coverage.counts.spacing_dropped_occurrences > 0);
    assert_eq!(coverage.counts.budget_skipped_seed_pairs, 0);
    assert_output_bound(&candidates, &coverage);
}

#[test]
fn a_reversed_lower_id_hub_cannot_hide_identical_leaves() {
    let mut source = Store::default();
    let files = [
        source.data(0, (1..=64).rev()),
        source.data(1, 1..=64),
        source.data(2, 1..=64),
    ];
    let (candidates, coverage) = run(&files, &mut source, options(4));
    assert!(!coverage.capped());
    assert_eq!(candidates.len(), 1);
    assert!(connects(&candidates[0], files[1].id, files[2].id));
    assert_eq!(candidates[0].len_bytes(), files[1].size);
}

#[test]
fn lookup_failure_removes_completed_candidates_but_preserves_valid_files() {
    for issue in [FileIssue::Changed, FileIssue::Unavailable] {
        let mut source = Store::default();
        let mut short: Vec<_> = (1..=32).collect();
        short.push(1000);
        let files = [
            source.data(0, short),
            source.data(1, 1..=256),
            source.data(2, 1..=256),
        ];
        // The short prefix finishes before the longer 1/2 comparison fails.
        source.fail = Some((files[1].id, 160, issue));
        let (candidates, coverage) = run(&files, &mut source, options(4));
        assert_eq!(coverage.files[1].invalidated, Some(issue));
        assert!(coverage.counts.discarded_candidates > 0);
        assert!(
            candidates
                .iter()
                .all(|c| c.members().all(|p| p.file != files[1].id))
        );
        assert!(
            candidates
                .iter()
                .any(|c| connects(c, files[0].id, files[2].id) && c.len_bytes() == 32 * BLOCK)
        );
        assert!(coverage.skipped.iter().any(|s| s.reason
            == SkipReason::File {
                file: files[1].id,
                issue
            }));
    }
}

#[test]
fn changed_intermediate_file_retries_previously_implied_valid_pairs() {
    let mut source = Store::default();
    let prefix: Vec<_> = (1..=32).collect();
    let suffix: Vec<_> = (100..=163).collect();
    let mut full = prefix.clone();
    full.extend(&suffix);
    let mut decoy = prefix.clone();
    decoy.extend(suffix.iter().rev());
    let files = [
        source.data(0, prefix),
        source.data(1, full.clone()),
        source.data(2, decoy),
        source.data(3, full),
    ];
    let mut stable = source.clone();
    let (_, stable_coverage) = run(&files, &mut stable, options(4));
    assert!(stable_coverage.counts.implied_seed_pairs > 0);
    // Change file 1 late in the hub phase, after the prefix's equality proof
    // through file 1 has already suppressed a direct valid-file seed.
    source.fail = Some((files[1].id, stable.reads[&files[1].id], FileIssue::Changed));
    let (candidates, coverage) = run(&files, &mut source, options(4));
    assert_eq!(coverage.files[1].invalidated, Some(FileIssue::Changed));
    assert!(coverage.counts.retried_seed_pairs > 0);
    assert!(coverage.counts.discarded_candidates > 0);
    assert!(
        candidates
            .iter()
            .all(|c| c.members().all(|p| p.file != files[1].id))
    );
    assert!(
        candidates
            .iter()
            .any(|c| connects(c, files[0].id, files[2].id) && c.len_bytes() == 32 * BLOCK)
    );
}

#[test]
fn varying_nearby_edits_report_the_small_unexamined_leaf_relationships() {
    const COPIES: usize = 24;
    const BLOCKS: u32 = 96;
    let mut source = Store::default();
    let mut files = Vec::new();
    for i in 0..COPIES {
        let mut blocks: Vec<_> = (1..=BLOCKS).collect();
        blocks[32 + i % 3] = 10_000 + 2 * i as u32;
        blocks[64 + i % 3] = 10_001 + 2 * i as u32;
        files.push(source.data(i, blocks));
    }
    let pristine = source.clone();
    let (candidates, coverage) = run(&files, &mut source, options(8));
    assert!(!coverage.capped());
    assert!(coverage.skipped.is_empty());
    assert!(coverage.counts.neighbor_lookups <= 8 * coverage.counts.written_blocks);
    assert_output_bound(&candidates, &coverage);
    let expected = COPIES * BLOCKS as usize - (BLOCKS as usize + 2 * COPIES);
    let retired = retirements(&files, &source, &candidates);
    // At each edit cluster, eight normal copies of the middle block can be
    // isolated by neighbours whose intervening equal segment is below min_size.
    // The untouched long regions must still be fully represented. Any missing
    // relationships require explicit uncertainty, even with no capacity loss.
    assert!((expected - 16..=expected).contains(&retired));
    if retired < expected {
        assert!(coverage.incomplete());
        assert!(coverage.counts.divergent_buckets > 0);
    }
    files.reverse();
    let (permuted, permuted_coverage) = run(&files, &mut pristine.clone(), options(8));
    assert_eq!(permuted, candidates);
    assert_eq!(permuted_coverage, coverage);
}

#[test]
fn twenty_four_images_with_fixed_changed_blocks_retire_every_duplicate() {
    const COPIES: usize = 24;
    const BLOCKS: u32 = 96;
    let mut source = Store::default();
    let files: Vec<_> = (0..COPIES)
        .map(|i| {
            let mut blocks: Vec<_> = (1..=BLOCKS).collect();
            blocks[32] = 10_000 + 2 * i as u32;
            blocks[64] = 10_001 + 2 * i as u32;
            source.data(i, blocks)
        })
        .collect();
    let (candidates, coverage) = run(&files, &mut source, options(8));
    assert!(!coverage.capped());
    assert!(coverage.skipped.is_empty());
    assert_output_bound(&candidates, &coverage);
    // Ninety-four unchanged block values survive once; all 48 edits are unique.
    let expected = COPIES * BLOCKS as usize - (BLOCKS as usize - 2 + 2 * COPIES);
    assert_eq!(retirements(&files, &source, &candidates), expected);
}

#[test]
fn bucket_overflow_keeps_the_first_members_and_reports_exact_loss() {
    let mut source = Store::default();
    let mut files: Vec<_> = (0..=BUCKET_CAP).map(|i| source.data(i, [1])).collect();
    let pristine = source.clone();
    let (candidates, coverage) = run(&files, &mut source, options(1));
    let counts = &coverage.counts;
    assert_eq!(counts.sampled_occurrences, (BUCKET_CAP + 1) as u128);
    assert_eq!(counts.indexed_buckets, 1);
    assert_eq!(counts.indexed_occurrences, BUCKET_CAP as u128);
    assert_eq!(counts.hot_buckets, 1);
    assert_eq!(counts.bucket_dropped_occurrences, 1);
    assert_eq!(counts.file_dropped_occurrences, 0);
    assert_eq!(counts.capacity_dropped_occurrences, 0);
    assert_eq!(counts.budget_skipped_seed_pairs, 0);
    assert!(coverage.capped());
    assert!(coverage.skipped.is_empty());
    assert_eq!(counts.seed_pairs, (2 * BUCKET_CAP - 3) as u128);
    assert_eq!(counts.neighbor_lookups, (2 * (BUCKET_CAP - 1)) as u128);
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].member_count(), BUCKET_CAP as u64);
    assert_eq!(candidates[0].len_bytes(), BLOCK);
    let members: Vec<_> = candidates[0].members().collect();
    for (i, member) in members.iter().enumerate() {
        assert_eq!(member.file, files[i].id);
        assert_eq!(member.offset, 0);
    }
    assert_output_bound(&candidates, &coverage);
    assert_eq!(coverage.files[BUCKET_CAP].lookups, 0);
    files.reverse();
    let (permuted, permuted_coverage) = run(&files, &mut pristine.clone(), options(1));
    assert_eq!(permuted, candidates);
    assert_eq!(permuted_coverage, coverage);
}

#[test]
fn nested_sixty_four_longer_prefixes_stay_below_eight_lookups_per_written_block() {
    let mut source = Store::default();
    let files: Vec<_> = (0..64)
        .map(|i| source.data(i, 1..=(i as u32 + 1) * 16))
        .collect();
    let (candidates, coverage) = run(&files, &mut source, options(8));
    assert!(!coverage.capped());
    assert!(coverage.counts.neighbor_lookups <= 8 * coverage.counts.written_blocks);
    assert_output_bound(&candidates, &coverage);
    assert_eq!(retirements(&files, &source, &candidates), 32_256);
}

#[test]
fn removing_a_failed_predecessor_repairs_the_hidden_real_pair() {
    for stream_failure in [false, true] {
        let mut source = Store::default();
        // H is a divergent hub; X is the predecessor separating true copies A/B.
        let files = [
            source.data(0, (1..=64).rev()), // H
            source.data(1, 1..=64),         // A
            source.data(2, 1..=64),         // X
            source.data(3, 1..=64),         // B
        ];
        if stream_failure {
            source.fail_visit = Some((files[2].id, 32, FileIssue::Unavailable));
        } else {
            source.fail = Some((files[2].id, 1, FileIssue::Unavailable));
        }
        let (candidates, coverage) = run(&files, &mut source, options(4));
        assert_eq!(coverage.files[2].invalidated, Some(FileIssue::Unavailable));
        assert!(
            candidates
                .iter()
                .all(|c| c.members().all(|p| p.file != files[2].id))
        );
        assert!(
            candidates
                .iter()
                .any(|c| connects(c, files[1].id, files[3].id) && c.len_bytes() == files[1].size)
        );
        assert_eq!(coverage.counts.budget_skipped_seed_pairs, 0);
        if stream_failure {
            assert_eq!(coverage.counts.invalidated_occurrences, 32);
            assert_eq!(coverage.counts.indexed_occurrences, 3 * 64);
            assert_eq!(coverage.counts.capacity_dropped_occurrences, 0);
        }
        assert_output_bound(&candidates, &coverage);
    }
}

#[test]
fn two_divergent_decoys_report_the_unexamined_leaf_relationship() {
    let mut source = Store::default();
    let files = [
        source.data(0, (1..=64).rev()),
        source.data(1, 1..=64),
        source.data(2, (1..=64).rev()),
        source.data(3, 1..=64),
    ];
    let (candidates, coverage) = run(&files, &mut source, options(4));
    assert!(!coverage.capped());
    assert!(coverage.incomplete());
    assert!(coverage.counts.divergent_buckets > 0);
    assert!(
        !candidates
            .iter()
            .any(|c| connects(c, files[1].id, files[3].id))
    );
}

#[test]
fn repeated_hashes_on_other_diagonals_do_not_make_examined_clones_uncertain() {
    let mut retired = Vec::new();
    for repeated_hash in [false, true] {
        let mut source = Store::default();
        let mut original: Vec<_> = (1..=128).collect();
        if repeated_hash {
            // Four occurrences form one bucket, including short matches on
            // the wrong diagonals. The unchanged clone ranges cover the
            // unenumerated fourth-member pairing on the correct diagonal.
            original[16] = 10_000;
            original[80] = 10_000;
        }
        let mut clone = original.clone();
        for (i, at) in [31, 63, 95].into_iter().enumerate() {
            clone[at] = 20_000 + i as u32;
        }
        let files = [source.data(0, original), source.data(1, clone)];
        let (candidates, coverage) = run(&files, &mut source, options(8));
        assert!(!coverage.capped());
        assert_eq!(coverage.counts.divergent_buckets, 0);
        assert!(coverage.files.iter().all(|f| !f.selection_uncertain));
        assert!(!coverage.incomplete());
        assert_output_bound(&candidates, &coverage);
        retired.push(retirements(&files, &source, &candidates));
    }
    assert_eq!(retired, [125, 125]);
}

#[test]
fn an_enumerated_but_implied_pair_can_still_hide_a_longer_equal_run() {
    let mut source = Store::default();
    let mut real: Vec<_> = (1..=4).map(data).collect();
    real.extend(std::iter::repeat_n(BlockHash::Zero, 12));
    let mut decoy: Vec<_> = (1..=4).map(data).collect();
    decoy.extend((100..112).map(data));
    let files = [
        source.insert(0, Content::Blocks(real.clone())),
        source.insert(1, Content::Blocks(decoy)),
        source.insert(2, Content::Blocks(real)),
    ];
    let (mut candidates, coverage) = run(&files, &mut source, options(4));
    // Every three-member bucket enumerates all pairs. Nevertheless the two
    // short predecessor proofs suppress the true A/C hub extension; their
    // written-zero suffix cannot supply another sampled seed.
    assert!(!coverage.capped());
    assert!(coverage.counts.implied_seed_pairs > 0);
    assert!(coverage.counts.divergent_buckets > 0);
    assert!(coverage.files.iter().all(|f| f.selection_uncertain));
    assert!(
        !candidates
            .iter()
            .any(|c| { connects(c, files[0].id, files[2].id) && c.len_bytes() > 4 * BLOCK })
    );
    assert_eq!(retirements(&files, &source, &candidates), 8);
    candidates.push(Candidate {
        members: Members::Explicit(vec![
            FilePos {
                file: files[0].id,
                offset: 0,
            },
            FilePos {
                file: files[2].id,
                offset: 0,
            },
        ]),
        len: files[0].size,
    });
    assert_eq!(retirements(&files, &source, &candidates), 20);
}

#[test]
fn two_files_with_reversed_decoys_keep_the_missing_straight_pair_uncertain() {
    let mut source = Store::default();
    let mut content: Vec<_> = (1..=64).rev().map(data).collect();
    // The barrier prevents the examined reversed-copy diagonal from bridging
    // into the straight copies. It also keeps repeated hashes far enough
    // apart that all four occurrences survive index spacing.
    content.extend(std::iter::repeat_n(BlockHash::Unwritten, 8));
    content.extend((1..=64).map(data));
    let files = [
        source.insert(0, Content::Blocks(content.clone())),
        source.insert(1, Content::Blocks(content)),
    ];
    let (mut candidates, coverage) = run(&files, &mut source, options(4));
    assert!(!coverage.capped());
    assert_eq!(coverage.counts.spacing_dropped_occurrences, 0);
    assert!(coverage.counts.divergent_buckets > 0);
    assert!(coverage.files.iter().all(|f| f.selection_uncertain));
    assert!(candidates.iter().all(|c| {
        c.members()
            .all(|member| member.offset + c.len_bytes() <= 64 * BLOCK)
    }));
    assert_eq!(retirements(&files, &source, &candidates), 64);
    candidates.push(Candidate {
        members: Members::Explicit(vec![
            FilePos {
                file: files[0].id,
                offset: 72 * BLOCK,
            },
            FilePos {
                file: files[1].id,
                offset: 72 * BLOCK,
            },
        ]),
        len: 64 * BLOCK,
    });
    assert_eq!(retirements(&files, &source, &candidates), 128);
}

#[test]
fn compressed_repetition_and_individual_blocks_choose_identical_spaced_members() {
    let mut compressed = Store::default();
    let files = [compressed.insert(
        0,
        Content::Repeated {
            hash: data(1),
            blocks: 1000,
        },
    )];
    let mut individual = Store::default();
    individual.data(0, std::iter::repeat_n(1, 1000));
    let (compact, compact_coverage) = run(&files, &mut compressed, options(32));
    let (expanded, expanded_coverage) = run(&files, &mut individual, options(32));
    assert!(!compact.is_empty());
    assert_eq!(compact, expanded);
    assert_eq!(compact_coverage, expanded_coverage);
    assert_eq!(compact_coverage.counts.indexed_occurrences, 8);
    assert_eq!(compact_coverage.counts.spacing_dropped_occurrences, 968);
    assert_eq!(compact_coverage.counts.file_dropped_occurrences, 24);
}

#[test]
fn failed_stream_releases_its_new_buckets_before_later_files_use_the_budget() {
    let mut source = Store::default();
    let files = [
        source.data(0, 1000..1064),
        source.data(1, 1..=16),
        source.data(2, 1..=16),
    ];
    source.fail_visit = Some((files[0].id, 32, FileIssue::Changed));
    let opts = Options {
        max_entries: 64,
        ..options(1)
    };
    let (candidates, coverage) = run(&files, &mut source, opts);
    assert!(!coverage.capped());
    assert_eq!(coverage.counts.invalidated_occurrences, 32);
    assert_eq!(coverage.counts.indexed_buckets, 16);
    assert_eq!(coverage.counts.indexed_occurrences, 32);
    assert_eq!(candidates.len(), 1);
    assert!(connects(&candidates[0], files[1].id, files[2].id));
    assert_eq!(candidates[0].len_bytes(), files[1].size);
}

#[test]
fn a_decreasing_prefix_cluster_exhausts_only_its_owner_and_reports_exact_seeds() {
    let mut source = Store::default();
    let mut files: Vec<_> = (0..64)
        .map(|i| source.data(i, 1..=(64 - i as u32) * 16))
        .collect();
    // Appending the full image last creates predecessor seeds against many
    // earlier prefix ends, all charged to this one destination owner.
    files.push(source.data(64, 1..=1024));
    files.push(source.data(100, 10_000..11_024));
    files.push(source.data(101, 10_000..11_024));
    let (candidates, coverage) = run(&files, &mut source, options(1));
    let exhausted = &coverage.files[64];
    assert!(exhausted.lookup_limit - exhausted.lookups < 2);
    assert!(coverage.counts.budget_skipped_seed_pairs > 0);
    assert_eq!(
        coverage.counts.budget_skipped_seed_pairs,
        coverage.skipped.len() as u128
    );
    assert!(coverage.skipped.iter().any(|s| s.lookups > 0));
    let mut unique = std::collections::BTreeSet::new();
    for seed in &coverage.skipped {
        assert_eq!(seed.reason, SkipReason::Budget);
        assert_eq!(seed.owner, FileId(64));
        assert_eq!(seed.members[1].file, FileId(64));
        assert!(seed.members[0].file.0 < 64);
        assert_eq!(seed.members[0].offset, seed.members[1].offset);
        let at = seed.members[0].offset / BLOCK;
        assert_eq!(
            source.contents[&seed.members[0].file].block(at),
            source.contents[&seed.members[1].file].block(at)
        );
        assert!(
            unique.insert((seed.members, seed.phase)),
            "each skipped seed is identified once"
        );
    }
    assert!(
        candidates
            .iter()
            .any(|c| connects(c, FileId(100), FileId(101)) && c.len_bytes() == 1024 * BLOCK)
    );
    assert_output_bound(&candidates, &coverage);
}
