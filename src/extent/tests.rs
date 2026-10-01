use super::*;
use proptest::prelude::*;
use std::collections::{BTreeMap, BTreeSet};

const BLOCK: u64 = 4;
const COMPAT: Compat = Compat {
    owner: Some(1000),
    nodatasum: false,
};
fn data(n: u32) -> BlockHash {
    BlockHash::Data(Checksum::from_stored(&n.to_le_bytes()))
}
fn token(n: u8) -> BlockHash {
    match n {
        0 => BlockHash::Unwritten,
        1 => BlockHash::Zero,
        _ => data(u32::from(n)),
    }
}
#[derive(Clone, Default)]
struct Memory {
    hashes: BTreeMap<FileId, Vec<BlockHash>>,
    lookups: u128,
    compress: bool,
    fatal: bool,
}
impl BlockSource for Memory {
    type Error = &'static str;
    fn visit(
        &mut self,
        file: FileInfo,
        each: &mut dyn FnMut(HashSpan),
    ) -> Result<(), ReadError<Self::Error>> {
        if self.fatal {
            return Err(ReadError::Fatal("visit"));
        }
        let mut hashes = self.hashes[&file.id].iter().peekable();
        while let Some(&hash) = hashes.next() {
            let mut blocks = 1;
            if self.compress {
                while hashes.peek().is_some_and(|&&h| h == hash) {
                    hashes.next();
                    blocks += 1;
                }
            }
            each(HashSpan { hash, blocks });
        }
        Ok(())
    }
    fn block(&mut self, file: FileId, index: u64) -> Result<BlockHash, ReadError<Self::Error>> {
        self.lookups += 1;
        Ok(self.hashes[&file][index as usize])
    }
}
fn world(contents: &[Vec<u8>], trims: &[u8]) -> (Vec<FileInfo>, Memory) {
    let mut files = Vec::new();
    let mut memory = Memory::default();
    for (i, bytes) in contents.iter().enumerate() {
        let id = FileId(i * 3 + 1);
        let trim = if bytes.is_empty() { 0 } else { trims[i] };
        files.push(FileInfo {
            id,
            size: bytes.len() as u64 * BLOCK - u64::from(trim),
            compat: COMPAT,
        });
        memory
            .hashes
            .insert(id, bytes.iter().copied().map(token).collect());
    }
    (files, memory)
}
fn options(modulus: u64, min_size: u64) -> Options {
    Options {
        block_size: BLOCK,
        min_size,
        policy: SamplingPolicy::new(modulus).unwrap(),
        max_entries: 20_000,
    }
}
fn run(files: &[FileInfo], memory: &mut Memory, opts: Options) -> (Vec<Candidate>, Coverage) {
    let mut runs = Vec::new();
    let coverage = find(files, opts, memory, |c| runs.push(c)).unwrap();
    let c = &coverage.counts;
    assert_eq!(c.neighbor_lookups, memory.lookups);
    assert_eq!(
        c.sampled_occurrences,
        c.indexed_occurrences
            + c.invalidated_occurrences
            + c.spacing_dropped_occurrences
            + c.file_dropped_occurrences
            + c.bucket_dropped_occurrences
            + c.capacity_dropped_occurrences
    );
    assert_eq!(
        c.seed_pairs,
        c.completed_seed_pairs
            + c.covered_seed_pairs
            + c.implied_seed_pairs
            + c.distance_skipped_seed_pairs
            + c.budget_skipped_seed_pairs
            + c.unavailable_seed_pairs
    );
    assert_eq!(c.emitted_candidates, runs.len() as u128);
    assert!(c.indexed_occurrences + c.indexed_buckets <= opts.max_entries as u128);
    assert!(c.seed_pairs <= 3 * c.indexed_occurrences);
    assert!(c.neighbor_lookups <= c.neighbor_lookup_limit);
    assert!(c.neighbor_lookup_limit <= 24 * c.written_blocks);
    assert!(c.bridge_lookups <= c.neighbor_lookups);
    assert!(c.bridge_segments <= 4 * c.indexed_occurrences);
    assert_eq!(
        coverage.bridge_stops.len() as u128,
        c.bridge_gap_stops + c.bridge_budget_stops + c.bridge_file_stops + c.bridge_capacity_stops
    );
    assert!(c.output_member_bytes <= c.neighbor_lookups * u128::from(opts.block_size));
    for f in &coverage.files {
        assert!(f.lookups <= f.lookup_limit);
        assert!(f.bridge_segments <= f.bridge_limit);
    }
    (runs, coverage)
}

// Exhaustive oracle: all starts, forward maximal extension, then reject a
// left-extendible start. Same-file ranges may overlap; only distance is gated.
fn oracle(files: &[FileInfo], memory: &Memory, min_size: u64) -> BTreeSet<Pair> {
    let mut answer = BTreeSet::new();
    for a in files {
        for b in files {
            if a.id > b.id || a.compat != b.compat {
                continue;
            }
            for ai in 0..memory.hashes[&a.id].len() {
                for bi in 0..memory.hashes[&b.id].len() {
                    if a.id == b.id && (ai >= bi || (bi - ai) as u64 * BLOCK < min_size) {
                        continue;
                    }
                    if ai > 0 && bi > 0 && equal(a, ai - 1, b, bi - 1, memory).is_some() {
                        continue;
                    }
                    let mut len = 0;
                    let mut n = 0;
                    while let Some(bytes) = equal(a, ai + n, b, bi + n, memory) {
                        len += bytes;
                        n += 1;
                    }
                    if len >= min_size {
                        answer.insert(Pair {
                            a: FilePos {
                                file: a.id,
                                offset: ai as u64 * BLOCK,
                            },
                            b: FilePos {
                                file: b.id,
                                offset: bi as u64 * BLOCK,
                            },
                            len,
                        });
                    }
                }
            }
        }
    }
    answer
}
fn equal(a: &FileInfo, ai: usize, b: &FileInfo, bi: usize, memory: &Memory) -> Option<u64> {
    let ah = memory.hashes[&a.id].get(ai)?;
    let bh = memory.hashes[&b.id].get(bi)?;
    let al = BLOCK.min(a.size - ai as u64 * BLOCK);
    let bl = BLOCK.min(b.size - bi as u64 * BLOCK);
    (ah != &BlockHash::Unwritten && ah == bh && al == bl).then_some(al)
}

// Verify every class directly, including partial tails and compact tiles.
// Each pair of class members must be contained in an independently enumerated
// maximal equality. Classes themselves are deliberately sliced at graph events.
fn sound(files: &[FileInfo], memory: &Memory, runs: &[Candidate]) {
    let expected = oracle(files, memory, 1);
    for run in runs {
        let members: Vec<_> = run.members().collect();
        assert!(members.len() >= 2 && run.len_bytes() > 0);
        assert!(members.windows(2).all(|w| w[0] < w[1]));
        for (i, a) in members.iter().enumerate() {
            for b in &members[i + 1..] {
                assert!(
                    expected.iter().any(|r| r.a.file == a.file
                        && r.b.file == b.file
                        && a.offset >= r.a.offset
                        && a.offset - r.a.offset + run.len <= r.len
                        && i128::from(b.offset) - i128::from(a.offset)
                            == i128::from(r.b.offset) - i128::from(r.a.offset)),
                    "invalid class {run:?}"
                );
            }
        }
    }
}

fn maximal_witnesses(files: &[FileInfo], memory: &Memory, opts: Options) {
    let mut memory = memory.clone();
    let mut coverage = Coverage::new(files, opts);
    let index = index::build(files.to_vec(), opts, &mut memory, &mut coverage).unwrap();
    let witnesses = search::search(&index, opts, &mut memory, &mut coverage).unwrap();
    let expected = oracle(files, &memory, 1);
    let anchors = oracle(files, &memory, opts.min_size);
    for pair in witnesses {
        assert!(
            expected.contains(&pair),
            "nonmaximal/unequal witness {pair:?}"
        );
        assert!(
            pair.len >= opts.min_size
                || anchors
                    .iter()
                    .any(|anchor| anchored_path(files, &memory, opts, anchor, &pair)),
            "short witness without a reachable long anchor: {pair:?}"
        );
    }
}

// Independent bridge oracle: a short maximal run needs a long maximal run
// at exactly the same alignment, with no unwritten/length barrier or gap of
// more than G written mismatches anywhere on the connecting interval.
fn anchored_path(files: &[FileInfo], memory: &Memory, opts: Options, a: &Pair, b: &Pair) -> bool {
    let delta = i128::from(a.b.offset) - i128::from(a.a.offset);
    if a.a.file != b.a.file
        || a.b.file != b.b.file
        || delta != i128::from(b.b.offset) - i128::from(b.a.offset)
    {
        return false;
    }
    let fa = files.iter().find(|f| f.id == a.a.file).unwrap();
    let fb = files.iter().find(|f| f.id == a.b.file).unwrap();
    let lo = a.a.offset.min(b.a.offset) / BLOCK;
    let hi = (a.a.offset + a.len).max(b.a.offset + b.len).div_ceil(BLOCK);
    let mut gap = 0;
    for ai in lo..hi {
        let bi = (i128::from(ai) + delta / i128::from(BLOCK)) as usize;
        let (ah, bh) = (
            memory.hashes[&fa.id][ai as usize],
            memory.hashes[&fb.id][bi],
        );
        if ah == BlockHash::Unwritten
            || bh == BlockHash::Unwritten
            || (fa.size - ai * BLOCK).min(BLOCK) != (fb.size - bi as u64 * BLOCK).min(BLOCK)
        {
            return false;
        }
        if ah == bh {
            gap = 0;
        } else {
            gap += 1;
        }
        if gap > opts.min_size.div_ceil(BLOCK) {
            return false;
        }
    }
    true
}
fn digest(memory: &Memory, member: FilePos, len: u64) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    for hash in &memory.hashes[&member.file][member.offset as usize / BLOCK as usize..]
        [..len.div_ceil(BLOCK) as usize]
    {
        match hash {
            BlockHash::Data(hash) => {
                hasher.update(hash.as_bytes());
            }
            BlockHash::Zero => {
                hasher.update(&[0]);
            }
            BlockHash::Unwritten => panic!("unwritten candidate"),
        }
    }
    hasher.update(&len.to_le_bytes());
    *hasher.finalize().as_bytes()
}
fn model(files: &[FileInfo], memory: &Memory) -> crate::plan::Model {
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
        let mut extents = Vec::new();
        for (i, &hash) in memory.hashes[&file.id].iter().enumerate() {
            if hash == BlockHash::Unwritten {
                continue;
            }
            let alloc = AllocId(model.allocations.len());
            let offset = i as u64 * BLOCK;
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
    model
}
fn retirement(model: &crate::plan::Model) -> u128 {
    let plan = crate::plan::plan(model).expect("valid model");
    assert!(plan.diagnostics.is_empty(), "{:?}", plan.diagnostics);
    plan.groups
        .iter()
        .map(|g| u128::from(g.retired_bytes.unwrap() / BLOCK))
        .sum()
}
fn planner_completeness(
    files: &[FileInfo],
    memory: &Memory,
    runs: &[Candidate],
    cov: &Coverage,
    min: u64,
) {
    let mut m = model(files, memory);
    for run in runs {
        let confirmed = confirm(run.clone(), |pos, len| {
            Ok::<_, ()>(digest(memory, pos, len))
        })
        .unwrap()
        .expect("fixture equality must confirm");
        m.equal.push(confirmed.into_equal_run());
    }
    let found = retirement(&m);
    m.equal = oracle(files, memory, min)
        .into_iter()
        .map(|p| EqualRun {
            members: vec![p.a, p.b],
            len: p.len,
        })
        .collect();
    let all_pairs = retirement(&m);
    // Every shortfall has a reported, numerical ceiling. This is zero for
    // unambiguous fully retained worlds; intentional zero-only omissions have
    // their own written-zero ceiling, even though they are not a capacity cap.
    assert!(
        all_pairs.saturating_sub(found) <= cov.counts.retirement_loss_bound_blocks,
        "planner shortfall: all={all_pairs} found={found} coverage={cov:?}"
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]
    #[test]
    fn anchored_scattered_edits_match_block_minimum_planner_retirement(
        edits in prop::collection::vec(any::<bool>(),24..80),
        minimum in 2usize..12,
        shift_a in 0usize..4, shift_b in 0usize..4,
    ) {
        let middle=edits.len()/2;
        let a:Vec<_>=(0..edits.len()).map(|i|data(2+i as u32)).collect();
        let mut b=a.clone();
        for (i,&edit) in edits.iter().enumerate() {
            if edit && i%2==1 && !(middle..middle+minimum).contains(&i) {
                b[i]=data(1000+i as u32);
            }
        }
        let mut memory=Memory::default();
        let mut files=Vec::new();
        for (id,shift,blocks) in [(FileId(1),shift_a,a),(FileId(4),shift_b,b)] {
            let mut hashes=vec![BlockHash::Unwritten;shift];
            hashes.extend(blocks);
            files.push(FileInfo {id,size:hashes.len() as u64*BLOCK,compat:COMPAT});
            memory.hashes.insert(id,hashes);
        }
        let opts=options(1,minimum as u64*BLOCK);
        let (runs,cov)=run(&files,&mut memory.clone(),opts);
        maximal_witnesses(&files,&memory,opts);
        sound(&files,&memory,&runs);
        let planned=|runs:Vec<Candidate>| {
            let mut m=model(&files,&memory);
            for run in runs {
                m.equal.push(confirm(run,|p,len|Ok::<_,()>(digest(&memory,p,len)))
                    .unwrap().unwrap().into_equal_run());
            }
            retirement(&m)
        };
        let (block_runs,_)=run(&files,&mut memory.clone(),options(1,BLOCK));
        prop_assert_eq!(planned(runs),planned(block_runs));
        prop_assert_eq!(cov.counts.bridge_budget_stops,0);
        prop_assert_eq!(cov.counts.bridge_capacity_stops,0);
        prop_assert_eq!(cov.counts.divergent_buckets,0);
        prop_assert_eq!(cov.counts.retirement_loss_bound_blocks,0);
        prop_assert!(!cov.incomplete());
    }
    #[test]
    fn translated_nested_prefixes_match_all_pairs_retirement_exactly(
        shapes in prop::collection::vec((0usize..4,1usize..10),2..7),
    ) {
        let contents:Vec<_>=shapes.iter().map(|&(shift,len)| {
            let mut content=vec![0;shift];
            content.extend((2..2+len).map(|v|v as u8));
            content
        }).collect();
        let (files,mut memory)=world(&contents,&vec![0;contents.len()]);
        let (runs,cov)=run(&files,&mut memory,options(1,BLOCK));
        sound(&files,&memory,&runs);
        let mut m=model(&files,&memory);
        for run in runs {
            m.equal.push(confirm(run,|p,len|Ok::<_,()>(digest(&memory,p,len)))
                .unwrap().unwrap().into_equal_run());
        }
        let found=retirement(&m);
        m.equal=oracle(&files,&memory,BLOCK).into_iter()
            .map(|p|EqualRun {members:vec![p.a,p.b],len:p.len}).collect();
        let all_pairs=retirement(&m);
        prop_assert_eq!(found,all_pairs);
        prop_assert_eq!(found,shapes.iter().map(|s|s.1 as u128).sum::<u128>()
            -shapes.iter().map(|s|s.1 as u128).max().unwrap());
        prop_assert_eq!(cov.counts.budget_skipped_seed_pairs,0);
    }
    #[test]
    fn soundness_planner_completeness_and_permutation(
        inputs in prop::collection::vec((prop::collection::vec(0u8..8,0..14),0u8..4),0..5),
        bits in 0u32..4,min_size in 1u64..20,
        permutation in prop::collection::vec(any::<u64>(),4),
    ) {
        let contents:Vec<_>=inputs.iter().map(|(v,_)|v.clone()).collect();
        let trims:Vec<_>=inputs.iter().map(|(_,t)|*t).collect();
        let (mut files,memory)=world(&contents,&trims);
        let opts=options(1<<bits,min_size);
        let (runs,cov)=run(&files,&mut memory.clone(),opts);
        maximal_witnesses(&files,&memory,opts);
        sound(&files,&memory,&runs);
        planner_completeness(&files,&memory,&runs,&cov,min_size);
        files.sort_by_key(|f|permutation[(f.id.0-1)/3]);
        let mut compressed=memory.clone();compressed.compress=true;
        let (other,other_cov)=run(&files,&mut compressed,opts);
        prop_assert_eq!(runs,other);prop_assert_eq!(cov,other_cov);
    }
    #[test]
    fn caps_preserve_soundness_and_work_bounds(
        contents in prop::collection::vec(prop::collection::vec(0u8..4,20..45),1..5),
        max_entries in 0usize..64,min_size in 1u64..20,
    ) {
        let (mut files,memory)=world(&contents,&vec![0;contents.len()]);
        let opts=Options {max_entries,..options(1,min_size)};
        let (runs,cov)=run(&files,&mut memory.clone(),opts);
        maximal_witnesses(&files,&memory,opts);
        sound(&files,&memory,&runs);
        planner_completeness(&files,&memory,&runs,&cov,min_size);
        files.reverse();let mut compressed=memory.clone();compressed.compress=true;
        let (other,other_cov)=run(&files,&mut compressed,opts);
        prop_assert_eq!(runs,other);prop_assert_eq!(cov,other_cov);
    }
    #[test]
    fn repeated_worlds_reach_per_file_cap(repeats in 9usize..35,copies in 1usize..4) {
        let contents=vec![vec![2;repeats];copies];
        let (files,mut memory)=world(&contents,&vec![0;copies]);
        let (runs,cov)=run(&files,&mut memory,options(1,1));
        prop_assert_eq!(cov.counts.file_capped_groups,copies as u128);
        prop_assert_eq!(cov.counts.file_dropped_occurrences,((repeats-PER_FILE_CAP)*copies) as u128);
        sound(&files,&memory,&runs);
        planner_completeness(&files,&memory,&runs,&cov,1);
    }
}

#[test]
fn partial_eof_markers_and_minimum_size() {
    let (files, mut memory) = world(
        &[vec![0, 2, 1, 3], vec![0, 2, 1, 3], vec![0, 2, 1, 3]],
        &[1, 1, 2],
    );
    let (runs, cov) = run(&files, &mut memory, options(1, 4));
    assert!(runs.iter().any(|r| r.len == 8));
    assert!(runs.iter().any(|r| r.len == 3));
    assert!(!cov.capped());
    planner_completeness(&files, &memory, &runs, &cov, 1);
    let (files, mut memory) = world(&[vec![2], vec![2]], &[1, 1]);
    assert_eq!(run(&files, &mut memory, options(1, 3)).0[0].len, 3);
}
#[test]
fn zero_only_data_is_counted_but_never_seeds() {
    let (files, mut memory) = world(&[vec![1; 100], vec![1; 100]], &[0, 0]);
    let (runs, cov) = run(&files, &mut memory, options(1, 1));
    assert!(runs.is_empty());
    assert_eq!(cov.counts.written_blocks, 200);
    assert_eq!(cov.counts.sampled_occurrences, 0);
}
#[test]
fn incompatible_files_do_not_seed() {
    let (mut files, mut memory) = world(&[vec![2], vec![2], vec![2]], &[0, 0, 0]);
    files[1].compat.owner = Some(1001);
    files[2].compat.nodatasum = true;
    assert!(run(&files, &mut memory, options(1, 1)).0.is_empty());
}
#[test]
fn candidate_conversion_requires_matching_confirmation_digests() {
    let c = Candidate {
        members: Members::Explicit(vec![
            FilePos {
                file: FileId(0),
                offset: 0,
            },
            FilePos {
                file: FileId(1),
                offset: 4,
            },
        ]),
        len: 8,
    };
    assert!(
        confirm(c.clone(), |m, _| Ok::<_, ()>([m.file.0 as u8; 32]))
            .unwrap()
            .is_none()
    );
    assert!(confirm(c.clone(), |_, _| Err::<[u8; 32], _>("changed")).is_err());
    let equal = confirm(c.clone(), |_, _| Ok::<_, ()>([1; 32]))
        .unwrap()
        .unwrap()
        .into_equal_run();
    assert_eq!(equal.members, c.members().collect::<Vec<_>>());
    assert_eq!(equal.len, c.len_bytes());
}

#[test]
fn too_close_occurrences_are_accounted_for() {
    let (files, mut memory) = world(&[vec![2; 8]], &[0]);
    let (runs, cov) = run(&files, &mut memory, options(1, 8 * BLOCK));
    assert!(runs.is_empty());
    assert_eq!(
        cov.counts.distance_skipped_seed_pairs,
        cov.counts.seed_pairs
    );
    assert_eq!(cov.counts.neighbor_lookups, 0);
}

#[test]
fn stream_failure_and_a_changed_seed_invalidate_only_the_affected_file() {
    struct Flaky {
        memory: Memory,
        fail_visit: bool,
    }
    impl BlockSource for Flaky {
        type Error = &'static str;
        fn visit(
            &mut self,
            file: FileInfo,
            each: &mut dyn FnMut(HashSpan),
        ) -> Result<(), ReadError<Self::Error>> {
            if self.fail_visit && file.id == FileId(4) {
                return Err(ReadError::File(FileIssue::Unavailable));
            }
            self.memory.visit(file, each)
        }
        fn block(&mut self, file: FileId, at: u64) -> Result<BlockHash, ReadError<Self::Error>> {
            if file == FileId(4) {
                Ok(data(999))
            } else {
                self.memory.block(file, at)
            }
        }
    }
    for fail_visit in [false, true] {
        let (files, memory) = world(&[vec![2, 3, 4], vec![2, 3, 4], vec![2, 3, 4]], &[0; 3]);
        let mut source = Flaky { memory, fail_visit };
        let mut runs = Vec::new();
        let cov = find(&files, options(1, BLOCK), &mut source, |c| runs.push(c)).unwrap();
        let issue = if fail_visit {
            FileIssue::Unavailable
        } else {
            FileIssue::Changed
        };
        assert_eq!(cov.files[1].invalidated, Some(issue));
        if fail_visit {
            assert_eq!(cov.files[1].written_blocks, 0);
            assert_eq!(cov.files[1].unobserved_blocks, 3);
            assert_eq!(cov.files[1].lookup_limit, 0);
            assert!(cov.counts.retirement_loss_bound_blocks >= 3);
        }
        assert!(cov.incomplete());
        assert_eq!(runs.len(), 1);
        assert_eq!(
            runs[0].members().map(|p| p.file).collect::<Vec<_>>(),
            vec![FileId(1), FileId(7)]
        );
        assert_eq!(runs[0].len_bytes(), 3 * BLOCK);
    }
}

#[test]
fn budget_policy_is_versioned_and_roundtrips() {
    let budget = IndexBudget::new(1000, 200 * BYTES_PER_ENTRY).unwrap();
    assert_eq!(budget.max_entries, 200);
    assert_eq!(budget.policy.modulus(), 16);
    let encoded = serde_json::to_string(&budget.policy).unwrap();
    assert_eq!(encoded, r#"{"version":6,"modulus":16}"#);
    assert_eq!(
        serde_json::from_str::<SamplingPolicy>(&encoded).unwrap(),
        budget.policy
    );
    for encoded in [
        r#"{"version":1,"modulus":16}"#,
        r#"{"version":2,"modulus":16}"#,
        r#"{"version":3,"modulus":16}"#,
        r#"{"version":4,"modulus":16}"#,
        r#"{"version":5,"modulus":16}"#,
        r#"{"version":6,"modulus":3}"#,
        r#"{"version":6,"modulus":0}"#,
    ] {
        assert!(serde_json::from_str::<SamplingPolicy>(encoded).is_err());
    }
    assert!(IndexBudget::new(1, 2 * BYTES_PER_ENTRY - 1).is_err());
    assert!(IndexBudget::new(u64::MAX, 2 * BYTES_PER_ENTRY).is_err());
    let policy = SamplingPolicy::new(4).unwrap();
    assert_eq!(policy.ideal_hit_probability(0), 0.0);
    assert!((policy.ideal_hit_probability(3) - (1.0 - 0.75f64.powi(3))).abs() < 1e-15);
}
#[test]
fn policy_v4_selection_is_pinned() {
    let policy = SamplingPolicy::new(8).unwrap();
    let selected: Vec<_> = (0..64u32)
        .filter(|v| policy.samples(Checksum::from_stored(&v.to_le_bytes())))
        .collect();
    assert_eq!(selected, vec![4, 9, 22, 34, 36, 41, 45, 52]);
}
#[test]
fn malformed_input_and_fatal_errors_deliver_no_candidates() {
    let (files, memory) = world(&[vec![2], vec![2]], &[0, 0]);
    assert!(matches!(
        find(&files, options(1, 0), &mut memory.clone(), |_| panic!()),
        Err(Error::Input(_))
    ));
    assert!(matches!(
        find(
            &[files[0], files[0]],
            options(1, 1),
            &mut memory.clone(),
            |_| panic!()
        ),
        Err(Error::Input(_))
    ));
    for size in [0, 8] {
        let mut bad = files.clone();
        bad[0].size = size;
        assert!(matches!(
            find(&bad, options(1, 1), &mut memory.clone(), |_| panic!()),
            Err(Error::Input(_))
        ));
    }
    let mut fatal = Memory {
        fatal: true,
        ..memory
    };
    assert!(matches!(
        find(&files, options(1, 1), &mut fatal, |_| panic!()),
        Err(Error::Source("visit"))
    ));
}

#[test]
fn retain_and_slice_keep_the_equal_run_shape() {
    let pos = |file, offset| FilePos {
        file: FileId(file),
        offset,
    };
    let explicit = Candidate {
        members: Members::Explicit(vec![pos(0, 0), pos(1, 8), pos(2, 4)]),
        len: 10,
    };
    // Subsets: two or more members, in order; all kept is unchanged.
    let kept = explicit.retain(|m| m.file != FileId(1)).unwrap();
    assert_eq!(kept.members().collect::<Vec<_>>(), [pos(0, 0), pos(2, 4)]);
    assert!(explicit.retain(|m| m.file == FileId(1)).is_none());
    assert_eq!(explicit.retain(|_| true).unwrap(), explicit);
    // Slices: aligned starts; unaligned lengths only at the class's end.
    let tail = explicit.slice(8, 2, BLOCK).unwrap();
    assert_eq!(tail.len_bytes(), 2);
    assert_eq!(
        tail.members().collect::<Vec<_>>(),
        [pos(0, 8), pos(1, 16), pos(2, 12)]
    );
    assert_eq!(explicit.slice(0, 8, BLOCK).unwrap().len_bytes(), 8);
    for (start, len) in [(0, 0), (2, 4), (0, 6), (8, 4), (12, 1), (u64::MAX, 2)] {
        assert!(explicit.slice(start, len, BLOCK).is_none(), "{start}+{len}");
    }
    // Tiles stay compact when sliced, and become explicit when thinned.
    let tiles = Candidate {
        members: Members::Tiles {
            first: pos(3, 0),
            step: 8,
            count: 3,
        },
        len: 8,
    };
    let sliced = tiles.slice(4, 4, BLOCK).unwrap();
    assert!(matches!(sliced.members, Members::Tiles { count: 3, .. }));
    assert_eq!(
        sliced.members().collect::<Vec<_>>(),
        [pos(3, 4), pos(3, 12), pos(3, 20)]
    );
    let thinned = tiles.retain(|m| m.offset != 8).unwrap();
    assert_eq!(
        thinned.members().collect::<Vec<_>>(),
        [pos(3, 0), pos(3, 16)]
    );
    // Neither is a way around confirmation.
    let confirmed = confirm(thinned, |_, _| Ok::<_, ()>([0; 32]))
        .unwrap()
        .unwrap();
    assert_eq!(confirmed.into_equal_run().members.len(), 2);
}

/// Peak resident memory per index entry, measured: `pairs` pairs of equal
/// files (unique to the pair) of `blocks` blocks, every hash indexed.
/// Run alone, in release: `cargo test --release --lib extent::tests::bytes_per_entry
/// -- --ignored --nocapture --test-threads=1`.
#[test]
#[ignore = "measurement"]
fn bytes_per_entry_measurement() {
    fn peak_kib() -> u64 {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let line = status.lines().find(|l| l.starts_with("VmHWM:")).unwrap();
        line.split_whitespace().nth(1).unwrap().parse().unwrap()
    }
    struct Pairs {
        blocks: u64,
    }
    impl Pairs {
        fn hash(file: usize, block: u64) -> BlockHash {
            let mut sum = [0; 8];
            sum[..4].copy_from_slice(&((file / 2) as u32).to_le_bytes());
            sum[4..].copy_from_slice(&(block as u32).to_le_bytes());
            BlockHash::Data(Checksum::from_stored(&sum))
        }
    }
    impl BlockSource for Pairs {
        type Error = ();
        fn visit(
            &mut self,
            file: FileInfo,
            each: &mut dyn FnMut(HashSpan),
        ) -> Result<(), ReadError<()>> {
            for block in 0..self.blocks {
                each(HashSpan {
                    hash: Pairs::hash(file.id.0, block),
                    blocks: 1,
                });
            }
            Ok(())
        }
        fn block(&mut self, file: FileId, index: u64) -> Result<BlockHash, ReadError<()>> {
            Ok(Pairs::hash(file.0, index))
        }
    }
    for (pairs, blocks) in [(1024, 512), (4096, 512)] {
        let before = peak_kib();
        let files: Vec<FileInfo> = (0..2 * pairs)
            .map(|i| FileInfo {
                id: FileId(i),
                size: blocks * 4096,
                compat: COMPAT,
            })
            .collect();
        let opts = Options {
            block_size: 4096,
            min_size: 128 << 10,
            policy: SamplingPolicy::new(1).unwrap(),
            max_entries: usize::MAX,
        };
        let mut classes = 0;
        let coverage = find(&files, opts, &mut Pairs { blocks }, |_| classes += 1).unwrap();
        let entries = coverage.counts.indexed_buckets + coverage.counts.indexed_occurrences;
        let grown = (peak_kib() - before) * 1024;
        println!(
            "{pairs} pairs × {blocks} blocks: {entries} entries, {classes} classes, \
             peak grew {grown} B: {} B/entry",
            u128::from(grown) / entries.max(1)
        );
    }
}
