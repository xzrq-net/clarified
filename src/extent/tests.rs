//! `find` against brute force on small worlds, and one case per rule and
//! bound of the module docs.
use super::*;
use proptest::prelude::*;
use std::collections::{BTreeMap, BTreeSet};

const BLOCK: u64 = 4096;
const COMPAT: Compat = Compat {
    owner: Some(1000),
    nodatasum: false,
};

fn data(n: u32) -> BlockHash {
    BlockHash::Data(Checksum::from_stored(&n.to_le_bytes()))
}

fn blocks(values: impl IntoIterator<Item = u32>) -> Vec<BlockHash> {
    values.into_iter().map(data).collect()
}

/// File `i` has id `i` and content `files[i]`; a test may change the infos.
#[derive(Default)]
struct World {
    content: Vec<Vec<BlockHash>>,
    infos: Vec<FileInfo>,
    /// Files whose stream, or whose lookups, report a change.
    bad_stream: BTreeSet<usize>,
    bad_lookup: BTreeSet<usize>,
    fatal: bool,
}

impl World {
    fn new(files: impl IntoIterator<Item = Vec<BlockHash>>) -> World {
        let mut w = World::default();
        for content in files {
            w.infos.push(FileInfo {
                id: FileId(w.content.len()),
                size: content.len() as u64 * BLOCK,
                compat: COMPAT,
            });
            w.content.push(content);
        }
        w
    }

    fn find(&mut self, options: Options) -> (Vec<Candidate>, Coverage) {
        let infos = self.infos.clone();
        let mut found = Vec::new();
        let coverage = find(&infos, options, self, |c| found.push(c)).unwrap();
        assert_eq!(coverage.classes, found.len() as u64);
        self.check(&found);
        (found, coverage)
    }

    /// Every class is one the planner takes (`EqualRun`), of equal blocks.
    fn check(&self, found: &[Candidate]) {
        let infos: BTreeMap<FileId, FileInfo> = self.infos.iter().map(|f| (f.id, *f)).collect();
        for class in found {
            let members: Vec<FilePos> = class.members().collect();
            assert!(members.len() >= 2 && class.len_bytes() > 0);
            assert_eq!(members.iter().collect::<BTreeSet<_>>().len(), members.len());
            let first = members[0];
            for m in &members {
                let (info, end) = (&infos[&m.file], m.offset + class.len_bytes());
                assert!(m.offset.is_multiple_of(BLOCK) && end <= info.size);
                assert!(end == info.size || end.is_multiple_of(BLOCK));
                assert_eq!(info.compat, infos[&first.file].compat);
                for i in 0..class.len_bytes().div_ceil(BLOCK) {
                    let hash =
                        |p: &FilePos| self.content[p.file.0][(p.offset / BLOCK + i) as usize];
                    assert_eq!(hash(m), hash(&first));
                    assert_ne!(hash(m), BlockHash::Unwritten);
                }
            }
        }
    }
}

impl BlockSource for World {
    type Error = &'static str;
    fn visit(
        &mut self,
        file: FileInfo,
        each: &mut dyn FnMut(HashSpan),
    ) -> Result<(), ReadError<Self::Error>> {
        if self.fatal {
            return Err(ReadError::Fatal("visit"));
        }
        for same in self.content[file.id.0].chunk_by(|x, y| x == y) {
            each(HashSpan {
                hash: same[0],
                blocks: same.len() as u64,
            });
        }
        if self.bad_stream.contains(&file.id.0) {
            return Err(ReadError::File(FileIssue::Changed));
        }
        Ok(())
    }
    fn block(&mut self, file: FileId, index: u64) -> Result<BlockHash, ReadError<Self::Error>> {
        if self.bad_lookup.contains(&file.0) {
            return Err(ReadError::File(FileIssue::Changed));
        }
        Ok(self.content[file.0][index as usize])
    }
}

/// Every block indexed, matches of `min_blocks` blocks up.
fn options(min_blocks: u64) -> Options {
    Options {
        block_size: BLOCK,
        min_size: min_blocks * BLOCK,
        policy: SamplingPolicy::new(1).unwrap(),
        max_entries: 1 << 20,
    }
}

/// Block pairs (file, block, file, block), lower first, that share a class.
fn pairs(found: &[Candidate]) -> BTreeSet<(usize, u64, usize, u64)> {
    let mut out = BTreeSet::new();
    for class in found {
        let members: Vec<FilePos> = class.members().collect();
        for (i, a) in members.iter().enumerate() {
            for b in &members[i + 1..] {
                let (a, b) = (a.min(b), a.max(b));
                for k in 0..class.len_bytes().div_ceil(BLOCK) {
                    out.insert((
                        a.file.0,
                        a.offset / BLOCK + k,
                        b.file.0,
                        b.offset / BLOCK + k,
                    ));
                }
            }
        }
    }
    out
}

/// Blocks of file 1 with an equal in file 0.
fn matched(found: &[Candidate]) -> usize {
    let files = |p: &&(usize, u64, usize, u64)| (p.0, p.2) == (0, 1);
    pairs(found)
        .iter()
        .filter(files)
        .map(|p| p.3)
        .collect::<BTreeSet<_>>()
        .len()
}

fn any_block() -> impl Strategy<Value = BlockHash> {
    prop_oneof![
        8 => (0..6u32).prop_map(data),
        1 => Just(BlockHash::Zero),
        1 => Just(BlockHash::Unwritten),
    ]
}

/// A file cut from pieces of 0..300, so that content recurs across files in
/// any order and at any offset, but not within one file.
fn pieces() -> impl Strategy<Value = Vec<BlockHash>> {
    prop::collection::vec((0..30u32, 1..=10u32), 1..8).prop_map(|pieces| {
        let mut seen = BTreeSet::new();
        let pieces = pieces.into_iter().filter(|&(at, _)| seen.insert(at));
        blocks(
            pieces
                .flat_map(|(at, n)| at * 10..at * 10 + n)
                .collect::<Vec<_>>(),
        )
    })
}

proptest! {
    /// Whatever the content, caps, sample and failures: classes are equal
    /// and well formed (`World::check`), work is bounded, and the files'
    /// order doesn't matter.
    #[test]
    fn classes_are_sound(
        files in prop::collection::vec(
            (prop::collection::vec(any_block(), 1..40), 0..2u64, any::<bool>()), 1..6),
        min_blocks in 1..5u64,
        modulus in 0..3u32,
        max_entries in prop_oneof![Just(1 << 20), 0..60usize],
        bad_stream in prop::collection::btree_set(0..40usize, 0..3),
        bad_lookup in prop::collection::btree_set(0..40usize, 0..3),
    ) {
        let mut w = World::new(files.iter().map(|f| f.0.clone()));
        for (info, &(_, tail, owned)) in w.infos.iter_mut().zip(&files) {
            info.size -= tail * 100;
            info.compat.owner = owned.then_some(1);
        }
        (w.bad_stream, w.bad_lookup) = (bad_stream, bad_lookup);
        let options = Options {
            policy: SamplingPolicy::new(1 << modulus).unwrap(),
            max_entries,
            ..options(min_blocks)
        };
        let (found, coverage) = w.find(options);
        for class in &found {
            for m in class.members() {
                prop_assert!(!w.bad_stream.contains(&m.file.0));
            }
        }
        prop_assert!(coverage.steps <= STEPS_PER_BLOCK * coverage.written_blocks);
        let members: usize = found.iter().map(|c| c.members().count()).sum();
        prop_assert!(members <= max_entries);
        w.infos.reverse();
        prop_assert_eq!(w.find(options), (found, coverage));
    }

    /// With every block sampled and no content repeated within a file, two
    /// files are matched at exactly the offsets where enough blocks are
    /// equal, and all of those blocks are found.
    #[test]
    fn two_files_match_completely(a in pieces(), b in pieces(), min_blocks in 1..12u64) {
        let mut offsets = BTreeMap::<i64, Vec<_>>::new();
        for (i, x) in a.iter().enumerate() {
            for (j, _) in b.iter().enumerate().filter(|(_, y)| *y == x) {
                let at = offsets.entry(j as i64 - i as i64).or_default();
                at.push((0, i as u64, 1, j as u64));
            }
        }
        let expected: BTreeSet<_> = (offsets.into_values())
            .filter(|equal| equal.len() as u64 >= min_blocks)
            .flatten()
            .collect();
        let (found, _) = World::new([a, b]).find(options(min_blocks));
        prop_assert_eq!(pairs(&found), expected);
    }

    /// Edited clones: files holding the same block at one position are all
    /// in one class there, whichever of them were linked.
    #[test]
    fn clones_are_closed_into_classes(
        n in 2..7usize,
        edits in prop::collection::vec((0..7usize, 0..60u64, 0..4u32), 0..60),
    ) {
        let mut clones = vec![blocks(0..60); n];
        for (file, block, to) in edits {
            clones[file % n][block as usize] = data(1000 + 4 * block as u32 + to);
        }
        let mut expected = BTreeSet::new();
        for a in 0..n {
            for b in a + 1..n {
                let same = (0..60).filter(|&i| clones[a][i] == clones[b][i]);
                expected.extend(same.map(|i| (a, i as u64, b, i as u64)));
            }
        }
        let (found, _) = World::new(clones).find(options(1));
        prop_assert_eq!(pairs(&found), expected);
    }
}

/// A 256 MiB clone with one block in five rewritten and a 4 MiB hot zone of
/// which one block in fifty is left, at a sample of 1 in 64.
#[test]
fn a_sampled_clone_is_matched_across_scattered_edits() {
    let n = 65536;
    let hot = 30000..31024;
    let edited = |i: &u32| {
        if hot.contains(i) {
            !i.is_multiple_of(50)
        } else {
            i.is_multiple_of(5)
        }
    };
    let copy = (0..n).map(|i| if edited(&i) { n + i } else { i });
    let mut w = World::new([blocks(0..n), blocks(copy)]);
    let options = Options {
        policy: SamplingPolicy::new(64).unwrap(),
        ..options(32)
    };
    let (found, coverage) = w.find(options);
    assert_eq!(matched(&found), (0..n).filter(|i| !edited(i)).count());
    assert!(coverage.steps <= u64::from(n), "{coverage:?}");
}

/// A walk crosses `MAX_GAP`, or as much as it has found. (Zeros are never
/// indexed, so only a walk finds them.)
#[test]
fn a_walk_crosses_gaps_in_proportion_to_what_it_found() {
    let max_gap = (MAX_GAP / BLOCK) as u32;
    let file = |equal: u32, gap: u32, tag: u32| {
        let mut file = blocks(0..equal);
        file.extend(blocks((0..gap).map(|i| tag + i)));
        file.extend([BlockHash::Zero; 3]);
        file
    };
    for (equal, gap, crossed) in [
        (5, max_gap, true),
        (5, max_gap + 1, false),
        (max_gap + 9, max_gap + 9, true),
        (max_gap + 9, max_gap + 10, false),
    ] {
        for mirrored in [false, true] {
            let mut files = [file(equal, gap, 1000), file(equal, gap, 2000)];
            if mirrored {
                files.iter_mut().for_each(|f| f.reverse());
            }
            let (found, _) = World::new(files).find(options(1));
            let expected = equal as usize + if crossed { 3 } else { 0 };
            assert_eq!(matched(&found), expected, "{equal} {gap} {mirrored}");
        }
    }
}

#[test]
fn min_size_is_the_total_at_one_offset() {
    let a = blocks(0..20);
    let b = blocks((0..20).map(|i| if i % 2 == 0 { i } else { 100 + i }));
    let mut w = World::new([a, b]);
    assert_eq!(matched(&w.find(options(10)).0), 10);
    assert_eq!(w.find(options(11)).0, []);
}

#[test]
fn a_partial_last_block_matches_one_of_its_length() {
    let mut w = World::new([blocks(0..3), blocks(0..3), blocks(0..4)]);
    w.infos[0].size -= 96;
    w.infos[1].size -= 96;
    let (found, _) = w.find(options(1));
    let tail = (0, 2, 1, 2);
    assert!(pairs(&found).contains(&tail));
    // File 2 continues where they end: its block 2 is a whole one.
    assert!(!pairs(&found).iter().any(|p| p.2 == 2 && p.3 >= 2));
    assert!(pairs(&found).contains(&(0, 1, 2, 1)));
}

#[test]
fn holes_match_nothing_and_cost_nothing() {
    struct Sparse;
    impl BlockSource for Sparse {
        type Error = ();
        fn visit(
            &mut self,
            file: FileInfo,
            each: &mut dyn FnMut(HashSpan),
        ) -> Result<(), ReadError<()>> {
            for (hash, blocks) in [(data(1), 1), (BlockHash::Unwritten, file.size / BLOCK - 1)] {
                each(HashSpan { hash, blocks });
            }
            Ok(())
        }
        fn block(&mut self, _: FileId, index: u64) -> Result<BlockHash, ReadError<()>> {
            Ok(if index == 0 {
                data(1)
            } else {
                BlockHash::Unwritten
            })
        }
    }
    let files = [0, 1].map(|id| FileInfo {
        id: FileId(id),
        size: 1 << 52,
        compat: COMPAT,
    });
    let mut found = Vec::new();
    let coverage = find(&files, options(1), &mut Sparse, |c| found.push(c)).unwrap();
    assert_eq!((found.len(), found[0].len_bytes()), (1, BLOCK));
    assert!(coverage.steps < 100, "{coverage:?}");
}

#[test]
fn incompatible_files_are_not_matched() {
    let mut w = World::new([blocks([2]), blocks([2]), blocks([2])]);
    w.infos[1].compat.owner = Some(1001);
    w.infos[2].compat.nodatasum = true;
    assert_eq!(w.find(options(1)).0, []);
}

#[test]
fn a_periodic_file_is_matched_with_itself() {
    let mut w = World::new([blocks((0..32).cycle().take(3200))]);
    let (found, coverage) = w.find(options(32));
    let later: BTreeSet<u64> = pairs(&found).iter().map(|p| p.3).collect();
    assert_eq!(later, (32..3200).collect());
    assert!(coverage.common_blocks_dropped > 0);
    // Nothing repeats at a distance of at least 33 blocks but under 64.
    assert_eq!(w.find(options(3169)).0, []);
}

/// One diverging file between others, even the first of the bucket, doesn't
/// hide that they are equal.
#[test]
fn a_decoy_does_not_hide_a_pair() {
    let copy = || blocks(0..40);
    let decoy = |tag: u32| blocks((0..40).map(|i| if i == 7 { 7 } else { tag + i }));
    for at in 0..3 {
        let mut files = vec![copy(), copy()];
        files.insert(at, decoy(1000));
        let (a, b) = [(1, 2), (0, 2), (0, 1)][at];
        let (found, _) = World::new(files).find(options(32));
        assert!(
            (0..40).all(|i| pairs(&found).contains(&(a, i, b, i))),
            "{at}"
        );
    }
}

#[test]
fn common_content_is_capped_and_counted() {
    let mut w = World::new((0..BUCKET_CAP + 10).map(|_| blocks([7])));
    let (found, coverage) = w.find(options(1));
    assert_eq!((found.len(), coverage.common_blocks_dropped), (1, 10));
    assert_eq!(found[0].members().count(), BUCKET_CAP);
    let (_, coverage) = World::new([blocks([7; 100])]).find(options(1));
    assert_eq!(coverage.common_blocks_dropped, 100 - PER_FILE_CAP as u64);
}

#[test]
fn a_full_index_is_counted() {
    let options = Options {
        max_entries: 15,
        ..options(1)
    };
    let (found, coverage) = World::new([blocks(0..10), blocks(0..10)]).find(options);
    assert_eq!(
        (coverage.indexed_blocks, coverage.memory_blocks_dropped),
        (15, 5)
    );
    // What is indexed still leads to the rest.
    assert_eq!((matched(&found), coverage.matches_dropped), (10, 0));
    // Ten ranges of one block don't fit in three entries.
    let alternate = |tag| blocks((0..20).map(|i| if i % 2 == 0 { i } else { tag + i }));
    let options = Options {
        max_entries: 3,
        ..options
    };
    let (found, coverage) = World::new([alternate(100), alternate(200)]).find(options);
    assert_eq!(
        (found, coverage.matches_dropped),
        (vec![], 0),
        "nothing linked"
    );
    let options = Options {
        policy: SamplingPolicy::new(1).unwrap(),
        max_entries: 21,
        ..options
    };
    // The files' 40 blocks overfill the index, but block 0 of both is in it.
    let (_, coverage) = World::new([alternate(100), alternate(200)]).find(options);
    assert_eq!(coverage.matches_dropped, 0);
}

/// A file sharing one block with each of many others can't cost more than its
/// allowance.
#[test]
fn work_is_bounded_per_file_and_counted() {
    let len = 64;
    let shared = |f: u32| blocks((0..len).map(|i| if i == f { i } else { 1000 * (f + 1) + i }));
    let mut files: Vec<_> = (0..len).map(shared).collect();
    files.push(blocks(0..len));
    let (_, coverage) = World::new(files).find(options(1));
    assert!(coverage.diagonals_cut_short > 0, "{coverage:?}");
    assert!(coverage.steps <= STEPS_PER_BLOCK * u64::from(len));
}

/// Nor can one long match that goes on across ever more holes.
#[test]
fn work_within_a_match_is_bounded_by_written_blocks() {
    let mut sparse = blocks(0..300);
    for i in 0..200 {
        sparse.extend([BlockHash::Unwritten; 290]);
        sparse.push(data(1000 + i));
    }
    let (found, coverage) = World::new([sparse.clone(), sparse]).find(options(1));
    let spent = (coverage.steps, coverage.diagonals_cut_short);
    assert_eq!(spent, (500 * STEPS_PER_BLOCK, 1));
    assert!(matched(&found) >= 300);
}

#[test]
fn a_file_that_fails_takes_only_its_own_matches_along() {
    for lookup in [false, true] {
        let mut w = World::new(vec![blocks(0..40); 4]);
        if lookup {
            w.bad_lookup.insert(1);
        } else {
            w.bad_stream.insert(1);
        }
        let (found, _) = w.find(options(32));
        let files: BTreeSet<usize> = (found.iter())
            .flat_map(|c| c.members().map(|m| m.file.0))
            .collect();
        assert_eq!(files, BTreeSet::from([0, 2, 3]), "{lookup}");
    }
}

#[test]
fn invalid_input_and_fatal_errors_deliver_no_candidates() {
    let w = || World::new([blocks([2]), blocks([2])]);
    let input = |infos: &[FileInfo], options| {
        let result = find(infos, options, &mut w(), |_| panic!());
        assert!(matches!(result, Err(Error::Input(_))), "{result:?}");
    };
    let infos = w().infos;
    input(&infos, options(0));
    input(&[infos[0], infos[0]], options(1));
    for size in [0, 2 * BLOCK, u64::MAX] {
        input(&[FileInfo { size, ..infos[0] }], options(1));
    }
    let mut fatal = w();
    fatal.fatal = true;
    let result = find(&infos, options(1), &mut fatal, |_| panic!());
    assert!(matches!(result, Err(Error::Source("visit"))));
}

fn class() -> Candidate {
    let pos = |file, offset| FilePos {
        file: FileId(file),
        offset,
    };
    Candidate {
        members: vec![pos(0, 0), pos(1, 2 * BLOCK), pos(2, BLOCK)],
        len: 2 * BLOCK + 10,
    }
}

#[test]
fn only_matching_digests_confirm() {
    let differs = confirm(class(), |m, _| Ok::<_, ()>([m.file.0 as u8; 32]));
    assert!(differs.unwrap().is_none());
    assert!(confirm(class(), |_, _| Err::<[u8; 32], _>("changed")).is_err());
    let equal = confirm(class(), |_, _| Ok::<_, ()>([1; 32])).unwrap();
    let run = equal.unwrap().into_equal_run();
    assert_eq!(run.members, class().members().collect::<Vec<_>>());
    assert_eq!(run.len, class().len_bytes());
}

#[test]
fn retain_and_slice_keep_the_equal_run_shape() {
    let class = class();
    // Subsets: two or more members, in order.
    let kept = class.retain(|m| m.file != FileId(1)).unwrap();
    assert_eq!(kept.members().map(|m| m.file.0).collect::<Vec<_>>(), [0, 2]);
    assert!(class.retain(|m| m.file == FileId(1)).is_none());
    assert_eq!(class.retain(|_| true).unwrap(), class);
    // Slices: aligned starts; unaligned lengths only at the class's end.
    let tail = class.slice(2 * BLOCK, 10, BLOCK).unwrap();
    assert_eq!(tail.len_bytes(), 10);
    let offsets: Vec<u64> = tail.members().map(|m| m.offset / BLOCK).collect();
    assert_eq!(offsets, [2, 4, 3]);
    assert_eq!(class.slice(0, BLOCK, BLOCK).unwrap().len_bytes(), BLOCK);
    for (start, len) in [
        (0, 0),
        (1, BLOCK),
        (0, 10),
        (2 * BLOCK, 9),
        (2 * BLOCK, BLOCK),
        (3 * BLOCK, 1),
        (u64::MAX, 2),
    ] {
        assert!(class.slice(start, len, BLOCK).is_none(), "{start}+{len}");
    }
}

#[test]
fn a_policy_is_versioned_and_sized_to_half_the_budget() {
    let budget = IndexBudget::new(1000, 200 * BYTES_PER_ENTRY).unwrap();
    assert_eq!((budget.max_entries, budget.policy.modulus()), (200, 16));
    let encoded = serde_json::to_string(&budget.policy).unwrap();
    assert_eq!(encoded, r#"{"version":7,"modulus":16}"#);
    let decoded = serde_json::from_str::<SamplingPolicy>(&encoded).unwrap();
    assert_eq!(decoded, budget.policy);
    for encoded in [
        r#"{"version":6,"modulus":16}"#,
        r#"{"version":7,"modulus":3}"#,
        r#"{"version":7,"modulus":0}"#,
    ] {
        assert!(serde_json::from_str::<SamplingPolicy>(encoded).is_err());
    }
    assert!(IndexBudget::new(1, 2 * BYTES_PER_ENTRY - 1).is_err());
    assert!(IndexBudget::new(u64::MAX, 2 * BYTES_PER_ENTRY).is_err());
    let policy = SamplingPolicy::new(4).unwrap();
    assert_eq!(policy.ideal_hit_probability(0), 0.0);
    assert!((policy.ideal_hit_probability(3) - (1.0 - 0.75f64.powi(3))).abs() < 1e-15);
}

/// Another sample would need another policy version.
#[test]
fn the_sample_is_pinned() {
    let policy = SamplingPolicy::new(8).unwrap();
    let sampled = |v: &u32| policy.samples(Checksum::from_stored(&v.to_le_bytes()));
    let sampled: Vec<u32> = (0..64).filter(sampled).collect();
    assert_eq!(sampled, [4, 9, 22, 34, 36, 41, 45, 52]);
}

/// Peak resident memory per index entry, of two equal files, or with
/// `SHAPE=edits`, two of which every other block differs: as many ranges are
/// kept as blocks are equal. Run each alone:
/// `SHAPE=edits cargo test --release --lib bytes_per_entry -- --ignored --nocapture`.
#[test]
#[ignore = "measurement"]
fn bytes_per_entry_measurement() {
    let peak = || {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let line = status.lines().find(|l| l.starts_with("VmHWM:")).unwrap();
        let kib = line.split_whitespace().nth(1).unwrap();
        kib.parse::<usize>().unwrap() * 1024
    };
    struct Two {
        edits: bool,
    }
    impl BlockSource for Two {
        type Error = ();
        fn visit(
            &mut self,
            file: FileInfo,
            each: &mut dyn FnMut(HashSpan),
        ) -> Result<(), ReadError<()>> {
            for i in 0..file.size / BLOCK {
                let hash = self.block(file.id, i)?;
                each(HashSpan { hash, blocks: 1 });
            }
            Ok(())
        }
        fn block(&mut self, file: FileId, i: u64) -> Result<BlockHash, ReadError<()>> {
            let differs = self.edits && !i.is_multiple_of(2);
            Ok(data(
                i as u32
                    + if differs {
                        (file.0 as u32 + 1) << 28
                    } else {
                        0
                    },
            ))
        }
    }
    let edits = std::env::var("SHAPE").is_ok_and(|s| s == "edits");
    let size = (4 << 20) * BLOCK;
    let files = [0, 1].map(|id| FileInfo {
        id: FileId(id),
        size,
        compat: COMPAT,
    });
    let options = Options {
        max_entries: 2 * (4 << 20),
        ..options(32)
    };
    let before = peak();
    let coverage = find(&files, options, &mut Two { edits }, |_| ()).unwrap();
    let grown = peak() - before;
    println!(
        "{coverage:?}\n{grown} B, {} B/entry",
        grown / coverage.indexed_blocks as usize
    );
}

/// Memory for ranges is limited while a match is being walked, too: what fits
/// is kept.
#[test]
fn a_match_of_many_ranges_is_cut_to_the_room_left() {
    // Zeros aren't indexed: one entry per file leads to 51 ranges.
    let mut holey = blocks([7]);
    for _ in 0..50 {
        holey.extend([BlockHash::Unwritten, BlockHash::Zero]);
    }
    let bounded = Options {
        max_entries: 2,
        ..options(1)
    };
    let (found, coverage) = World::new([holey.clone(), holey]).find(bounded);
    // Two ranges fit; of their classes, of two members each, one does.
    assert_eq!((matched(&found), coverage.matches_dropped), (1, 2));
    assert!(coverage.steps < 10, "{coverage:?}");
}

/// Each file's last block equals the next one's first, and all are as large as
/// files get.
#[test]
fn positions_in_a_long_chain_of_huge_files_add_up() {
    let far = (i64::MAX as u64 / BLOCK - 1) as i64;
    let files: Vec<FileInfo> = (0..5000)
        .map(|i| FileInfo {
            id: FileId(i),
            size: (far as u64 + 1) * BLOCK,
            compat: COMPAT,
        })
        .collect();
    let matches = (1..files.len())
        .map(|b| walk::Match {
            a: b - 1,
            b,
            delta: -far,
            equal: 1,
            segments: std::iter::once(far as u64..far as u64 + 1).collect(),
        })
        .collect();
    let mut found = Vec::new();
    classes::emit(&files, matches, BLOCK, |c| found.push(c));
    assert_eq!(found.len(), files.len() - 1);
    for class in found {
        let members: Vec<FilePos> = class.members().collect();
        let [end, start] = members[..] else {
            panic!("{members:?}")
        };
        assert_eq!((end.offset, start.offset), (far as u64 * BLOCK, 0));
        assert_eq!(end.file.0 + 1, start.file.0);
    }
}

/// What a full index drops isn't blamed on memory if a cap drops it anyway,
/// and a file that fails while it is read leaves no counts.
#[test]
fn drops_are_counted_by_their_cause() {
    let full = |n| Options {
        max_entries: n,
        ..options(1)
    };
    let mut repeats = blocks([7; 8]);
    repeats.push(BlockHash::Unwritten);
    repeats.extend(blocks([7; 50]));
    let (_, coverage) = World::new([repeats]).find(full(8));
    let dropped = |c: &Coverage| (c.common_blocks_dropped, c.memory_blocks_dropped);
    assert_eq!(dropped(&coverage), (50, 0));

    let mut w = World::new([blocks(0..8), blocks(0..8)]);
    w.bad_stream.insert(1);
    let (_, coverage) = w.find(full(8));
    assert_eq!(dropped(&coverage), (0, 0));
}
