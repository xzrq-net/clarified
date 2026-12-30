//! `find` against brute force on small worlds, and one case per rule and
//! bound of the module docs.
use super::pick::{Picker, key, most_of};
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

    fn find(&mut self, options: Options) -> (Vec<Match>, Coverage) {
        let infos = self.infos.clone();
        let mut found = Vec::new();
        let coverage = find(&infos, options, self, |c| found.push(c)).unwrap();
        assert_eq!(coverage.matches, found.len() as u64);
        self.check(&found, coverage.diagonals_cut_short == 0);
        (found, coverage)
    }

    /// Every match is one the planner takes (`EqualRun`), of equal blocks, and
    /// if `whole`, can't be longer.
    fn check(&self, found: &[Match], whole: bool) {
        let infos: BTreeMap<FileId, FileInfo> = self.infos.iter().map(|f| (f.id, *f)).collect();
        for &Match { a, b, len } in found {
            assert!(a < b && len > 0);
            let (x, y) = (&infos[&a.file], &infos[&b.file]);
            assert_eq!(x.compat, y.compat);
            let (ends, sizes) = ([a.offset + len, b.offset + len], [x.size, y.size]);
            assert!(a.offset.is_multiple_of(BLOCK) && b.offset.is_multiple_of(BLOCK));
            assert!(ends[0] <= sizes[0] && ends[1] <= sizes[1]);
            assert!(len.is_multiple_of(BLOCK) || ends == sizes);
            let equal = |i: i64| {
                let at = |p: FilePos, size| {
                    let block = u64::try_from((p.offset / BLOCK) as i64 + i).ok()?;
                    let hash = *self.content[p.file.0].get(block as usize)?;
                    Some((hash, visible(size, block, BLOCK)))
                };
                let (x, y) = (at(a, x.size), at(b, y.size));
                x == y && x.is_some_and(|x| x.0 != BlockHash::Unwritten)
            };
            let blocks = len.div_ceil(BLOCK) as i64;
            assert!((0..blocks).all(equal));
            assert!(!whole || !equal(-1) && !equal(blocks));
        }
    }
}

impl BlockSource for World {
    type Error = &'static str;
    fn window(
        &mut self,
        file: FileId,
        window: u64,
        into: &mut Vec<BlockHash>,
    ) -> Result<(), ReadError<Self::Error>> {
        if self.fatal {
            return Err(ReadError::Fatal("window"));
        }
        let content = &self.content[file.0];
        let start = (window * WINDOW) as usize;
        let end = content.len().min(start + WINDOW as usize);
        into.extend(&content[start..end]);
        if self.bad_lookup.contains(&file.0) {
            return Err(ReadError::File(FileIssue::Changed));
        }
        Ok(())
    }
}

/// The whole of it, over files that can be streamed too: `None` from a file
/// that can't.
trait Streams: BlockSource {
    fn stream(&self, file: FileInfo) -> Option<Vec<HashSpan>>;
}

impl Streams for World {
    fn stream(&self, file: FileInfo) -> Option<Vec<HashSpan>> {
        let same = |same: &[BlockHash]| HashSpan {
            hash: same[0],
            blocks: same.len() as u64,
        };
        let spans = self.content[file.id.0].chunk_by(|x, y| x == y).map(same);
        (!self.bad_stream.contains(&file.id.0)).then(|| spans.collect())
    }
}

fn find<S: Streams>(
    files: &[FileInfo],
    options: Options,
    source: &mut S,
    emit: impl FnMut(Match),
) -> Result<Coverage, Error<S::Error>> {
    let mut matcher = Matcher::new(options)?;
    for &file in files {
        if let Some(sample) = sample(source, file, options) {
            matcher.add(sample?)?;
        }
    }
    matcher.index()?.find(source, emit)
}

/// The sample of `file`, if it can be streamed.
fn sample<S: Streams>(
    source: &S,
    file: FileInfo,
    options: Options,
) -> Option<Result<Sample, InvalidInput>> {
    let mut sampler = Sampler::new(file, options);
    let spans = source.stream(file)?;
    spans.into_iter().for_each(|span| sampler.push(span));
    Some(sampler.finish())
}

/// Matches of `min_blocks` blocks up, and room for the index they take.
fn options(min_blocks: u64) -> Options {
    Options {
        block_size: BLOCK,
        min_size: min_blocks * BLOCK,
        stretch: stretch(0, min_blocks, 0),
        max_entries: 1 << 20,
    }
}

/// The (key, block) that [`Picker`] picks of a file, one stretch at a time.
fn picked(file: &[BlockHash], stretch: u64) -> BTreeSet<(u64, u64)> {
    let mut picker = Picker::new(stretch);
    let mut picked = BTreeSet::new();
    for (i, hash) in (0..).zip(file) {
        match hash {
            BlockHash::Data(hash) => picked.extend(picker.block(i, *hash)),
            BlockHash::Unwritten => picker.gap(),
        }
    }
    picked
}

/// What it should pick.
fn lowest(file: &[BlockHash], stretch: u64) -> BTreeSet<(u64, u64)> {
    let pair = |i: usize| match (file[i], file[i + 1]) {
        (BlockHash::Data(a), BlockHash::Data(b)) if a != b => Some((key(a, b), i as u64)),
        _ => None,
    };
    (0..(file.len() + 1).saturating_sub(stretch as usize))
        .map(|first| first..first + stretch as usize)
        .filter(|stretch| !file[stretch.clone()].contains(&BlockHash::Unwritten))
        .filter_map(|stretch| {
            let pairs = (stretch.start..stretch.end - 1).filter_map(pair);
            pairs.min_by_key(|&(key, at)| (key, std::cmp::Reverse(at)))
        })
        .collect()
}

/// Block pairs (file, block, file, block), lower first, that are matched.
fn pairs(found: &[Match]) -> BTreeSet<(usize, u64, usize, u64)> {
    let mut out = BTreeSet::new();
    for &Match { a, b, len } in found {
        let blocks = 0..len.div_ceil(BLOCK);
        out.extend(blocks.map(|k| {
            (
                a.file.0,
                a.offset / BLOCK + k,
                b.file.0,
                b.offset / BLOCK + k,
            )
        }));
    }
    out
}

/// Blocks of file 1 with an equal in file 0.
fn matched(found: &[Match]) -> usize {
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
    /// Whatever the content, caps, stretch and failures: matches are equal, whole
    /// and long enough (`World::check`), work is bounded, and the files' order
    /// doesn't matter.
    #[test]
    fn matches_are_sound(
        files in prop::collection::vec(
            (prop::collection::vec(any_block(), 1..40), 0..2u64, any::<bool>()), 1..6),
        min_blocks in 1..5u64,
        longer in 0..5u64,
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
        let mut options = Options { max_entries, ..options(min_blocks) };
        options.stretch += longer;
        let (found, coverage) = w.find(options);
        for m in &found {
            prop_assert!(m.len >= options.min_size);
            for file in [m.a.file.0, m.b.file.0] {
                prop_assert!(!w.bad_stream.contains(&file) && !w.bad_lookup.contains(&file));
            }
        }
        prop_assert!(coverage.steps <= STEPS_PER_BLOCK * coverage.written_blocks);
        prop_assert!(found.len() * ENTRIES_PER_MATCH <= max_entries);
        prop_assert_eq!(found.iter().collect::<BTreeSet<_>>().len(), found.len());
        w.infos.reverse();
        prop_assert_eq!(w.find(options), (found, coverage));
    }

    /// The promise of the index: two files with an equal stretch of written
    /// blocks, wherever it is in each, have the same block of it picked, unless
    /// it is one block repeated.
    #[test]
    fn equal_stretches_have_a_picked_block_in_common(
        around in prop::array::uniform4(prop::collection::vec(any_block(), 0..12)),
        shared in prop::collection::vec(0..4u32, 2..40),
        stretch in 2..12u64,
    ) {
        let [a, b, c, d] = around;
        let shared = blocks(shared);
        let files = [[a, shared.clone(), b].concat(), [c, shared, d].concat()];
        let picked = files.each_ref().map(|file| picked(file, stretch));
        let stretch = stretch as usize;
        for (i, x) in files[0].windows(stretch).enumerate() {
            for (j, y) in files[1].windows(stretch).enumerate() {
                if x != y || x.contains(&BlockHash::Unwritten) || x.iter().all(|h| *h == x[0]) {
                    continue;
                }
                let common = picked[0].iter().any(|&(key, at)| {
                    let within = (at as usize).checked_sub(i).filter(|k| k + 1 < stretch);
                    within.is_some_and(|k| picked[1].contains(&(key, (j + k) as u64)))
                });
                prop_assert!(common, "{i} {j}");
            }
        }
    }

    /// The lowest pair of each stretch is picked, and whatever a longer stretch
    /// picks, a shorter one does.
    #[test]
    fn a_shorter_stretch_only_adds(
        file in prop::collection::vec(any_block(), 1..60),
        stretch in 2..12u64,
        shorter in 2..12u64,
    ) {
        let (long, short) = (stretch.max(shorter), stretch.min(shorter));
        prop_assert_eq!(picked(&file, long), lowest(&file, long));
        prop_assert!(picked(&file, long).is_subset(&picked(&file, short)));
    }

    /// With no content repeated within a file, two files are matched in exactly
    /// the ranges that are long enough.
    #[test]
    fn two_files_match_completely(a in pieces(), b in pieces(), min_blocks in 2..12usize) {
        let mut expected = BTreeSet::new();
        for i in 0..a.len() {
            for j in 0..b.len() {
                let equal = |k: &usize| a.get(i + k) == b.get(j + k) && i + k < a.len();
                let begins = i == 0 || j == 0 || a[i - 1] != b[j - 1];
                let len = (0..).take_while(equal).count();
                if begins && len >= min_blocks {
                    expected.extend((0..len).map(|k| (0, (i + k) as u64, 1, (j + k) as u64)));
                }
            }
        }
        let (found, _) = World::new([a, b]).find(options(min_blocks as u64));
        prop_assert_eq!(pairs(&found), expected);
    }
}

/// A match ends where the files differ: what follows counts on its own.
#[test]
fn min_size_is_of_one_range() {
    let a = blocks(0..64);
    let mut b = a.clone();
    b[20] = data(100);
    b[31] = BlockHash::Unwritten;
    let mut w = World::new([a, b]);
    for (min_blocks, expected) in [(10, 62), (11, 52), (21, 32), (33, 0)] {
        let (found, _) = w.find(options(min_blocks));
        assert_eq!(matched(&found), expected, "{min_blocks}");
    }
}

/// An index too small for every stretch of `min_size` finds the longer matches,
/// and keeps shorter ones that it comes by.
#[test]
fn a_longer_stretch_misses_short_matches_only() {
    let own = |n: u32| blocks((0..40).map(|i| n + i));
    let shared = |i: u32, len: u32| blocks((0..len).map(|k| 1000 * i + k));
    let file = |tag: u32| {
        let part = |i: u32| {
            let len = if i.is_multiple_of(2) { 8 } else { 64 };
            [own(tag + 100 * i), shared(i, len)].concat()
        };
        (100..200).flat_map(part).collect::<Vec<_>>()
    };
    let options = Options {
        stretch: 64,
        ..options(8)
    };
    let (found, _) = World::new([file(1 << 20), file(1 << 21)]).find(options);
    let of = |blocks: u64| found.iter().filter(|m| m.len == blocks * BLOCK).count();
    assert_eq!(of(64), 50);
    assert!((1..50).contains(&of(8)), "{}", of(8));
    assert_eq!(of(64) + of(8), found.len());
}

/// Zeros, or any one block repeated, are only matched along with others.
#[test]
fn a_repeated_block_is_not_indexed() {
    let run = |before: u32| [blocks([before]), blocks([0; 40]), blocks([before + 1])].concat();
    let (found, coverage) = World::new([run(1), run(3)]).find(options(32));
    assert_eq!((found, coverage.indexed_blocks), (vec![], 4));
    let (found, _) = World::new([run(1), run(1)]).find(options(32));
    assert_eq!(matched(&found), 42);
}

#[test]
fn a_partial_last_block_matches_one_of_its_length() {
    let mut w = World::new([blocks(0..3), blocks(0..3), blocks(0..4)]);
    w.infos[0].size -= 96;
    w.infos[1].size -= 96;
    let (found, _) = w.find(options(2));
    let tail = (0, 2, 1, 2);
    assert!(pairs(&found).contains(&tail));
    // File 2 continues where they end: its block 2 is a whole one.
    assert!(!pairs(&found).iter().any(|p| p.2 == 2 && p.3 >= 2));
    assert!(pairs(&found).contains(&(0, 1, 2, 1)));
}

/// Two files as large as they get, one ending in the two blocks that the other
/// starts with.
#[test]
fn holes_match_nothing_and_cost_nothing() {
    const BLOCKS: u64 = i64::MAX as u64 / BLOCK;
    struct Sparse;
    impl Sparse {
        fn data(file: FileId) -> u64 {
            [BLOCKS - 2, 0][file.0]
        }
    }
    impl BlockSource for Sparse {
        type Error = ();
        fn window(
            &mut self,
            file: FileId,
            window: u64,
            into: &mut Vec<BlockHash>,
        ) -> Result<(), ReadError<()>> {
            let first = window * WINDOW;
            into.extend((first..BLOCKS.min(first + WINDOW)).map(|i| {
                match i.checked_sub(Sparse::data(file)) {
                    Some(i @ 0..2) => data(i as u32),
                    _ => BlockHash::Unwritten,
                }
            }));
            Ok(())
        }
    }
    impl Streams for Sparse {
        fn stream(&self, file: FileInfo) -> Option<Vec<HashSpan>> {
            let before = Sparse::data(file.id);
            let holes = |blocks| (BlockHash::Unwritten, blocks);
            let spans = [
                holes(before),
                (data(0), 1),
                (data(1), 1),
                holes(BLOCKS - 2 - before),
            ];
            Some(spans.map(|(hash, blocks)| HashSpan { hash, blocks }).into())
        }
    }
    let files = [0, 1].map(|id| FileInfo {
        id: FileId(id),
        size: BLOCKS * BLOCK,
        compat: COMPAT,
    });
    let mut found = Vec::new();
    let coverage = find(&files, options(2), &mut Sparse, |m| found.push(m)).unwrap();
    let at = |file, block| FilePos {
        file: FileId(file),
        offset: block * BLOCK,
    };
    let (a, b, len) = (at(0, BLOCKS - 2), at(1, 0), 2 * BLOCK);
    assert_eq!(found, [Match { a, b, len }]);
    assert!(coverage.steps < 10, "{coverage:?}");
}

#[test]
fn incompatible_files_are_not_matched() {
    let mut w = World::new(vec![blocks([2, 3]); 3]);
    w.infos[1].compat.owner = Some(1001);
    w.infos[2].compat.nodatasum = true;
    assert_eq!(w.find(options(2)).0, []);
}

#[test]
fn a_periodic_file_is_matched_with_itself() {
    let mut w = World::new([blocks((0..32).cycle().take(3200))]);
    let (found, coverage) = w.find(options(32));
    let later: BTreeSet<u64> = pairs(&found).iter().map(|p| p.3).collect();
    assert_eq!(later, (32..3200).collect());
    assert!(coverage.repeats_dropped > 0);
    // Matches that long would be 3169 blocks or more apart, and only multiples of
    // 32 are equal.
    assert_eq!(w.find(options(3169)).0, []);
}

/// One diverging file between others, even the first of the bucket, doesn't
/// hide that they are equal.
#[test]
fn a_decoy_does_not_hide_a_pair() {
    let copy = || blocks(0..40);
    let decoy = |tag: u32| blocks((0..40).map(|i| if i % 16 == 0 { tag + i } else { i }));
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

/// Every copy is linked, however many there are, and only repeats within a file are
/// capped.
#[test]
fn common_content_is_capped_per_file() {
    let copies = 5000;
    let (found, coverage) = World::new((0..copies).map(|_| blocks([7, 8]))).find(options(2));
    assert_eq!(coverage.repeats_dropped, 0);
    // Each but the first with that and with the one before it.
    assert_eq!(found.len(), 2 * copies - 3);
    let (_, coverage) = World::new([blocks([7, 8].repeat(50))]).find(options(2));
    let kept = 2 * PER_FILE_CAP as u64;
    assert_eq!(coverage.repeats_dropped, 99 - kept);
}

#[test]
fn a_full_index_is_counted() {
    let full = Options {
        max_entries: 15,
        ..options(2)
    };
    let (found, coverage) = World::new([blocks(0..10), blocks(0..10)]).find(full);
    assert_eq!(
        (coverage.indexed_blocks, coverage.memory_blocks_dropped),
        (15, 3)
    );
    // What is indexed still leads to the rest.
    assert_eq!((matched(&found), coverage.matches_dropped), (10, 0));
}

#[test]
fn matches_without_room_are_counted() {
    let full = Options {
        max_entries: 10,
        ..options(4)
    };
    let (found, coverage) = World::new(vec![blocks(0..4); 10]).find(full);
    assert_eq!(coverage.memory_blocks_dropped, 0);
    assert_eq!((found.len(), coverage.matches_dropped), (5, 12));
}

/// A file that shares most of its blocks with each of many others can't cost
/// more than its allowance. (Of a block `3 * i`, copy `i` is the last to have
/// it, so the file is linked with all of them.)
#[test]
fn work_is_bounded_per_file_and_counted() {
    let len = 1000;
    let copy = |f: u32| {
        let differs = |i: u32| i.is_multiple_of(3) && i < 3 * f;
        blocks((0..len).map(|i| if differs(i) { len * (f + 1) + i } else { i }))
    };
    let mut w = World::new((0..2 * STEPS_PER_BLOCK as u32).map(copy));
    let (_, before) = w.find(options(2));
    w = World::new(
        (0..2 * STEPS_PER_BLOCK as u32)
            .map(copy)
            .chain([blocks(0..len)]),
    );
    let (_, coverage) = w.find(options(2));
    assert!(coverage.diagonals_cut_short > before.diagonals_cut_short);
    assert_eq!(
        coverage.steps - before.steps,
        STEPS_PER_BLOCK * u64::from(len)
    );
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
            .flat_map(|m| [m.a.file.0, m.b.file.0])
            .collect();
        assert_eq!(files, BTreeSet::from([0, 2, 3]), "{lookup}");
    }
}

#[test]
fn invalid_input_and_fatal_errors_deliver_no_matches() {
    let w = || World::new([blocks([2, 3]), blocks([2, 3])]);
    let input = |infos: &[FileInfo], options| {
        let result = find(infos, options, &mut w(), |_| panic!());
        assert!(matches!(result, Err(Error::Input(_))), "{result:?}");
    };
    let infos = w().infos;
    input(&infos, options(0));
    for (min_size, stretch) in [(100, 2), (BLOCK, 1), (3 * BLOCK, 2)] {
        let options = Options {
            min_size,
            stretch,
            ..options(2)
        };
        input(&infos, options);
    }
    input(&[infos[0], infos[0]], options(2));
    for size in [0, BLOCK, 3 * BLOCK, u64::MAX] {
        input(&[FileInfo { size, ..infos[0] }], options(2));
    }
    let mut fatal = w();
    fatal.fatal = true;
    let result = find(&infos, options(2), &mut fatal, |_| panic!());
    assert!(matches!(result, Err(Error::Source("window"))));
}

#[test]
fn a_stretch_is_as_short_as_fits() {
    assert_eq!(stretch(0, 32, 800), 32);
    // Two blocks per stretch, in seven eighths of the entries.
    assert_eq!(stretch(700 * 16, 32, 800), 32);
    assert_eq!(stretch(700 * 16 + 1, 32, 800), 33);
    assert_eq!(stretch(700 * 1000, 32, 800), 2000);
    assert_eq!(stretch(0, 1, 800), 2);
    assert_eq!(stretch(u64::MAX, 32, 0), u64::MAX);
}

/// A change to what is picked shows here.
#[test]
fn what_is_picked_is_fixed() {
    let file = blocks(0..64);
    let picked: BTreeSet<u64> = picked(&file, 8).into_iter().map(|p| p.1).collect();
    let expected = [
        0, 6, 7, 10, 15, 16, 18, 20, 27, 28, 33, 38, 39, 41, 48, 49, 50, 55, 62,
    ];
    assert_eq!(picked, BTreeSet::from(expected));
}

/// Peak resident memory per index entry, of two equal files with every block
/// indexed, or with `SHAPE=edits`, two of which every third block differs: as
/// many matches are kept as fit. Run each alone:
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
    impl Two {
        fn block(&self, file: FileId, i: u64) -> BlockHash {
            let differs = self.edits && i.is_multiple_of(3);
            let tag = if differs { file.0 as u32 + 1 } else { 0 };
            data(i as u32 + (tag << 28))
        }
    }
    impl BlockSource for Two {
        type Error = ();
        fn window(
            &mut self,
            file: FileId,
            window: u64,
            into: &mut Vec<BlockHash>,
        ) -> Result<(), ReadError<()>> {
            let start = window * WINDOW;
            into.extend((start..start + WINDOW).map(|i| self.block(file, i)));
            Ok(())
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
        ..options(2)
    };
    let before = peak();
    let mut source = Two { edits };
    let mut matcher = Matcher::new(options).unwrap();
    for file in files {
        let mut sampler = Sampler::new(file, options);
        for i in 0..file.size / BLOCK {
            let hash = source.block(file.id, i);
            sampler.push(HashSpan { hash, blocks: 1 });
        }
        matcher.add(sampler.finish().unwrap()).unwrap();
    }
    let coverage = (matcher.index().unwrap())
        .find(&mut source, |_| ())
        .unwrap();
    let grown = peak() - before;
    println!(
        "{coverage:?}\n{grown} B, {} B/entry",
        grown / coverage.indexed_blocks as usize
    );
}

/// What a full index drops isn't blamed on memory if a cap drops it anyway,
/// and a file that fails while it is read leaves no counts.
#[test]
fn drops_are_counted_by_their_cause() {
    let full = |n| Options {
        max_entries: n,
        ..options(2)
    };
    let mut repeats = Vec::new();
    for _ in 0..58 {
        repeats.extend(blocks([7, 8]));
        repeats.push(BlockHash::Unwritten);
    }
    let (_, coverage) = World::new([repeats]).find(full(8));
    let dropped = |c: &Coverage| (c.repeats_dropped, c.memory_blocks_dropped);
    assert_eq!(dropped(&coverage), (50, 0));

    let mut w = World::new([blocks(0..9), blocks(0..9)]);
    w.bad_stream.insert(1);
    let (_, coverage) = w.find(full(8));
    assert_eq!(dropped(&coverage), (0, 0));
}

/// Files taken out again are matched with nothing, and change nothing for the
/// others.
#[test]
fn forgotten_files_are_not_matched() {
    let mut w = World::new([blocks(0..40), blocks(20..60), blocks(0..60)]);
    let mut matcher = Matcher::new(options(2)).unwrap();
    for &file in &w.infos {
        let sample = sample(&w, file, options(2)).unwrap();
        matcher.add(sample.unwrap()).unwrap();
    }
    let mut index = matcher.index().unwrap();
    index.forget([FileId(1), FileId(7)]);
    let mut found = Vec::new();
    let coverage = index.find(&mut w, |c| found.push(c)).unwrap();
    assert_eq!(
        (coverage.written_blocks, coverage.indexed_blocks),
        (100, 98)
    );
    assert_eq!(
        pairs(&found),
        (0..40).map(|i| (0, i, 2, i)).collect::<BTreeSet<_>>()
    );
}

/// A file made up to have every block picked gets several times its share of
/// the index, not all of it.
#[test]
fn no_file_fills_the_index() {
    let sum = |v: u32| Checksum::from_stored(&v.to_le_bytes());
    // Every pair's key is a little lower than that of the one before.
    let (mut crafted, mut last) = (vec![0], u64::MAX);
    while crafted.len() < 1024 {
        let from = sum(crafted[crafted.len() - 1]);
        let next = (0..4000).map(|i| 4000 * crafted.len() as u32 + i);
        let lower = next.filter(|&v| key(from, sum(v)) < last);
        let highest = lower.max_by_key(|&v| key(from, sum(v))).unwrap();
        last = key(from, sum(highest));
        crafted.push(highest);
    }
    let options = Options {
        stretch: 256,
        ..options(2)
    };
    let crafted = blocks(crafted);
    let most = most_of(1024, 256);
    // Holes don't earn it more.
    let holes = vec![BlockHash::Unwritten; 1 << 14];
    for file in [crafted.clone(), [holes, crafted].concat()] {
        let (_, coverage) = World::new([file]).find(options);
        assert_eq!(
            (coverage.indexed_blocks, coverage.repeats_dropped),
            (most, 1024 - 255 - most)
        );
    }
}

/// Files are sampled once each, under the options they are matched with.
#[test]
fn samples_that_contradict_are_refused() {
    let w = World::new([blocks([1, 2]), blocks([1, 2])]);
    let sample = |i: usize, options| sample(&w, w.infos[i], options).unwrap().unwrap();
    let mut matcher = Matcher::new(options(2)).unwrap();
    assert!(matcher.add(sample(0, options(3))).is_err());
    for i in [1, 0, 1] {
        assert_eq!(matcher.add(sample(i, options(2))), Ok(()));
    }
    assert!(matcher.index().is_err());
}

/// A file's blocks, whether streaming it fails, whether it is
/// forgotten later, and when its sample comes.
type Arrival = (Vec<Option<u32>>, bool, bool, u32);

fn arrivals() -> impl Strategy<Value = Vec<Arrival>> {
    let block = prop::option::weighted(0.8, 0u32..12);
    let file = (
        prop::collection::vec(block, 1..24),
        prop::bool::weighted(0.1),
        prop::bool::weighted(0.2),
        any::<u32>(),
    );
    prop::collection::vec(file, 1..12)
}

proptest! {
    /// Whatever order samples come in, the index is as if its files had come in
    /// the order of their ids, each taking what room those before it left.
    #[test]
    fn the_index_does_not_depend_on_the_order_of_samples(
        files in arrivals(),
        max_entries in 0usize..80,
        stretch in 2u64..5,
    ) {
        let block = |b: &Option<u32>| b.map_or(BlockHash::Unwritten, data);
        let mut w = World::new(files.iter().map(|f| f.0.iter().map(block).collect()));
        w.bad_stream = (0..files.len()).filter(|&i| files[i].1).collect();
        let options = Options {
            max_entries,
            stretch,
            ..options(2)
        };
        let gone: BTreeSet<FileId> =
            (0..files.len()).filter(|&i| files[i].2).map(FileId).collect();

        // The oracle: block by block, in order.
        let (mut kept, mut common, mut no_room) = (Vec::new(), 0, 0);
        for (i, content) in w.content.iter().enumerate() {
            let mut seen: BTreeMap<u64, usize> = BTreeMap::new();
            // A sample alone has no more room than the index.
            let mut room = max_entries;
            if w.bad_stream.contains(&i) {
                continue;
            }
            let mut blocks: Vec<(u64, u64)> = lowest(content, stretch).into_iter().collect();
            blocks.sort_unstable_by_key(|&(_, at)| at);
            for (key, at) in blocks {
                let copies = seen.entry(key).or_default();
                if *copies == PER_FILE_CAP {
                    common += 1;
                } else if room == 0 {
                    no_room += 1;
                } else {
                    room -= 1;
                    *copies += 1;
                    if kept.len() < max_entries {
                        kept.push((FileId(i), at));
                    } else {
                        no_room += 1;
                    }
                }
            }
        }
        kept.retain(|(file, _)| !gone.contains(file));

        let run = |w: &mut World, order: &[usize]| {
            let mut matcher = Matcher::new(options).unwrap();
            for &i in order {
                if let Some(sample) = sample(w, w.infos[i], options) {
                    matcher.add(sample.unwrap()).unwrap();
                }
            }
            let mut index = matcher.index().unwrap();
            index.forget(gone.iter().copied());
            let indexed = index.blocks();
            let mut found = Vec::new();
            let coverage = index.find(w, |c| found.push(c)).unwrap();
            (indexed, found, coverage)
        };
        let mut order: Vec<usize> = (0..files.len()).collect();
        let in_order = run(&mut w, &order);
        order.sort_by_key(|&i| files[i].3);
        let shuffled = run(&mut w, &order);
        prop_assert_eq!(&shuffled.0, &kept);
        prop_assert_eq!(shuffled.2.memory_blocks_dropped, no_room);
        prop_assert_eq!(shuffled.2.repeats_dropped, common);
        prop_assert_eq!(shuffled, in_order);
    }
}
