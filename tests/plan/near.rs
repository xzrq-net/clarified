//! Near-copies of one allocation, which is what copying is for: random worlds
//! seldom have any.

use clarified::plan::{AllocId, Role, Source, plan_with_copies};
use proptest::prelude::*;
use proptest::strategy::ValueTree;
use proptest::test_runner::TestRunner;

use crate::sim::check_copies;
use crate::world::{Ext, World, data, owner};

/// Where a copy differs: per mille of the length, and for how many blocks.
type Edits = Vec<(u64, u64)>;

#[derive(Clone, Debug)]
struct Near {
    /// 4, 16 or 64 KiB.
    block: u8,
    blocks: u64,
    /// Per copy: where it differs (per mille of the length, and for how many
    /// blocks), its first and last block (per mille), and whether it may be remapped.
    copies: Vec<(Edits, u64, u64, bool)>,
    /// Per file that references the original: its first and last block (per
    /// mille), what its last block lacks, whether it is a snapshot of the one
    /// before, and where it is cut in two, with a hole between.
    files: Vec<(u64, u64, u64, bool, Option<u64>)>,
    /// The shortest run that is known, in blocks.
    least: u64,
}

fn near() -> impl Strategy<Value = Near> {
    let edits = prop::collection::vec((0..1000u64, 1..4u64), 0..5);
    let copy = (edits, 0..300u64, 700..=1000u64, prop::bool::weighted(0.3));
    let tail = prop_oneof![2 => Just(0u64), 1 => 1..3u64];
    let cut = prop::option::weighted(0.3, 0..1000u64);
    let file = (0..400u64, 600..=1000u64, tail, any::<bool>(), cut);
    (
        0..3u8,
        8..97u64,
        prop::collection::vec(copy, 1..4),
        prop::collection::vec(file, 1..4),
        1..5u64,
    )
        .prop_map(|(block, blocks, copies, files, least)| Near {
            block,
            blocks,
            copies,
            files,
            least,
        })
}

/// A file as the blocks of content that it has, `None` for a hole.
type Contents = Vec<Option<u32>>;

fn build(spec: &Near) -> World {
    let mut w = World::with_block_size(4096 << (2 * spec.block));
    let (bs, n) = (w.bs(), spec.blocks);
    let part = |at: u64| at * n / 1000;
    let original: Vec<u32> = (1..=n as u32).collect();
    let x = w.plain(&original);
    let mut files: Vec<(clarified::plan::FileId, Contents, bool)> = Vec::new();
    let mut inode = 0;
    for &(from, to, lacks, snapshot, cut) in &spec.files {
        let (from, to) = (part(from), part(to).max(part(from) + 1));
        let mut exts: Vec<Ext> = Vec::new();
        let mut has: Contents = Vec::new();
        match cut.map(|c| from + c * (to - from) / 1000) {
            Some(c) if c > from => {
                exts.push(data(0, c - from, x, from));
                exts.push(data(c - from + 1, to - c, x, c));
                has.extend((from..c).map(|i| Some(original[i as usize])));
                has.push(None);
                has.extend((c..to).map(|i| Some(original[i as usize])));
            }
            _ => {
                exts.push(data(0, to - from, x, from));
                has.extend((from..to).map(|i| Some(original[i as usize])));
            }
        }
        let size = has.len() as u64 * bs - lacks;
        let f = w.file(size, Role::Both, owner(0), &exts);
        if snapshot && !files.is_empty() {
            w.model.files[f.0].inode = inode;
        }
        inode = w.model.files[f.0].inode;
        files.push((f, has, lacks != 0));
    }
    for (c, (edits, from, to, both)) in spec.copies.iter().enumerate() {
        let mut content = original.clone();
        for (e, &(at, len)) in edits.iter().enumerate() {
            for i in part(at)..(part(at) + len).min(n) {
                content[i as usize] = 1000 * (1 + c as u32) + 100 * e as u32 + i as u32;
            }
        }
        let content = &content[part(*from) as usize..part(*to).max(part(*from) + 1) as usize];
        let y = w.plain(content);
        let len = content.len() as u64;
        let role = if *both { Role::Both } else { Role::SourceOnly };
        let f = w.file(len * bs, role, owner(0), &[data(0, len, y, 0)]);
        files.push((f, content.iter().copied().map(Some).collect(), false));
    }
    // Every equal stretch of at least `least` blocks, but for partial blocks.
    for (i, (f, a, a_short)) in files.iter().enumerate() {
        for (g, b, b_short) in &files[..i] {
            let whole = |v: &Contents, short: bool| v.len() - usize::from(short);
            let (al, bl) = (whole(a, *a_short), whole(b, *b_short));
            for shift in -(bl as i64)..al as i64 {
                let (mut p, mut q) = (shift.max(0) as usize, (-shift).max(0) as usize);
                let mut run = 0;
                while p <= al && q <= bl {
                    if p < al && q < bl && a[p].is_some() && a[p] == b[q] {
                        run += 1;
                    } else {
                        if run as u64 >= spec.least {
                            w.equal(*f, (p - run) as u64, *g, (q - run) as u64, run as u64);
                        }
                        run = 0;
                    }
                    (p, q) = (p + 1, q + 1);
                }
            }
        }
    }
    w
}

proptest! {
    #![proptest_config(ProptestConfig { cases: ProptestConfig::default().cases.max(2000), ..ProptestConfig::default() })]

    #[test]
    fn near_copies_are_valid_and_a_fixed_point(spec in near()) {
        check_copies(&build(&spec));
    }
}

/// The generator reaches what it is for.
#[test]
fn near_copies_exercise_copying() {
    let mut runner = TestRunner::deterministic();
    let mut seen = std::collections::BTreeMap::<&str, u32>::new();
    let worlds = 3000;
    for _ in 0..worlds {
        let spec = near().new_tree(&mut runner).unwrap().current();
        let w = build(&spec);
        let p = plan_with_copies(&w.model()).unwrap();
        let mut hit = |what, is: bool| *seen.entry(what).or_default() += u32::from(is);
        let copying: Vec<_> = p.groups.iter().filter(|g| g.written_bytes > 0).collect();
        hit("copies", !copying.is_empty());
        for g in copying {
            let copies = g.copies();
            let allocs: std::collections::BTreeSet<AllocId> =
                copies.iter().map(|c| c.alloc).collect();
            let scratch = g.actions.iter().filter(|a| a.src == Source::Scratch);
            let redirected: u64 = scratch.map(|a| a.len.next_multiple_of(w.bs())).sum();
            hit("several intervals", allocs.len() > 1);
            hit("several reads of one", allocs.len() < copies.len());
            hit(
                "partial last block",
                copies.iter().any(|c| c.len % w.bs() != 0),
            );
            hit("several references", redirected > g.written_bytes);
            hit("blocks of 4 KiB", w.bs() == 4096);
        }
    }
    eprintln!("{worlds} worlds: {seen:?}");
    assert!(seen["copies"] > worlds / 5, "{seen:?}");
    assert!(seen.values().all(|&n| n > worlds / 200), "{seen:?}");
}
