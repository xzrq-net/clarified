//! Property tests over small random worlds: few allocations, a 3-value
//! content alphabet so duplicates are common, shared and repeated
//! references, holes, prealloc (also past EOF), partial EOF blocks, copies of
//! earlier files in fresh allocations, source-only files, two compat classes,
//! every kind of census evidence, unknown sizes, and block sizes of 4, 16 and
//! 64 KiB (so the fragmentation bound's compressed allowance is exercised
//! beyond 2 pieces). Equal runs are a random subset of the true maximal
//! equal runs between two files (including runs over holes and prealloc,
//! which the planner must not use), plus whole-file classes of identical
//! files.

use clarified::plan::{
    AllocId, Census, CensusRef, EqualRun, Extent, ExtentKind, Model, Obstacle, Plan, Role, Source,
    Unretired, plan, plan_with_copies,
};
use proptest::prelude::*;
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, TestRunner};

use crate::sim::{check, check_copies, simulate};
use crate::world::{Block, Ext, Kind, World, block_maps, owner};

const CASES: u32 = 10_000;

#[derive(Clone, Debug)]
struct AllocSpec {
    content: Vec<u32>,
    size: u8,
    census: u8,
}

#[derive(Clone, Debug)]
struct FileSpec {
    /// (kind, allocation, allocation block, length), reduced modulo the
    /// actual ranges.
    segs: Vec<(u8, u8, u8, u8)>,
    past_eof: u8,
    tail: u16,
    source_only: bool,
    other_compat: bool,
    /// Even: copy an earlier file's content into new allocations instead.
    copy: u8,
}

#[derive(Clone, Debug)]
struct Spec {
    block_size: u8,
    allocs: Vec<AllocSpec>,
    files: Vec<FileSpec>,
    /// One in three: this many (mod 24) more copies of one file, all in one
    /// whole-file run, often past the planner's all-pairs limit.
    crowd: u8,
    /// Drives every other random decision, cyclically.
    choices: Vec<u8>,
}

fn spec() -> impl Strategy<Value = Spec> {
    let alloc = (
        prop::collection::vec(0u32..3, 1..=8),
        any::<u8>(),
        any::<u8>(),
    )
        .prop_map(|(content, size, census)| AllocSpec {
            content,
            size,
            census,
        });
    let file = (
        prop::collection::vec(any::<(u8, u8, u8, u8)>(), 1..=6),
        any::<u8>(),
        any::<u16>(),
        prop::bool::weighted(0.15),
        prop::bool::weighted(0.15),
        any::<u8>(),
    )
        .prop_map(
            |(segs, past_eof, tail, source_only, other_compat, copy)| FileSpec {
                segs,
                past_eof,
                tail,
                source_only,
                other_compat,
                copy,
            },
        );
    (
        any::<u8>(),
        prop::collection::vec(alloc, 1..=6),
        prop::collection::vec(file, 1..=6),
        any::<u8>(),
        prop::collection::vec(any::<u8>(), 1..64),
    )
        .prop_map(|(block_size, allocs, files, crowd, choices)| Spec {
            block_size,
            allocs,
            files,
            crowd,
            choices,
        })
}

struct Choices<'a> {
    v: &'a [u8],
    i: usize,
}

impl Choices<'_> {
    fn next(&mut self) -> u64 {
        let c = self.v[self.i % self.v.len()];
        self.i += 1;
        u64::from(c)
    }
}

fn census_kind(c: u64) -> Kind {
    match c % 16 {
        0 => Kind::Outside,
        1 => Kind::Stale,
        2 => Kind::Unknown,
        3 | 4 => Kind::Asserted,
        5 => Kind::Unidentified,
        _ => Kind::Complete,
    }
}

fn build(spec: &Spec) -> World {
    // Of the larger sizes, a few blocks are enough to allow another piece.
    let bs = [4096, 16384, 65536, 65536][usize::from(spec.block_size % 4)];
    let mut w = World::with_block_size(bs);
    w.model.node_size = [bs, 4 * bs][usize::from(spec.crowd % 2)];
    for a in &spec.allocs {
        let n = a.content.len() as u64;
        let disk = match a.size % 4 {
            0 | 1 => Some(n * bs),
            2 => Some(n.div_ceil(2) * bs), // compressed
            _ => None,
        };
        w.alloc(&a.content, disk, census_kind(u64::from(a.census)));
    }
    let mut ch = Choices {
        v: &spec.choices,
        i: 0,
    };
    for (i, f) in spec.files.iter().enumerate() {
        let role = if f.source_only {
            Role::SourceOnly
        } else {
            Role::Both
        };
        let compat = owner(u32::from(f.other_compat));
        if f.copy % 2 == 0 && i > 0 {
            let (size, exts) = copy_layout(&mut w, usize::from(f.copy / 2) % i, &mut ch);
            let copy = w.file(size, role, compat, &exts);
            // The same inode in a snapshot, for one in two.
            if ch.next().is_multiple_of(2) {
                w.model.files[copy.0].inode = w.model.files[usize::from(f.copy / 2) % i].inode;
            }
            continue;
        }
        let mut exts: Vec<Ext> = Vec::new();
        let mut pos = 0;
        for &(kind, alloc, off, len) in &f.segs {
            if kind % 4 == 0 {
                pos += 1 + u64::from(len % 3); // hole
                continue;
            }
            let a = usize::from(alloc) % spec.allocs.len();
            let an = w.content[a].len() as u64;
            let off = u64::from(off) % an;
            let len = (1 + u64::from(len % 6)).min(an - off);
            let kind = if kind % 4 == 1 {
                ExtentKind::Prealloc
            } else {
                ExtentKind::Data
            };
            exts.push((pos, len, kind, AllocId(a), off));
            pos += len;
        }
        let eof_blocks = pos - u64::from(f.past_eof % 3).min(pos);
        let cut = [0, 0, bs / 4, bs - 1][usize::from(f.tail % 4)];
        let size = if eof_blocks == 0 {
            0
        } else {
            eof_blocks * bs - cut
        };
        w.file(size, role, compat, &exts);
    }
    add_runs(&mut w, &mut ch);
    add_crowd(&mut w, spec.crowd, &mut ch);
    w
}

/// Copies of one nonempty file (reflinking some of its data, or in new
/// allocations; some source-only), and runs over all of them: one over the
/// whole files, or adjacent ones over consecutive chunks.
fn add_crowd(w: &mut World, crowd: u8, ch: &mut Choices) {
    let nonempty: Vec<usize> = (0..w.model.files.len())
        .filter(|&f| w.model.files[f].size > 0)
        .collect();
    if !crowd.is_multiple_of(3) || nonempty.is_empty() {
        return;
    }
    let base = nonempty[usize::from(crowd / 3) % nonempty.len()];
    let compat = w.model.files[base].compat;
    let mut members = vec![clarified::plan::FileId(base)];
    for _ in 0..8 + crowd % 64 {
        // One in four: the last one again, in a snapshot.
        if ch.next().is_multiple_of(4) {
            let last = w.model.files[members[members.len() - 1].0].clone();
            w.model.files.push(last);
            members.push(clarified::plan::FileId(w.model.files.len() - 1));
            continue;
        }
        let (size, exts) = copy_layout(w, base, ch);
        let role = if ch.next().is_multiple_of(8) {
            Role::SourceOnly
        } else {
            Role::Both
        };
        members.push(w.file(size, role, compat, &exts));
    }
    // One run, or (one in two) adjacent runs over consecutive chunks.
    let n = w.eof_blocks(members[0]);
    let mut at = 0;
    while at < n {
        let len = if ch.next().is_multiple_of(2) {
            n - at
        } else {
            (1 + ch.next() % 3).min(n - at)
        };
        let starts: Vec<_> = members.iter().map(|&f| (f, at)).collect();
        w.run(&starts, len);
        at += len;
    }
}

/// A layout with the content of file `orig`, in new allocations of 1-6
/// blocks, sometimes reflinking the original's data instead.
fn copy_layout(w: &mut World, orig: usize, ch: &mut Choices) -> (u64, Vec<Ext>) {
    let bs = w.bs();
    let map = block_maps(&w.model).swap_remove(orig);
    let size = w.model.files[orig].size;
    let n = size.div_ceil(bs);
    let mut exts = Vec::new();
    let mut pos = 0;
    while pos < n {
        let len = (1 + ch.next() % 6).min(n - pos);
        let chunk = &map[pos as usize..(pos + len) as usize];
        if let Block::Data(a, o) = chunk[0]
            && chunk.iter().zip(o..).all(|(b, k)| *b == Block::Data(a, k))
            && ch.next().is_multiple_of(4)
        {
            exts.push((pos, len, ExtentKind::Data, AllocId(a), o));
        } else {
            let content: Vec<u32> = (pos..pos + len)
                .map(|i| w.content_at(orig, &map, i).0)
                .collect();
            let disk = if ch.next().is_multiple_of(3) {
                len.div_ceil(2)
            } else {
                len
            } * bs;
            let a = w.alloc(&content, Some(disk), census_kind(ch.next()));
            exts.push((pos, len, ExtentKind::Data, a, 0));
        }
        pos += len;
    }
    (size, exts)
}

/// Equal runs from a random subset of the true maximal equal runs between
/// two files, and whole-file classes.
fn add_runs(w: &mut World, ch: &mut Choices) {
    let maps = block_maps(&w.model);
    let nf = w.model.files.len();
    let eof = |w: &World, f: usize| w.model.files[f].size.div_ceil(w.bs()) as i64;
    let content = |w: &World, f: usize| -> Vec<(u32, u64)> {
        (0..eof(w, f) as u64)
            .map(|i| w.content_at(f, &maps[f], i))
            .collect()
    };
    let mut runs = Vec::new();
    for a in 0..nf {
        for b in a..nf {
            let (na, nb) = (eof(w, a), eof(w, b));
            // Block i of a against block i + k of b.
            for k in -(na - 1)..nb {
                if a == b && k <= 0 {
                    continue;
                }
                let eq = |i: i64| {
                    w.content_at(a, &maps[a], i as u64) == w.content_at(b, &maps[b], (i + k) as u64)
                };
                let mut i = 0.max(-k);
                while i < na && i + k < nb {
                    if !eq(i) {
                        i += 1;
                        continue;
                    }
                    let start = i;
                    while i < na && i + k < nb && eq(i) {
                        i += 1;
                    }
                    runs.push((a, start as u64, b, (start + k) as u64, (i - start) as u64));
                }
            }
        }
    }
    for (a, i, b, j, n) in runs {
        let (a, b) = (clarified::plan::FileId(a), clarified::plan::FileId(b));
        let (a, i, b, j) = if ch.next().is_multiple_of(2) {
            (a, i, b, j)
        } else {
            (b, j, a, i)
        };
        let (x, m) = match ch.next() % 8 {
            0 | 1 => continue,
            2 => {
                let x = ch.next() % n;
                (x, 1 + ch.next() % (n - x))
            }
            _ => (0, n),
        };
        w.equal(a, i + x, b, j + x, m);
    }
    // Whole-file classes of identical nonempty files.
    let mut by_content: Vec<(Vec<(u32, u64)>, usize)> = (0..nf)
        .filter(|&f| eof(w, f) > 0)
        .map(|f| (content(w, f), f))
        .collect();
    by_content.sort();
    let classes: Vec<Vec<usize>> = by_content
        .chunk_by(|a, b| a.0 == b.0)
        .filter(|c| c.len() >= 3)
        .map(|c| c.iter().map(|m| m.1).collect())
        .collect();
    for class in classes {
        if ch.next().is_multiple_of(2) {
            let files: Vec<_> = class.into_iter().map(clarified::plan::FileId).collect();
            w.class(&files);
        }
    }
}

/// Splits a range of `len` bytes (`n` blocks) into a prefix and a suffix
/// that overlap by `overlap` blocks (0: they touch), as (offset delta, len)
/// pairs. `None` if it can't be split.
fn split(bs: u64, len: u64, k: u64, overlap: u64) -> Option<[(u64, u64); 2]> {
    let n = len.div_ceil(bs);
    if n < 2 || k == 0 || k >= n {
        return None;
    }
    let first_end = (k + overlap).min(n);
    let first_len = if first_end == n { len } else { first_end * bs };
    Some([(0, first_len), (k * bs, len - k * bs)])
}

/// The same model, cut and ordered differently: extents split at random
/// blocks (with the census listing both parts), two-member runs
/// split (touching or overlapping) and flipped, lists rotated.
/// Runs of three or more members are kept whole: their star depends on the
/// run.
fn recut(model: &Model, ch: &mut Choices) -> Model {
    let bs = model.block_size;
    let mut m = model.clone();
    let mut added: Vec<(usize, CensusRef)> = Vec::new();
    for (fi, f) in m.files.iter_mut().enumerate() {
        let mut exts = Vec::new();
        for e in &f.extents {
            let n = e.len / bs;
            let k = if n > 1 { ch.next() % n } else { 0 };
            if k == 0 {
                exts.push(*e);
            } else {
                let (first, rest) = (k * bs, e.len - k * bs);
                exts.push(Extent { len: first, ..*e });
                exts.push(Extent {
                    offset: e.offset + first,
                    alloc_offset: e.alloc_offset + first,
                    len: rest,
                    ..*e
                });
                let file = clarified::plan::FileId(fi);
                added.push((
                    e.alloc.0,
                    CensusRef::File {
                        file,
                        offset: e.offset + first,
                    },
                ));
            }
        }
        let r = (ch.next() as usize) % exts.len().max(1);
        exts.rotate_left(r);
        f.extents = exts;
    }
    for (a, r) in added {
        if let Census::Listed(list) = &mut m.allocations[a].census {
            list.push(r);
        }
    }
    let mut runs = Vec::new();
    for run in &m.equal {
        let mut run = run.clone();
        if ch.next().is_multiple_of(2) {
            run.members.reverse();
        }
        let parts = (run.members.len() == 2)
            .then(|| split(bs, run.len, ch.next() % 8, ch.next() % 3))
            .flatten();
        match parts {
            None => runs.push(run),
            Some(parts) => {
                for (delta, len) in parts {
                    let members = run
                        .members
                        .iter()
                        .map(|p| clarified::plan::FilePos {
                            offset: p.offset + delta,
                            ..*p
                        })
                        .collect();
                    runs.push(EqualRun { members, len });
                }
            }
        }
    }
    let r = (ch.next() as usize) % runs.len().max(1);
    runs.rotate_left(r);
    m.equal = runs;
    m
}

/// Whether the fixed point depends on the order of allocations, with which ties are
/// broken: for the hubs of a sparse run, and for what a round retires together, on
/// which it depends whether the metadata is worth it.
fn by_order<S>(p: &Plan<S>) -> bool {
    let metadata = |u: &Unretired| matches!(u.obstacle, Obstacle::Metadata { .. });
    p.sparse_runs > 0 || p.unretired.iter().any(metadata)
}

/// `world` with allocations renumbered at random and unreferenced ones
/// dropped, as a fresh scan after apply would list them.
///
/// The order is random unless `keep_order`, for plans that go [`by_order`]. A
/// fresh scan lists allocations by `disk_bytenr`.
fn renumber(world: &World, keep_order: bool, ch: &mut Choices) -> World {
    let n = world.model.allocations.len();
    let used: Vec<bool> = (0..n)
        .map(|a| {
            let mut extents = world.model.files.iter().flat_map(|f| &f.extents);
            extents.any(|e| e.alloc.0 == a)
        })
        .collect();
    let mut keyed: Vec<(u64, usize)> = (0..n)
        .filter(|&a| used[a])
        .map(|a| (if keep_order { 0 } else { ch.next() }, a))
        .collect();
    keyed.sort();
    let order: Vec<usize> = keyed.into_iter().map(|(_, a)| a).collect();
    let mut new_id = vec![usize::MAX; n];
    for (new, &old) in order.iter().enumerate() {
        new_id[old] = new;
    }
    let mut w = world.clone();
    w.model.allocations = order
        .iter()
        .map(|&a| world.model.allocations[a].clone())
        .collect();
    w.census = order.iter().map(|&a| world.census[a]).collect();
    w.content = order.iter().map(|&a| world.content[a].clone()).collect();
    for e in w.model.files.iter_mut().flat_map(|f| &mut f.extents) {
        e.alloc = AllocId(new_id[e.alloc.0]);
    }
    w
}

/// `world` with files listed in a random order (ids remapped everywhere)
/// and every run's members shuffled, as another walk order would give.
fn permute_files(world: &World, ch: &mut Choices) -> World {
    use clarified::plan::FileId;
    let n = world.model.files.len();
    let mut keyed: Vec<(u64, usize)> = (0..n).map(|f| (ch.next(), f)).collect();
    keyed.sort();
    let order: Vec<usize> = keyed.into_iter().map(|(_, f)| f).collect();
    let mut new_id = vec![0; n];
    for (new, &old) in order.iter().enumerate() {
        new_id[old] = new;
    }
    let remap = |f: FileId| FileId(new_id[f.0]);
    let mut w = world.clone();
    w.model.files = order
        .iter()
        .map(|&f| world.model.files[f].clone())
        .collect();
    for run in &mut w.model.equal {
        for m in &mut run.members {
            m.file = remap(m.file);
        }
        let r = (ch.next() as usize) % run.members.len();
        run.members.rotate_left(r);
        if ch.next().is_multiple_of(2) {
            run.members.reverse();
        }
    }
    w
}

/// A model of all that `a` and `b` have, `a`'s ids unchanged.
fn beside(a: &Model, b: &Model) -> Model {
    use clarified::plan::FileId;
    let (files, allocs) = (a.files.len(), a.allocations.len());
    let file = |f: &mut FileId| f.0 += files;
    let mut both = a.clone();
    let mut b = b.clone();
    for e in b.files.iter_mut().flat_map(|f| &mut f.extents) {
        e.alloc.0 += allocs;
    }
    for alloc in &mut b.allocations {
        if let Census::Listed(refs) = &mut alloc.census {
            for r in refs {
                if let CensusRef::File { file: f, .. } = r {
                    file(f);
                }
            }
        }
    }
    for m in b.equal.iter_mut().flat_map(|run| &mut run.members) {
        file(&mut m.file);
    }
    both.files.append(&mut b.files);
    both.allocations.append(&mut b.allocations);
    both.equal.append(&mut b.equal);
    both
}

proptest! {
    #![proptest_config(Config::with_cases(CASES))]

    /// Which allocations are retired doesn't depend on the order files were
    /// walked in or members listed in: the greedy's tie-breaks use
    /// allocation identity (disk order) and physical position first.
    #[test]
    fn retirements_ignore_walk_order(spec in spec()) {
        let w = build(&spec);
        let permuted = permute_files(&w, &mut Choices { v: &spec.choices, i: 11 });
        let retired = |w: &World| {
            let mut r: Vec<usize> = plan(&w.model()).unwrap().groups.iter().map(|g| g.retires.0).collect();
            r.sort();
            r
        };
        prop_assert_eq!(retired(&w), retired(&permuted));
    }


    /// The simulator's checks hold, nothing is left to retire, and planning
    /// the result plans nothing, also after allocations are renumbered.
    #[test]
    fn plan_is_valid_and_a_fixed_point(spec in spec()) {
        let w = build(&spec);
        let p = check(&w);
        check_unretired(&w.model(), &p);
        let after = w.with_maps(&simulate(&w, &p).unwrap().maps);
        let renumbered = renumber(&after, by_order(&p), &mut Choices { v: &spec.choices, i: 7 });
        let replan = plan(&renumbered.model()).unwrap();
        prop_assert!(replan.groups.is_empty(), "{replan:#?}");
    }

    #[test]
    fn copies_are_valid_and_a_fixed_point(spec in spec()) {
        let w = build(&spec);
        let (p, after) = check_copies(&w);
        check_unretired(&w.model(), &p);
        let renumbered = renumber(&after, by_order(&p), &mut Choices { v: &spec.choices, i: 7 });
        let replan = plan_with_copies(&renumbered.model()).unwrap();
        prop_assert!(replan.groups.is_empty(), "{replan:#?} after {p:#?}");

        let ordinary = plan(&w.model()).unwrap();
        prop_assert!(p.groups.len() >= ordinary.groups.len());
        let prefix = &p.groups[..ordinary.groups.len()];
        prop_assert!(prefix.iter().all(|g| g.written_bytes == 0));
        for (g,o) in prefix.iter().zip(ordinary.groups) {
            prop_assert_eq!((g.round,g.retires,g.retired_bytes,g.actions.len()),(o.round,o.retires,o.retired_bytes,o.actions.len()));
            for (a,b) in g.actions.iter().zip(o.actions) {
                prop_assert_eq!(*a, clarified::plan::Action {
                    src: Source::File(b.src), src_offset: b.src_offset,
                    dst: b.dst, dst_offset: b.dst_offset, len: b.len,
                    src_alloc: b.src_alloc, src_alloc_offset: b.src_alloc_offset,
                    dst_alloc_offset: b.dst_alloc_offset,
                });
            }
        }
    }

    #[test]
    fn copies_ignore_walk_order_and_cuts(spec in spec()) {
        let w = build(&spec);
        let mut ch = Choices {v:&spec.choices, i:11};
        let permuted = permute_files(&w,&mut ch);
        let p = plan_with_copies(&w.model()).unwrap();
        let retired = |p:&Plan<Source>| p.groups.iter().map(|g| (g.round,g.retires,g.written_bytes)).collect::<Vec<_>>();
        prop_assert_eq!(retired(&p),retired(&plan_with_copies(&permuted.model()).unwrap()));
        prop_assert_eq!(p,plan_with_copies(&recut(&w.model(),&mut ch)).unwrap());
    }

    /// Each of two models that have nothing in common is planned as it is
    /// alone, round by round, whatever the other still has to do.
    #[test]
    fn unrelated_parts_are_planned_as_if_alone(a in spec(), mut b in spec()) {
        b.block_size = a.block_size;
        let (a, mut b) = (build(&a).model(), build(&b).model());
        b.node_size = a.node_size;
        let (alone, both) = (plan(&a).unwrap(), plan(&beside(&a, &b)).unwrap());
        let is_mine = |alloc: AllocId| alloc.0 < a.allocations.len();
        let groups: Vec<_> = (both.groups.into_iter()).filter(|g| is_mine(g.retires)).collect();
        prop_assert_eq!(groups, alone.groups);
        let unretired: Vec<_> =
            (both.unretired.into_iter()).filter(|u| is_mine(u.alloc)).collect();
        prop_assert_eq!(unretired, alone.unretired);
        prop_assert_eq!(both.sparse_runs, alone.sparse_runs + plan(&b).unwrap().sparse_runs);
    }

    /// Splitting and reordering the input changes nothing.
    #[test]
    fn plan_ignores_how_the_input_is_cut(spec in spec()) {
        let m = build(&spec).model();
        let recut = recut(&m, &mut Choices { v: &spec.choices, i: 3 });
        prop_assert_eq!(plan(&m).unwrap(), plan(&recut).unwrap());
    }
}

/// Unretired allocations are distinct, in order, not retired, and name
/// files that exist; a blamed file is among those referencing it and has
/// the role or reference the obstacle says.
fn check_unretired<S: std::fmt::Debug>(model: &Model, p: &Plan<S>) {
    let retired: std::collections::BTreeSet<usize> = p.groups.iter().map(|g| g.retires.0).collect();
    let ids: Vec<usize> = p.unretired.iter().map(|u| u.alloc.0).collect();
    assert!(ids.windows(2).all(|w| w[0] < w[1]), "{ids:?}");
    for u in &p.unretired {
        assert!(!retired.contains(&u.alloc.0), "{u:?} in {p:#?}");
        assert!(!u.files.is_empty() && u.files.windows(2).all(|w| w[0] < w[1]));
        assert!(u.files.iter().all(|f| f.0 < model.files.len()));
        // Something is duplicated, and no more than the references hold.
        assert!(
            u.duplicated_bytes > 0 && u.duplicated_bytes <= u.logical_bytes,
            "{u:?}"
        );
        match u.obstacle {
            Obstacle::SourceOnly { file } => {
                assert!(u.files.contains(&file));
                assert_eq!(model.files[file.0].role, Role::SourceOnly);
            }
            Obstacle::Prealloc { file } => assert!(u.files.contains(&file)),
            _ => {}
        }
    }
}

/// Guards against the generator drifting into trivial worlds: enough cases
/// must exercise the interesting paths. Also reports how often a block is
/// remapped in two rounds.
#[test]
fn generator_exercises_the_planner() {
    let mut runner = TestRunner::deterministic();
    let total = 2000;
    let mut count = std::collections::BTreeMap::<&str, usize>::new();
    for _ in 0..total {
        let spec = spec().new_tree(&mut runner).unwrap().current();
        let w = build(&spec);
        let p = plan(&w.model()).unwrap();
        let sim = simulate(&w, &p).unwrap();
        let actions = || p.groups.iter().flat_map(|g| &g.actions);
        let bs = w.bs();
        let mut hit = |what, yes: bool| *count.entry(what).or_default() += usize::from(yes);
        hit("nonempty", !p.groups.is_empty());
        hit("multi-round", p.groups.iter().any(|g| g.round > 0));
        hit("same-file", actions().any(|a| a.src == a.dst));
        hit("EOF tail", actions().any(|a| a.len % bs != 0));
        hit(
            "class run",
            w.model.equal.iter().any(|r| r.members.len() > 2),
        );
        let large = (w.model.equal.iter())
            .filter(|r| r.members.len() > 32)
            .count();
        hit("large run, plan", large > 0 && !p.groups.is_empty());
        hit(
            "sparse run, plan",
            p.sparse_runs > 0 && !p.groups.is_empty(),
        );
        hit(
            "adjacent sparse runs, plan",
            p.sparse_runs > 1 && !p.groups.is_empty(),
        );
        hit(
            "sparse run, multi-round",
            p.sparse_runs > 0 && p.groups.iter().any(|g| g.round > 0),
        );
        hit("big block, plan", bs > 4096 && !p.groups.is_empty());
        hit(
            "asserted census retired",
            p.groups
                .iter()
                .any(|g| w.census[g.retires.0] == Kind::Asserted),
        );
        hit("remapped again", sim.remapped_again > 0);
        // Worth its metadata only as its neighbours bear a part of that.
        hit(
            "shared leaf",
            p.groups.iter().filter(|g| g.round == 0).any(|g| {
                let mut inodes: Vec<_> = (w.model.files.iter())
                    .filter(|f| f.extents.iter().any(|e| e.alloc == g.retires))
                    .map(|f| f.inode)
                    .collect();
                let files = inodes.len();
                inodes.sort_unstable();
                inodes.dedup();
                let leaves = (files - inodes.len()) as u64;
                (g.retired_bytes).is_some_and(|b| b <= leaves * w.model.node_size)
            }),
        );
        for u in &p.unretired {
            let what = match u.obstacle {
                Obstacle::SourceOnly { .. } => "unretired: source only",
                Obstacle::Prealloc { .. } => "unretired: prealloc",
                Obstacle::Census(_) => "unretired: census",
                Obstacle::NoSource => "unretired: no source",
                Obstacle::UnfitSource => "unretired: unfit source",
                Obstacle::Metadata { .. } => "unretired: metadata",
                Obstacle::Fragmentation => "unretired: fragmentation",
                Obstacle::CopyCost(_) => unreachable!("nothing is copied"),
            };
            hit(what, true);
        }
    }
    eprintln!("of {total}: {count:#?}");
    assert!(count["nonempty"] > total / 4);
    for (what, n) in &count {
        if *what != "remapped again" {
            assert!(*n > 10, "{what}: {n}");
        }
    }
}
