//! An independent remap simulator. It applies a plan block by block to the
//! ground-truth world and checks every rule on the way, using nothing of the
//! planner but its public types.

use std::any::TypeId;
use std::collections::{HashMap, HashSet};

mod mixed;

use clarified::plan::{
    Action, Census, Model, Obstacle, Plan, Role, Source, plan, plan_with_copies,
};

use crate::world::{Block, World, alloc_of, block_maps};

/// The fragmentation bound: `blocks` blocks of one file in `was` pieces may
/// be left in `now`.
fn bounded(bs: u64, blocks: u64, was: u64, now: u64) -> bool {
    now <= was || (now - was) * 128 * 1024 <= blocks * bs
}

/// Whether file `d` may take allocation `y` as a source: it is identified,
/// none of it is preallocated, and `d` holds it already or could put at least half
/// of it to use. `sources` are `d`'s, by block.
fn may_hold(model: &Model, maps: &[Vec<Block>], sources: &Sources, d: usize, y: usize) -> bool {
    if model.allocations[y].census == Census::Unidentified {
        return false;
    }
    let unwritten = |b: &Block| matches!(b, Block::Prealloc(a, _) if *a == y);
    if maps.iter().flatten().any(unwritten) {
        return false;
    }
    let Some(held) = model.allocations[y].disk_bytes else {
        return true;
    };
    if maps[d].iter().any(|b| alloc_of(*b) == Some(y)) {
        return true;
    }
    // Each block of the file can be put to one use, and so can each of `y`.
    let own = sources
        .iter()
        .filter(|s| s.iter().any(|s| s.0 == y))
        .count();
    let theirs: HashSet<u64> = (sources.iter().flatten())
        .filter(|s| s.0 == y)
        .map(|s| s.1)
        .collect();
    let used = own.min(theirs.len()) as u64 * model.block_size;
    2 * used >= held
}

/// Which of its file's leaves each block's reference is in. Each piece is an item; as many
/// as fit are in one leaf.
fn leaf_of_blocks(model: &Model, map: &[Block]) -> Vec<u64> {
    let continues = |i: usize| match (map[i - 1], map[i]) {
        (Block::Data(a, o), Block::Data(b, p)) => a == b && o + 1 == p,
        (Block::Prealloc(a, o), Block::Prealloc(b, p)) => a == b && o + 1 == p,
        _ => false,
    };
    let fit = ((model.node_size.max(101) - 101) / 78).max(1);
    let mut items = 0;
    let leaf = |(i, block): (usize, &Block)| {
        items += u64::from((i == 0 || !continues(i)) && *block != Block::Hole);
        items.saturating_sub(1) / fit
    };
    map.iter().enumerate().map(leaf).collect()
}

/// The leaves that references to `x` in a file are in.
fn leaves(model: &Model, map: &[Block], x: usize) -> HashSet<u64> {
    let of = leaf_of_blocks(model, map).into_iter().zip(map);
    of.filter(|(_, b)| alloc_of(**b) == Some(x))
        .map(|(leaf, _)| leaf)
        .collect()
}

/// The files that reference `x`, by inode number, where several have the same.
fn snapshots(model: &Model, maps: &[Vec<Block>], x: usize) -> Vec<Vec<usize>> {
    let mut by_inode: HashMap<u64, Vec<usize>> = HashMap::new();
    for (d, map) in maps.iter().enumerate() {
        if map.iter().any(|b| alloc_of(*b) == Some(x)) {
            by_inode.entry(model.files[d].inode).or_default().push(d);
        }
    }
    by_inode.into_values().filter(|f| f.len() > 1).collect()
}

fn all_but_one(costs: impl Iterator<Item = u64>) -> u64 {
    let costs: Vec<u64> = costs.collect();
    costs.iter().sum::<u64>() - costs.iter().min().unwrap()
}

/// The bytes of leaves that snapshots stop sharing when `x` is retired, each in full:
/// of the files with the same inode number, those of all but one.
fn whole_leaves(model: &Model, maps: &[Vec<Block>], x: usize) -> u64 {
    let of = |files: &Vec<usize>| {
        all_but_one(
            files
                .iter()
                .map(|&d| model.node_size * leaves(model, &maps[d], x).len() as u64),
        )
    };
    snapshots(model, maps, x).iter().map(of).sum()
}

/// Which of `retired` free more than the metadata they cost, if all of these are
/// retired at once. Each leaf of a file that is one of several snapshots is shared, by
/// size, by those with a reference in it that are in several. (In 1024ths of a byte.)
fn worth_their_leaves(model: &Model, maps: &[Vec<Block>], retired: &[usize]) -> Vec<usize> {
    let size = |a: usize| model.allocations[a].disk_bytes;
    // Per allocation, the files of each inode with several, each with its leaves.
    type Files = Vec<Vec<(usize, HashSet<u64>)>>;
    let in_leaves = |x: usize| -> Files {
        let of = |files: Vec<usize>| files.into_iter().map(|d| (d, leaves(model, &maps[d], x)));
        snapshots(model, maps, x)
            .into_iter()
            .map(|files| of(files).collect())
            .collect()
    };
    let mut worth: Vec<(usize, Files)> = retired.iter().map(|&x| (x, in_leaves(x))).collect();
    loop {
        let sharing = |d: usize, leaf: u64| -> u64 {
            let there = |files: &Files| {
                files
                    .iter()
                    .flatten()
                    .any(|f| f.0 == d && f.1.contains(&leaf))
            };
            worth
                .iter()
                .filter(|(_, f)| there(f))
                .filter_map(|(a, _)| size(*a))
                .sum()
        };
        let pays = |(x, files): &(usize, Files)| {
            let Some(freed) = size(*x) else { return true };
            let share = |(d, leaves): &(usize, HashSet<u64>)| {
                let of = leaves.iter().map(|&leaf| sharing(*d, leaf));
                of.map(|all| 1024 * model.node_size * freed / all)
                    .sum::<u64>()
            };
            let costs = files
                .iter()
                .map(|files| all_but_one(files.iter().map(share)));
            4 * costs.sum::<u64>() < 1024 * freed
        };
        let left: Vec<_> = worth.iter().filter(|x| pays(x)).cloned().collect();
        if left.len() == worth.len() {
            return worth.into_iter().map(|(x, _)| x).collect();
        }
        worth = left;
    }
}

/// Plans `world`, simulates the plan, checks it, and checks that planning the
/// result plans nothing and that nothing is left to retire. Returns the plan.
pub fn check(world: &World) -> Plan {
    let p = plan(&world.model()).expect("valid model");
    let after = simulate(world, &p).unwrap_or_else(|e| panic!("{e}\nplan: {p:#?}"));
    let after_world = world.with_maps(&after.maps);
    let replan = plan(&after_world.model()).expect("valid model");
    assert!(
        replan.groups.is_empty(),
        "not a fixed point: {replan:#?}\nafter {p:#?}"
    );
    check_metadata(&after_world, &after.maps, &p);
    // The brute-force oracle considers every pair.
    if p.sparse_runs == 0
        && let Some(x) = retirable(&after_world, &after.maps).first()
    {
        panic!("allocation {x} is still retirable after {p:#?}");
    }
    p
}

/// Check mixed plans against the same simulator, then rescan with no
/// record of which allocations originated as scratch.
pub fn check_copies(world: &World) -> (Plan<Source>, World) {
    let p = plan_with_copies(&world.model()).unwrap();
    let after = simulate(world, &p).unwrap_or_else(|e| panic!("{e}\nplan: {p:#?}"));
    let replan = plan_with_copies(&after.after.model()).unwrap();
    assert!(
        replan.groups.is_empty(),
        "not a fixed point: {replan:#?} after {p:#?}"
    );
    check_metadata(&after.after, &after.maps, &p);
    // Copies are the only ones of their data, so nothing is done about them.
    let scanned = world.content.len();
    assert!(p.groups.iter().all(|g| g.retires.0 < scanned), "{p:#?}");
    assert!(p.unretired.iter().all(|u| u.alloc.0 < scanned), "{p:#?}");
    let taken = p.groups.iter().flat_map(|g| &g.actions);
    let mut taken = taken.filter(|a| a.src != Source::Scratch);
    assert!(taken.all(|a| a.src_alloc.0 < scanned), "{p:#?}");
    if p.sparse_runs == 0 {
        assert!(retirable(&after.after, &after.maps).is_empty());
        mixed::check_refusals(&after.after, &after.maps, &p);
    }
    (p, after.after)
}

/// Block pairings (file a, block, file b, block, blocks), each stated once.
type Pairs = Vec<(usize, u64, usize, u64, u64)>;

/// The equal runs as pairings: every pair of members.
fn equal_pairs(model: &Model) -> Pairs {
    let bs = model.block_size;
    let mut out = Vec::new();
    for run in &model.equal {
        let n = run.len.div_ceil(bs);
        let m: Vec<(usize, u64)> = run
            .members
            .iter()
            .map(|p| (p.file.0, p.offset / bs))
            .collect();
        for (i, a) in m.iter().enumerate() {
            for b in &m[i + 1..] {
                out.push((a.0, a.1, b.0, b.1, n));
            }
        }
    }
    out
}

/// Whether some pairing relates block `s` of file `sf` to block `d` of file
/// `df`, in either direction.
fn covers(pairs: &Pairs, sf: usize, s: u64, df: usize, d: u64) -> bool {
    pairs.iter().any(|&(a, a0, b, b0, n)| {
        let fwd = a == sf && b == df && s >= a0 && s < a0 + n && d == b0 + (s - a0);
        let rev = b == sf && a == df && s >= b0 && s < b0 + n && d == a0 + (s - b0);
        fwd || rev
    })
}

/// Allocations that could be retired on their own in `maps` (rule 1, rule 2
/// with nothing retired yet, rule 3's bound with the fewest pieces), found by
/// brute force, that would be worth their metadata even on their own. Empty at a
/// fixed point.
pub fn retirable(world: &World, maps: &[Vec<Block>]) -> Vec<usize> {
    let model = world.model();
    let equal = related(&equal_pairs(&model));
    let sources: Vec<Sources> = (0..maps.len())
        .map(|d| sources_of(&model, maps, &equal, d))
        .collect();
    (0..model.allocations.len())
        .filter(|&x| world.complete(x, maps))
        .filter(|&x| {
            let freed = model.allocations[x].disk_bytes;
            freed.is_none_or(|freed| freed > 4 * whole_leaves(&model, maps, x))
        })
        .filter(|&x| alone_retirable(&model, maps, &sources, x, None).is_some())
        .collect()
}

/// What is said to cost too much metadata does, and no more than it could.
fn check_metadata<S>(world: &World, maps: &[Vec<Block>], p: &Plan<S>) {
    let model = world.model();
    for u in &p.unretired {
        if let Obstacle::Metadata { cost } = u.obstacle {
            let freed = model.allocations[u.alloc.0].disk_bytes.unwrap();
            let own = 4 * whole_leaves(&model, maps, u.alloc.0);
            assert!((freed..=own).contains(&cost), "{u:?} frees {freed}, {own}");
        }
    }
}

/// The pieces that files gain if `x` alone is retired, at the least; `None` if it
/// can't be. Without copies, that includes the bound on them.
fn alone_retirable(
    model: &Model,
    maps: &[Vec<Block>],
    sources: &[Sources],
    x: usize,
    copies: Option<&mixed::Copies>,
) -> Option<u64> {
    let bs = model.block_size;
    let mut added = 0;
    let mut any = false;
    for (d, map) in maps.iter().enumerate() {
        let file = &model.files[d];
        let eof = file.size.div_ceil(bs) as usize;
        // Stretches: runs of adjacent blocks referencing x.
        let mut runs: Vec<Vec<usize>> = Vec::new();
        for (i, &b) in map.iter().enumerate() {
            if alloc_of(b) != Some(x) {
                continue;
            }
            any = true;
            let Block::Data(..) = b else { return None };
            if file.role != Role::Both || i >= eof {
                return None;
            }
            match runs.last_mut() {
                Some(r) if *r.last().unwrap() + 1 == i => r.push(i),
                _ => runs.push(vec![i]),
            }
        }
        if runs.is_empty() {
            continue;
        }
        let mut allowed = sources[d].clone();
        for of_block in &mut allowed {
            of_block.retain(|&(y, _)| y != x && may_hold(model, maps, &sources[d], d, y));
        }
        if let Some(c) = copies {
            c.add_sources(d, &mut allowed);
        }
        let (mut was, mut now) = (0, 0);
        for run in &runs {
            let blocks: Vec<u64> = run.iter().map(|&i| i as u64).collect();
            was += pieces(map, &blocks);
            now += min_pieces(&allowed[run[0]..run[0] + run.len()])? as u64;
        }
        let footprint = runs.iter().map(Vec::len).sum::<usize>() as u64;
        added += now.saturating_sub(was);
        if copies.is_none() && !bounded(bs, footprint, was, now) {
            return None;
        }
    }
    any.then_some(added)
}

/// Per block of a file, the bytes (allocation, offset) that some valid source
/// of it references.
type Sources = Vec<Vec<(usize, u64)>>;

/// The blocks (file, block) that pairings relate each block to.
type Related = HashMap<(usize, u64), Vec<(usize, u64)>>;

fn related(pairs: &Pairs) -> Related {
    let mut out = Related::new();
    for &(a, a0, b, b0, n) in pairs {
        for k in 0..n {
            out.entry((a, a0 + k)).or_default().push((b, b0 + k));
            out.entry((b, b0 + k)).or_default().push((a, a0 + k));
        }
    }
    out
}

/// The bytes (allocation, offset) each block of file `d` could be taken from.
fn sources_of(model: &Model, maps: &[Vec<Block>], equal: &Related, d: usize) -> Sources {
    let bytes = |&(s, j): &(usize, u64)| match maps[s].get(j as usize) {
        Some(&Block::Data(y, o)) => Some((y, o)),
        _ => None,
    };
    let sources = |i: u64| -> Vec<(usize, u64)> {
        let mut from = equal.get(&(d, i)).cloned().unwrap_or_default();
        from.retain(|&(s, _)| model.files[s].compat == model.files[d].compat);
        let found: HashSet<(usize, u64)> = from.iter().filter_map(bytes).collect();
        found.into_iter().collect()
    };
    (0..maps[d].len() as u64).map(sources).collect()
}

/// The fewest physical source pieces covering adjacent blocks with the sources
/// `all`: a piece is a stretch of blocks each with some valid source, the
/// sources referencing consecutive bytes of one allocation (from any files).
/// `None` if some block has no source.
fn min_pieces(all: &[Vec<(usize, u64)>]) -> Option<usize> {
    // best[k]: fewest pieces covering the first k blocks.
    let mut best = vec![usize::MAX; all.len() + 1];
    best[0] = 0;
    for k in 0..all.len() {
        if best[k] == usize::MAX {
            continue;
        }
        for &(y, o) in &all[k] {
            // Extend the piece over adjacent blocks with the next bytes.
            let mut end = k + 1;
            while end < all.len() && all[end].contains(&(y, o + (end - k) as u64)) {
                end += 1;
            }
            for e in k + 1..=end {
                best[e] = best[e].min(best[k] + 1);
            }
        }
    }
    (best[all.len()] != usize::MAX).then_some(best[all.len()])
}

pub struct Simulated {
    /// The final block maps.
    pub maps: Vec<Vec<Block>>,
    /// Includes the actual contents and census evidence of fresh allocations.
    pub after: World,
    /// Destination blocks remapped in more than one round.
    pub remapped_again: usize,
}

/// Applies `plan` to `world`, checking the rules: those for copying as well if its
/// sources can be scratch.
pub fn simulate<S: Copy + Into<Source> + std::fmt::Debug + 'static>(
    world: &World,
    plan: &Plan<S>,
) -> Result<Simulated, String> {
    let copying = TypeId::of::<S>() == TypeId::of::<Source>();
    let mut world = world.clone();
    let model = &world.model;
    let bs = model.block_size;
    let original = block_maps(model);
    let equal = equal_pairs(model);
    let equal_to = related(&equal);
    let mut cur = original.clone();
    let mut retired_ever = HashSet::new();
    let mut remapped_ever = HashSet::new();
    let mut remapped_again = 0;
    let mut prev_round = 0;
    for (gi, g) in plan.groups.iter().enumerate() {
        if g.round < prev_round {
            return Err(format!("group {gi}: rounds out of order"));
        }
        prev_round = g.round;
    }
    for round in plan.groups.chunk_by(|a, b| a.round == b.round) {
        let before = cur.clone();
        let mut model = world.model();
        let model = &mut model;
        let retired: HashSet<usize> = round.iter().map(|g| g.retires.0).collect();
        if retired.len() != round.len() {
            return Err("an allocation retired twice in a round".into());
        }
        let mut remapped = HashSet::new();
        // Per allocation: bytes written, leaves, and whether those alone are worth it.
        let mut costs = HashMap::new();
        let worth = {
            let mut retired: Vec<usize> = retired.iter().copied().collect();
            retired.sort_unstable();
            worth_their_leaves(model, &before, &retired)
        };
        // Per destination file.
        let mut sources: HashMap<usize, Sources> = HashMap::new();
        for g in round {
            let x = g.retires.0;
            let ctx = |msg: String| format!("round {} group retiring {x}: {msg}", g.round);
            if !retired_ever.insert(x) {
                return Err(ctx("retired again".into()));
            }
            let alloc = model
                .allocations
                .get(x)
                .ok_or_else(|| ctx("no such allocation".into()))?;
            if !world.complete(x, &before) {
                return Err(ctx("incomplete census".into()));
            }
            if g.retired_bytes != alloc.disk_bytes {
                return Err(ctx("retired bytes are not the disk size".into()));
            }
            if g.actions.is_empty() {
                return Err(ctx("no actions".into()));
            }
            let shared = whole_leaves(model, &before, x);
            costs.insert(x, (g.written_bytes, shared, worth.contains(&x)));
            let copies = if g.written_bytes != 0 {
                let choices: Vec<_> = (0..before.len())
                    .map(|d| sources_of(model, &before, &equal_to, d))
                    .collect();
                let copies = mixed::Copies::derive(&world, &before, &choices, x)
                    .and_then(Result::ok)
                    .ok_or_else(|| ctx("not eligible for copying".into()))?;
                copies.stage(&mut world, &before, g).map_err(ctx)?;
                *model = world.model();
                Some(copies)
            } else {
                None
            };
            let mut takes: Vec<(usize, usize)> = (g.actions.iter())
                .map(|a| (a.dst.0, a.src_alloc.0))
                .collect();
            takes.sort();
            takes.dedup();
            for takes in takes.chunk_by(|a, b| a.0 == b.0) {
                let d = takes[0].0;
                let sources =
                    (sources.entry(d)).or_insert_with(|| sources_of(model, &before, &equal_to, d));
                for &(_, y) in takes {
                    let copy = copies.as_ref().is_some_and(|c| c.made(y));
                    if !copy && !may_hold(model, &before, sources, d, y) {
                        return Err(ctx(format!("file {d} takes hold of allocation {y}")));
                    }
                }
            }
            let mut existing = false;
            let mut part = 0;
            for a in &g.actions {
                if a.src.into() != Source::Scratch {
                    existing = true;
                } else if existing || a.src_alloc.0 < part {
                    return Err(ctx("a copy after another source, or out of order".into()));
                } else {
                    part = a.src_alloc.0;
                }
                let blocks = check_action(&world, &before, &equal, &retired, x, a, copies.as_ref())
                    .map_err(|e| ctx(format!("{a:?}: {e}")))?;
                for (d, s) in blocks {
                    if !remapped.insert((a.dst.0, d)) {
                        return Err(ctx(format!("block {d} of file {} remapped twice", a.dst.0)));
                    }
                    if !remapped_ever.insert((a.dst.0, d)) {
                        remapped_again += 1;
                    }
                    cur[a.dst.0][d as usize] = s;
                }
            }
        }
        for g in round {
            let x = g.retires.0;
            let left = cur
                .iter()
                .flatten()
                .filter(|b| alloc_of(**b) == Some(x))
                .count();
            if left != 0 {
                return Err(format!(
                    "round {}: allocation {x} keeps {left} references",
                    g.round
                ));
            }
            // Rule 3's bound on the real outcome: physical pieces of each
            // file's destination blocks, before and after.
            let mut footprints: Vec<(usize, u64)> = g
                .actions
                .iter()
                .flat_map(|a| {
                    (0..a.len.div_ceil(bs)).map(move |k| (a.dst.0, a.dst_offset / bs + k))
                })
                .collect();
            footprints.sort();
            let (written, leaves, mut ordinary) = costs[&x];
            let mut added = 0;
            for file in footprints.chunk_by(|a, b| a.0 == b.0) {
                let d = file[0].0;
                let (mut was, mut now) = (0, 0);
                for blocks in file.chunk_by(|a, b| b.1 == a.1 + 1) {
                    let blocks: Vec<u64> = blocks.iter().map(|b| b.1).collect();
                    was += pieces(&before[d], &blocks);
                    now += pieces(&cur[d], &blocks);
                }
                added += now.saturating_sub(was);
                ordinary &= bounded(bs, file.len() as u64, was, now);
            }
            // By the ordinary rules, or by the sum for copying, which may also find
            // that nothing has to be written.
            let affordable = || {
                let choices: Vec<_> = (0..before.len())
                    .map(|d| sources_of(model, &before, &equal_to, d))
                    .collect();
                mixed::Copies::derive(&world, &before, &choices, x).is_some_and(|c| c.is_ok())
                    && (g.retired_bytes)
                        .is_some_and(|freed| mixed::affordable(freed, written, added, leaves))
            };
            // (A round that writes goes by the sum for all.)
            let ordinary = ordinary && round.iter().all(|g| g.written_bytes == 0);
            if !(ordinary || copying && affordable()) {
                return Err(format!(
                    "round {}: retiring {x} fragments files or costs more than it frees",
                    g.round
                ));
            }
        }
    }
    for x in retired_ever {
        if cur.iter().flatten().any(|b| alloc_of(*b) == Some(x)) {
            return Err(format!("retired allocation {x} referenced at the end"));
        }
    }
    // Content, holes and prealloc are untouched.
    for (f, (orig, now)) in original.iter().zip(&cur).enumerate() {
        for (i, (o, n)) in orig.iter().zip(now).enumerate() {
            if matches!(o, Block::Hole | Block::Prealloc(..)) && o != n {
                return Err(format!("file {f} block {i}: {o:?} became {n:?}"));
            }
            let eof = world.model.files[f].size.div_ceil(bs);
            if (i as u64) < eof
                && world.content_at(f, orig, i as u64) != world.content_at(f, now, i as u64)
            {
                return Err(format!("file {f} block {i}: content changed"));
            }
        }
    }
    Ok(Simulated {
        after: world.with_maps(&cur),
        maps: cur,
        remapped_again,
    })
}

/// Runs of `blocks` (sorted) that are adjacent in the file and reference
/// consecutive blocks of one allocation.
fn pieces(map: &[Block], blocks: &[u64]) -> u64 {
    let continues = |w: &[u64]| {
        w[1] == w[0] + 1
            && match (map[w[0] as usize], map[w[1] as usize]) {
                (Block::Data(a, o), Block::Data(b, p)) => a == b && p == o + 1,
                _ => false,
            }
    };
    1 + blocks.windows(2).filter(|w| !continues(w)).count() as u64
}

/// Checks one action against the state before its round; returns its
/// destination blocks and their new mappings.
fn check_action<S: Copy + Into<Source>>(
    world: &World,
    before: &[Vec<Block>],
    equal: &Pairs,
    retired: &HashSet<usize>,
    x: usize,
    a: &Action<S>,
    copies: Option<&mixed::Copies>,
) -> Result<Vec<(u64, Block)>, String> {
    let model = &world.model;
    let bs = model.block_size;
    let dst = model.files.get(a.dst.0).ok_or("no such destination")?;
    if dst.role != Role::Both {
        return Err("destination is source-only".into());
    }
    // Rule 4 and the kernel's range rules.
    let (s_end, d_end) = (a.src_offset + a.len, a.dst_offset + a.len);
    if !(a.src_alloc_offset | a.dst_alloc_offset).is_multiple_of(bs)
        || a.len == 0
        || !a.src_offset.is_multiple_of(bs)
        || !a.dst_offset.is_multiple_of(bs)
    {
        return Err("empty or unaligned".into());
    }
    if d_end > dst.size || retired.contains(&a.src_alloc.0) {
        return Err("past EOF or retired source".into());
    }
    let source = a.src.into();
    if let Source::File(f) = source {
        let src = model.files.get(f.0).ok_or("no such source")?;
        if src.compat != dst.compat || s_end > src.size {
            return Err("incompatible source or past EOF".into());
        }
        if !a.len.is_multiple_of(bs) && (s_end != src.size || d_end != dst.size) {
            return Err("unaligned length not at both EOFs".into());
        }
        if f == a.dst && a.src_offset < d_end && a.dst_offset < s_end {
            return Err("same-file ranges overlap".into());
        }
    } else if s_end > copies.map_or(0, |c| c.size)
        || (!a.len.is_multiple_of(bs)
            && (d_end != dst.size || Some(s_end) != copies.map(|c| c.size)))
    {
        return Err("invalid scratch range".into());
    }
    let mut out = Vec::new();
    for k in 0..a.len.div_ceil(bs) {
        let (s, d) = (a.src_offset / bs + k, a.dst_offset / bs + k);
        let want_dst = Block::Data(x, a.dst_alloc_offset / bs + k);
        let got_dst = before[a.dst.0][d as usize];
        if got_dst != want_dst {
            return Err(format!(
                "dst block {d} is {got_dst:?}, expected {want_dst:?}"
            ));
        }
        let want_src = Block::Data(a.src_alloc.0, a.src_alloc_offset / bs + k);
        let copy = copies.and_then(|c| c.redirects.get(&(a.dst.0, d as usize)));
        match source {
            Source::Scratch
                if copy == Some(&want_src) && copies.unwrap().at(s) == Some(want_src) => {}
            Source::Scratch => return Err("wrong copy".into()),
            Source::File(f) => {
                if copy.is_some() || before[f.0][s as usize] != want_src {
                    return Err(format!("wrong source for {d}, expected {want_src:?}"));
                }
                if !covers(equal, f.0, s, a.dst.0, d) {
                    return Err(format!("no equal run for src {s} / dst {d}"));
                }
                if world.content_at(f.0, &before[f.0], s)
                    != world.content_at(a.dst.0, &before[a.dst.0], d)
                {
                    return Err(format!("content differs at src {s} / dst {d}"));
                }
            }
        }
        out.push((d, want_src));
    }
    Ok(out)
}
