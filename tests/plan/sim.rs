//! An independent remap simulator. It applies a plan block by block to the
//! ground-truth world and checks every rule on the way, using nothing of the
//! planner but its public types.

use std::collections::HashSet;

use clarified::plan::{Action, Model, Plan, Role, plan};

use crate::world::{Block, World, alloc_of, block_maps};

/// What the 128 KiB compressed-extent allowance of the fragmentation bound
/// allows for a footprint of `blocks` blocks.
fn compressed_like(bs: u64, blocks: u64) -> u64 {
    1 + ((blocks - 1) * bs).div_ceil(128 * 1024)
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
    if let Some(x) = retirable(&after_world, &after.maps).first() {
        panic!("allocation {x} is still retirable after {p:#?}");
    }
    p
}

/// Block pairings (file a, block, file b, block, blocks), each stated once.
type Pairs = Vec<(usize, u64, usize, u64, u64)>;

/// The equal runs as pairings: every pair of members (what a run means), or
/// for runs of three or more, only the pairs with the hub the model docs
/// promise: the member with the most written data in `maps`, first by (file,
/// offset) on ties.
fn equal_pairs(model: &Model, maps: &[Vec<Block>], star: bool) -> Pairs {
    let bs = model.block_size;
    let mut out = Vec::new();
    for run in &model.equal {
        let n = run.len.div_ceil(bs);
        let mut m: Vec<(usize, u64)> = run
            .members
            .iter()
            .map(|p| (p.file.0, p.offset / bs))
            .collect();
        m.sort();
        if star && m.len() > 2 {
            let data = |&(f, s): &(usize, u64)| {
                (s..s + n)
                    .filter(|&i| matches!(maps[f][i as usize], Block::Data(..)))
                    .count()
            };
            let mut hub = m[0];
            for c in &m {
                if data(c) > data(&hub) {
                    hub = *c;
                }
            }
            for c in m.iter().filter(|&&c| c != hub) {
                out.push((hub.0, hub.1, c.0, c.1, n));
            }
        } else {
            for (i, a) in m.iter().enumerate() {
                for b in &m[i + 1..] {
                    out.push((a.0, a.1, b.0, b.1, n));
                }
            }
        }
    }
    out
}

fn rejected_pairs(model: &Model) -> Pairs {
    let bs = model.block_size;
    let r = model.rejected.iter();
    r.map(|p| {
        (
            p.a.0,
            p.a_offset / bs,
            p.b.0,
            p.b_offset / bs,
            p.len.div_ceil(bs),
        )
    })
    .collect()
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
/// brute force. Empty at a fixed point.
pub fn retirable(world: &World, maps: &[Vec<Block>]) -> Vec<usize> {
    let model = world.model();
    let equal = equal_pairs(&model, maps, true);
    let rejected = rejected_pairs(&model);
    (0..model.allocations.len())
        .filter(|&x| world.complete(x, maps))
        .filter(|&x| alone_retirable(&model, maps, &equal, &rejected, x))
        .collect()
}

fn alone_retirable(
    model: &Model,
    maps: &[Vec<Block>],
    equal: &Pairs,
    rejected: &Pairs,
    x: usize,
) -> bool {
    let bs = model.block_size;
    let mut any = false;
    for (d, map) in maps.iter().enumerate() {
        let file = &model.files[d];
        let eof = file.size.div_ceil(bs) as usize;
        // Runs of blocks referencing consecutive blocks of x.
        let mut runs: Vec<Vec<usize>> = Vec::new();
        for (i, &b) in map.iter().enumerate() {
            if alloc_of(b) != Some(x) {
                continue;
            }
            any = true;
            let Block::Data(_, off) = b else { return false };
            if file.role != Role::Both || i >= eof {
                return false;
            }
            match runs.last_mut() {
                Some(r)
                    if *r.last().unwrap() + 1 == i
                        && off > 0
                        && map[i - 1] == Block::Data(x, off - 1) =>
                {
                    r.push(i)
                }
                _ => runs.push(vec![i]),
            }
        }
        if runs.is_empty() {
            continue;
        }
        let mut pieces = 0;
        for run in &runs {
            match min_pieces(model, maps, equal, rejected, x, d, run) {
                Some(n) => pieces += n,
                None => return false,
            }
        }
        let footprint = runs.iter().map(Vec::len).sum::<usize>() as u64;
        if pieces as u64 > (runs.len() as u64).max(compressed_like(bs, footprint)) {
            return false;
        }
    }
    any
}

/// The fewest source pieces covering dest blocks `run` of file `d`: a piece
/// keeps one source file and alignment, and its source blocks reference
/// consecutive blocks of one allocation other than `x`. `None` if some block
/// has no source.
fn min_pieces(
    model: &Model,
    maps: &[Vec<Block>],
    equal: &Pairs,
    rejected: &Pairs,
    x: usize,
    d: usize,
    run: &[usize],
) -> Option<usize> {
    // Valid (source file, source block) for dest block run[k].
    let sources = |k: usize| -> Vec<(usize, usize)> {
        let i = run[k] as u64;
        let mut v = Vec::new();
        for (s, smap) in maps.iter().enumerate() {
            if model.files[s].compat != model.files[d].compat {
                continue;
            }
            for (j, &b) in smap.iter().enumerate() {
                let ok = matches!(b, Block::Data(y, _) if y != x)
                    && covers(equal, s, j as u64, d, i)
                    && !covers(rejected, s, j as u64, d, i);
                if ok {
                    v.push((s, j));
                }
            }
        }
        v
    };
    let all: Vec<Vec<(usize, usize)>> = (0..run.len()).map(sources).collect();
    // best[k]: fewest pieces covering run[..k].
    let mut best = vec![usize::MAX; run.len() + 1];
    best[0] = 0;
    for k in 0..run.len() {
        if best[k] == usize::MAX {
            continue;
        }
        for &(s, j) in &all[k] {
            // Extend the piece starting at (s, j) as far as it stays valid.
            let mut end = k + 1;
            while end < run.len() {
                let (sj, prev) = (j + (end - k), j + (end - k) - 1);
                let continues = all[end].contains(&(s, sj))
                    && match (maps[s][prev], maps[s][sj]) {
                        (Block::Data(a, o), Block::Data(b, p)) => a == b && p == o + 1,
                        _ => false,
                    };
                if !continues {
                    break;
                }
                end += 1;
            }
            for e in k + 1..=end {
                best[e] = best[e].min(best[k] + 1);
            }
        }
    }
    (best[run.len()] != usize::MAX).then_some(best[run.len()])
}

pub struct Simulated {
    /// The final block maps.
    pub maps: Vec<Vec<Block>>,
    /// Destination blocks remapped in more than one round.
    pub remapped_again: usize,
}

/// Applies `plan` to `world`, checking the rules.
pub fn simulate(world: &World, plan: &Plan) -> Result<Simulated, String> {
    let model = &world.model;
    let bs = model.block_size;
    let original = block_maps(model);
    let equal = equal_pairs(model, &original, false);
    let rejected = rejected_pairs(model);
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
        let retired: HashSet<usize> = round.iter().map(|g| g.retires.0).collect();
        if retired.len() != round.len() {
            return Err("an allocation retired twice in a round".into());
        }
        let mut remapped = HashSet::new();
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
            for a in &g.actions {
                let blocks = check_action(world, &before, &equal, &rejected, &retired, x, a)
                    .map_err(|e| ctx(format!("{a:?}: {e}")))?;
                for (d, s) in blocks {
                    if !remapped.insert((a.dst.0, d)) {
                        return Err(ctx(format!("block {d} of file {} remapped twice", a.dst.0)));
                    }
                    if !remapped_ever.insert((a.dst.0, d)) {
                        remapped_again += 1;
                    }
                    cur[a.dst.0][d as usize] = before[a.src.0][s as usize];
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
            // destination file's footprint, before and after.
            let mut footprints: Vec<(usize, u64)> = g
                .actions
                .iter()
                .flat_map(|a| {
                    (0..a.len.div_ceil(bs)).map(move |k| (a.dst.0, a.dst_offset / bs + k))
                })
                .collect();
            footprints.sort();
            for blocks in footprints.chunk_by(|a, b| a.0 == b.0) {
                let d = blocks[0].0;
                let blocks: Vec<u64> = blocks.iter().map(|b| b.1).collect();
                let (was, now) = (pieces(&before[d], &blocks), pieces(&cur[d], &blocks));
                if now > was.max(compressed_like(bs, blocks.len() as u64)) {
                    return Err(format!(
                        "round {}: retiring {x} fragments file {d} from {was} to {now} pieces",
                        g.round
                    ));
                }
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
            let eof = model.files[f].size.div_ceil(bs);
            if (i as u64) < eof
                && world.content_at(f, orig, i as u64) != world.content_at(f, now, i as u64)
            {
                return Err(format!("file {f} block {i}: content changed"));
            }
        }
    }
    Ok(Simulated {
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
/// (destination, source) block pairs.
fn check_action(
    world: &World,
    before: &[Vec<Block>],
    equal: &Pairs,
    rejected: &Pairs,
    retired: &HashSet<usize>,
    x: usize,
    a: &Action,
) -> Result<Vec<(u64, u64)>, String> {
    let model = &world.model;
    let bs = model.block_size;
    let (Some(src), Some(dst)) = (model.files.get(a.src.0), model.files.get(a.dst.0)) else {
        return Err("no such file".into());
    };
    if dst.role != Role::Both {
        return Err("destination is source-only".into());
    }
    if src.compat != dst.compat {
        return Err("incompatible pair".into());
    }
    // Rule 4 and the kernel's range rules.
    let (s_end, d_end) = (a.src_offset + a.len, a.dst_offset + a.len);
    if a.len == 0 || !a.src_offset.is_multiple_of(bs) || !a.dst_offset.is_multiple_of(bs) {
        return Err("empty or unaligned".into());
    }
    if s_end > src.size || d_end > dst.size {
        return Err("past EOF".into());
    }
    if !a.len.is_multiple_of(bs) && (s_end != src.size || d_end != dst.size) {
        return Err("unaligned length not at both EOFs".into());
    }
    if a.src == a.dst && a.src_offset < d_end && a.dst_offset < s_end {
        return Err("same-file ranges overlap".into());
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
        let got_src = before[a.src.0][s as usize];
        if got_src != want_src {
            return Err(format!(
                "src block {s} is {got_src:?}, expected {want_src:?}"
            ));
        }
        if retired.contains(&a.src_alloc.0) {
            return Err("source allocation retired in the same round".into());
        }
        if !covers(equal, a.src.0, s, a.dst.0, d) {
            return Err(format!("no equal run for src {s} / dst {d}"));
        }
        if covers(rejected, a.src.0, s, a.dst.0, d) {
            return Err(format!("rejected pairing for src {s} / dst {d}"));
        }
        let (cs, cd) = (
            world.content_at(a.src.0, &before[a.src.0], s),
            world.content_at(a.dst.0, &before[a.dst.0], d),
        );
        if cs != cd {
            return Err(format!("content differs at src {s} / dst {d}"));
        }
        out.push((d, s));
    }
    Ok(out)
}
