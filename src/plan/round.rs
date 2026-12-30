//! One plan round: choose allocations to retire and a source for every block
//! of their references, without retiring any allocation the round reads from.

mod mixed;
pub(super) use mixed::mixed;

use std::cmp::Reverse;
use std::collections::BTreeMap;

use super::edges::Edge;
use super::fragmentation;
use super::holding::Holding;
use super::metadata;
use super::model::{AllocId, CopyCost, ExtentKind, FileId, Obstacle, Role, Unretired};
use super::state::{Seg, State};

/// One allocation to retire and the remaps that do it.
pub(super) struct Retirement {
    pub alloc: usize,
    /// In destination (file, block) order; together exactly the allocation's
    /// references.
    pub pieces: Vec<Piece>,
}

/// Remap `dst` blocks `dst_start..dst_start + len` (now referencing the
/// retired allocation from `dst_alloc_off`) to what `src` blocks
/// `src_start..` reference: `src_alloc` from `src_alloc_off`. In blocks.
///
/// One action. A physical piece (where the destination ends up referencing
/// consecutive bytes of one allocation) may take several actions from
/// different source files holding those bytes: all but its first have
/// `continues` set.
#[derive(Clone, Copy, Debug)]
pub(super) struct Piece {
    pub continues: bool,
    pub dst: usize,
    pub dst_start: u64,
    pub dst_alloc_off: u64,
    pub len: u64,
    /// None for this group's scratch inode.
    pub src: Option<usize>,
    pub src_start: u64,
    pub src_alloc: usize,
    pub src_alloc_off: u64,
}

/// Allocations as (file, segment index) references, per allocation.
pub(super) type Refs = [Vec<(usize, usize)>];

/// The retirements of one round, and what could be retired but for the metadata that
/// it would cost, with that cost.
pub(super) fn plan_round(st: &State) -> (Vec<Retirement>, BTreeMap<usize, u64>) {
    let refs = st.references();
    let holding = Holding::new(st);
    // Allocations that stay this round: they can't be retired even with
    // nothing else retired, were tried and not retired, or are read from
    // (rule 2). Using them as sources costs nothing, so marking the
    // unretirable ones up front steers sources onto them, instead of onto
    // allocations a later round would retire, remapping the same blocks
    // again.
    let mut kept: Vec<bool> = (retirable(st, &refs, &holding).iter())
        .map(|retirable| !retirable)
        .collect();
    let order = retirement_order(st, &refs);
    let mut refused = BTreeMap::new();
    // What the metadata costs depends on what else is retired, so it is known only
    // of a whole round. Those that aren't worth it stay, and the rest is planned again.
    // (With what is chosen then, one of them might have been. Greedy, too.)
    loop {
        let chosen = choose(st, &refs, &holding, order.clone(), kept.clone());
        let too_costly = metadata::too_costly(st, &refs, chosen.iter().map(|r| r.alloc));
        if too_costly.is_empty() {
            return (chosen, refused);
        }
        for &x in too_costly.keys() {
            kept[x] = true;
        }
        refused.extend(too_costly);
    }
}

/// Retires what it can of `todo` besides `kept`, whatever metadata that costs.
fn choose(
    st: &State,
    refs: &Refs,
    holding: &Holding,
    mut todo: Vec<usize>,
    mut kept: Vec<bool>,
) -> Vec<Retirement> {
    let mut retired = vec![false; st.allocs.len()];
    let mut out = Vec::new();
    for may_defer in [true, false] {
        let mut deferred = Vec::new();
        for x in todo {
            if kept[x] {
                continue;
            }
            match retire(st, x, &refs[x], &retired, &kept, holding) {
                Some(pieces) if may_defer && worth_deferring(st, x, &refs[x], &pieces, &kept) => {
                    deferred.push(x);
                }
                Some(pieces) => {
                    retired[x] = true;
                    for p in &pieces {
                        kept[p.src_alloc] = true;
                    }
                    out.push(Retirement { alloc: x, pieces });
                }
                None => kept[x] = true,
            }
        }
        todo = deferred;
    }
    out
}

/// Per allocation, whether it could be retired with nothing else retired, but
/// for the metadata that would take.
fn retirable(st: &State, refs: &Refs, holding: &Holding) -> Vec<bool> {
    let none_retired = vec![false; st.allocs.len()];
    let alone = |x| retire(st, x, &refs[x], &none_retired, &[], holding).is_some();
    (0..st.allocs.len())
        .map(|x| redirectable(st, x, refs) && alone(x))
        .collect()
}

/// Puts off retiring `x` with `pieces` to the end of the round if it would
/// make some destination file more fragmented, while the allocations it would
/// newly keep as sources are together at least as large. Retiring those
/// instead (typically onto `x`) frees as many bytes without the
/// fragmentation. If they don't get retired, `x` is tried again.
fn worth_deferring(
    st: &State,
    x: usize,
    refs: &[(usize, usize)],
    pieces: &[Piece],
    kept: &[bool],
) -> bool {
    let fragments = (footprints(st, refs, pieces).iter()).any(|f| f.after > f.now);
    let Some(x_bytes) = st.allocs[x].disk_bytes else {
        return false;
    };
    let mut newly_kept: Vec<usize> = pieces
        .iter()
        .map(|p| p.src_alloc)
        .filter(|&y| !kept[y])
        .collect();
    newly_kept.sort();
    newly_kept.dedup();
    let their_bytes: Option<u128> = newly_kept
        .iter()
        .map(|&y| st.allocs[y].disk_bytes.map(u128::from))
        .sum();
    fragments && their_bytes.is_some_and(|b| b >= u128::from(x_bytes))
}

/// Rule 1, the part that doesn't depend on sources: the census accounts for
/// exactly the model's references, and every reference may be redirected:
/// it is in a file that may be a destination, is written data, and lies
/// within EOF. (Coverage by runs also implies the last, since runs lie within
/// EOF.)
fn redirectable(st: &State, x: usize, refs: &Refs) -> bool {
    st.allocs[x].complete()
        && !refs[x].is_empty()
        && refs[x]
            .iter()
            .all(|&(d, i)| st.files[d].redirectable(&st.files[d].segs[i]))
}

/// The order in which allocations are tried. Each retirement keeps its
/// sources for the round, so earlier means more likely to be retired:
///
/// 1. the larger first, so many small allocations can't keep a large one;
/// 2. then the one serving fewer logical blocks (summed over all
///    references), so copies referenced more, or not partly overwritten
///    (bookended), are kept;
/// 3. then the higher index first, so ties keep the lower `disk_bytenr`.
///
/// Allocations of unknown size come last. Greedy, not optimal.
fn retirement_order(st: &State, refs: &Refs) -> Vec<usize> {
    let mut order: Vec<usize> = (0..st.allocs.len())
        .filter(|&x| !refs[x].is_empty())
        .collect();
    order.sort_by_cached_key(|&x| {
        let served = (refs[x].iter())
            .map(|&(f, i)| st.files[f].segs[i].len)
            .fold(0u64, u64::saturating_add);
        // `None` sorts below every size.
        (Reverse(st.allocs[x].disk_bytes), served, Reverse(x))
    });
    order
}

/// The pieces that retire `x`, or `None` if it can't be retired this round.
/// `refs` are `x`'s references in (file, offset) order; `x` is redirectable.
fn retire(
    st: &State,
    x: usize,
    refs: &[(usize, usize)],
    retired: &[bool],
    kept: &[bool],
    holding: &Holding,
) -> Option<Vec<Piece>> {
    let pieces = cover_all(st, x, refs, retired, kept, Some(holding))?;
    within_bound(st, refs, &pieces).then_some(pieces)
}

/// `holding`: which sources a file may take; any if `None`.
fn cover_all(
    st: &State,
    x: usize,
    refs: &[(usize, usize)],
    retired: &[bool],
    kept: &[bool],
    holding: Option<&Holding>,
) -> Option<Vec<Piece>> {
    let mut pieces = Vec::new();
    for (d, segs) in stretches(st, refs) {
        let mut starts = Starts {
            st,
            d,
            segs,
            x,
            retired,
            holding,
            edges: Vec::new(),
            memo: BTreeMap::new(),
        };
        pieces.extend(cover(&mut starts, kept, &[])?);
    }
    Some(pieces)
}

/// `x`'s references (in file and offset order) as stretches: runs of
/// segments adjacent in one file, as (file, segments).
fn stretches<'a>(
    st: &'a State,
    refs: &'a [(usize, usize)],
) -> impl Iterator<Item = (usize, &'a [Seg])> {
    let adjacent = |a: &(usize, usize), b: &(usize, usize)| {
        a.0 == b.0
            && b.1 == a.1 + 1
            && st.files[a.0].segs[a.1].end() == st.files[b.0].segs[b.1].start
    };
    refs.chunk_by(adjacent).map(|run| {
        let (d, first) = run[0];
        (d, &st.files[d].segs[first..first + run.len()])
    })
}

/// The blocks of one file that reference the allocation being retired.
struct Footprint {
    blocks: u64,
    /// The physical pieces they are in, before and after the remap.
    now: usize,
    after: usize,
}

/// Per file, what retiring the allocation referenced by `refs` with `pieces`
/// does. Both are in file and offset order. (Normalized segments of one
/// allocation never continue each other, so each is a piece.)
fn footprints(st: &State, refs: &[(usize, usize)], pieces: &[Piece]) -> Vec<Footprint> {
    let mut by_file = pieces.chunk_by(|a, b| a.dst == b.dst);
    refs.chunk_by(|a, b| a.0 == b.0)
        .map(|refs| {
            let pieces = by_file.next().expect("every reference is covered");
            Footprint {
                blocks: refs.iter().map(|&(f, i)| st.files[f].segs[i].len).sum(),
                now: refs.len(),
                after: pieces.iter().filter(|p| !p.continues).count(),
            }
        })
        .collect()
}

/// The fragmentation bound ([`fragmentation::acceptable`]) on every
/// destination file.
fn within_bound(st: &State, refs: &[(usize, usize)], pieces: &[Piece]) -> bool {
    (footprints(st, refs, pieces).iter())
        .all(|f| fragmentation::acceptable(st.block_size, f.blocks, f.now, f.after))
}

/// Covers the stretch of `starts` with source pieces. At each position, of the
/// physical pieces that can start there, it takes the one that reaches furthest,
/// which needs the fewest pieces; then one from an allocation that stays
/// anyway (`kept`; empty if none is known to), so that retiring `x` costs no other
/// retirement; then the lowest bytes. Decisions depend on bytes only: which of several
/// files holding the same bytes an action reads from is settled last, by
/// lowest (file, block). Each step of a reach is a lookup ([`Starts`]), and none is
/// longer than the winner's, so the work is linear in the stretch for a given number
/// of candidates per position. `None` if some block has no valid source.
fn cover(starts: &mut Starts, kept: &[bool], copies: &[Piece]) -> Option<Vec<Piece>> {
    let segs = starts.segs;
    let end = segs[segs.len() - 1].end();
    let mut pos = segs[0].start;
    let mut out = Vec::new();
    while pos < end {
        let firsts: Vec<Piece> = starts.at(pos).values().copied().collect();
        if firsts.is_empty() {
            let i = copies
                .binary_search_by_key(&(starts.d, pos), |p| (p.dst, p.dst_start))
                .ok()?;
            out.push(copies[i]);
            pos += copies[i].len;
            continue;
        }
        let best = (firsts.into_iter())
            .map(|first| physical_piece(starts, end, first))
            .min_by_key(|parts| {
                let reach: u64 = parts.iter().map(|p| p.len).sum();
                let source = parts[0].src_alloc;
                let stays = kept.get(source).is_some_and(|&kept| kept);
                (Reverse(reach), !stays, source, parts[0].src_alloc_off)
            })?;
        pos += best.iter().map(|p| p.len).sum::<u64>();
        starts.memo = starts.memo.split_off(&pos);
        out.extend(best);
    }
    Some(out)
}

/// The valid actions starting at each position of a stretch, one per bytes
/// they read (allocation, offset): the longest, then lowest (file, block).
/// Computed once per position.
struct Starts<'a> {
    st: &'a State,
    d: usize,
    segs: &'a [Seg],
    x: usize,
    retired: &'a [bool],
    holding: Option<&'a Holding<'a>>,
    edges: Vec<Edge>,
    memo: BTreeMap<u64, BTreeMap<(usize, u64), Piece>>,
}

impl Starts<'_> {
    fn at(&mut self, pos: u64) -> &BTreeMap<(usize, u64), Piece> {
        if !self.memo.contains_key(&pos) {
            let (st, d, x, retired) = (self.st, self.d, self.x, self.retired);
            let seg = &self.segs[self.segs.partition_point(|s| s.end() <= pos)];
            st.edges[d].covering(pos, &mut self.edges);
            let mut by_bytes: BTreeMap<(usize, u64), Piece> = BTreeMap::new();
            let allowed = |p: &Piece| self.holding.is_none_or(|h| h.allows(d, p.src_alloc));
            let pieces =
                (self.edges.iter()).filter_map(|e| piece_at(st, d, seg, x, retired, e, pos));
            for p in pieces.filter(allowed) {
                let better = |q: &Piece| {
                    (Reverse(p.len), p.src, p.src_start) < (Reverse(q.len), q.src, q.src_start)
                };
                let slot = by_bytes.entry((p.src_alloc, p.src_alloc_off)).or_insert(p);
                if better(slot) {
                    *slot = p;
                }
            }
            self.memo.insert(pos, by_bytes);
        }
        &self.memo[&pos]
    }
}

/// The physical piece starting with action `first`: continued, within the
/// stretch ending at block `end`, by the actions reading the next bytes of
/// the same allocation from any file. Its extent depends on the bytes only.
fn physical_piece(starts: &mut Starts, end: u64, first: Piece) -> Vec<Piece> {
    let mut parts = vec![first];
    loop {
        let last = parts[parts.len() - 1];
        let next = last.dst_start + last.len;
        if next >= end {
            break;
        }
        let want = (last.src_alloc, last.src_alloc_off + last.len);
        match starts.at(next).get(&want) {
            Some(&p) => parts.push(Piece {
                continues: true,
                ..p
            }),
            None => break,
        }
    }
    parts
}

/// The longest valid piece starting at destination block `pos` (within
/// `seg`, which references `x`) whose source is given by edge `e`.
fn piece_at(
    st: &State,
    d: usize,
    seg: &Seg,
    x: usize,
    retired: &[bool],
    e: &Edge,
    pos: u64,
) -> Option<Piece> {
    debug_assert!(e.start <= pos && pos < e.end);
    let s = e.src;
    let s_block = e.src_start + (pos - e.start);
    // Rule 1: pair compatible.
    if st.files[s].compat != st.files[d].compat {
        return None;
    }
    // Rule 1: no hole or prealloc source.
    let src_seg = st.seg_at(s, s_block)?;
    if src_seg.kind != ExtentKind::Data {
        return None;
    }
    // Rule 2, which also implies rule 5: the destination references `x`, so
    // a source outside `x` never maps the same bytes.
    if src_seg.alloc == x || retired[src_seg.alloc] {
        return None;
    }
    // The piece stays within `seg` and within `src_seg`. Those are different
    // segments (different allocations), so ranges in the same file never
    // overlap, as the kernel requires.
    let len = e.end.min(seg.end()).min(pos + (src_seg.end() - s_block)) - pos;
    Some(Piece {
        continues: false,
        dst: d,
        dst_start: pos,
        dst_alloc_off: seg.alloc_off + (pos - seg.start),
        len,
        src: Some(s),
        src_start: s_block,
        src_alloc: src_seg.alloc,
        src_alloc_off: src_seg.alloc_off + (s_block - src_seg.start),
    })
}

/// At the fixed point (`st` after the last round), every allocation still
/// referenced that has equal content in another allocation, with what keeps
/// it from being retired: the first of rule 1's conditions it fails, else
/// one of rule 3's bounds. (Retired allocations have no references left,
/// and the one others were retired onto usually holds the only copy now.)
/// `metadata` and `too_costly`: what the last round found to cost too much metadata,
/// and what copying was found to cost too much for, at this point.
pub(super) fn unretired(
    st: &State,
    metadata: &BTreeMap<usize, u64>,
    too_costly: &BTreeMap<usize, CopyCost>,
) -> Vec<Unretired> {
    let refs = st.references();
    let none_retired = vec![false; st.allocs.len()];
    let holding = Holding::new(st);
    (0..st.allocs.len())
        .filter(|&x| !refs[x].is_empty())
        .map(|x| (x, copied_elsewhere(st, x, &refs[x])))
        .filter(|&(_, copied)| copied != 0)
        .map(|(x, copied)| {
            let refs = &refs[x];
            let first = |bad: &dyn Fn(usize, &Seg) -> bool| {
                (refs.iter())
                    .find(|&&(d, i)| bad(d, &st.files[d].segs[i]))
                    .map(|&(d, _)| FileId(d))
            };
            let obstacle = if let Some(file) = first(&|d, _| st.files[d].role != Role::Both) {
                Obstacle::SourceOnly { file }
            } else if let Some(file) =
                first(&|d, seg| seg.kind != ExtentKind::Data || seg.end() > st.files[d].blocks)
            {
                Obstacle::Prealloc { file }
            } else if let Some(shortfall) = st.allocs[x].shortfall {
                Obstacle::Census(shortfall)
            } else {
                let cover = |holding| cover_all(st, x, refs, &none_retired, &[], holding);
                match cover(Some(&holding)) {
                    None if cover(None).is_some() => Obstacle::UnfitSource,
                    None => (too_costly.get(&x))
                        .map_or(Obstacle::NoSource, |&cost| Obstacle::CopyCost(cost)),
                    Some(pieces) if !within_bound(st, refs, &pieces) => Obstacle::Fragmentation,
                    // Otherwise the last round would have retired it.
                    Some(_) => match metadata.get(&x) {
                        Some(&cost) => Obstacle::Metadata { cost },
                        None => panic!("allocation {x} is retirable at the fixed point"),
                    },
                }
            };
            let mut files: Vec<FileId> = refs.iter().map(|&(d, _)| FileId(d)).collect();
            files.dedup();
            let bs = st.block_size;
            let logical_bytes = (refs.iter())
                .map(|&(d, i)| {
                    let seg = &st.files[d].segs[i];
                    let size = st.files[d].size;
                    (seg.end() * bs).min(size).saturating_sub(seg.start * bs)
                })
                .sum();
            Unretired {
                alloc: AllocId(x),
                obstacle,
                files,
                logical_bytes,
                // Whole blocks, so at most a block more than the data where
                // it ends at EOF; never more than the references hold.
                duplicated_bytes: copied.saturating_mul(bs).min(logical_bytes),
            }
        })
        .collect()
}

/// How many written blocks of allocation `x` (counted once, by allocation
/// offset, however many references share them) have an equal written block (an
/// edge from a reference) in another allocation. Without any, `x` holds
/// the only copy of its content: nothing is duplicated, so there is
/// nothing to explain.
fn copied_elsewhere(st: &State, x: usize, refs: &[(usize, usize)]) -> u64 {
    let mut edges = Vec::new();
    // Allocation block ranges with a copy elsewhere.
    let mut copied: Vec<(u64, u64)> = Vec::new();
    for &(d, i) in refs {
        let seg = &st.files[d].segs[i];
        if seg.kind != ExtentKind::Data {
            continue;
        }
        alternatives(st, d, seg, &mut edges, |a, b, y, _| {
            if y != x {
                copied.push((a, b));
            }
        });
    }
    copied.sort_unstable();
    let (mut total, mut reach) = (0, 0);
    for (a, b) in copied {
        total += b.saturating_sub(a.max(reach));
        reach = reach.max(b);
    }
    total
}

/// Equal written ranges of this reference, in allocation coordinates:
/// [a, b) in the destination maps to allocation y at offset o.
fn alternatives(
    st: &State,
    d: usize,
    seg: &Seg,
    edges: &mut Vec<Edge>,
    mut visit: impl FnMut(u64, u64, usize, u64),
) {
    st.edges[d].overlapping(seg.start, seg.end(), edges);
    for e in edges {
        let start = e.start.max(seg.start);
        let end = e.end.min(seg.end());
        let from = e.src_start + (start - e.start);
        let to = from + (end - start);
        let segs = &st.files[e.src].segs;
        let first = segs.partition_point(|s| s.end() <= from);
        for s in segs[first..].iter().take_while(|s| s.start < to) {
            if s.kind == ExtentKind::Data {
                let at = from.max(s.start);
                let a = seg.alloc_off + (start - seg.start) + (at - from);
                visit(
                    a,
                    a + (to.min(s.end()) - at),
                    s.alloc,
                    s.alloc_off + (at - s.start),
                );
            }
        }
    }
}
