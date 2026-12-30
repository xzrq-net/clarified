//! One plan round: choose allocations to retire and a source for every block
//! of their references, without retiring any allocation the round reads from.

mod mixed;
pub(super) use mixed::mixed;

use std::cmp::Reverse;
use std::collections::BTreeMap;

use super::edges::Edge;
use super::fragmentation;
use super::holding::Holding;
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

pub(super) fn plan_round(st: &State) -> Vec<Retirement> {
    let refs = st.references();
    let mut retired = vec![false; st.allocs.len()];
    // Allocations that stay this round: they can't be retired even with
    // nothing else retired, were tried and not retired, or are read from
    // (rule 2). Using them as sources costs nothing, so marking the
    // unretirable ones up front steers sources onto them, instead of onto
    // allocations a later round would retire, remapping the same blocks
    // again. (With nothing retired, the fewest pieces pass the bound
    // whenever any choice does.)
    let none_retired = retired.clone();
    let holding = Holding::new(st);
    let mut kept: Vec<bool> = (0..st.allocs.len())
        .map(|x| {
            !redirectable(st, x, &refs)
                || retire_with_fewest_pieces(st, x, &refs[x], &none_retired, Some(&holding))
                    .is_none()
                || !worth_its_metadata(st, x, &refs[x], &holding)
        })
        .collect();
    let holding = Some(&holding);
    let mut out = Vec::new();
    let mut retire = |x: usize, pieces: Vec<Piece>, kept: &mut [bool], retired: &mut [bool]| {
        retired[x] = true;
        for p in &pieces {
            kept[p.src_alloc] = true;
        }
        out.push(Retirement { alloc: x, pieces });
    };
    let mut deferred = Vec::new();
    for x in retirement_order(st, &refs) {
        if kept[x] {
            continue;
        }
        match try_retire(st, x, &refs[x], &retired, &kept, holding) {
            Some(pieces) if worth_deferring(st, x, &refs[x], &pieces, &kept) => deferred.push(x),
            Some(pieces) => retire(x, pieces, &mut kept, &mut retired),
            None => kept[x] = true,
        }
    }
    for x in deferred {
        if kept[x] {
            continue;
        }
        match try_retire(st, x, &refs[x], &retired, &kept, holding) {
            Some(pieces) => retire(x, pieces, &mut kept, &mut retired),
            None => kept[x] = true,
        }
    }
    out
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

/// Whether retiring `x` frees more than its share of the metadata that btrfs
/// copies.
///
/// Snapshots of a subvolume share the leaves that hold their references until
/// one of them changes. Redirecting a reference in each, as every retirement
/// must, leaves each with a leaf of its own. So the same inode in several
/// subvolumes costs a leaf for every one but the first, unless they had come
/// apart before, which isn't known here. (Other references to `x`, such as
/// reflinks, are in leaves that weren't shared.)
fn worth_its_metadata(st: &State, x: usize, refs: &[(usize, usize)], holding: &Holding) -> bool {
    let Some(freed) = st.allocs[x].disk_bytes else {
        return true;
    };
    // At most, every reference is in a leaf of its own.
    let most = refs.len() as u128 * u128::from(st.node_size);
    u128::from(freed) > most
        || u128::from(freed) > metadata_cost(st, refs, |refs| leaf_share(st, refs, holding))
}

/// The bytes of leaves that snapshots stop sharing if `refs` are redirected, by what
/// `share` has the references of one file cost.
fn metadata_cost(
    st: &State,
    refs: &[(usize, usize)],
    share: impl Fn(&[(usize, usize)]) -> u128,
) -> u128 {
    let mut files: Vec<_> = refs.chunk_by(|a, b| a.0 == b.0).collect();
    files.sort_by_key(|refs| st.files[refs[0].0].inode);
    let snapshots = files.chunk_by(|a, b| st.files[a[0].0].inode == st.files[b[0].0].inode);
    let several = snapshots.filter(|same| same.len() > 1);
    let copied = several.map(|same| {
        let shares = same.iter().map(|refs| share(refs));
        let (sum, least) = shares.fold((0, u128::MAX), |(sum, least), share| {
            (sum + share, least.min(share))
        });
        sum - least
    });
    copied.sum()
}

/// The file extent items that fit in a leaf: its size without the header, by that
/// of a `btrfs_item` and a `btrfs_file_extent_item`. Leaves are seldom full, so a
/// file's items take more of them than this tells.
fn leaf_items(st: &State) -> usize {
    (st.node_size.saturating_sub(101) / (25 + 53)).max(1) as usize
}

/// Of the leaves that a file's references to an allocation, `refs`, are in, the
/// bytes that the allocation bears. Neighbouring references are in the same leaf:
/// where a stretch of the file has copies elsewhere, it is taken to be redirected
/// as one, at the cost of a leaf, and the allocation bears as much of that as it
/// has of the stretch. That matters for compressed files, whose allocations are
/// small however long the file is. At most, it bears all the leaves that its
/// references are in: many scattered ones are in many.
fn leaf_share(st: &State, refs: &[(usize, usize)], holding: &Holding) -> u128 {
    let node = u128::from(st.node_size);
    let in_stretches: Vec<((u64, u64), u128)> = (refs.iter())
        .map(|&(d, i)| {
            let seg = &st.files[d].segs[i];
            (holding.stretch(d, seg), u128::from(seg.len))
        })
        .collect();
    let shares = in_stretches.chunk_by(|a, b| a.0 == b.0).map(|parts| {
        let (start, end) = parts[0].0;
        let blocks: u128 = parts.iter().map(|&(_, len)| len).sum();
        node * blocks / u128::from(end - start)
    });
    shares.sum::<u128>().min(whole_leaves(st, refs))
}

/// All of the leaves that a file's references are in.
fn whole_leaves(st: &State, refs: &[(usize, usize)]) -> u128 {
    let mut leaves: Vec<_> = refs.iter().map(|&(_, i)| i / leaf_items(st)).collect();
    leaves.dedup();
    u128::from(st.node_size) * leaves.len() as u128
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

/// How [`cover`] chooses among valid sources at a position.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Prefer {
    /// Sources that stay anyway, so retiring `x` costs no other retirement;
    /// then as for `FewestPieces`.
    Kept,
    /// The piece that reaches furthest, which needs the fewest pieces.
    FewestPieces,
}

/// The pieces that retire `x`, or `None` if it can't be retired this round.
/// `refs` are `x`'s references in (file, offset) order; `x` is redirectable.
fn try_retire(
    st: &State,
    x: usize,
    refs: &[(usize, usize)],
    retired: &[bool],
    kept: &[bool],
    holding: Option<&Holding>,
) -> Option<Vec<Piece>> {
    // Rule 1: every block has a source.
    let pieces = cover_all(st, x, refs, retired, kept, holding, Prefer::Kept)?;
    if within_bound(st, refs, &pieces) {
        return Some(pieces);
    }
    // Rule 3: if the cheapest sources fragment too much, the fewest pieces
    // might not.
    retire_with_fewest_pieces(st, x, refs, retired, holding)
}

fn retire_with_fewest_pieces(
    st: &State,
    x: usize,
    refs: &[(usize, usize)],
    retired: &[bool],
    holding: Option<&Holding>,
) -> Option<Vec<Piece>> {
    let pieces = cover_all(st, x, refs, retired, &[], holding, Prefer::FewestPieces)?;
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
    prefer: Prefer,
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
        pieces.extend(cover(&mut starts, kept, prefer, &[])?);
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

/// Covers the stretch of `starts` with source pieces, choosing at
/// each position among the physical pieces that can start there: with
/// `Prefer::Kept`, only those from allocations that stay anyway if there
/// are any; then the one reaching furthest (which needs the fewest pieces);
/// then the lowest bytes. Decisions depend on bytes only: which of several
/// files holding the same bytes an action reads from is settled last, by
/// lowest (file, block). Only candidates that can win are expanded, each
/// expansion step is a lookup ([`Starts`]), and the winner's reach bounds
/// every expansion, so the work is linear in the stretch for a given number
/// of candidates per position. `None` if some block has no valid source.
fn cover(
    starts: &mut Starts,
    kept: &[bool],
    prefer: Prefer,
    copies: &[Piece],
) -> Option<Vec<Piece>> {
    let segs = starts.segs;
    let end = segs[segs.len() - 1].end();
    let mut pos = segs[0].start;
    let mut out = Vec::new();
    while pos < end {
        let mut firsts: Vec<Piece> = starts.at(pos).values().copied().collect();
        if firsts.is_empty() {
            let i = copies
                .binary_search_by_key(&(starts.d, pos), |p| (p.dst, p.dst_start))
                .ok()?;
            out.push(copies[i]);
            pos += copies[i].len;
            continue;
        }
        if prefer == Prefer::Kept && firsts.iter().any(|p| kept[p.src_alloc]) {
            firsts.retain(|p| kept[p.src_alloc]);
        }
        let best = (firsts.into_iter())
            .map(|first| physical_piece(starts, end, first))
            .min_by_key(|parts| {
                let reach: u64 = parts.iter().map(|p| p.len).sum();
                (Reverse(reach), parts[0].src_alloc, parts[0].src_alloc_off)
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
            let allowed = |p: &Piece| self.holding.is_none_or(|h| h.allows(d, x, p.src_alloc));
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
/// `too_costly`: what copying was found to cost too much for, at this point.
pub(super) fn unretired(st: &State, too_costly: &BTreeMap<usize, CopyCost>) -> Vec<Unretired> {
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
                let cover = |holding| {
                    cover_all(
                        st,
                        x,
                        refs,
                        &none_retired,
                        &[],
                        holding,
                        Prefer::FewestPieces,
                    )
                };
                match cover(Some(&holding)) {
                    None if cover(None).is_some() => Obstacle::UnfitSource,
                    None => (too_costly.get(&x))
                        .map_or(Obstacle::NoSource, |&cost| Obstacle::CopyCost(cost)),
                    Some(pieces) if !within_bound(st, refs, &pieces) => Obstacle::Fragmentation,
                    Some(_) => {
                        // Otherwise the last round would have retired it.
                        assert!(
                            !worth_its_metadata(st, x, refs, &holding),
                            "allocation {x} is retirable at the fixed point"
                        );
                        Obstacle::Metadata
                    }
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
