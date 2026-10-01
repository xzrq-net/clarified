//! Equal-content runs and rejections turned into per-file edges: "these
//! blocks of this file have the same content as those blocks of that file".
//!
//! Edges are merged per (file, source file, alignment), so how runs are cut up
//! doesn't matter, and rejected windows are taken out.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use super::fragmentation;
use super::model::{ALL_PAIRS_MAX, Compat, Diagnostic, ExtentKind, FilePos, Model};
use super::state::{FileState, Seg};

/// Blocks `start..end` of the file this edge belongs to have the same content
/// as blocks `src_start..` of file `src`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Edge {
    pub start: u64,
    pub end: u64,
    pub src: usize,
    pub src_start: u64,
}

/// One file's edges, indexed for "which edges cover block `pos`" in
/// O(log n + answers): edges sorted by start, plus a max-end tree over them.
pub(super) struct EdgeIndex {
    edges: Vec<Edge>,
    /// Implicit binary tree over `leaves` slots: node `n` has children `2n`
    /// and `2n + 1`; leaf `i` is node `leaves + i`; each node holds the
    /// largest `end` below it (0 for empty slots).
    max_end: Vec<u64>,
    leaves: usize,
}

impl EdgeIndex {
    fn new(mut edges: Vec<Edge>) -> EdgeIndex {
        edges.sort_by_key(|e| (e.start, e.src, e.src_start));
        let leaves = edges.len().next_power_of_two();
        let mut max_end = vec![0; 2 * leaves];
        for (i, e) in edges.iter().enumerate() {
            max_end[leaves + i] = e.end;
        }
        for n in (1..leaves).rev() {
            max_end[n] = max_end[2 * n].max(max_end[2 * n + 1]);
        }
        EdgeIndex {
            edges,
            max_end,
            leaves,
        }
    }

    /// Replaces `out` with the edges overlapping blocks `start..end`.
    pub fn overlapping(&self, start: u64, end: u64, out: &mut Vec<Edge>) {
        out.clear();
        let starts_by = self.edges.partition_point(|e| e.start < end);
        self.collect(1, 0, self.leaves, starts_by, start, out);
    }

    /// Replaces `out` with the edges covering block `pos`.
    pub fn covering(&self, pos: u64, out: &mut Vec<Edge>) {
        out.clear();
        let starts_by = self.edges.partition_point(|e| e.start <= pos);
        self.collect(1, 0, self.leaves, starts_by, pos, out);
    }

    /// Edges among slots `lo..lo + len` (the subtree at `node`), restricted
    /// to slots below `starts_by`, that end after `pos`.
    fn collect(
        &self,
        node: usize,
        lo: usize,
        len: usize,
        starts_by: usize,
        pos: u64,
        out: &mut Vec<Edge>,
    ) {
        if lo >= starts_by || self.max_end[node] <= pos {
            return;
        }
        if len == 1 {
            out.push(self.edges[lo]);
            return;
        }
        let half = len / 2;
        self.collect(2 * node, lo, half, starts_by, pos, out);
        self.collect(2 * node + 1, lo + half, half, starts_by, pos, out);
    }
}

/// Per (file, source file, source start - file start): block intervals of
/// the file.
type EdgeSets = BTreeMap<(usize, usize, i128), Vec<(u64, u64)>>;

/// Builds every file's edges. `dropped` files take part in nothing; malformed
/// runs and rejections are reported in `diags`. `keep` ranks allocations for
/// choosing a star's hub (see `build::keep_rank`).
pub(super) fn build(
    model: &Model,
    files: &[FileState],
    dropped: &[bool],
    keep: &[(bool, usize)],
    diags: &mut Vec<Diagnostic>,
) -> Vec<EdgeIndex> {
    let bs = model.block_size;
    // Rejections first: stars consult them (`link_to_class`).
    let mut rejected = EdgeSets::new();
    let mut widened = BTreeSet::new();
    for (index, p) in model.rejected.iter().enumerate() {
        let members = [
            FilePos {
                file: p.a,
                offset: p.a_offset,
            },
            FilePos {
                file: p.b,
                offset: p.b_offset,
            },
        ];
        if let Err(problem) = check_shape(model, &members, p.len) {
            diags.push(Diagnostic::RejectionWidened { index, problem });
            widened.insert((p.a.0.min(p.b.0), p.a.0.max(p.b.0)));
            continue;
        }
        let (a, b) = ((p.a.0, p.a_offset / bs), (p.b.0, p.b_offset / bs));
        add_both_directions(&mut rejected, a, b, p.len.div_ceil(bs));
    }

    let mut equal = EdgeSets::new();
    // Rejections carried over to stars' representatives (`link_to_class`).
    let mut carried = EdgeSets::new();
    for (index, run) in model.equal.iter().enumerate() {
        if let Err(problem) = check_shape(model, &run.members, run.len) {
            diags.push(Diagnostic::EqualDropped { index, problem });
            continue;
        }
        let n = run.len.div_ceil(bs);
        let mut members: Vec<(usize, u64)> = run
            .members
            .iter()
            .filter(|m| !dropped[m.file.0])
            .map(|m| (m.file.0, m.offset / bs))
            .collect();
        members.sort();
        if members.len() <= ALL_PAIRS_MAX {
            add_all_pairs(&mut equal, &members, n);
            continue;
        }
        // Only members with the same compat can be each other's sources.
        let mut by_compat: BTreeMap<Compat, Vec<(usize, u64)>> = BTreeMap::new();
        for &m in &members {
            by_compat.entry(files[m.0].compat).or_default().push(m);
        }
        for part in by_compat.values() {
            if part.len() <= ALL_PAIRS_MAX {
                add_all_pairs(&mut equal, part, n);
            } else {
                add_stars(
                    &mut equal,
                    &rejected,
                    &mut carried,
                    bs,
                    files,
                    keep,
                    part,
                    n,
                );
            }
        }
    }
    // Added only now, so no rejection is carried twice.
    for (key, windows) in carried {
        rejected.entry(key).or_default().extend(windows);
    }

    let mut edges = vec![Vec::new(); files.len()];
    for ((dst, src, delta), intervals) in equal {
        if widened.contains(&(dst.min(src), dst.max(src))) {
            continue;
        }
        let holes = rejected.remove(&(dst, src, delta)).unwrap_or_default();
        for (start, end) in subtract(&union(intervals), &union(holes)) {
            let src_start =
                u64::try_from(i128::from(start) + delta).expect("runs start at nonnegative blocks");
            edges[dst].push(Edge {
                start,
                end,
                src,
                src_start,
            });
        }
    }
    edges.into_iter().map(EdgeIndex::new).collect()
}

/// The shape rules of [`super::model::EqualRun`], for runs and rejections.
fn check_shape(model: &Model, members: &[FilePos], len: u64) -> Result<(), &'static str> {
    let bs = model.block_size;
    if members.len() < 2 {
        return Err("fewer than two members");
    }
    if len == 0 {
        return Err("empty");
    }
    let mut all_end_at_eof = true;
    for m in members {
        let file = model.files.get(m.file.0).ok_or("no such file")?;
        if !m.offset.is_multiple_of(bs) {
            return Err("not block aligned");
        }
        let end = m.offset.checked_add(len).ok_or("past EOF")?;
        if end > file.size {
            return Err("past EOF");
        }
        all_end_at_eof &= end == file.size;
    }
    // An unaligned length ends every range in its file's last block, which
    // then all have the same partial length.
    if !len.is_multiple_of(bs) && !all_end_at_eof {
        return Err("unaligned length not ending at every EOF");
    }
    let mut sorted = members.to_vec();
    sorted.sort();
    if sorted.windows(2).any(|w| w[0] == w[1]) {
        return Err("repeated member");
    }
    Ok(())
}

fn add_both_directions(sets: &mut EdgeSets, a: (usize, u64), b: (usize, u64), n: u64) {
    let delta = i128::from(b.1) - i128::from(a.1);
    sets.entry((a.0, b.0, delta))
        .or_default()
        .push((a.1, a.1 + n));
    sets.entry((b.0, a.0, -delta))
        .or_default()
        .push((b.1, b.1 + n));
}

fn add_all_pairs(sets: &mut EdgeSets, members: &[(usize, u64)], n: u64) {
    for (i, &a) in members.iter().enumerate() {
        for &b in &members[i + 1..] {
            add_both_directions(sets, a, b, n);
        }
    }
}

/// What a member's range references: (offset in the run, blocks,
/// allocation, allocation offset) of each written piece. Members with equal
/// layouts reference the very same bytes ("twins", such as reflinks).
type Layout = Vec<(u64, u64, usize, u64)>;

/// Edges for a run of more than [`ALL_PAIRS_MAX`] members of one compat, in
/// linear number. Members are grouped by layout, so twins are treated alike
/// whatever their order. Two hub layouts are chosen: the best ([`score`]),
/// and the one that differs from it in the most written blocks (copies of
/// the first hub's bytes need another source), then the best. Every member
/// takes the hubs it isn't a twin of as sources, through one representative
/// each: twins reference the same bytes, so any of them is as good a source.
/// Edges go one way, from the hubs, so no twin gets sources another lacks.
#[allow(clippy::too_many_arguments)]
fn add_stars(
    equal: &mut EdgeSets,
    rejected: &EdgeSets,
    carried: &mut EdgeSets,
    bs: u64,
    files: &[FileState],
    keep: &[(bool, usize)],
    members: &[(usize, u64)],
    n: u64,
) {
    let mut classes: BTreeMap<Layout, Vec<(usize, u64)>> = BTreeMap::new();
    for &m in members {
        classes.entry(layout(files, m, n)).or_default().push(m);
    }
    let score = |l: &Layout| score(bs, keep, l, n);
    let first = classes.keys().max_by_key(|l| score(l)).expect("members");
    let second = (classes.keys())
        .filter(|l| *l != first)
        .map(|l| (differing_blocks(l, first), l))
        .filter(|&(differ, _)| differ > 0)
        .max_by_key(|&(differ, l)| (differ, score(l)))
        .map(|(_, l)| l);
    for hub in std::iter::once(first).chain(second) {
        let twins = &classes[hub];
        for (l, ms) in &classes {
            if l != hub {
                for &m in ms {
                    link_to_class(equal, rejected, carried, m, twins, n);
                }
            }
        }
    }
}

/// Makes `m` take sources from the class `twins` through its first member,
/// carrying over (into `carried`) rejections between `m` and the other
/// twins: within this run's `n` blocks a twin references the same bytes as
/// the representative, so content found different from one there is
/// different from the other. Outside them, twins may differ.
fn link_to_class(
    equal: &mut EdgeSets,
    rejected: &EdgeSets,
    carried: &mut EdgeSets,
    m: (usize, u64),
    twins: &[(usize, u64)],
    n: u64,
) {
    let rep = twins[0];
    let delta = |t: (usize, u64)| i128::from(t.1) - i128::from(m.1);
    equal
        .entry((m.0, rep.0, delta(rep)))
        .or_default()
        .push((m.1, m.1 + n));
    // `m`'s rejections against twins: few, found by `m`'s file.
    let range = (m.0, 0, i128::MIN)..=(m.0, usize::MAX, i128::MAX);
    let (start, end) = (m.1, m.1 + n);
    let holes: Vec<(u64, u64)> = (rejected.range(range))
        .filter(|&(&(_, src, d), _)| {
            (src, d) != (rep.0, delta(rep))
                && (twins.binary_search_by(|t| (t.0, delta(*t)).cmp(&(src, d)))).is_ok()
        })
        .flat_map(|(_, windows)| windows.iter())
        .map(|&(s, e)| (s.max(start), e.min(end)))
        .filter(|&(s, e)| s < e)
        .collect();
    if !holes.is_empty() {
        let windows = carried.entry((m.0, rep.0, delta(rep))).or_default();
        windows.extend(holes);
    }
}

fn layout(files: &[FileState], (f, start): (usize, u64), n: u64) -> Layout {
    let end = start + n;
    (written(files, (f, start), n))
        .map(|s| {
            let from = s.start.max(start);
            let blocks = s.end().min(end) - from;
            (
                from - start,
                blocks,
                s.alloc,
                s.alloc_off + (from - s.start),
            )
        })
        .collect()
}

/// How good a hub a layout of an `n`-block run is, larger is better: first
/// few enough pieces that the fragmentation bound accepts it as a source for
/// a contiguous destination, then the most written blocks in allocations no
/// round can retire (source-only, census-pinned), then the most written
/// blocks (a hole or prealloc block can't be a source), then the keep rank
/// (`build::keep_rank`) of its first written allocation, then the lowest
/// layout. Distinct layouts never tie.
fn score(
    bs: u64,
    keep: &[(bool, usize)],
    l: &Layout,
    n: u64,
) -> (bool, u64, u64, usize, Reverse<Layout>) {
    let usable = fragmentation::acceptable(bs, n, 1, l.len());
    let pinned = (l.iter()).filter(|p| keep[p.2].0).map(|p| p.1).sum();
    let data = l.iter().map(|p| p.1).sum();
    let rank = l.first().map_or(0, |p| keep[p.2].1);
    (usable, pinned, data, rank, Reverse(l.clone()))
}

/// Blocks written in both layouts that reference different bytes.
fn differing_blocks(a: &Layout, b: &Layout) -> u64 {
    let mut total = 0;
    let mut j = 0;
    for &(start, len, alloc, off) in b {
        let end = start + len;
        while j < a.len() && a[j].0 + a[j].1 <= start {
            j += 1;
        }
        for &(a_start, a_len, a_alloc, a_off) in a[j..].iter().take_while(|p| p.0 < end) {
            let overlap = end.min(a_start + a_len) - start.max(a_start);
            // The same bytes iff the same allocation at the same alignment.
            let shift = |s: u64, o: u64| i128::from(o) - i128::from(s);
            if a_alloc != alloc || shift(a_start, a_off) != shift(start, off) {
                total += overlap;
            }
        }
    }
    total
}

/// The written-data segments over blocks `start..start + n` of file `f`.
fn written(files: &[FileState], (f, start): (usize, u64), n: u64) -> impl Iterator<Item = &Seg> {
    let segs = &files[f].segs;
    let first = segs.partition_point(|s| s.end() <= start);
    (segs[first..].iter())
        .take_while(move |s| s.start < start + n)
        .filter(|s| s.kind == ExtentKind::Data)
}

/// Merges overlapping and touching half-open intervals.
fn union(mut v: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    v.sort();
    let mut out: Vec<(u64, u64)> = Vec::with_capacity(v.len());
    for (s, e) in v {
        match out.last_mut() {
            Some(last) if s <= last.1 => last.1 = last.1.max(e),
            _ => out.push((s, e)),
        }
    }
    out
}

/// `from` minus `holes`; both sorted and disjoint.
fn subtract(from: &[(u64, u64)], holes: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let mut h = 0;
    for &(s, e) in from {
        // Holes ending by `s` can't affect this or any later interval.
        while h < holes.len() && holes[h].1 <= s {
            h += 1;
        }
        let mut cur = s;
        for &(hs, he) in holes[h..].iter().take_while(|hole| hole.0 < e) {
            if hs > cur {
                out.push((cur, hs));
            }
            cur = cur.max(he);
        }
        if cur < e {
            out.push((cur, e));
        }
    }
    out
}
