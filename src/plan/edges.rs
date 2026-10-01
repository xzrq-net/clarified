//! Equal-content runs and rejections turned into per-file edges: "these
//! blocks of this file have the same content as those blocks of that file".
//!
//! Edges are merged per (file, source file, alignment), so how runs are cut up
//! doesn't matter, and rejected windows are taken out.

use std::collections::{BTreeMap, BTreeSet};

use super::model::{Diagnostic, FilePos, Model};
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
/// runs and rejections are reported in `diags`.
pub(super) fn build(
    model: &Model,
    files: &[FileState],
    dropped: &[bool],
    diags: &mut Vec<Diagnostic>,
) -> Vec<EdgeIndex> {
    let bs = model.block_size;
    let mut equal = EdgeSets::new();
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
        // The star's hub: the member with the most written data, first on
        // ties.
        let mut hub = None;
        let mut most = 0;
        for &(f, start) in &members {
            let data = data_blocks(&files[f].segs, start, start + n);
            if hub.is_none() || data > most {
                (hub, most) = (Some((f, start)), data);
            }
        }
        let Some(hub) = hub else { continue };
        for &m in members.iter().filter(|&&m| m != hub) {
            add_both_directions(&mut equal, hub, m, n);
        }
    }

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

/// Written-data blocks among blocks `start..end`.
fn data_blocks(segs: &[Seg], start: u64, end: u64) -> u64 {
    let first = segs.partition_point(|s| s.end() <= start);
    segs[first..]
        .iter()
        .take_while(|s| s.start < end)
        .filter(|s| s.kind == super::model::ExtentKind::Data)
        .map(|s| s.end().min(end) - s.start.max(start))
        .sum()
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
