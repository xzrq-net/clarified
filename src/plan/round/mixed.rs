//! One round at an ordinary fixed point. Discover gaps per reference, then cover
//! again with their union per allocation as one more source.
//!
//! What a retirement may cost is one sum. The allocation's size on disk has to
//! be at least:
//!
//! - twice what is written, so that no more is written than is freed;
//! - 128 KiB per piece added, over all files, as rule 3 has it for each file;
//! - four times the leaves that snapshots stop sharing ([`METADATA`]), each in full:
//!   that more in it will be redirected, as rule 3 assumes, isn't certain.
//!
//! Which sources a file may take is rule 3's as well. Where nothing has to be
//! written the sum is still the rule, though rule 3 may have refused: so what is
//! left of a group that ended early, with its copy in use, can be finished.

use super::*;
use crate::plan::holding::{merged, without};
use crate::plan::model::{CopyCost, LayoutCost, Model};
use crate::plan::state::AllocState;

type Interval = (u64, u64);

/// A sparse class's two hubs cannot prove absence of a copy. Count its ranges as
/// having one, without expanding the class into all pairs.
fn sparse_ranges(st: &State, model: &Model) -> BTreeMap<usize, Vec<Interval>> {
    let mut ranges = BTreeMap::<usize, Vec<Interval>>::new();
    for &i in st.sparse_runs.keys() {
        let run = &model.equal[i];
        for m in &run.members {
            let start = m.offset / st.block_size;
            ranges
                .entry(m.file.0)
                .or_default()
                .push((start, start + run.len.div_ceil(st.block_size)));
        }
    }
    for v in ranges.values_mut() {
        *v = merged(std::mem::take(v));
    }
    ranges
}

/// The round, and what it would have cost to retire those allocations for which
/// that was too much.
pub(in crate::plan) fn mixed(
    st: &mut State,
    model: &Model,
) -> (Vec<Retirement>, BTreeMap<usize, CopyCost>) {
    let refs = st.references();
    let mut kept = vec![false; refs.len()];
    let mut retired = vec![false; refs.len()];
    let sparse = sparse_ranges(st, model);
    let holding = Holding::new(st);
    let mut out = Vec::new();
    let mut fresh = Vec::new();
    let mut too_costly = BTreeMap::new();
    for x in retirement_order(st, &refs) {
        if kept[x] || !redirectable(st, x, &refs) || st.allocs[x].asserted_unshared {
            continue;
        }
        let candidate = Candidate {
            st,
            x,
            refs: &refs[x],
            holding: &holding,
            retired: &retired,
            sparse: &sparse,
        };
        let (pieces, ranges) = match candidate.retire(refs.len() + fresh.len()) {
            Ok(found) => found,
            Err(cost) => {
                too_costly.extend(cost.map(|cost| (x, cost)));
                continue;
            }
        };
        retired[x] = true;
        for p in &pieces {
            if p.src.is_some() {
                kept[p.src_alloc] = true;
            }
        }
        out.push(Retirement { alloc: x, pieces });
        fresh.extend(ranges.into_iter().map(|(a, b)| AllocState {
            disk_bytes: Some((b - a) * st.block_size),
            shortfall: None,
            unfit: false,
            asserted_unshared: false,
        }));
    }
    st.allocs.extend(fresh);
    (out, too_costly)
}

struct Candidate<'a> {
    st: &'a State,
    x: usize,
    refs: &'a [(usize, usize)],
    holding: &'a Holding<'a>,
    retired: &'a [bool],
    sparse: &'a BTreeMap<usize, Vec<Interval>>,
}

impl Candidate<'_> {
    /// The pieces, and what of `x` they copy to allocations numbered from `first`.
    /// Otherwise the cost, if that is too much.
    fn retire(&self, first: usize) -> Result<(Vec<Piece>, Vec<Interval>), Option<CopyCost>> {
        let (st, x, refs) = (self.st, self.x, self.refs);
        let bs = st.block_size;
        let disk = st.allocs[x].disk_bytes.ok_or(None)?;
        let compat = st.files[refs[0].0].compat;
        if compat.nodatasum || refs.iter().any(|&(d, _)| st.files[d].compat != compat) {
            return Err(None);
        }

        // Classify before choosing sources. A competing retirement or a
        // tighter holding budget may block this group, never enlarge a gap.
        let mut edges = Vec::new();
        // (Where in scratch is settled once all that is to be copied is known.)
        let mut copies = Vec::new();
        let mut known = Vec::new();
        let mut room = 8;
        let mut any_source = false;
        let mut whole = Vec::new();
        // Partial last blocks to copy: which of `x`'s, and their bytes.
        let mut tails = Vec::new();
        for &(d, i) in refs {
            let seg = &st.files[d].segs[i];
            let mut covered = Vec::new();
            alternatives(st, d, seg, &mut edges, |a, b, y, o| {
                if y != x || o != a {
                    known.push((a, b));
                }
                if y != x && self.holding.allows(d, x, y) {
                    covered.push((a, b));
                    any_source = true;
                }
            });
            let end = seg.start + seg.len;
            let sparse = self.sparse.get(&d).map_or(&[][..], |rs| {
                let first = rs.partition_point(|r| r.1 <= seg.start);
                &rs[first..first + rs[first..].partition_point(|r| r.0 < end)]
            });
            known.extend(sparse.iter().map(|&(a, b)| {
                let at = |block: u64| seg.alloc_off + (block.clamp(seg.start, end) - seg.start);
                (at(a), at(b))
            }));
            // Many references can see the same ranges: keep their union.
            if known.len() > room {
                known = merged(known);
                room = room.max(2 * known.len());
            }
            let all = (seg.alloc_off, seg.alloc_off + seg.len);
            whole.push(all);
            for (a, b) in without(&[all], &merged(covered)) {
                let start = seg.start + (a - seg.alloc_off);
                let len = b - a;
                if start + len > st.files[d].size / bs {
                    tails.push((b - 1, st.files[d].size % bs));
                }
                copies.push(Piece {
                    dst: d,
                    dst_start: start,
                    dst_alloc_off: a,
                    len,
                    src: None,
                    src_start: 0,
                    src_alloc: first,
                    src_alloc_off: 0,
                    continues: false,
                });
            }
        }
        if known.is_empty() {
            return Err(None);
        }
        // The blocks without any known equal copy have to be written, whatever
        // sources the others have. (Known in pair-compatible files, that is:
        // others are never compared.)
        let unknown = without(&merged(whole), &merged(known));
        let written = (unknown.iter().map(|&(a, b)| b - a).sum::<u64>())
            .checked_mul(bs)
            .ok_or(None)?;
        let mut cost = CopyCost {
            written,
            layout: None,
        };
        if cost.total() > disk {
            return Err(Some(cost));
        }
        // They alone may be: not a block that some reference has no permitted
        // source for, though a copy of it is known.
        let ranges = merged(
            copies
                .iter()
                .map(|p| (p.dst_alloc_off, p.dst_alloc_off + p.len))
                .collect(),
        );
        if !any_source || ranges != unknown || !one_tail(&tails, &copies, &ranges) {
            return Err(None);
        }

        // A normalized destination segment contributes at most one piece
        // per gap and copy. Touching gaps of consecutive allocation bytes in
        // the same file would already be one segment.
        let ranges = in_parts(&ranges, (COPY_LEN / bs).max(1));
        let mut parts = Vec::new();
        for p in &copies {
            let (start, end) = (p.dst_alloc_off, p.dst_alloc_off + p.len);
            let first_part = ranges.partition_point(|r| r.1 <= start);
            for (i, &(a, b)) in ranges.iter().enumerate().skip(first_part) {
                if a >= end {
                    break;
                }
                let (from, to) = (a.max(start), b.min(end));
                parts.push(Piece {
                    dst_start: p.dst_start + (from - start),
                    dst_alloc_off: from,
                    len: to - from,
                    // Not at 0, where data could be inline, and a block apart from
                    // the next, so that btrfs stores each by itself.
                    src_start: 1 + from + i as u64,
                    src_alloc: first + i,
                    src_alloc_off: from - a,
                    ..*p
                });
            }
        }
        let mut pieces = Vec::new();
        for (d, segs) in stretches(st, refs) {
            let mut starts = Starts {
                st,
                d,
                segs,
                x,
                retired: self.retired,
                holding: Some(self.holding),
                edges: Vec::new(),
                memo: BTreeMap::new(),
            };
            pieces.extend(cover(&mut starts, &[], Prefer::FewestPieces, &parts).ok_or(None)?);
        }
        let feet = footprints(st, refs, &pieces);
        let metadata = METADATA * metadata_cost(st, refs, |refs| whole_leaves(st, refs));
        cost.layout = Some(LayoutCost {
            pieces: (feet.iter().map(|f| f.after.saturating_sub(f.now) as u64)).sum(),
            metadata: u64::try_from(metadata).unwrap_or(u64::MAX),
        });
        if cost.total() > disk {
            return Err(Some(cost));
        }
        // The copy first: should the rest not be done, that still has sources, so an
        // ordinary retirement can finish it. The other way around, what is left
        // would be data without any equal, for which nothing is ever retired.
        // And one part of the copy after the other, each with all that refers to it:
        // then at most one is in use for less than all of it.
        pieces.sort_by_key(|p| {
            (
                p.src.is_some(),
                if p.src.is_none() { p.src_start } else { 0 },
            )
        });
        Ok((pieces, ranges))
    }
}

/// What a leaf that snapshots stop sharing counts for. The node above it may be
/// copied as well, and btrfs by default stores metadata twice, but data once.
/// (Nodes further up have so many leaves below them that they don't matter.)
const METADATA: u128 = 4;

/// The longest allocation to copy to: what one dedupe call takes. So a
/// group that ends between two calls leaves no part of a copy in use and the rest
/// taking space for nothing, unless files reference different parts of it.
const COPY_LEN: u64 = 16 << 20;

/// `ranges` in parts of at most `len` blocks.
fn in_parts(ranges: &[Interval], len: u64) -> Vec<Interval> {
    (ranges.iter())
        .flat_map(|&(a, b)| {
            (0..(b - a).div_ceil(len)).map(move |n| (a + n * len, b.min(a + (n + 1) * len)))
        })
        .collect()
}

/// Whether scratch can hold the partial last blocks among `copies`. The kernel
/// takes one only from the end of a file (`generic_remap_checks`,
/// fs/remap_range.c), and scratch has one end: so they are all the same block,
/// with the same length, after everything else, and nothing needs all of it.
fn one_tail(tails: &[(u64, u64)], copies: &[Piece], ranges: &[Interval]) -> bool {
    let Some(&tail) = tails.first() else {
        return true;
    };
    let at_tail = |p: &&Piece| p.dst_alloc_off + p.len == tail.0 + 1;
    tails.iter().all(|&t| t == tail)
        && ranges.last().is_some_and(|r| r.1 == tail.0 + 1)
        && copies.iter().filter(at_tail).count() == tails.len()
}
