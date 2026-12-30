//! One round at an ordinary fixed point. Discover gaps per reference, then cover
//! again with their union per allocation as one more source.
//!
//! What a retirement may cost is one sum. The allocation's size on disk has to
//! be at least:
//!
//! - twice what is written, so that no more is written than is freed;
//! - 128 KiB per piece added, over all files, as rule 3 has it for each file;
//! - the metadata that rule 3 has it cost.
//!
//! Which sources a file may take is rule 3's as well.

use super::*;
use crate::plan::holding::{merged, without};
use crate::plan::model::{CopyCost, LayoutCost, Model};
use crate::plan::state::AllocState;

type Interval = (u64, u64);

/// A sparse class's two hubs cannot prove absence of a copy. Keep its
/// ranges out of scratch, without expanding the class into all pairs.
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
    /// Otherwise the cost, if that is all that is in the way.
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
        let mut copies = Vec::new();
        let mut known = Vec::new();
        let mut room = 8;
        let mut any_source = false;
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
            // Many references can see the same ranges: keep their union.
            if known.len() > room {
                known = merged(known);
                room = room.max(2 * known.len());
            }
            let whole = (seg.alloc_off, seg.alloc_off + seg.len);
            for (a, b) in without(&[whole], &merged(covered)) {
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
                    src_start: a + 1,
                    src_alloc: first,
                    src_alloc_off: 0,
                    continues: false,
                });
            }
        }
        if !any_source || copies.is_empty() {
            return Err(None);
        }
        let ranges = merged(
            copies
                .iter()
                .map(|p| (p.dst_alloc_off, p.dst_alloc_off + p.len))
                .collect(),
        );
        let written = ranges
            .iter()
            .map(|&(a, b)| b - a)
            .sum::<u64>()
            .checked_mul(bs)
            .ok_or(None)?;
        if !self.may_copy(&copies, &ranges, &known) || !one_tail(&tails, &copies, &ranges) {
            return Err(None);
        }
        let mut cost = CopyCost {
            written,
            layout: None,
        };
        if cost.total() > disk {
            return Err(Some(cost));
        }

        // A normalized destination segment contributes at most one piece
        // per gap. Touching gaps of consecutive allocation bytes in the
        // same file would already be one segment.
        for p in &mut copies {
            let i = ranges.partition_point(|r| r.1 <= p.dst_alloc_off);
            p.src_alloc = first + i;
            p.src_alloc_off = p.dst_alloc_off - ranges[i].0;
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
            pieces.extend(cover(&mut starts, &[], Prefer::FewestPieces, &copies).ok_or(None)?);
        }
        let feet = footprints(st, refs, &pieces);
        let metadata = metadata_cost(st, refs, self.holding);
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
        pieces.sort_by_key(|p| p.src.is_some());
        Ok((pieces, ranges))
    }

    /// A known alternative anywhere disqualifies the whole copied interval.
    /// (Known in pair-compatible files, that is: others are never compared.)
    /// This includes a different offset in x and any reference taking an
    /// ordinary source, even one that has no edge from the other aliases.
    fn may_copy(&self, copies: &[Piece], ranges: &[Interval], known: &[Interval]) -> bool {
        let overlaps = |rs: &[Interval], a, b| {
            rs.get(rs.partition_point(|r| r.1 <= a))
                .is_some_and(|r| r.0 < b)
        };
        !known.iter().any(|&(a, b)| overlaps(ranges, a, b))
            && !copies.iter().any(|p| {
                self.sparse
                    .get(&p.dst)
                    .is_some_and(|rs| overlaps(rs, p.dst_start, p.dst_start + p.len))
            })
    }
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
