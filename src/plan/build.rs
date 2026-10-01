//! From a [`Model`] to the planner's [`State`]: validation, conversion to
//! blocks, normalization, and evaluation of the census evidence.
//!
//! Normalization makes decisions independent of how the input is cut up and
//! ordered: adjacent extents that continue each other are merged, and so are
//! equal runs per (file, file, alignment). Malformed parts are dropped with a
//! [`Diagnostic`], always toward planning less.

use super::edges;
use super::model::{
    AllocId, Allocation, Census, CensusRef, Diagnostic, File, FileId, Model, Shortfall,
};
use super::round;
use super::state::{AllocState, FileState, ModelError, Seg, State, normalize};

/// Offsets and lengths beyond this are malformed (it's `MAX_LFS_FILESIZE`), so
/// block arithmetic can't overflow.
const LIMIT: u64 = i64::MAX as u64;

pub(super) fn build(model: &Model) -> Result<(State, Vec<Diagnostic>), ModelError> {
    let bs = model.block_size;
    if !bs.is_power_of_two() {
        return Err(ModelError::BlockSize(bs));
    }
    let mut diags = Vec::new();
    let mut files = Vec::with_capacity(model.files.len());
    let mut dropped = vec![false; model.files.len()];
    for (i, f) in model.files.iter().enumerate() {
        let segs = segments(model, f).unwrap_or_else(|(extent, problem)| {
            diags.push(Diagnostic::FileDropped {
                file: FileId(i),
                extent,
                problem,
            });
            dropped[i] = true;
            Vec::new()
        });
        files.push(FileState {
            size: f.size,
            blocks: f.size.div_ceil(bs),
            role: f.role,
            compat: f.compat,
            segs,
        });
    }
    let allocs = allocations(model, &dropped, &mut diags);
    let mut state = State {
        block_size: bs,
        files,
        allocs,
        dropped,
        edges: Vec::new(),
    };
    build_edges(model, &mut state, &mut diags);
    Ok((state, diags))
}

/// (Re)builds `st`'s edges from the model's runs for its current layouts:
/// the hubs of large runs depend on them (`keep_rank`).
pub(super) fn build_edges(model: &Model, st: &mut State, diags: &mut Vec<Diagnostic>) {
    let keep = keep_rank(st);
    st.edges = edges::build(model, &st.files, &st.dropped, &keep, diags);
}

/// Per allocation, how strongly it is expected to stay, for choosing a
/// star's hub: allocations no round can retire (incomplete census, or a
/// reference that can't be redirected) rank above all others, which rank by
/// how late the first round would try to retire them. Unreferenced ones rank
/// lowest.
fn keep_rank(st: &State) -> Vec<(bool, usize)> {
    let refs = st.references();
    let mut rank = vec![(false, 0); st.allocs.len()];
    for (i, x) in round::retirement_order(st, &refs).into_iter().enumerate() {
        let pinned = !st.allocs[x].complete()
            || refs[x]
                .iter()
                .any(|&(d, s)| !st.files[d].redirectable(&st.files[d].segs[s]));
        rank[x] = (pinned, i + 1);
    }
    rank
}

/// The file's extents as normalized segments, or the first problem (with the
/// extent's index, if it's about one extent).
fn segments(model: &Model, f: &File) -> Result<Vec<Seg>, (Option<usize>, &'static str)> {
    let bs = model.block_size;
    if f.size > LIMIT {
        return Err((None, "size too large"));
    }
    let mut segs = Vec::with_capacity(f.extents.len());
    for (index, e) in f.extents.iter().enumerate() {
        let err = |problem| Err((Some(index), problem));
        if e.alloc.0 >= model.allocations.len() {
            return err("no such allocation");
        }
        if e.len == 0 {
            return err("empty");
        }
        if !(e.offset | e.len | e.alloc_offset).is_multiple_of(bs) {
            return err("not block aligned");
        }
        if e.offset.checked_add(e.len).is_none_or(|end| end > LIMIT)
            || e.alloc_offset
                .checked_add(e.len)
                .is_none_or(|end| end > LIMIT)
        {
            return err("too large");
        }
        segs.push(Seg {
            start: e.offset / bs,
            len: e.len / bs,
            kind: e.kind,
            alloc: e.alloc.0,
            alloc_off: e.alloc_offset / bs,
        });
    }
    segs.sort_by_key(|s| s.start);
    if segs.windows(2).any(|w| w[0].end() > w[1].start) {
        return Err((None, "overlapping extents"));
    }
    Ok(normalize(segs))
}

/// Each allocation's size and whether its census accounts for exactly the
/// model's references to it (rule 1).
fn allocations(model: &Model, dropped: &[bool], diags: &mut Vec<Diagnostic>) -> Vec<AllocState> {
    // Per allocation, (file, extent offset) of every model extent naming it.
    let mut named: Vec<Vec<(usize, u64)>> = vec![Vec::new(); model.allocations.len()];
    // Allocations named by a dropped file: their references are unknown.
    let mut tainted = vec![false; model.allocations.len()];
    for (f, file) in model.files.iter().enumerate() {
        for e in &file.extents {
            if let Some(refs) = named.get_mut(e.alloc.0) {
                refs.push((f, e.offset));
                tainted[e.alloc.0] |= dropped[f];
            }
        }
    }
    model
        .allocations
        .iter()
        .zip(named)
        .enumerate()
        .map(|(a, (alloc, mut refs))| {
            if alloc.disk_bytes == Some(0) {
                diags.push(Diagnostic::AllocationPinned {
                    alloc: AllocId(a),
                    problem: "zero disk bytes",
                });
                return AllocState {
                    disk_bytes: None,
                    shortfall: Some(Shortfall::Malformed),
                    asserted_unshared: false,
                };
            }
            refs.sort();
            let shortfall = if tainted[a] {
                Some(Shortfall::Malformed)
            } else {
                census_shortfall(alloc, &refs)
            };
            AllocState {
                disk_bytes: alloc.disk_bytes,
                shortfall,
                asserted_unshared: alloc.census == Census::AssertedUnshared,
            }
        })
        .collect()
}

/// Why the census evidence doesn't account for exactly `refs`, the sorted
/// (file, extent offset) of the model's extents naming the allocation;
/// `None` if it does.
fn census_shortfall(alloc: &Allocation, refs: &[(usize, u64)]) -> Option<Shortfall> {
    match &alloc.census {
        Census::Listed(listed) => {
            let mut census = Vec::with_capacity(listed.len());
            for r in listed {
                match *r {
                    CensusRef::File { file, offset } => census.push((file.0, offset)),
                    CensusRef::Outside => return Some(Shortfall::Outside),
                }
            }
            census.sort();
            (census != refs).then_some(Shortfall::Mismatch)
        }
        Census::Unknown => Some(Shortfall::Unknown),
        Census::AssertedUnshared => {
            let one_file = refs.windows(2).all(|w| w[0].0 == w[1].0);
            (!one_file).then_some(Shortfall::Shared)
        }
    }
}
