//! The planner's working state, in block units, and the remap simulation
//! used between rounds.

use std::collections::BTreeMap;
use std::fmt;

use super::edges::EdgeIndex;
use super::holding::merged;
use super::model::{Action, AllocId, Compat, ExtentKind, FileId, Group, Role, Shortfall};
use super::round::Retirement;

/// The only model-wide invariant whose violation makes planning impossible.
/// Everything else malformed is dropped with a
/// [`Diagnostic`](super::Diagnostic).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ModelError {
    BlockSize(u64),
}

impl fmt::Display for ModelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ModelError::BlockSize(bs) => write!(f, "block size {bs} is not a power of two"),
        }
    }
}

impl std::error::Error for ModelError {}

/// A run of file blocks referencing consecutive blocks of one allocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) struct Seg {
    pub start: u64,
    pub len: u64,
    pub kind: ExtentKind,
    pub alloc: usize,
    pub alloc_off: u64,
}

impl Seg {
    pub fn end(&self) -> u64 {
        self.start + self.len
    }

    /// The part of this segment covering file blocks `from..to`.
    fn slice(&self, from: u64, to: u64) -> Seg {
        debug_assert!(self.start <= from && from < to && to <= self.end());
        Seg {
            start: from,
            len: to - from,
            alloc_off: self.alloc_off + (from - self.start),
            ..*self
        }
    }

    fn continues(&self, prev: &Seg) -> bool {
        prev.end() == self.start
            && prev.kind == self.kind
            && prev.alloc == self.alloc
            && prev.alloc_off + prev.len == self.alloc_off
    }
}

pub(super) struct FileState {
    /// Bytes.
    pub size: u64,
    /// Blocks within EOF (the last one may be partial).
    pub blocks: u64,
    pub role: Role,
    pub compat: Compat,
    pub inode: u64,
    /// Sorted, disjoint, maximal. Empty for a dropped file.
    pub segs: Vec<Seg>,
}

impl FileState {
    /// Rule 1 for one reference: it is in a file that may be a destination,
    /// is written data, and lies within EOF.
    pub fn redirectable(&self, seg: &Seg) -> bool {
        self.role == Role::Both && seg.kind == ExtentKind::Data && seg.end() <= self.blocks
    }
}

pub(super) struct AllocState {
    pub disk_bytes: Option<u64>,
    /// Why the census doesn't account for exactly the model's references;
    /// `None` when it does.
    pub shortfall: Option<Shortfall>,
    /// Never a source, as it isn't identified (`Census::Unidentified`), or some of it is preallocated
    /// space, not yet written: then its owner can still write there in place,
    /// as long as nobody else references any of it (`can_nocow_file_extent`,
    /// fs/btrfs/inode.c). Such references are never redirected, so this doesn't
    /// change.
    pub unfit: bool,
    /// Completeness rests on the unprivileged assertion, which only holds
    /// while one file references the allocation.
    pub asserted_unshared: bool,
}

impl AllocState {
    pub fn complete(&self) -> bool {
        self.shortfall.is_none()
    }
}

pub(super) struct State {
    pub block_size: u64,
    pub node_size: u64,
    pub files: Vec<FileState>,
    pub allocs: Vec<AllocState>,
    /// Files left out as malformed (their `segs` are empty).
    pub dropped: Vec<bool>,
    /// Per file.
    pub edges: Vec<EdgeIndex>,
    /// [`Plan::sparse_runs`](super::Plan::sparse_runs) for this state, by the
    /// index of the run in the model.
    pub sparse_runs: BTreeMap<usize, usize>,
}

impl State {
    /// The segment of `file` containing `block`, if it isn't a hole.
    pub fn seg_at(&self, file: usize, block: u64) -> Option<&Seg> {
        let segs = &self.files[file].segs;
        let i = segs.partition_point(|s| s.end() <= block);
        segs.get(i).filter(|s| s.start <= block)
    }

    /// Per allocation, its references as (file, segment index), in file then
    /// offset order.
    pub fn references(&self) -> Vec<Vec<(usize, usize)>> {
        let mut refs = vec![Vec::new(); self.allocs.len()];
        for (f, file) in self.files.iter().enumerate() {
            for (i, s) in file.segs.iter().enumerate() {
                refs[s.alloc].push((f, i));
            }
        }
        refs
    }

    /// Simulates one round's remaps: each destination range now references
    /// what its source range referenced. Sources are untouched within a round
    /// (rule 2), so the order of remaps doesn't matter.
    pub fn apply(&mut self, round: &[Retirement]) {
        let mut remaps: Vec<Vec<Seg>> = vec![Vec::new(); self.files.len()];
        for p in round.iter().flat_map(|r| &r.pieces) {
            remaps[p.dst].push(Seg {
                start: p.dst_start,
                len: p.len,
                kind: ExtentKind::Data,
                alloc: p.src_alloc,
                alloc_off: p.src_alloc_off,
            });
        }
        for (file, mut new) in self.files.iter_mut().zip(remaps) {
            if new.is_empty() {
                continue;
            }
            new.sort_by_key(|s| s.start);
            let mut segs = Vec::with_capacity(file.segs.len() + new.len());
            for old in &file.segs {
                segs.extend(carve(old, &new));
            }
            segs.extend(new);
            file.segs = normalize(segs);
        }
        // What makes the fixed-point loop terminate.
        let mut retired = vec![false; self.allocs.len()];
        for r in round {
            retired[r.alloc] = true;
        }
        let mut all_segs = self.files.iter().flat_map(|f| &f.segs);
        assert!(
            all_segs.all(|s| !retired[s.alloc]),
            "a retired allocation is still referenced"
        );
        // An unprivileged allocation used as a source is now shared, and the
        // next run would see FIEMAP SHARED: plan as that run would.
        let mut holder: Vec<Option<usize>> = vec![None; self.allocs.len()];
        for (f, file) in self.files.iter().enumerate() {
            for s in &file.segs {
                let a = &mut self.allocs[s.alloc];
                if a.asserted_unshared && *holder[s.alloc].get_or_insert(f) != f {
                    a.shortfall = Some(Shortfall::Shared);
                }
            }
        }
    }

    /// The public form of a retirement, in bytes.
    pub fn to_group<S: Copy + From<FileId>>(
        &self,
        round: u32,
        r: &Retirement,
        scratch: Option<S>,
    ) -> Group<S> {
        let bs = self.block_size;
        let copied = (r.pieces.iter())
            .filter(|p| p.src.is_none())
            .map(|p| (p.src_start, p.src_start + p.len))
            .collect();
        let written: u64 = merged(copied).iter().map(|(a, b)| b - a).sum();
        let actions = r
            .pieces
            .iter()
            .map(|p| {
                let len = self.byte_len(p.dst, p.dst_start, p.len);
                // Runs only match a partial EOF block with one of the same
                // length, so both sides agree.
                let src = match p.src {
                    Some(f) => {
                        assert_eq!(len, self.byte_len(f, p.src_start, p.len));
                        S::from(FileId(f))
                    }
                    None => scratch.expect("copy in ordinary plan"),
                };
                Action {
                    src,
                    src_offset: p.src_start * bs,
                    dst: FileId(p.dst),
                    dst_offset: p.dst_start * bs,
                    len,
                    src_alloc: AllocId(p.src_alloc),
                    src_alloc_offset: p.src_alloc_off * bs,
                    dst_alloc_offset: p.dst_alloc_off * bs,
                }
            })
            .collect();
        Group {
            round,
            retires: AllocId(r.alloc),
            retired_bytes: self.allocs[r.alloc].disk_bytes,
            written_bytes: written * bs,
            actions,
        }
    }

    /// Bytes in blocks `start..start + n` of `file`, short at EOF.
    fn byte_len(&self, file: usize, start: u64, n: u64) -> u64 {
        let bs = self.block_size;
        ((start + n) * bs).min(self.files[file].size) - start * bs
    }
}

/// The parts of `old` not covered by `new` (sorted, disjoint).
fn carve<'a>(old: &'a Seg, new: &'a [Seg]) -> impl Iterator<Item = Seg> + 'a {
    let first = new.partition_point(|n| n.end() <= old.start);
    let mut cur = old.start;
    let mut parts = Vec::new();
    for n in new[first..].iter().take_while(|n| n.start < old.end()) {
        if n.start > cur {
            parts.push(old.slice(cur, n.start));
        }
        cur = cur.max(n.end());
    }
    if cur < old.end() {
        parts.push(old.slice(cur, old.end()));
    }
    parts.into_iter()
}

/// Sorts and merges segments that continue each other. Input must be
/// disjoint.
pub(super) fn normalize(mut segs: Vec<Seg>) -> Vec<Seg> {
    segs.sort_by_key(|s| s.start);
    let mut out: Vec<Seg> = Vec::with_capacity(segs.len());
    for s in segs {
        match out.last_mut() {
            Some(prev) if s.continues(prev) => prev.len += s.len,
            _ => out.push(s),
        }
    }
    out
}
