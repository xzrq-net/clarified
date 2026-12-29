//! The planner's [`Model`] from runs of equal content (whole-file classes
//! and extent-level classes alike): the member files' extents, the
//! allocations they reference with their census, one [`EqualRun`] per run,
//! and the cached rejections that still apply. What it is built from is all
//! read before (`members.rs`, `allocations.rs`, `census.rs`); this is pure.

use std::collections::HashMap;

use super::allocations::{Allocation, Allocations};
use super::census::{CensusGap, References};
use super::layout::{Layout, Place};
use super::{AllocIdentity, ContentMarker};
use crate::apply::Rejection;
use crate::plan::{
    self, AllocId, Census, Compat, EqualRun, Extent, ExtentKind, FilePos, Model, Pairing, Role,
};
use crate::walk::{self, Identity, Inventory};

pub(super) struct Built {
    pub model: Model,
    pub files: Vec<walk::FileId>,
    pub allocations: Vec<AllocIdentity>,
    /// Model file `i`'s content marker, which the model's runs rest on.
    pub markers: Vec<ContentMarker>,
    /// Allocations that couldn't be retired anyway (a source-only or
    /// preallocated reference, or no run touches them), so had no census
    /// taken.
    pub census_not_taken: u64,
    /// Allocations whose census was asked for but is unusable, or that weren't
    /// identified, in address order.
    pub census_gaps: Vec<(AllocIdentity, CensusGap)>,
}

/// What a model needs of one of its files.
pub(super) struct ModelFile {
    pub ino: u64,
    pub role: Role,
    pub compat: Compat,
    pub marker: ContentMarker,
    pub layout: Layout,
    /// Root mode, once the allocations are identified: per extent, the row of
    /// [`Allocations`] that it references.
    pub rows: Vec<u32>,
}

/// `len` bytes of equal content at each member's `(file, offset)`: a
/// whole-file class (offsets 0, the file size) or an extent-level class.
/// Shaped as [`EqualRun`] requires.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Run {
    pub members: Vec<(walk::FileId, u64)>,
    pub len: u64,
}

/// What of the model says which allocations are worth a census. An empty one is
/// that of no files.
#[derive(Default)]
pub(super) struct Draft {
    equal: Vec<EqualRun>,
    /// Root mode: per row of the [`Allocations`].
    uses: Vec<Use>,
}

/// How the model's files use an allocation.
#[derive(Clone, Copy, Default)]
struct Use {
    /// Some extent of them references it.
    referenced: bool,
    /// Some run has data of it.
    in_run: bool,
    /// Some reference to it can't be redirected: it is preallocated, or in a
    /// file that is no destination.
    held: bool,
}

impl Use {
    /// It might be retired, if its census shows no other references. (One that
    /// is in no run has no equal copy to explain either, so the plan never
    /// mentions it.)
    fn is_retirable(self) -> bool {
        self.in_run && !self.held
    }
}

impl Draft {
    /// Of `runs` over `files`: their members exactly, by id. (Model files are in
    /// walk order, so planner tie-breaks follow it.)
    pub fn new(
        files: &[(walk::FileId, ModelFile)],
        runs: &[Run],
        allocations: &Allocations,
    ) -> Draft {
        debug_assert!(files.is_sorted_by(|a, b| a.0 < b.0));
        let equal: Vec<EqualRun> = (runs.iter())
            .map(|run| {
                let mut members: Vec<FilePos> = (run.members.iter())
                    .map(|&(id, offset)| FilePos {
                        file: model_id(files, id).expect("run members are model files"),
                        offset,
                    })
                    .collect();
                members.sort();
                EqualRun {
                    members,
                    len: run.len,
                }
            })
            .collect();
        let uses = uses(files, &equal, allocations.len());
        Draft { equal, uses }
    }

    /// Root mode: the rows of the allocations worth a census.
    pub fn retirable(&self) -> Vec<u32> {
        let rows = (0..).zip(&self.uses);
        rows.filter(|(_, used)| used.is_retirable())
            .map(|(row, _)| row)
            .collect()
    }

    /// The model, of the same files and allocations. With the `rejections`
    /// whose files are both modelled under the content markers they were
    /// recorded with. In root mode with the `census` of what is
    /// [`Draft::retirable`]; unprivileged mode models each file's data as one
    /// allocation (see [`crate::plan`], "Unprivileged mode").
    pub fn build(
        self,
        inventory: &Inventory,
        files: &[(walk::FileId, ModelFile)],
        rejections: &[Rejection],
        allocations: &Allocations,
        census: Vec<References>,
    ) -> Built {
        let scope = inventory.scope();
        let block = u64::from(scope.fs_info().sectorsize);
        let mut built = Built {
            model: Model {
                block_size: block,
                node_size: u64::from(scope.fs_info().nodesize),
                files: Vec::with_capacity(files.len()),
                allocations: Vec::new(),
                equal: self.equal,
                rejected: pairings(inventory, files, rejections),
            },
            files: files.iter().map(|f| f.0).collect(),
            allocations: Vec::new(),
            markers: files.iter().map(|f| f.1.marker).collect(),
            census_not_taken: 0,
            census_gaps: Vec::new(),
        };
        if scope.mode().is_root() {
            add_extent_items(&mut built, files, &self.uses, allocations, census);
        } else {
            add_file_data(&mut built, files, block);
        }
        built
    }
}

/// Root mode: how `files` with the equal ranges `runs` use each of `rows`
/// allocations.
fn uses(files: &[(walk::FileId, ModelFile)], runs: &[EqualRun], rows: usize) -> Vec<Use> {
    let mut uses = vec![Use::default(); rows];
    let mut ranges: Vec<Vec<(u64, u64)>> = vec![Vec::new(); files.len()];
    for run in runs {
        for m in &run.members {
            ranges[m.file.0].push((m.offset, m.offset.saturating_add(run.len)));
        }
    }
    for ((_, file), mut ranges) in files.iter().zip(ranges) {
        // Merged, so that their ends are sorted too.
        ranges.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
        for (start, end) in ranges {
            match merged.last_mut() {
                Some(last) if start <= last.1 => last.1 = last.1.max(end),
                _ => merged.push((start, end)),
            }
        }
        for (e, &row) in file.layout.extents.iter().zip(&file.rows) {
            let first = merged.partition_point(|&(_, end)| end <= e.offset);
            let used = &mut uses[row as usize];
            used.referenced = true;
            used.in_run |= merged.get(first).is_some_and(|&(start, _)| start < e.end());
            used.held |= e.prealloc || file.role != Role::Both;
        }
    }
    uses
}

/// The model file that inventory file `id` is, if any.
pub(super) fn model_id(
    files: &[(walk::FileId, ModelFile)],
    id: walk::FileId,
) -> Option<plan::FileId> {
    (files.binary_search_by_key(&id, |f| f.0).ok()).map(plan::FileId)
}

/// The rejections between model files whose markers are still those
/// the kernel compared under.
fn pairings(
    inventory: &Inventory,
    files: &[(walk::FileId, ModelFile)],
    rejections: &[Rejection],
) -> Vec<Pairing> {
    let by_identity: HashMap<Identity, (plan::FileId, ContentMarker)> = (files.iter())
        .enumerate()
        .map(|(i, (id, file))| {
            let identity = inventory.file(*id).identity;
            (identity, (plan::FileId(i), file.marker))
        })
        .collect();
    let current = |identity, marker| match by_identity.get(&identity) {
        Some(&(file, now)) if now == marker => Some(file),
        _ => None,
    };
    (rejections.iter())
        .filter_map(|r| {
            Some(Pairing {
                a: current(r.src, r.src_marker)?,
                a_offset: r.src_offset,
                b: current(r.dst, r.dst_marker)?,
                b_offset: r.dst_offset,
                len: r.len,
            })
        })
        .collect()
}

/// Root mode: the files' extents, and the allocations they reference, in
/// address order. What is at the address of one that wasn't identified may
/// differ between its extents, so the plan leaves it alone.
fn add_extent_items(
    built: &mut Built,
    files: &[(walk::FileId, ModelFile)],
    uses: &[Use],
    allocations: &Allocations,
    census: Vec<References>,
) {
    let mut census = census.into_iter();
    // Per row.
    let mut ids: Vec<AllocId> = Vec::with_capacity(uses.len());
    for (row, used) in (0..).zip(uses) {
        ids.push(AllocId(built.allocations.len()));
        if !used.referenced {
            continue;
        }
        let allocation = allocations.get(row);
        let identity = identity(allocation);
        let census = if used.is_retirable() {
            match census.next().expect("one per retirable allocation") {
                Ok(refs) => Census::Listed(refs),
                Err(gap) => {
                    built.census_gaps.push((identity, gap));
                    Census::Unknown
                }
            }
        } else {
            built.census_not_taken += 1;
            // It could have been a source.
            if let Err(gap) = allocation.generation
                && used.in_run
            {
                built.census_gaps.push((identity, gap));
            }
            Census::Unknown
        };
        built.model.allocations.push(plan::Allocation {
            disk_bytes: Some(allocation.addr.disk_num_bytes),
            census: match allocation.generation {
                Ok(_) => census,
                Err(_) => Census::Unidentified,
            },
        });
        built.allocations.push(identity);
    }
    for (_, file) in files {
        let extents = (file.layout.extents.iter().zip(&file.rows))
            .map(|(e, &row)| {
                let Place::Item { offset, .. } = e.place else {
                    unreachable!("root mode layouts are extent items");
                };
                Extent {
                    offset: e.offset,
                    len: e.len,
                    kind: kind(e.prealloc),
                    alloc: ids[row as usize],
                    alloc_offset: offset,
                }
            })
            .collect();
        built.model.files.push(model_file(file, extents));
    }
}

fn identity(allocation: Allocation) -> AllocIdentity {
    AllocIdentity::Extent {
        disk_bytenr: allocation.addr.disk_bytenr,
        disk_num_bytes: allocation.addr.disk_num_bytes,
        generation: allocation.generation.ok(),
    }
}

fn model_file(file: &ModelFile, extents: Vec<Extent>) -> plan::File {
    plan::File {
        size: file.marker.size,
        role: file.role,
        compat: file.compat,
        inode: file.ino,
        extents,
    }
}

fn kind(prealloc: bool) -> ExtentKind {
    if prealloc {
        ExtentKind::Prealloc
    } else {
        ExtentKind::Data
    }
}

/// Unprivileged mode: each file's data is one allocation of unknown size,
/// asserted unshared when FIEMAP showed no `SHARED` and no `UNWRITTEN`
/// extent. The extents reference consecutive ranges of it, one block apart,
/// so that each FIEMAP extent stays a piece of its own. (Packed rather than
/// at their file offsets, which near the maximum file size would overflow
/// the planner's offset limit.)
fn add_file_data(built: &mut Built, files: &[(walk::FileId, ModelFile)], block: u64) {
    for (i, (_, file)) in files.iter().enumerate() {
        let layout = &file.layout;
        let alloc = AllocId(built.model.allocations.len());
        let mut alloc_offset = 0;
        let extents: Vec<Extent> = (layout.extents.iter())
            .map(|e| {
                let extent = Extent {
                    offset: e.offset,
                    len: e.len,
                    kind: kind(e.prealloc),
                    alloc,
                    alloc_offset,
                };
                // The planner drops the file if this ever gets too large.
                alloc_offset = alloc_offset.saturating_add(e.len + block);
                extent
            })
            .collect();
        if !extents.is_empty() {
            let unshared = !layout.shared && !layout.has_prealloc();
            built.model.allocations.push(plan::Allocation {
                disk_bytes: None,
                census: if unshared {
                    Census::AssertedUnshared
                } else {
                    Census::Unknown
                },
            });
            built.allocations.push(AllocIdentity::FileData {
                file: plan::FileId(i),
            });
        }
        built.model.files.push(model_file(file, extents));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layout::AllocAddr;
    use crate::plan::CensusRef;
    use crate::scan::layout;
    use crate::sys::Timestamp;

    fn empty() -> Built {
        Built {
            model: Model::default(),
            files: Vec::new(),
            allocations: Vec::new(),
            markers: Vec::new(),
            census_not_taken: 0,
            census_gaps: Vec::new(),
        }
    }

    /// What wasn't identified is modelled as such, whether or not a census of it
    /// was worth taking.
    #[test]
    fn unidentified_allocations_are_told_apart() {
        let addr = |disk_bytenr| AllocAddr {
            disk_bytenr,
            disk_num_bytes: 8192,
        };
        let allocations = Allocations::new(vec![
            Allocation {
                addr: addr(1 << 20),
                generation: Ok(5),
            },
            Allocation {
                addr: addr(2 << 20),
                generation: Err(CensusGap::Reallocated),
            },
        ]);
        let file = |role| ModelFile {
            ino: 257,
            role,
            compat: Compat {
                owner: None,
                nodatasum: false,
            },
            marker: ContentMarker {
                size: 16384,
                mtime: Timestamp { sec: 0, nsec: 0 },
                ctime: Timestamp { sec: 0, nsec: 0 },
            },
            layout: Layout {
                extents: (0..2)
                    .map(|i| layout::Extent {
                        offset: i * 8192,
                        len: 8192,
                        prealloc: false,
                        place: Place::Item {
                            alloc: allocations.get(i as u32).addr,
                            offset: 0,
                        },
                    })
                    .collect(),
                shared: false,
            },
            rows: vec![0, 1],
        };
        let ids = walk::FileId::sequence(2);
        let files = [(ids[0], file(Role::Both)), (ids[1], file(Role::Both))];
        let run = Run {
            members: vec![(ids[0], 0), (ids[1], 0)],
            len: 16384,
        };
        let run = &[run][..];
        let draft = Draft::new(&files, run, &allocations);
        assert_eq!(draft.retirable(), [0, 1]);
        let refs = vec![CensusRef::Outside];
        let census = vec![Ok(refs.clone()), Err(CensusGap::Reallocated)];
        let mut built = empty();
        add_extent_items(&mut built, &files, &draft.uses, &allocations, census);
        let allocs = |i: usize| -> Vec<usize> {
            let extents = built.model.files[i].extents.iter();
            extents.map(|e| e.alloc.0).collect()
        };
        assert_eq!((allocs(0), allocs(1)), (vec![0, 1], vec![0, 1]));
        let censuses: Vec<_> = built.model.allocations.iter().map(|a| &a.census).collect();
        assert_eq!(censuses, [&Census::Listed(refs), &Census::Unidentified]);
        assert_eq!(built.census_gaps.len(), 1);

        // A source keeps what it references.
        let files = [(ids[0], file(Role::Both)), (ids[1], file(Role::SourceOnly))];
        let draft = Draft::new(&files, run, &allocations);
        assert!(draft.retirable().is_empty());
        let mut built = empty();
        add_extent_items(&mut built, &files, &draft.uses, &allocations, Vec::new());
        assert_eq!(built.model.allocations[1].census, Census::Unidentified);
        assert_eq!(built.census_gaps.len(), 1);
    }
}
