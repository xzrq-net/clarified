//! The planner's [`Model`] from the final whole-file classes: the members'
//! extents, the allocations they reference with their census, and one
//! [`EqualRun`] per class.

use std::collections::{BTreeMap, HashMap};
use std::os::fd::BorrowedFd;

use super::census::{self, CensusGap};
use super::layout::{self, AllocKey, Place};
use super::{AllocIdentity, Diagnostic, Scanned};
use crate::plan::{
    self, AllocId, Allocation, Census, CensusRef, EqualRun, Extent, ExtentKind, FilePos, Model,
    Role,
};
use crate::walk::{self, Inventory};

pub(super) struct Built {
    pub model: Model,
    pub files: Vec<walk::FileId>,
    pub allocations: Vec<AllocIdentity>,
    pub diagnostics: Vec<Diagnostic>,
    /// Allocations that couldn't be retired anyway, so had no census taken.
    pub census_not_taken: u64,
}

/// Builds the model. Root mode takes the census of every allocation that
/// could be retired; unprivileged mode models each file's data as one
/// allocation (see [`crate::plan`], "Unprivileged mode").
pub(super) fn build(classes: Vec<Vec<Scanned>>, inventory: &Inventory, block: u64) -> Built {
    let runs: Vec<(Vec<walk::FileId>, u64)> = (classes.iter())
        .map(|class| {
            let ids = class.iter().map(|s| s.id).collect();
            (ids, class[0].fingerprint.marker.size)
        })
        .collect();
    // Model files in walk order, so planner tie-breaks follow it.
    let mut members: Vec<Scanned> = classes.into_iter().flatten().collect();
    members.sort_by_key(|s| s.id);
    let index: HashMap<walk::FileId, plan::FileId> = (members.iter())
        .enumerate()
        .map(|(i, s)| (s.id, plan::FileId(i)))
        .collect();
    let equal = (runs.into_iter())
        .map(|(ids, len)| {
            let mut members: Vec<FilePos> = (ids.iter())
                .map(|id| FilePos {
                    file: index[id],
                    offset: 0,
                })
                .collect();
            members.sort();
            EqualRun { members, len }
        })
        .collect();
    let mut built = Built {
        model: Model {
            block_size: block,
            files: Vec::with_capacity(members.len()),
            allocations: Vec::new(),
            equal,
            rejected: Vec::new(),
        },
        files: members.iter().map(|s| s.id).collect(),
        allocations: Vec::new(),
        diagnostics: Vec::new(),
        census_not_taken: 0,
    };
    if inventory.scope().mode().is_root() {
        add_extent_items(&mut built, &members, inventory, &index);
    } else {
        add_file_data(&mut built, &members, block);
    }
    built
}

fn file(s: &Scanned, extents: Vec<Extent>) -> plan::File {
    plan::File {
        size: s.fingerprint.marker.size,
        role: s.role,
        compat: s.compat,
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

/// Root mode: one allocation per [`AllocKey`], in `disk_bytenr` order. Keys
/// include the generation, so layouts read before and after an address was
/// reused don't merge.
fn add_extent_items(
    built: &mut Built,
    members: &[Scanned],
    inventory: &Inventory,
    index: &HashMap<walk::FileId, plan::FileId>,
) {
    // Per allocation, the model files' extents referencing it.
    let mut refs: BTreeMap<AllocKey, Vec<(plan::FileId, &layout::Extent)>> = BTreeMap::new();
    for (i, s) in members.iter().enumerate() {
        for e in &s.layout.extents {
            refs.entry(item(e).0)
                .or_default()
                .push((plan::FileId(i), e));
        }
    }
    let ids: HashMap<AllocKey, AllocId> = (refs.keys())
        .enumerate()
        .map(|(i, &key)| (key, AllocId(i)))
        .collect();
    for s in members {
        let extents = (s.layout.extents.iter())
            .map(|e| {
                let (alloc, alloc_offset) = item(e);
                Extent {
                    offset: e.offset,
                    len: e.len,
                    kind: kind(e.prealloc),
                    alloc: ids[&alloc],
                    alloc_offset,
                }
            })
            .collect();
        built.model.files.push(file(s, extents));
    }

    let fd = inventory.scope().fs_fd();
    for (i, (&key, refs)) in refs.iter().enumerate() {
        // Only an allocation whose every model reference could be redirected
        // (written data in a file that may be a destination) can be retired,
        // and only then is its census worth taking.
        let retirable = (refs.iter()).all(|&(f, e)| !e.prealloc && members[f.0].role == Role::Both);
        let census = if retirable {
            take_census(fd, inventory, index, key, refs).unwrap_or_else(|gap| {
                built.diagnostics.push(Diagnostic::Census {
                    alloc: AllocId(i),
                    gap,
                });
                Census::Unknown
            })
        } else {
            built.census_not_taken += 1;
            Census::Unknown
        };
        built.model.allocations.push(Allocation {
            disk_bytes: Some(key.disk_num_bytes),
            census,
        });
        built.allocations.push(AllocIdentity::Extent {
            disk_bytenr: key.disk_bytenr,
            disk_num_bytes: key.disk_num_bytes,
            generation: key.generation,
        });
    }
}

/// A root mode extent's allocation and offset into it.
fn item(e: &layout::Extent) -> (AllocKey, u64) {
    match e.place {
        Place::Item { alloc, offset } => (alloc, offset),
        Place::Unidentified { .. } => unreachable!("root mode layouts are extent items"),
    }
}

/// The census of allocation `key`, referenced in the model by `refs`, with
/// each reference to a model file resolved to it. A reference matching one
/// of `refs` by file and offset is read again, so that `Listed` means the
/// model's extent is still current: same allocation, offset and length.
/// (Whether the file's other extents and content are current is apply's
/// preflight to check.)
fn take_census(
    fd: BorrowedFd<'_>,
    inventory: &Inventory,
    index: &HashMap<walk::FileId, plan::FileId>,
    key: AllocKey,
    refs: &[(plan::FileId, &layout::Extent)],
) -> Result<Census, CensusGap> {
    let mut listed = Vec::new();
    for r in census::references(fd, key)? {
        let file = inventory
            .find(r.root, r.inode)
            .and_then(|id| index.get(&id));
        let Some(&file) = file else {
            listed.push(CensusRef::Outside);
            continue;
        };
        let modelled = refs
            .iter()
            .find(|&&(f, e)| f == file && e.offset == r.offset);
        if let Some(&(_, e)) = modelled {
            let found = layout::regular_item_at(fd, r.root, r.inode, r.offset);
            let current = found.map_err(CensusGap::Error)?.is_some_and(|ptr| {
                (
                    ptr.disk_bytenr,
                    ptr.disk_num_bytes,
                    ptr.offset,
                    ptr.num_bytes,
                ) == (key.disk_bytenr, key.disk_num_bytes, item(e).1, e.len)
            });
            if !current {
                return Err(CensusGap::Stale);
            }
        }
        listed.push(CensusRef::File {
            file,
            offset: r.offset,
        });
    }
    Ok(Census::Listed(listed))
}

/// Unprivileged mode: each file's data is one allocation of unknown size,
/// asserted unshared when FIEMAP showed no `SHARED` and no `UNWRITTEN`
/// extent. The extents reference consecutive ranges of it, one block apart,
/// so that each FIEMAP extent stays a piece of its own. (Packed rather than
/// at their file offsets, which near the maximum file size would overflow
/// the planner's offset limit.)
fn add_file_data(built: &mut Built, members: &[Scanned], block: u64) {
    for (i, s) in members.iter().enumerate() {
        let layout = &s.layout;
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
            built.model.allocations.push(Allocation {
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
        built.model.files.push(file(s, extents));
    }
}
