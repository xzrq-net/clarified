//! The planner's [`Model`] from the final whole-file classes: the members'
//! extents, the allocations they reference with their census, and one
//! [`EqualRun`] per class.

use std::collections::{BTreeMap, HashMap};
use std::os::fd::BorrowedFd;

use super::layout::Place;
use super::{AllocIdentity, Diagnostic, Scanned, census};
use crate::plan::{
    self, AllocId, Allocation, Census, CensusRef, EqualRun, Extent, ExtentKind, FilePos, Model,
    Role,
};
use crate::sys::{self, ExtentRef};
use crate::walk::{self, Inventory};

pub(super) struct Built {
    pub model: Model,
    pub files: Vec<walk::FileId>,
    pub allocations: Vec<AllocIdentity>,
    pub diagnostics: Vec<Diagnostic>,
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

/// Root mode: one allocation per extent item key, in `disk_bytenr` order.
fn add_extent_items(
    built: &mut Built,
    members: &[Scanned],
    inventory: &Inventory,
    index: &HashMap<walk::FileId, plan::FileId>,
) {
    // Per allocation, whether every model reference to it could be
    // redirected: written data in a file that may be a destination. Only
    // then can it be retired, and only then is its census worth taking.
    let mut retirable: BTreeMap<(u64, u64), bool> = BTreeMap::new();
    for s in members {
        for e in &s.layout.extents {
            let Place::Item {
                disk_bytenr,
                disk_num_bytes,
                ..
            } = e.place
            else {
                unreachable!("root mode layouts are extent items")
            };
            let redirectable = !e.prealloc && s.role == Role::Both;
            *retirable
                .entry((disk_bytenr, disk_num_bytes))
                .or_insert(true) &= redirectable;
        }
    }
    let ids: HashMap<(u64, u64), AllocId> = (retirable.keys())
        .enumerate()
        .map(|(i, &key)| (key, AllocId(i)))
        .collect();

    for s in members {
        let extents = (s.layout.extents.iter())
            .map(|e| {
                let Place::Item {
                    disk_bytenr,
                    disk_num_bytes,
                    offset,
                    ..
                } = e.place
                else {
                    unreachable!("root mode layouts are extent items")
                };
                Extent {
                    offset: e.offset,
                    len: e.len,
                    kind: kind(e.prealloc),
                    alloc: ids[&(disk_bytenr, disk_num_bytes)],
                    alloc_offset: offset,
                }
            })
            .collect();
        built.model.files.push(file(s, extents));
    }

    let fd = inventory.scope().fs_fd();
    let resolve = |r: ExtentRef| match inventory
        .find(r.root, r.inode)
        .and_then(|id| index.get(&id))
    {
        Some(&file) => CensusRef::File {
            file,
            offset: r.offset,
        },
        None => CensusRef::Outside,
    };
    for (i, (&(disk_bytenr, disk_num_bytes), &retirable)) in retirable.iter().enumerate() {
        let (generation, census) = census_of(fd, disk_bytenr, disk_num_bytes, retirable, resolve)
            .unwrap_or_else(|errno| {
                built.diagnostics.push(Diagnostic::Census {
                    alloc: AllocId(i),
                    errno,
                });
                (None, Census::Unknown)
            });
        built.model.allocations.push(Allocation {
            disk_bytes: Some(disk_num_bytes),
            census,
        });
        built.allocations.push(AllocIdentity::Extent {
            disk_bytenr,
            disk_num_bytes,
            generation,
        });
    }
}

/// The allocation's generation, and its census if it could be retired.
fn census_of(
    fd: BorrowedFd<'_>,
    disk_bytenr: u64,
    disk_num_bytes: u64,
    retirable: bool,
    resolve: impl Fn(ExtentRef) -> CensusRef,
) -> sys::Result<(Option<u64>, Census)> {
    let generation = census::generation(fd, disk_bytenr, disk_num_bytes)?;
    if !retirable {
        return Ok((generation, Census::Unknown));
    }
    let census = census::take(fd, disk_bytenr, disk_num_bytes, generation, resolve)?;
    Ok((generation, census))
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
