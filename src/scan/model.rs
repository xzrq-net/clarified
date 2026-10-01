//! The planner's [`Model`] from runs of equal content (whole-file classes
//! and extent-level classes alike): the member files' extents, the
//! allocations they reference with their census, one [`EqualRun`] per run,
//! and the cached rejections that still apply.
//!
//! A scan may model several selections of the same files (all nominated
//! classes, then the confirmed ones), so a [`Builder`] takes each
//! allocation's census at most once and resolves it anew for each model:
//! a reference by a file left out of a model is [`CensusRef::Outside`] there.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use super::census::{self, CensusGap};
use super::layout::{self, AllocKey, Layout, Place};
use super::{AllocIdentity, ContentMarker};
use crate::apply::Rejection;
use crate::plan::{
    self, AllocId, Allocation, Census, CensusRef, Compat, EqualRun, Extent, ExtentKind, FilePos,
    Model, Pairing, Role,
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
}

/// What a model needs of one of its files.
#[derive(Clone, Copy)]
pub(super) struct ModelFile<'a> {
    pub role: Role,
    pub compat: Compat,
    pub marker: ContentMarker,
    pub layout: &'a Layout,
}

/// `len` bytes of equal content at each member's `(file, offset)`: a
/// whole-file class (offsets 0, the file size) or an extent-level class.
/// Shaped as [`EqualRun`] requires.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Run {
    pub members: Vec<(walk::FileId, u64)>,
    pub len: u64,
}

/// A census reference, resolved to an inventory file (whose modelled extent
/// at `offset` was read again and found current) or to nothing admitted.
#[derive(Clone, Copy)]
enum Listed {
    File { file: walk::FileId, offset: u64 },
    Outside,
}

/// Builds models of runs drawn from one set of files.
pub(super) struct Builder<'a> {
    inventory: &'a Inventory,
    block: u64,
    root: bool,
    /// Root mode: every candidate file's extent, by (file, file offset):
    /// which allocation it references, from where, and how much.
    extents: HashMap<(walk::FileId, u64), (AllocKey, u64, u64)>,
    /// Root mode: the census of each allocation asked for so far.
    censuses: BTreeMap<AllocKey, Result<Vec<Listed>, CensusGap>>,
}

impl<'a> Builder<'a> {
    /// A builder for models of files among `layouts`.
    pub fn new<'s>(
        inventory: &'a Inventory,
        block: u64,
        layouts: impl IntoIterator<Item = (walk::FileId, &'s Layout)>,
    ) -> Builder<'a> {
        let root = inventory.scope().mode().is_root();
        let mut extents = HashMap::new();
        if root {
            for (id, layout) in layouts {
                for e in &layout.extents {
                    let (alloc, alloc_offset) = item(e);
                    extents.insert((id, e.offset), (alloc, alloc_offset, e.len));
                }
            }
        }
        Builder {
            inventory,
            block,
            root,
            extents,
            censuses: BTreeMap::new(),
        }
    }

    /// Allocations whose census was asked for but is unusable, in address
    /// order.
    pub fn census_gaps(&self) -> Vec<(AllocIdentity, CensusGap)> {
        (self.censuses.iter())
            .filter_map(|(key, census)| Some((extent_identity(*key), *census.as_ref().err()?)))
            .collect()
    }

    /// The model of `runs`, whose members' files are among `files` (the
    /// model files are exactly those), with the `rejections` whose files
    /// are both modelled under the content markers they were recorded with.
    /// Root mode takes the census of every allocation that a run touches
    /// and that could be retired; unprivileged mode models each file's data
    /// as one allocation (see [`crate::plan`], "Unprivileged mode").
    pub fn build(
        &mut self,
        files: &BTreeMap<walk::FileId, ModelFile<'_>>,
        runs: &[Run],
        rejections: &[Rejection],
    ) -> Built {
        // Model files in walk order, so planner tie-breaks follow it.
        let members: BTreeSet<walk::FileId> = (runs.iter())
            .flat_map(|r| r.members.iter().map(|m| m.0))
            .collect();
        let members: Vec<(walk::FileId, ModelFile<'_>)> = (members.into_iter())
            .map(|id| (id, *files.get(&id).expect("run members are model files")))
            .collect();
        let index: HashMap<walk::FileId, plan::FileId> = (members.iter())
            .enumerate()
            .map(|(i, m)| (m.0, plan::FileId(i)))
            .collect();
        let equal = (runs.iter())
            .map(|run| {
                let mut members: Vec<FilePos> = (run.members.iter())
                    .map(|&(id, offset)| FilePos {
                        file: index[&id],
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
        let mut built = Built {
            model: Model {
                block_size: self.block,
                files: Vec::with_capacity(members.len()),
                allocations: Vec::new(),
                equal,
                rejected: self.pairings(&members, rejections),
            },
            files: members.iter().map(|m| m.0).collect(),
            allocations: Vec::new(),
            markers: members.iter().map(|m| m.1.marker).collect(),
            census_not_taken: 0,
        };
        if self.root {
            let touched = touched(&members, &index, runs);
            self.add_extent_items(&mut built, &members, &index, &touched);
        } else {
            add_file_data(&mut built, &members, self.block);
        }
        built
    }

    /// The rejections between model files whose markers are still those
    /// the kernel compared under.
    fn pairings(
        &self,
        members: &[(walk::FileId, ModelFile<'_>)],
        rejections: &[Rejection],
    ) -> Vec<Pairing> {
        let by_identity: HashMap<Identity, (plan::FileId, ContentMarker)> = (members.iter())
            .enumerate()
            .map(|(i, &(id, file))| {
                let identity = self.inventory.file(id).identity;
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

    /// Root mode: one allocation per [`AllocKey`], in `disk_bytenr` order.
    /// Keys include the generation, so layouts read before and after an
    /// address was reused don't merge.
    fn add_extent_items(
        &mut self,
        built: &mut Built,
        members: &[(walk::FileId, ModelFile<'_>)],
        index: &HashMap<walk::FileId, plan::FileId>,
        touched: &BTreeSet<AllocKey>,
    ) {
        // Per allocation, the model files' extents referencing it.
        let mut refs: BTreeMap<AllocKey, Vec<(plan::FileId, &layout::Extent)>> = BTreeMap::new();
        for (i, (_, file)) in members.iter().enumerate() {
            for e in &file.layout.extents {
                refs.entry(item(e).0)
                    .or_default()
                    .push((plan::FileId(i), e));
            }
        }
        let ids: HashMap<AllocKey, AllocId> = (refs.keys())
            .enumerate()
            .map(|(i, &key)| (key, AllocId(i)))
            .collect();
        for (_, file) in members {
            let extents = (file.layout.extents.iter())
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
            built.model.files.push(model_file(file, extents));
        }

        for (&key, refs) in &refs {
            // Only an allocation that some run touches and whose every model
            // reference could be redirected (written data in a file that may
            // be a destination) can be retired, and only then is its census
            // worth taking. (One no run touches has no equal copy to explain
            // either, so the plan never mentions it.)
            let retirable = touched.contains(&key)
                && (refs.iter()).all(|&(f, e)| !e.prealloc && members[f.0].1.role == Role::Both);
            let census = if retirable {
                match self.census(key) {
                    Ok(listed) => Census::Listed(
                        (listed.iter())
                            .map(|l| match *l {
                                Listed::File { file, offset } => match index.get(&file) {
                                    Some(&file) => CensusRef::File { file, offset },
                                    None => CensusRef::Outside,
                                },
                                Listed::Outside => CensusRef::Outside,
                            })
                            .collect(),
                    ),
                    Err(_) => Census::Unknown,
                }
            } else {
                built.census_not_taken += 1;
                Census::Unknown
            };
            built.model.allocations.push(Allocation {
                disk_bytes: Some(key.disk_num_bytes),
                census,
            });
            built.allocations.push(extent_identity(key));
        }
    }

    /// The census of allocation `key`, taken once. A reference matching a
    /// member's extent by file and offset is read again, so that a listed
    /// file means the member's extent is still current: same allocation,
    /// offset and length. (Whether the file's other extents and content are
    /// current is apply's preflight to check.)
    fn census(&mut self, key: AllocKey) -> &Result<Vec<Listed>, CensusGap> {
        if !self.censuses.contains_key(&key) {
            let census = self.take_census(key);
            self.censuses.insert(key, census);
        }
        &self.censuses[&key]
    }

    fn take_census(&self, key: AllocKey) -> Result<Vec<Listed>, CensusGap> {
        let fd = self.inventory.scope().fs_fd();
        let mut listed = Vec::new();
        for r in census::references(fd, key)? {
            let Some(file) = self.inventory.find(r.root, r.inode) else {
                listed.push(Listed::Outside);
                continue;
            };
            if let Some(&(alloc, alloc_offset, len)) = self.extents.get(&(file, r.offset))
                && alloc == key
            {
                let found = layout::regular_item_at(fd, r.root, r.inode, r.offset);
                let current = found.map_err(CensusGap::Error)?.is_some_and(|ptr| {
                    (
                        ptr.disk_bytenr,
                        ptr.disk_num_bytes,
                        ptr.offset,
                        ptr.num_bytes,
                    ) == (key.disk_bytenr, key.disk_num_bytes, alloc_offset, len)
                });
                if !current {
                    return Err(CensusGap::Stale);
                }
            }
            listed.push(Listed::File {
                file,
                offset: r.offset,
            });
        }
        Ok(listed)
    }
}

fn extent_identity(key: AllocKey) -> AllocIdentity {
    AllocIdentity::Extent {
        disk_bytenr: key.disk_bytenr,
        disk_num_bytes: key.disk_num_bytes,
        generation: key.generation,
    }
}

fn model_file(file: &ModelFile<'_>, extents: Vec<Extent>) -> plan::File {
    plan::File {
        size: file.marker.size,
        role: file.role,
        compat: file.compat,
        extents,
    }
}

/// Root mode: the allocations some run touches, through an extent of a
/// member file that overlaps the member's range.
fn touched(
    members: &[(walk::FileId, ModelFile<'_>)],
    index: &HashMap<walk::FileId, plan::FileId>,
    runs: &[Run],
) -> BTreeSet<AllocKey> {
    let mut ranges: Vec<Vec<(u64, u64)>> = vec![Vec::new(); members.len()];
    for run in runs {
        for &(id, offset) in &run.members {
            ranges[index[&id].0].push((offset, offset.saturating_add(run.len)));
        }
    }
    let mut touched = BTreeSet::new();
    for ((_, file), mut ranges) in members.iter().zip(ranges) {
        // Merged, so that their ends are sorted too.
        ranges.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
        for (start, end) in ranges {
            match merged.last_mut() {
                Some(last) if start <= last.1 => last.1 = last.1.max(end),
                _ => merged.push((start, end)),
            }
        }
        for e in &file.layout.extents {
            let first = merged.partition_point(|&(_, end)| end <= e.offset);
            if merged.get(first).is_some_and(|&(start, _)| start < e.end()) {
                touched.insert(item(e).0);
            }
        }
    }
    touched
}

fn kind(prealloc: bool) -> ExtentKind {
    if prealloc {
        ExtentKind::Prealloc
    } else {
        ExtentKind::Data
    }
}

/// A root mode extent's allocation and offset into it.
fn item(e: &layout::Extent) -> (AllocKey, u64) {
    match e.place {
        Place::Item { alloc, offset } => (alloc, offset),
        Place::Unidentified { .. } => unreachable!("root mode layouts are extent items"),
    }
}

/// Unprivileged mode: each file's data is one allocation of unknown size,
/// asserted unshared when FIEMAP showed no `SHARED` and no `UNWRITTEN`
/// extent. The extents reference consecutive ranges of it, one block apart,
/// so that each FIEMAP extent stays a piece of its own. (Packed rather than
/// at their file offsets, which near the maximum file size would overflow
/// the planner's offset limit.)
fn add_file_data(built: &mut Built, members: &[(walk::FileId, ModelFile<'_>)], block: u64) {
    for (i, (_, file)) in members.iter().enumerate() {
        let layout = file.layout;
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
        built.model.files.push(model_file(file, extents));
    }
}
