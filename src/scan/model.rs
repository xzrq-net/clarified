//! The planner's [`Model`] from whole-file classes: the members' extents,
//! the allocations they reference with their census, one [`EqualRun`] per
//! class, and the cached rejections that still apply.
//!
//! A scan may model several selections of the same members (all nominated
//! classes, then the confirmed ones), so a [`Builder`] takes each
//! allocation's census at most once and resolves it anew for each model:
//! a reference by a file left out of a model is [`CensusRef::Outside`] there.

use std::collections::{BTreeMap, HashMap};

use super::census::{self, CensusGap};
use super::layout::{self, AllocKey, Place};
use super::{AllocIdentity, ContentMarker, Scanned};
use crate::apply::Rejection;
use crate::plan::{
    self, AllocId, Allocation, Census, CensusRef, EqualRun, Extent, ExtentKind, FilePos, Model,
    Pairing, Role,
};
use crate::walk::{self, Identity, Inventory};

pub(super) struct Built {
    pub model: Model,
    pub files: Vec<walk::FileId>,
    pub allocations: Vec<AllocIdentity>,
    /// Allocations that couldn't be retired anyway, so had no census taken.
    pub census_not_taken: u64,
}

/// A census reference, resolved to an inventory file (whose modelled extent
/// at `offset` was read again and found current) or to nothing admitted.
#[derive(Clone, Copy)]
enum Listed {
    File { file: walk::FileId, offset: u64 },
    Outside,
}

/// Builds models of classes drawn from one set of members.
pub(super) struct Builder<'a> {
    inventory: &'a Inventory,
    block: u64,
    root: bool,
    /// Root mode: every member's extent, by (file, file offset): which
    /// allocation it references, from where, and how much.
    extents: HashMap<(walk::FileId, u64), (AllocKey, u64, u64)>,
    /// Root mode: the census of each allocation asked for so far.
    censuses: BTreeMap<AllocKey, Result<Vec<Listed>, CensusGap>>,
}

impl<'a> Builder<'a> {
    /// A builder for models of classes whose members are among `members`.
    pub fn new<'s>(
        inventory: &'a Inventory,
        block: u64,
        members: impl IntoIterator<Item = &'s Scanned>,
    ) -> Builder<'a> {
        let root = inventory.scope().mode().is_root();
        let mut extents = HashMap::new();
        if root {
            for s in members {
                for e in &s.layout.extents {
                    let (alloc, alloc_offset) = item(e);
                    extents.insert((s.id, e.offset), (alloc, alloc_offset, e.len));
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

    /// The model of `classes` (members among the builder's), with the
    /// `rejections` whose files are both modelled under the content markers
    /// they were recorded with. Root mode takes the census of every
    /// allocation that could be retired; unprivileged mode models each
    /// file's data as one allocation (see [`crate::plan`], "Unprivileged
    /// mode").
    pub fn build(&mut self, classes: &[Vec<Scanned>], rejections: &[Rejection]) -> Built {
        // Model files in walk order, so planner tie-breaks follow it.
        let mut members: Vec<&Scanned> = classes.iter().flatten().collect();
        members.sort_by_key(|s| s.id);
        let index: HashMap<walk::FileId, plan::FileId> = (members.iter())
            .enumerate()
            .map(|(i, s)| (s.id, plan::FileId(i)))
            .collect();
        let equal = (classes.iter())
            .map(|class| {
                let mut members: Vec<FilePos> = (class.iter())
                    .map(|s| FilePos {
                        file: index[&s.id],
                        offset: 0,
                    })
                    .collect();
                members.sort();
                EqualRun {
                    members,
                    len: class[0].fingerprint.marker.size,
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
            files: members.iter().map(|s| s.id).collect(),
            allocations: Vec::new(),
            census_not_taken: 0,
        };
        if self.root {
            self.add_extent_items(&mut built, &members, &index);
        } else {
            add_file_data(&mut built, &members, self.block);
        }
        built
    }

    /// The rejections between model files whose markers are still those
    /// the kernel compared under.
    fn pairings(&self, members: &[&Scanned], rejections: &[Rejection]) -> Vec<Pairing> {
        let by_identity: HashMap<Identity, (plan::FileId, ContentMarker)> = (members.iter())
            .enumerate()
            .map(|(i, s)| {
                let identity = self.inventory.file(s.id).identity;
                (identity, (plan::FileId(i), s.fingerprint.marker))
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
        members: &[&Scanned],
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

        for (&key, refs) in &refs {
            // Only an allocation whose every model reference could be
            // redirected (written data in a file that may be a destination)
            // can be retired, and only then is its census worth taking.
            let retirable =
                (refs.iter()).all(|&(f, e)| !e.prealloc && members[f.0].role == Role::Both);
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
fn add_file_data(built: &mut Built, members: &[&Scanned], block: u64) {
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
