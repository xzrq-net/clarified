//! The planner's input (the model) and output (the plan): plain data.
//!
//! All offsets and lengths are in bytes, as the kernel reports them. Indices
//! ([`FileId`], [`AllocId`]) point into [`Model::files`] and
//! [`Model::allocations`]; a plan's ids refer to the model it was computed
//! from.

use super::fragmentation::COMPRESSED_EXTENT;

/// Index into [`Model::files`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FileId(pub usize);

/// Index into [`Model::allocations`].
///
/// Index order is the final tie-break between otherwise equal allocations:
/// the lower index is kept. Builders list allocations by `disk_bytenr` so that
/// ties go to the lower address (design rule 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AllocId(pub usize);

/// Everything the planner knows about one filesystem.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Model {
    /// The filesystem's sector size. A power of two.
    pub block_size: u64,
    /// The size of a tree block, which is what btrfs copies metadata by.
    pub node_size: u64,
    /// Admitted files that may take part in dedupe. Files that can be neither
    /// source nor destination are left out; their references show up in the
    /// census as [`CensusRef::Outside`].
    pub files: Vec<File>,
    pub allocations: Vec<Allocation>,
    /// Runs of equal content. A group of N identical whole files is one
    /// run with N members.
    pub equal: Vec<EqualRun>,
}

/// One admitted file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct File {
    /// `i_size`.
    pub size: u64,
    pub role: Role,
    pub compat: Compat,
    /// The inode number. Files that have the same one and reference the same
    /// allocation are taken for one file in several snapshots.
    pub inode: u64,
    /// The file's references, in any order, non-overlapping. Gaps are holes.
    /// Extents may extend past `size` (prealloc past EOF); a reference past
    /// EOF can't be redirected, so it pins its allocation.
    pub extents: Vec<Extent>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// May be read from, never remapped: files on read-only mounts,
    /// immutable or append-only ones, files the user can't modify.
    SourceOnly,
    /// May be a source or a destination.
    Both,
}

/// What a source and a destination must agree on (design: pair
/// compatibility). Compatible iff equal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Compat {
    /// The owner uid, or `None` for every file under `--cross-owner`. (A file
    /// with `Some` is never compatible with one with `None`.)
    pub owner: Option<u32>,
    pub nodatasum: bool,
}

/// A file range that references a range of an allocation (a file extent
/// item, or in unprivileged mode a FIEMAP extent).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Extent {
    /// File offset. Block aligned.
    pub offset: u64,
    /// Block aligned, nonzero.
    pub len: u64,
    pub kind: ExtentKind,
    pub alloc: AllocId,
    /// Where the range starts within the allocation's (uncompressed) data:
    /// the file extent item's `offset`. Block aligned. Two references to the
    /// same allocation at the same `alloc_offset` share the same bytes, and
    /// extents adjacent in the file that continue each other in
    /// `alloc_offset` count as one contiguous piece (rule 3).
    pub alloc_offset: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ExtentKind {
    /// Written data.
    Data,
    /// Preallocated, unwritten: reads as zeros. Never a source, never
    /// redirected, so its allocation is never retired.
    Prealloc,
}

/// A data allocation (root mode: one extent item). See the module docs of
/// [`crate::plan`] for how unprivileged mode fills this in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Allocation {
    /// Bytes freed on disk when the allocation is retired (`disk_num_bytes`),
    /// or `None` when that isn't observable. Zero is malformed.
    pub disk_bytes: Option<u64>,
    pub census: Census,
}

/// Who references an allocation, as evidence. The planner retires an
/// allocation only if the census accounts for exactly the model's references
/// to it and nothing else.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Census {
    /// Root mode: the references `LOGICAL_INO_V2` returned, each resolved to
    /// a model file and the file offset of its extent item, or to `Outside`.
    /// Complete iff there is no `Outside` and the list matches the model's
    /// extents of this allocation one to one.
    Listed(Vec<CensusRef>),
    /// No usable census: truncated, `ENOENT`, or not taken. Never retired; may
    /// still be a source.
    Unknown,
    /// Root mode: it isn't known to be one allocation that all its extents
    /// reference, nor what else does. Neither retired nor a source.
    Unidentified,
    /// Unprivileged mode, where no census exists: the builder asserts that
    /// nothing outside the one file referencing this synthetic allocation
    /// shares its data, because FIEMAP reported no `SHARED` extent. The
    /// planner only checks that a single file references it.
    AssertedUnshared,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CensusRef {
    /// A reference by the extent of `file` at file offset `offset`.
    File { file: FileId, offset: u64 },
    /// A reference by an inode or subvolume not in the model.
    Outside,
}

/// A file offset.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilePos {
    pub file: FileId,
    pub offset: u64,
}

/// Ranges of `len` bytes, starting at each member, all with the same content.
///
/// Offsets are block aligned. `len` is nonzero and block aligned, except that
/// a run in which every member ends at its file's EOF may have any length.
/// Every range lies within EOF. Members are distinct; ranges of one file may
/// overlap. Every two members are planned as equal, unless the run's copies
/// are too varied ([`Plan::sparse_runs`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EqualRun {
    pub members: Vec<FilePos>,
    pub len: u64,
}

/// The planner's output: retirement groups in execution order, the
/// allocations with equal content elsewhere that no group retires (and why),
/// and what was left out of the model as malformed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan<S = FileId> {
    pub groups: Vec<Group<S>>,
    pub unretired: Vec<Unretired>,
    pub diagnostics: Vec<Diagnostic>,
    /// Runs (counted per [`Compat`]) whose copies, once the plan is done, still reference their data in
    /// more than 32 different ways. To keep the work linear, their members
    /// take only 32 of those as sources, so more might be retired. If this is
    /// 0, every pairing was considered.
    pub sparse_runs: usize,
    /// Copying ended at the bound on its rounds: the next run may find more.
    pub copies_cut_short: bool,
}

impl<S> Default for Plan<S> {
    fn default() -> Self {
        Self {
            groups: Vec::new(),
            unretired: Vec::new(),
            diagnostics: Vec::new(),
            sparse_runs: 0,
            copies_cut_short: false,
        }
    }
}

/// An allocation that still holds data with an equal copy in another
/// allocation once the plan is done: what stays duplicated, and why. A copy
/// that others were retired onto is listed only if equal copies remain
/// elsewhere.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unretired {
    pub alloc: AllocId,
    pub obstacle: Obstacle,
    /// The model files referencing it once the plan is done, in order.
    pub files: Vec<FileId>,
    /// Logical bytes of those references within EOF: the unprivileged
    /// stand-in for its size.
    pub logical_bytes: u64,
    /// The part of its data that has an equal copy in another allocation,
    /// in bytes (whole blocks, each counted once however many references
    /// share it): what is actually duplicated, which can be far less than
    /// its size when only some of it was matched.
    pub duplicated_bytes: u64,
}

/// The first condition of rule 1 (or bound of rule 3) an
/// unretired allocation fails, checked in this order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Obstacle {
    /// `file` (the first such) references it and may not be a destination.
    SourceOnly { file: FileId },
    /// `file` (the first such) references it as preallocated space, or past
    /// EOF; such references are never redirected.
    Prealloc { file: FileId },
    /// The census doesn't show that the model's references are all of them.
    Census(Shortfall),
    /// The same file references it in several snapshots, and `cost`, the bytes of
    /// metadata that they would no longer share, is no less than it frees.
    Metadata { cost: u64 },
    /// Some block has no usable source: it has no equal copies, or they are
    /// holes, preallocated, in incompatible files, or map this same
    /// allocation.
    NoSource,
    /// Only when copying: some block has no equal copy at all, and to write
    /// those out would cost more than the allocation takes on disk.
    CopyCost(CopyCost),
    /// Every block has a source, but some only in allocations that are partly
    /// preallocated, unidentified, or of which a file has a use for less than half.
    UnfitSource,
    /// Every block has a source, but no choice of them keeps a destination
    /// file within the fragmentation bound.
    Fragmentation,
}

/// What it would cost to retire an allocation by copying the blocks that have no
/// equal copy. It isn't done if the [`CopyCost::total`] is more than the
/// allocation takes on disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CopyCost {
    /// Bytes to write, in whole blocks.
    pub written: u64,
    /// The rest, or `None` if twice what is written is too much already: then it
    /// isn't worked out.
    pub layout: Option<LayoutCost>,
}

/// The part of a [`CopyCost`] that depends on where the sources are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LayoutCost {
    /// Pieces added, over all files.
    pub pieces: u64,
    /// Metadata that snapshots stop sharing, in bytes.
    pub metadata: u64,
}

impl CopyCost {
    /// Twice what is written, 128 KiB per piece added, and the metadata.
    pub fn total(&self) -> u64 {
        let layout = self.layout.map_or(0, |l| {
            (l.pieces.saturating_mul(COMPRESSED_EXTENT)).saturating_add(l.metadata)
        });
        self.written.saturating_mul(2).saturating_add(layout)
    }
}

/// Why an allocation's census is incomplete.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shortfall {
    /// [`Census::Unknown`].
    Unknown,
    /// The census lists a reference from outside the model.
    Outside,
    /// The census and the model's references differ otherwise.
    Mismatch,
    /// [`Census::AssertedUnshared`], but more than one file references it,
    /// as given or after remaps planned in earlier rounds.
    Shared,
    /// Malformed input, reported in [`Plan::diagnostics`].
    Malformed,
}

/// A malformed part of the model and what the planner did instead. Builders
/// read a filesystem that may be changing, so these are reportable, not
/// fatal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Diagnostic {
    /// The file was left out: it is neither source nor destination, and the
    /// allocations its extents name are never retired.
    FileDropped {
        file: FileId,
        extent: Option<usize>,
        problem: &'static str,
    },
    /// The equal run was ignored.
    EqualDropped { index: usize, problem: &'static str },
    /// The allocation is never retired.
    AllocationPinned {
        alloc: AllocId,
        problem: &'static str,
    },
}

/// The actions that together redirect every reference to one allocation.
///
/// Groups of one round are independent of each other. Groups of round `n`
/// were planned on the model as it would be after rounds `0..n` succeeded;
/// their [`Action`]s state the mappings they expect, so a preflight can tell
/// when an earlier failure invalidated them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group<S = FileId> {
    pub round: u32,
    pub retires: AllocId,
    /// Predicted retired bytes: the allocation's `disk_bytes`, if known.
    pub retired_bytes: Option<u64>,
    /// What [`Group::copies`] takes on disk at most: whole blocks, each once
    /// however many references it has. 0 if nothing is copied.
    pub written_bytes: u64,
    /// Those from scratch first, one allocation there after the other, then the
    /// rest; otherwise in destination (file, offset) order. Destination ranges are
    /// disjoint and together are exactly the allocation's references.
    pub actions: Vec<Action<S>>,
}

impl<S: Copy + Into<Source>> Plan<S> {
    /// The same plan, with sources that may be scratch.
    pub fn sourced(self) -> Plan<Source> {
        Plan {
            groups: self.groups.iter().map(Group::sourced).collect(),
            unretired: self.unretired,
            diagnostics: self.diagnostics,
            sparse_runs: self.sparse_runs,
            copies_cut_short: self.copies_cut_short,
        }
    }
}

impl<S> Group<S> {
    /// Logical bytes redirected, the unprivileged stand-in for retired bytes.
    pub fn logical_bytes(&self) -> u64 {
        self.actions.iter().map(|a| a.len).sum()
    }
}

/// One dedupe request: make `dst` range reference the bytes `src` range
/// references. Both sides map contiguously into a single allocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Action<S = FileId> {
    pub src: S,
    pub src_offset: u64,
    pub dst: FileId,
    pub dst_offset: u64,
    /// Block aligned, except for a range ending at both files' EOF.
    pub len: u64,
    /// Expected at preflight: `src` range references `src_alloc` from
    /// `src_alloc_offset`.
    pub src_alloc: AllocId,
    pub src_alloc_offset: u64,
    /// Expected at preflight: `dst` range references the group's allocation
    /// from `dst_alloc_offset`.
    pub dst_alloc_offset: u64,
}

/// Sources in a plan made by [`super::plan_with_copies`]. Only the creating
/// group reads scratch. Later groups read through ordinary file references.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Source {
    File(FileId),
    Scratch,
}

impl From<FileId> for Source {
    fn from(file: FileId) -> Self {
        Self::File(file)
    }
}

/// A write to this group's scratch file. Read from a destination before any
/// remaps. One fresh allocation may need reads through several references.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CopyRange {
    pub from: FilePos,
    pub scratch_offset: u64,
    pub len: u64,
    pub alloc: AllocId,
    pub alloc_offset: u64,
}

impl<S: Copy + Into<Source>> Group<S> {
    /// The same group, with sources that may be scratch.
    pub fn sourced(&self) -> Group<Source> {
        let sourced = |a: &Action<S>| Action {
            src: a.src.into(),
            src_offset: a.src_offset,
            dst: a.dst,
            dst_offset: a.dst_offset,
            len: a.len,
            src_alloc: a.src_alloc,
            src_alloc_offset: a.src_alloc_offset,
            dst_alloc_offset: a.dst_alloc_offset,
        };
        Group {
            round: self.round,
            retires: self.retires,
            retired_bytes: self.retired_bytes,
            written_bytes: self.written_bytes,
            actions: self.actions.iter().map(sourced).collect(),
        }
    }

    /// The writes to stage, in scratch order, each byte exactly once.
    /// They leave a block free at the start of scratch (so no data is inline)
    /// and between fresh allocations, each of which is one contiguous interval. Only
    /// the last write can end in a partial block, which must then be the end of
    /// scratch.
    ///
    /// btrfs may store an interval in several allocations: always if it
    /// compresses, and whenever it finds no contiguous space or writes back early.
    /// Then the destinations end up in more pieces than were weighed here. So
    /// the layout of scratch has to be read once it is written back, before
    /// anything is redirected, and the group left alone if it isn't as planned.
    pub fn copies(&self) -> Vec<CopyRange> {
        let mut reads: Vec<_> = self
            .actions
            .iter()
            .filter(|a| a.src.into() == Source::Scratch)
            .collect();
        reads.sort_unstable_by_key(|a| {
            (a.src_offset, std::cmp::Reverse(a.len), a.dst, a.dst_offset)
        });
        let mut end = 0u64;
        let mut out = Vec::new();
        for a in reads {
            let skip = end.saturating_sub(a.src_offset);
            if skip < a.len {
                out.push(CopyRange {
                    from: FilePos {
                        file: a.dst,
                        offset: a.dst_offset + skip,
                    },
                    scratch_offset: a.src_offset + skip,
                    len: a.len - skip,
                    alloc: a.src_alloc,
                    alloc_offset: a.src_alloc_offset + skip,
                });
                end = a.src_offset + a.len;
            }
        }
        out
    }
}
