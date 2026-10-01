//! The planner's input (the model) and output (the plan): plain data.
//!
//! All offsets and lengths are in bytes, as the kernel reports them. Indices
//! ([`FileId`], [`AllocId`]) point into [`Model::files`] and
//! [`Model::allocations`]; a plan's ids refer to the model it was computed
//! from.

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
    /// Admitted files that may take part in dedupe. Files that can be neither
    /// source nor destination are left out; their references show up in the
    /// census as [`CensusRef::Outside`].
    pub files: Vec<File>,
    pub allocations: Vec<Allocation>,
    /// Confirmed equal-content runs. A group of N identical whole files is one
    /// run with N members.
    pub equal: Vec<EqualRun>,
    /// Rejection evidence still valid for the current content markers: the
    /// kernel compared these ranges and found them different. Every block
    /// pairing inside the window, at that alignment and in either direction,
    /// is removed from `equal`, since the difference could be in any of them.
    pub rejected: Vec<Pairing>,
}

/// One admitted file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct File {
    /// `i_size`.
    pub size: u64,
    pub role: Role,
    pub compat: Compat,
    /// The file's references, in any order, non-overlapping. Gaps are holes.
    /// Extents may extend past `size` (prealloc past EOF); a reference past
    /// EOF can't be redirected, so it pins its allocation.
    pub extents: Vec<Extent>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// May be read from, never remapped: read-only subvolumes and mounts,
    /// immutable or append-only files, files the user can't modify.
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
/// overlap. Every two members are planned as equal, except that a run with
/// more than [`ALL_PAIRS_MAX`] members of one compat is planned as stars, so
/// the planner's work stays linear in the run's size. Members referencing the
/// same bytes (reflinks) are treated as one. The hubs are the copy most
/// likely to stay (usable as a source, holding data no round can retire,
/// then the most written data, then the most efficient allocation) and the
/// copy differing from it in the most blocks, which serves copies of the
/// first hub's own bytes. Every member takes both hubs as sources. The
/// choices depend on the layouts only, not on member or file order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EqualRun {
    pub members: Vec<FilePos>,
    pub len: u64,
}

/// Runs of at most this many members are planned all-pairs; larger ones as
/// stars ([`EqualRun`]).
pub const ALL_PAIRS_MAX: usize = 16;

/// Two equally long file ranges `a` and `b` found different, with the same
/// shape rules as [`EqualRun`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pairing {
    pub a: FileId,
    pub a_offset: u64,
    pub b: FileId,
    pub b_offset: u64,
    pub len: u64,
}

/// The planner's output: retirement groups in execution order, the
/// allocations with equal content elsewhere that no group retires (and why),
/// and what was left out of the model as malformed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    pub groups: Vec<Group>,
    pub unretired: Vec<Unretired>,
    pub diagnostics: Vec<Diagnostic>,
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

/// The first condition of rule 1 (or the fragmentation bound of rule 3) an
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
    /// Some block has no usable source: its equal copies are holes,
    /// preallocated, in incompatible files, or map this same allocation.
    NoSource,
    /// Every block has a source, but no choice of them keeps a destination
    /// file within the fragmentation bound.
    Fragmentation,
}

impl Obstacle {
    /// Whether no choice of equal runs (none, fewer, or others) could remove
    /// it: a source-only or preallocated reference, or census evidence that
    /// doesn't account for the references as given. Those refer to the
    /// model's input, and remaps never add such references. (`Shared` may
    /// come of remaps planned in earlier rounds, `NoSource` and
    /// `Fragmentation` of the runs, so they are not.) An allocation with a
    /// structural obstacle is retired by no plan of the same files and
    /// allocations, whatever their runs and rejections.
    pub fn is_structural(self) -> bool {
        match self {
            Obstacle::SourceOnly { .. } | Obstacle::Prealloc { .. } => true,
            Obstacle::Census(shortfall) => shortfall != Shortfall::Shared,
            Obstacle::NoSource | Obstacle::Fragmentation => false,
        }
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
    /// The rejection was malformed, so every equal pairing between its two
    /// files (if they exist) is ignored instead.
    RejectionWidened { index: usize, problem: &'static str },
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
pub struct Group {
    pub round: u32,
    pub retires: AllocId,
    /// Predicted retired bytes: the allocation's `disk_bytes`, if known.
    pub retired_bytes: Option<u64>,
    /// In destination (file, offset) order. Destination ranges are disjoint
    /// and together are exactly the allocation's references.
    pub actions: Vec<Action>,
}

impl Group {
    /// Logical bytes redirected, the unprivileged stand-in for retired bytes.
    pub fn logical_bytes(&self) -> u64 {
        self.actions.iter().map(|a| a.len).sum()
    }
}

/// One dedupe request: make `dst` range reference the bytes `src` range
/// references. Both sides map contiguously into a single allocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Action {
    pub src: FileId,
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
