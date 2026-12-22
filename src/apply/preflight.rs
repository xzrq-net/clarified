//! Preflight: is the filesystem still as the plan expects, for one group?

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::fs::{IFlags, StatVfsMountFlags, StatxAttributes};

use super::layout::{self, AllocKey};
use super::{Context, Files, Mismatch, Options};
use crate::plan::{AllocId, FileId, Group};
use crate::scan::AllocIdentity;
use crate::sys::{self, Errno, FiemapFlags, Stat};
use crate::walk::{self, Reason, Reasons, Reopen, Role};

/// Preflight errnos that stop the run rather than cancel the group: the
/// filesystem (or memory) is failing, not the group's files.
pub(super) fn stops_run(errno: Errno) -> bool {
    matches!(errno, Errno::IO | Errno::NOMEM | Errno::UCLEAN)
}

/// Opens the group's files and checks them; see the module docs of
/// [`super`] for what is checked. `None` if `options.cancel` was set
/// meanwhile.
///
/// The group's files are held open together, within the fd budget the walk
/// would use ([`walk::default_fd_budget`]); a group with more files is
/// refused up front with `EMFILE`, rather than failing partway through.
pub(super) fn check(
    ctx: &Context<'_>,
    group: &Group,
    options: &Options<'_>,
) -> Result<Option<Files>, Mismatch> {
    let dsts: BTreeSet<FileId> = group.actions.iter().map(|a| a.dst).collect();
    let all: BTreeSet<FileId> = (group.actions.iter())
        .flat_map(|a| [a.src, a.dst])
        .collect();
    if all.len() > walk::default_fd_budget() {
        return Err(Mismatch::Error {
            file: None,
            errno: Errno::MFILE,
        });
    }
    let mut files = HashMap::new();
    for &file in &all {
        if options.cancelled() {
            return Ok(None);
        }
        let needs = if dsts.contains(&file) {
            Role::SourceAndDestination
        } else {
            Role::SourceOnly
        };
        files.insert(file, open(ctx, file, needs)?);
    }
    if options.cancelled() {
        return Ok(None);
    }
    if ctx.root {
        mappings_root(ctx, group, &files, &dsts)?;
    } else {
        mappings_unprivileged(ctx, group, &files, &dsts)?;
    }
    Ok(Some(files))
}

/// Reopens `file` and checks its marker, owner and role.
fn open(ctx: &Context<'_>, file: FileId, needs: Role) -> Result<OwnedFd, Mismatch> {
    let error = |errno| Mismatch::Error {
        file: Some(file),
        errno,
    };
    let inventory = &ctx.scan.inventory;
    let (fd, stat) = match inventory.reopen(ctx.walk_id(file)).map_err(error)? {
        Reopen::Opened { fd, stat } => (fd, stat),
        Reopen::Gone => return Err(Mismatch::Vanished(file)),
        Reopen::Replaced => return Err(Mismatch::Replaced(file)),
    };
    let marker = ctx.marker(file);
    if (stat.size, stat.mtime, stat.ctime) != (marker.size, marker.mtime, marker.ctime) {
        return Err(Mismatch::Changed(file));
    }
    let record = ctx.record(file);
    if stat.uid != record.uid {
        return Err(Mismatch::Owner(file));
    }
    // Admission decided the most a file may do; attributes since can only
    // narrow it.
    let reasons = reclassify(ctx, record.reasons, fd.as_fd(), &stat).map_err(error)?;
    if record.role.min(reasons.role(inventory.policy())) < needs {
        return Err(Mismatch::Role { file, reasons });
    }
    Ok(fd)
}

/// The walk's `reasons`, with those that can change since observed again
/// on `fd` (whose statx is `stat`).
fn reclassify(
    ctx: &Context<'_>,
    walked: Reasons,
    fd: BorrowedFd<'_>,
    stat: &Stat,
) -> sys::Result<Reasons> {
    const OBSERVED: [Reason; 7] = [
        Reason::Immutable,
        Reason::AppendOnly,
        Reason::Verity,
        Reason::ReadonlySubvolume,
        Reason::ReadonlyMount,
        Reason::Nocow,
        Reason::NotWritable,
    ];
    let mut reasons: Reasons = walked.iter().filter(|r| !OBSERVED.contains(r)).collect();
    let attributes = [
        (StatxAttributes::IMMUTABLE, Reason::Immutable),
        (StatxAttributes::APPEND, Reason::AppendOnly),
        (StatxAttributes::VERITY, Reason::Verity),
    ];
    for (attribute, reason) in attributes {
        if stat.attributes.contains(attribute) {
            reasons.insert(reason);
        }
    }
    if sys::subvol_info(fd)?.readonly() {
        reasons.insert(Reason::ReadonlySubvolume);
    }
    if (rustix::fs::fstatvfs(fd)?.f_flag).contains(StatVfsMountFlags::RDONLY) {
        reasons.insert(Reason::ReadonlyMount);
    }
    if sys::inode_flags(fd)?.contains(IFlags::NOCOW) {
        reasons.insert(Reason::Nocow);
    }
    if !ctx.root && stat.uid != ctx.euid {
        match sys::write_access(fd) {
            Ok(()) => {}
            Err(Errno::ACCESS | Errno::PERM | Errno::ROFS) => reasons.insert(Reason::NotWritable),
            Err(errno) => return Err(errno),
        }
    }
    Ok(reasons)
}

fn extent_key(ctx: &Context<'_>, alloc: AllocId) -> (AllocKey, Option<u64>) {
    match ctx.scan.allocations[alloc.0] {
        AllocIdentity::Extent {
            disk_bytenr,
            disk_num_bytes,
            generation,
        } => (
            AllocKey {
                disk_bytenr,
                disk_num_bytes,
            },
            generation,
        ),
        AllocIdentity::FileData { .. } => panic!("plan does not fit the scan: mode"),
    }
}

/// Per destination, in id order, the union of the ranges `group` redirects.
fn redirected(ctx: &Context<'_>, group: &Group) -> BTreeMap<FileId, Vec<(u64, u64)>> {
    let mut ranges: BTreeMap<FileId, Vec<(u64, u64)>> = BTreeMap::new();
    for a in &group.actions {
        let range = (a.dst_offset, a.dst_offset + ctx.round_up(a.len));
        ranges.entry(a.dst).or_default().push(range);
    }
    (ranges.into_iter())
        .map(|(dst, ranges)| (dst, layout::union(ranges)))
        .collect()
}

/// Root mode: every action maps what it expects, the allocations are the
/// planned ones, and the census of the allocation to retire lists exactly
/// items of the destinations, which together hold exactly the ranges the
/// group redirects. Reads only the actions' ranges and the census's items,
/// so the cost doesn't grow with the size of the files.
fn mappings_root(
    ctx: &Context<'_>,
    group: &Group,
    files: &Files,
    dsts: &BTreeSet<FileId>,
) -> Result<(), Mismatch> {
    let fs = ctx.scan.inventory.scope().fs_fd();
    let error = |file| move |errno| Mismatch::Error { file, errno };
    let maps = |file: FileId, offset: u64, len: u64, alloc: AllocKey, alloc_offset: u64| {
        let id = ctx.identity(file);
        let end = offset + ctx.round_up(len);
        let fd = files[&file].as_fd();
        let items =
            layout::items_in(fd, id.subvol, id.ino, offset, end).map_err(error(Some(file)))?;
        Ok::<_, Mismatch>(layout::maps(&items, offset, end, alloc, alloc_offset))
    };

    let (target, target_generation) = extent_key(ctx, group.retires);
    for a in &group.actions {
        let (src_alloc, _) = extent_key(ctx, a.src_alloc);
        if !maps(a.src, a.src_offset, a.len, src_alloc, a.src_alloc_offset)? {
            return Err(Mismatch::Mapping(a.src));
        }
        if !maps(a.dst, a.dst_offset, a.len, target, a.dst_alloc_offset)? {
            return Err(Mismatch::Mapping(a.dst));
        }
    }

    // The allocations are the planned ones (not freed, not reallocated at
    // the same address). Sources the scan couldn't identify by generation
    // are checked by mapping only.
    let mut sources: Vec<AllocId> = group.actions.iter().map(|a| a.src_alloc).collect();
    sources.sort();
    sources.dedup();
    for alloc in sources {
        let (key, generation) = extent_key(ctx, alloc);
        if let Some(generation) = generation
            && layout::generation(fs, key).map_err(error(None))? != Some(generation)
        {
            return Err(Mismatch::Allocation(alloc));
        }
    }
    let Some(target_generation) = target_generation else {
        return Err(Mismatch::CensusUnknown);
    };
    let refs = match layout::census(fs, target, target_generation).map_err(error(None))? {
        Ok(refs) => refs,
        Err(layout::NoCensus::Allocation) => return Err(Mismatch::Allocation(group.retires)),
        Err(layout::NoCensus::Unknown) => return Err(Mismatch::CensusUnknown),
    };

    // Every reference is an item of a destination that references the
    // allocation (else something outside the group holds it), and per
    // destination those items cover exactly what the group redirects.
    let by_inode: HashMap<(u64, u64), FileId> = (dsts.iter())
        .map(|&f| {
            let id = ctx.identity(f);
            ((id.subvol, id.ino), f)
        })
        .collect();
    let mut held: HashMap<FileId, Vec<(u64, u64)>> = HashMap::new();
    for r in refs {
        let Some(&dst) = by_inode.get(&(r.root, r.inode)) else {
            return Err(Mismatch::Census);
        };
        let fd = files[&dst].as_fd();
        let item = layout::item_at(fd, r.root, r.inode, r.offset).map_err(error(Some(dst)))?;
        match item {
            Some(item) if item.alloc == target => {
                held.entry(dst).or_default().push((item.offset, item.end()));
            }
            _ => return Err(Mismatch::Census),
        }
    }
    for (dst, redirected) in redirected(ctx, group) {
        if layout::union(held.remove(&dst).unwrap_or_default()) != redirected {
            return Err(Mismatch::Mapping(dst));
        }
    }
    Ok(())
}

/// Unprivileged mode: destinations are written data only, unshared, and
/// exactly what the group redirects; sources are written data where read.
fn mappings_unprivileged(
    ctx: &Context<'_>,
    group: &Group,
    files: &Files,
    dsts: &BTreeSet<FileId>,
) -> Result<(), Mismatch> {
    let mut extents = HashMap::new();
    for &dst in dsts {
        let error = |errno| Mismatch::Error {
            file: Some(dst),
            errno,
        };
        let fd = files[&dst].as_fd();
        extents.insert(dst, sys::fiemap(fd, 0, u64::MAX).map_err(error)?);
    }
    for (dst, redirected) in redirected(ctx, group) {
        let dst_extents = &extents[&dst];
        if dst_extents
            .iter()
            .any(|e| e.flags.contains(FiemapFlags::SHARED))
        {
            return Err(Mismatch::Shared(dst));
        }
        if dst_extents.iter().any(layout::unusable) {
            return Err(Mismatch::Mapping(dst));
        }
        let held = layout::union(
            (dst_extents.iter())
                .map(|e| (e.logical, e.logical.saturating_add(e.length)))
                .collect(),
        );
        if held != redirected {
            return Err(Mismatch::Mapping(dst));
        }
    }
    // Sources: only the ranges read, so a source shared by many groups
    // costs each of them only its range.
    for a in &group.actions {
        let error = |errno| Mismatch::Error {
            file: Some(a.src),
            errno,
        };
        let len = ctx.round_up(a.len);
        let src_extents = sys::fiemap(files[&a.src].as_fd(), a.src_offset, len).map_err(error)?;
        if !layout::covered(&src_extents, a.src_offset, a.src_offset + len) {
            return Err(Mismatch::Mapping(a.src));
        }
    }
    Ok(())
}
