//! Preflight: is the filesystem still as the plan expects, for one group?

use std::collections::{BTreeSet, HashMap};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::fs::{IFlags, StatVfsMountFlags, StatxAttributes};

use super::layout::{self, AllocKey, Item};
use super::{Context, Files, Mismatch};
use crate::plan::{AllocId, FileId, Group};
use crate::scan::AllocIdentity;
use crate::sys::{self, Errno, ExtentRef, FiemapFlags, Stat};
use crate::walk::{Reason, Reasons, Reopen, Role};

/// Preflight errnos that stop the run rather than cancel the group: the
/// filesystem (or memory) is failing, not the group's files.
pub(super) fn stops_run(errno: Errno) -> bool {
    matches!(errno, Errno::IO | Errno::NOMEM | Errno::UCLEAN)
}

/// Opens the group's files and checks them; see the module docs of
/// [`super`] for what is checked.
pub(super) fn check(ctx: &Context<'_>, group: &Group) -> Result<Files, Mismatch> {
    let dsts: BTreeSet<FileId> = group.actions.iter().map(|a| a.dst).collect();
    let all: BTreeSet<FileId> = (group.actions.iter())
        .flat_map(|a| [a.src, a.dst])
        .collect();
    let mut files = HashMap::new();
    for &file in &all {
        let needs = if dsts.contains(&file) {
            Role::SourceAndDestination
        } else {
            Role::SourceOnly
        };
        files.insert(file, open(ctx, file, needs)?);
    }
    if ctx.root {
        mappings_root(ctx, group, &files, &dsts)?;
    } else {
        mappings_unprivileged(ctx, group, &files, &dsts)?;
    }
    Ok(files)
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

/// Root mode: every action maps what it expects, the destinations reference
/// the allocation exactly where the group redirects, the allocations are
/// the planned ones, and the census lists exactly the destinations.
fn mappings_root(
    ctx: &Context<'_>,
    group: &Group,
    files: &Files,
    dsts: &BTreeSet<FileId>,
) -> Result<(), Mismatch> {
    let fs = ctx.scan.inventory.scope().fs_fd();
    let error = |file| move |errno| Mismatch::Error { file, errno };
    let mut layouts: HashMap<FileId, Vec<Item>> = HashMap::new();
    for (&file, fd) in files {
        let id = ctx.identity(file);
        let items = layout::items(fd.as_fd(), id.subvol, id.ino).map_err(error(Some(file)))?;
        layouts.insert(file, items);
    }

    let (target, target_generation) = extent_key(ctx, group.retires);
    for a in &group.actions {
        let (src_alloc, _) = extent_key(ctx, a.src_alloc);
        let src_end = a.src_offset + ctx.round_up(a.len);
        if !layout::maps(
            &layouts[&a.src],
            a.src_offset,
            src_end,
            src_alloc,
            a.src_alloc_offset,
        ) {
            return Err(Mismatch::Mapping(a.src));
        }
        let dst_end = a.dst_offset + ctx.round_up(a.len);
        if !layout::maps(
            &layouts[&a.dst],
            a.dst_offset,
            dst_end,
            target,
            a.dst_alloc_offset,
        ) {
            return Err(Mismatch::Mapping(a.dst));
        }
    }

    // The destinations' references to the allocation are exactly the
    // ranges the group redirects; collect them for the census.
    let mut expected: Vec<ExtentRef> = Vec::new();
    for &dst in dsts {
        let refs: Vec<&Item> = (layouts[&dst].iter())
            .filter(|i| i.alloc == target)
            .collect();
        let held = layout::union(refs.iter().map(|i| (i.offset, i.offset + i.len)).collect());
        let redirected = layout::union(
            (group.actions.iter())
                .filter(|a| a.dst == dst)
                .map(|a| (a.dst_offset, a.dst_offset + ctx.round_up(a.len)))
                .collect(),
        );
        if held != redirected {
            return Err(Mismatch::Mapping(dst));
        }
        let id = ctx.identity(dst);
        expected.extend(refs.iter().map(|i| ExtentRef {
            root: id.subvol,
            inode: id.ino,
            offset: i.offset,
        }));
    }
    expected.sort();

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
    if layout::generation(fs, target).map_err(error(None))? != Some(target_generation) {
        return Err(Mismatch::Allocation(group.retires));
    }
    match layout::census(fs, target, target_generation).map_err(error(None))? {
        None => Err(Mismatch::CensusUnknown),
        Some(refs) if refs == expected => Ok(()),
        Some(_) => Err(Mismatch::Census),
    }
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
    for (&file, fd) in files {
        let error = |errno| Mismatch::Error {
            file: Some(file),
            errno,
        };
        extents.insert(file, sys::fiemap(fd.as_fd(), 0, u64::MAX).map_err(error)?);
    }
    for &dst in dsts {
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
        let redirected = layout::union(
            (group.actions.iter())
                .filter(|a| a.dst == dst)
                .map(|a| (a.dst_offset, a.dst_offset + ctx.round_up(a.len)))
                .collect(),
        );
        if held != redirected {
            return Err(Mismatch::Mapping(dst));
        }
    }
    for a in &group.actions {
        let end = a.src_offset + ctx.round_up(a.len);
        if !layout::covered(&extents[&a.src], a.src_offset, end) {
            return Err(Mismatch::Mapping(a.src));
        }
    }
    Ok(())
}
