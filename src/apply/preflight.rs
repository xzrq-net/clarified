//! Preflight: is the filesystem still as the plan expects, for one group?

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::fs::StatVfsMountFlags;

use super::layout::{self, AllocKey};
use super::{Context, Files, Mismatch, Options};
use crate::plan::{AllocId, FileId, Group, Source};
use crate::scan::ContentMarker;
use crate::sys::{self, Errno, FiemapFlags, Stat};
use crate::walk::{self, Attributes, Facts, Identity, Reason, Reasons, Reopen, Role};

/// Opens the group's files and checks them; see the module docs of
/// [`super`] for what is checked. `None` if `options.cancel` was set
/// meanwhile.
///
/// The group's files are held open together, within the fd budget the walk
/// would use ([`walk::default_fd_budget`]); a group with more files is
/// refused up front with `EMFILE`, rather than failing partway through.
pub(super) fn check(
    ctx: &Context<'_>,
    group: &Group<Source>,
    options: &Options<'_>,
) -> Result<Option<Files>, Mismatch> {
    let dsts: BTreeSet<FileId> = group.actions.iter().map(|a| a.dst).collect();
    let all: BTreeSet<FileId> = (group.actions.iter())
        .flat_map(|a| [file_of(a.src), Some(a.dst)])
        .flatten()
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
    if ContentMarker::of(&stat) != marker {
        return Err(Mismatch::Changed(file));
    }
    let record = ctx.record(file);
    if stat.uid != record.uid {
        return Err(Mismatch::Owner(file));
    }
    // Admission decided the most a file may do; attributes since can only
    // narrow it.
    let reasons = classify(ctx, record.identity, fd.as_fd(), &stat).map_err(error)?;
    if Some(record.role).min(reasons.role()) < Some(needs) {
        return Err(Mismatch::Role { file, reasons });
    }
    Ok(fd)
}

/// What limits the role of the file now, by the walk's rules: all of it
/// observed again on `fd` (whose statx is `stat`).
fn classify(
    ctx: &Context<'_>,
    identity: Identity,
    fd: BorrowedFd<'_>,
    stat: &Stat,
) -> sys::Result<Reasons> {
    let rules = ctx.scan.inventory.tree().rules();
    let mount = rustix::fs::fstatvfs(fd)?.f_flag;
    let mut reasons = rules.reasons(&Facts {
        key: (identity.subvol, identity.ino),
        uid: stat.uid,
        attributes: Attributes::of_stat(stat, Some(sys::inode_flags(fd)?)),
        readonly_mount: mount.contains(StatVfsMountFlags::RDONLY),
    });
    if !rules.may_write(fd, stat.uid)? {
        reasons.insert(Reason::NotWritable);
    }
    Ok(reasons)
}

/// The file that `source` is, unless it is scratch, which is written only after
/// these checks.
fn file_of(source: Source) -> Option<FileId> {
    match source {
        Source::File(file) => Some(file),
        Source::Scratch => None,
    }
}

fn extent_key(ctx: &Context<'_>, alloc: AllocId) -> Result<(AllocKey, Option<u64>), Mismatch> {
    ctx.extent(alloc).ok_or(Mismatch::Allocation(alloc))
}

/// Per destination, in id order, the union of the ranges `group` redirects.
fn redirected(ctx: &Context<'_>, group: &Group<Source>) -> BTreeMap<FileId, Vec<(u64, u64)>> {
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
    group: &Group<Source>,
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

    for (&file, fd) in files {
        sys::sync_extents(fd.as_fd()).map_err(error(Some(file)))?;
    }
    let existing = |a: &&crate::plan::Action<Source>| a.src != Source::Scratch;
    let mut sources: Vec<AllocId> = (group.actions.iter().filter(existing))
        .map(|a| a.src_alloc)
        .collect();
    sources.sort();
    sources.dedup();
    // An allocation made by an earlier copy is looked up like any other.
    let made = |alloc: &AllocId| ctx.made.contains_key(alloc);
    if !ctx.committed.get() && (made(&group.retires) || sources.iter().any(made)) {
        ctx.commit().map_err(error(None))?;
    }
    let (target, target_generation) = extent_key(ctx, group.retires)?;
    for a in &group.actions {
        if let Some(src) = file_of(a.src) {
            let (src_alloc, _) = extent_key(ctx, a.src_alloc)?;
            if !maps(src, a.src_offset, a.len, src_alloc, a.src_alloc_offset)? {
                return Err(Mismatch::Mapping(src));
            }
        }
        if !maps(a.dst, a.dst_offset, a.len, target, a.dst_alloc_offset)? {
            return Err(Mismatch::Mapping(a.dst));
        }
    }

    // The allocations are the planned ones (not freed, not reallocated at
    // the same address).
    for alloc in sources {
        let (key, generation) = extent_key(ctx, alloc)?;
        if generation.is_none() || layout::generation(fs, key).map_err(error(None))? != generation {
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
    group: &Group<Source>,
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
        let src = file_of(a.src).expect("only root mode copies");
        let error = |errno| Mismatch::Error {
            file: Some(src),
            errno,
        };
        let len = ctx.round_up(a.len);
        let src_extents = sys::fiemap(files[&src].as_fd(), a.src_offset, len).map_err(error)?;
        if !layout::covered(&src_extents, a.src_offset, a.src_offset + len) {
            return Err(Mismatch::Mapping(src));
        }
    }
    Ok(())
}
