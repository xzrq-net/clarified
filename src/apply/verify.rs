//! Verify: observations made after the calls, reported separately from
//! their outcomes.

use std::os::fd::{AsFd, BorrowedFd};

use super::layout::{self, AllocKey};
use super::{Context, GroupResult, Retirement};
use crate::plan::{Action, FileId, Plan};
use crate::scan::AllocIdentity;
use crate::sys::{self, Errno, FiemapFlags, LogicalIno};
use crate::walk::Reopen;

pub(super) fn run(ctx: &Context<'_>, plan: &Plan, groups: &mut [GroupResult]) {
    for (group, result) in plan.groups.iter().zip(groups.iter_mut()) {
        for (action, outcome) in group.actions.iter().zip(&mut result.actions) {
            if let Some(tail) = &mut outcome.tail {
                tail.observed_shared = tail_shared(ctx, action);
            }
        }
    }

    let remapped = groups.iter().any(GroupResult::may_have_remapped);
    // The old references are dropped by delayed refs, which run when the
    // transaction commits.
    let committed = match (ctx.root, remapped) {
        (true, true) => rustix::fs::syncfs(ctx.scan.inventory.scope().fs_fd()),
        _ => Ok(()),
    };
    for (group, result) in plan.groups.iter().zip(groups.iter_mut()) {
        result.retirement = if !result.may_have_remapped() {
            Retirement::NotAttempted
        } else if !ctx.root {
            Retirement::Unobservable
        } else if let Err(errno) = committed {
            Retirement::Unknown(errno)
        } else {
            match ctx.scan.allocations[group.retires.0] {
                AllocIdentity::Extent {
                    disk_bytenr,
                    disk_num_bytes,
                    generation: Some(generation),
                } => {
                    let fs = ctx.scan.inventory.scope().fs_fd();
                    let key = AllocKey {
                        disk_bytenr,
                        disk_num_bytes,
                    };
                    retirement(fs, key, generation).unwrap_or_else(Retirement::Unknown)
                }
                // Preflight lets no such group through.
                _ => unreachable!("a remapped group retires an identified allocation"),
            }
        };
    }
}

/// Whether the planned allocation `key` (generation `generation`) is gone.
fn retirement(fs: BorrowedFd<'_>, key: AllocKey, generation: u64) -> sys::Result<Retirement> {
    let retired = Retirement::Retired {
        bytes: key.disk_num_bytes,
    };
    if layout::generation(fs, key)? != Some(generation) {
        return Ok(retired);
    }
    let refs = match sys::logical_ino_v2(fs, key.disk_bytenr, true) {
        Ok(LogicalIno::Complete(refs)) => refs,
        Ok(LogicalIno::Truncated { .. }) => return Ok(Retirement::Remains),
        // No extent item at the address any more, unless it raced back.
        Err(Errno::NOENT) if layout::generation(fs, key)? != Some(generation) => {
            return Ok(retired);
        }
        Err(errno) => return Err(errno),
    };
    // The census omits references from subvolumes the cleaner is dropping
    // (`BTRFS_ROOT_DELETING`, fs/btrfs/backref.c:620) and lists those of
    // deleted subvolumes it hasn't started on.
    let mut roots: Vec<u64> = refs.iter().map(|r| r.root).collect();
    roots.sort();
    roots.dedup();
    for root in roots {
        if !layout::pending_deletion(fs, root)? {
            return Ok(Retirement::Remains);
        }
    }
    // Still the same allocation, so the census was of it.
    if layout::generation(fs, key)? != Some(generation) {
        return Ok(retired);
    }
    Ok(Retirement::Pending {
        bytes: key.disk_num_bytes,
    })
}

/// Whether the destination's partial EOF block now maps the source's. Any
/// failure to observe it counts as not shared: the tail stays uncertain.
fn tail_shared(ctx: &Context<'_>, action: &Action) -> bool {
    let tail_start = |offset: u64| offset + action.len - action.len % ctx.block;
    let src = mapping_at(ctx, action.src, tail_start(action.src_offset));
    let dst = mapping_at(ctx, action.dst, tail_start(action.dst_offset));
    matches!((src, dst), (Some(src), Some(dst)) if src == dst)
}

/// What block `pos` of `file` maps, if observable: the allocation and the
/// offset in it (root), or the physical address (unprivileged, which can't
/// tell offsets in compressed extents apart).
fn mapping_at(ctx: &Context<'_>, file: FileId, pos: u64) -> Option<(u64, u64, u64)> {
    let Ok(Reopen::Opened { fd, .. }) = ctx.scan.inventory.reopen(ctx.walk_id(file)) else {
        return None;
    };
    let fd = fd.as_fd();
    if ctx.root {
        let id = ctx.identity(file);
        let items = layout::items(fd, id.subvol, id.ino).ok()?;
        let item = items
            .iter()
            .find(|i| i.offset <= pos && pos < i.offset + i.len && !i.prealloc)?;
        let key = item.alloc;
        let offset = item.alloc_offset + (pos - item.offset);
        Some((key.disk_bytenr, key.disk_num_bytes, offset))
    } else {
        let extents = sys::fiemap(fd, pos, ctx.block).ok()?;
        let e = (extents.iter()).find(|e| e.logical <= pos && pos - e.logical < e.length)?;
        if layout::unusable(e) || e.flags.contains(FiemapFlags::ENCODED) {
            return None;
        }
        Some((e.physical + (pos - e.logical), 0, 0))
    }
}
