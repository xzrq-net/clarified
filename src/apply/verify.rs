//! Verify: observations made after the calls, reported separately from
//! their outcomes.

use std::os::fd::BorrowedFd;

use super::layout::{self, AllocKey};
use super::{Context, GroupResult, GroupState, Options, Retirement, Stage};
use crate::plan::AllocId;
use crate::sys::{self, Errno, LogicalIno};

/// Observes retirement, group by group. A cancel set during
/// verification (not one that stopped the run, which verification must
/// still follow) leaves the remaining groups unobserved. Returns the errno
/// if the commit before them failed: then no retirement is observed.
/// `since`: per group that the run got to, the look at `ctx.moves` before it.
pub(super) fn run(
    ctx: &Context<'_>,
    retires: impl Iterator<Item = AllocId>,
    since: &[u64],
    options: &Options<'_>,
    groups: &mut [GroupResult],
) -> Option<Errno> {
    let cancelled_before = options.cancelled();
    let interrupted = || !cancelled_before && options.cancelled();
    let remapped = groups.iter().any(GroupResult::may_have_remapped);
    // The old references are dropped by delayed refs, which run when the
    // transaction commits.
    let committed = match (ctx.root, remapped) {
        (true, true) => ctx.commit(),
        _ => Ok(()),
    };
    for (g, (alloc, result)) in retires.zip(groups.iter_mut()).enumerate() {
        if !result.may_have_remapped() {
            continue; // NotAttempted
        }
        options.hook(Stage::Observe { group: g });
        if interrupted() {
            result.retirement = Retirement::Unknown(Errno::INTR);
            continue;
        }
        result.retirement = if !ctx.root {
            Retirement::Unobservable
        } else if let Err(errno) = committed {
            Retirement::Unknown(errno)
        } else {
            let completed = result.state == GroupState::Completed;
            match observe(ctx, alloc) {
                Ok(Retirement::Remains) => Retirement::Remains,
                Ok(_) if since[g] != ctx.moves.look() => Retirement::MayHaveMoved,
                Ok(Retirement::Retired { bytes }) if !completed => Retirement::Gone { bytes },
                Ok(observed) => observed,
                Err(errno) => Retirement::Unknown(errno),
            }
        };
    }
    committed.err()
}

/// Root mode: whether planned allocation `alloc` is gone from its address. It was freed
/// if [`Moves::look`](super::moves::Moves::look) says the same after this as before the
/// group's preflight.
pub(super) fn observe(ctx: &Context<'_>, alloc: AllocId) -> sys::Result<Retirement> {
    let (key, Some(generation)) = ctx.extent(alloc) else {
        // Preflight lets no such group through.
        unreachable!("a remapped group retires an identified allocation")
    };
    retirement(ctx.scan.inventory.scope().fs_fd(), key, generation)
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
