//! Verify: observations made after the calls, reported separately from
//! their outcomes.

use super::layout;
use super::{Context, GroupResult, GroupState, Options, Retirement, Stage};
use crate::plan::AllocId;
use crate::sys::{self, Errno};

/// Observes retirement, group by group. A cancel set during
/// verification (not one that stopped the run, which verification must
/// still follow) leaves the remaining groups unobserved. Returns the errno
/// if the commit before them failed: then no retirement is observed.
pub(super) fn run(
    ctx: &Context<'_>,
    retires: impl Iterator<Item = AllocId>,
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
        result.retirement = if interrupted() {
            Retirement::Unknown(Errno::INTR)
        } else if !ctx.root {
            Retirement::Unobservable
        } else if let Err(errno) = committed {
            Retirement::Unknown(errno)
        } else {
            match observe(ctx, alloc) {
                Ok(Retirement::Retired { bytes }) if result.state != GroupState::Completed => {
                    Retirement::Gone { bytes }
                }
                Ok(observed) => observed,
                Err(errno) => Retirement::Unknown(errno),
            }
        };
    }
    // Only now, so that nothing was looked at later.
    if ctx.moves.any() {
        for result in groups {
            if let Retirement::Retired { .. } | Retirement::Gone { .. } = result.retirement {
                result.retirement = Retirement::MayHaveMoved;
            }
        }
    }
    committed.err()
}

/// Root mode: whether planned allocation `alloc` is gone from its address
/// ([`Retirement::Retired`]) or [remains](Retirement::Remains). It was freed if
/// [`Moves::any`](super::moves::Moves::any) says after this that nothing was moved.
pub(super) fn observe(ctx: &Context<'_>, alloc: AllocId) -> sys::Result<Retirement> {
    let (key, Some(generation)) = ctx.extent(alloc) else {
        // Preflight lets no such group through.
        unreachable!("a remapped group retires an identified allocation")
    };
    let now = layout::generation(ctx.scan.inventory.scope().fs_fd(), key)?;
    Ok(match now == Some(generation) {
        true => Retirement::Remains,
        false => Retirement::Retired {
            bytes: key.disk_num_bytes,
        },
    })
}
