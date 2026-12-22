//! Issuing a group's dedupe calls and recording their outcomes.

use std::collections::HashMap;
use std::os::fd::AsFd;

use super::{
    ActionOutcome, ActionResult, Cause, Context, Failure, Files, GroupState, Options, Rejection,
    Stage, Stop, Tail,
};
use crate::plan::{Action, FileId, Group};
use crate::sys::{self, DedupeDest, DedupeStatus};

/// Longest call: one btrfs remap piece (`BTRFS_MAX_DEDUPE_LEN`,
/// fs/btrfs/reflink.c:20), so a cancelled run stops soon. (A piece is not
/// atomic: `btrfs_clone` remaps item by item, so a call failing midway may
/// have remapped part of its range.)
pub const CHUNK_LEN: u64 = 16 << 20;

/// Most destinations per call (the kernel takes up to
/// [`sys::MAX_DEDUPE_DESTS`]).
pub const MAX_DESTS: usize = 64;

/// One `FIDEDUPERANGE` call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Call {
    pub src: FileId,
    pub src_offset: u64,
    pub len: u64,
    pub dests: Vec<Dest>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Dest {
    /// Index of the action in its group.
    pub action: usize,
    pub file: FileId,
    pub offset: u64,
}

/// The calls for `actions`, in order. Actions reading the same source range
/// share calls, up to `max_dests` destinations each; every action is cut
/// into chunks of at most `chunk` bytes (a multiple of the block size, so
/// only an action's last chunk can end in a partial block).
pub(super) fn plan_calls(actions: &[Action], chunk: u64, max_dests: usize) -> Vec<Call> {
    // Batches in order of first appearance.
    let mut batches: Vec<((FileId, u64, u64), Vec<usize>)> = Vec::new();
    let mut batch_of = HashMap::new();
    for (i, a) in actions.iter().enumerate() {
        let key = (a.src, a.src_offset, a.len);
        let batch = *batch_of.entry(key).or_insert_with(|| {
            batches.push((key, Vec::new()));
            batches.len() - 1
        });
        batches[batch].1.push(i);
    }
    let mut calls = Vec::new();
    for ((src, src_offset, len), members) in batches {
        for slice in members.chunks(max_dests) {
            let mut done = 0;
            while done < len {
                let this = chunk.min(len - done);
                let dests = (slice.iter())
                    .map(|&i| Dest {
                        action: i,
                        file: actions[i].dst,
                        offset: actions[i].dst_offset + done,
                    })
                    .collect();
                calls.push(Call {
                    src,
                    src_offset: src_offset + done,
                    len: this,
                    dests,
                });
                done += this;
            }
        }
    }
    calls
}

pub(super) struct Ran {
    pub state: GroupState,
    pub rejections: Vec<Rejection>,
    pub stop: Option<Stop>,
}

/// Issues group `g`'s calls on `files` (from preflight), recording each
/// action's result in `results`, until the first call that isn't `Same`
/// for every destination, or cancellation.
pub(super) fn run(
    ctx: &Context<'_>,
    g: usize,
    group: &Group,
    files: &Files,
    options: &Options<'_>,
    results: &mut [ActionResult],
) -> Ran {
    let calls = plan_calls(&group.actions, CHUNK_LEN, MAX_DESTS);
    let mut rejections = Vec::new();
    for (n, call) in calls.iter().enumerate() {
        options.hook(Stage::Call { group: g, call: n });
        if options.cancelled() {
            return Ran {
                state: GroupState::Stopped(Cause::Cancelled),
                rejections,
                stop: Some(Stop::Cancelled { group: g }),
            };
        }
        let end = call.dests.iter().map(|d| d.offset + call.len).max();
        if end.is_some_and(|end| end > file_size_limit()) {
            return stopped(g, Cause::FileSizeLimit, rejections);
        }
        let dests: Vec<DedupeDest<'_>> = (call.dests.iter())
            .map(|d| DedupeDest {
                fd: files[&d.file].as_fd(),
                offset: d.offset,
            })
            .collect();
        let statuses =
            match sys::dedupe_range(files[&call.src].as_fd(), call.src_offset, call.len, &dests) {
                Ok(statuses) => statuses,
                Err(errno) => {
                    let failure = Failure {
                        errno,
                        top_level: true,
                    };
                    for d in &call.dests {
                        results[d.action].outcome = ActionOutcome::Failed(failure);
                    }
                    return stopped(g, Cause::Failed(failure), rejections);
                }
            };
        let mut causes = Vec::new();
        for (d, status) in call.dests.iter().zip(statuses) {
            let result = &mut results[d.action];
            let cause = match status {
                DedupeStatus::Same => {
                    record_same(ctx, call, d, &group.actions[d.action], result);
                    continue;
                }
                DedupeStatus::Differs => {
                    result.outcome = ActionOutcome::Different;
                    rejections.push(rejection(ctx, call, d));
                    Cause::Different
                }
                DedupeStatus::Failed(errno) => {
                    let failure = Failure {
                        errno,
                        top_level: false,
                    };
                    result.outcome = ActionOutcome::Failed(failure);
                    result.uncertain += call.len;
                    Cause::Failed(failure)
                }
            };
            causes.push(cause);
        }
        // The group stops on the first cause, unless another one stops the
        // run.
        let stops_run = |c: &&Cause| matches!(c, Cause::Failed(f) if f.stops_run());
        if let Some(&cause) = causes.iter().find(stops_run).or(causes.first()) {
            return stopped(g, cause, rejections);
        }
    }
    Ran {
        state: GroupState::Completed,
        rejections,
        stop: None,
    }
}

/// A `Same` status for destination `dest` of `call`, which is for `action`.
/// The action is `Ok` once its last call succeeds.
fn record_same(
    ctx: &Context<'_>,
    call: &Call,
    dest: &Dest,
    action: &Action,
    result: &mut ActionResult,
) {
    let aligned = call.len - call.len % ctx.block;
    result.deduped += aligned;
    if aligned < call.len {
        result.tail = Some(Tail {
            len: call.len - aligned,
            observed_shared: false,
        });
    }
    if dest.offset + call.len == action.dst_offset + action.len {
        result.outcome = ActionOutcome::Ok;
    }
}

/// The soft `RLIMIT_FSIZE`: `generic_write_check_limits` (fs/read_write.c)
/// silently shortens a remap to it, and for one starting at or past it fails
/// with `EFBIG` and signals `SIGXFSZ` (fatal by default). Read before each call, since another
/// thread may change it.
fn file_size_limit() -> u64 {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: limit is the struct getrlimit fills.
    let ret = unsafe { libc::getrlimit(libc::RLIMIT_FSIZE, &mut limit) };
    assert_eq!(ret, 0, "getrlimit(RLIMIT_FSIZE) can't fail");
    if limit.rlim_cur == libc::RLIM_INFINITY {
        u64::MAX
    } else {
        limit.rlim_cur
    }
}

fn stopped(g: usize, cause: Cause, rejections: Vec<Rejection>) -> Ran {
    let stop = match cause {
        Cause::Failed(failure) if failure.stops_run() => Some(Stop::Fatal {
            group: g,
            errno: failure.errno,
        }),
        _ => None,
    };
    Ran {
        state: GroupState::Stopped(cause),
        rejections,
        stop,
    }
}

fn rejection(ctx: &Context<'_>, call: &Call, dest: &Dest) -> Rejection {
    Rejection {
        src: ctx.identity(call.src),
        src_marker: ctx.marker(call.src),
        src_offset: call.src_offset,
        dst: ctx.identity(dest.file),
        dst_marker: ctx.marker(dest.file),
        dst_offset: dest.offset,
        len: call.len,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::AllocId;
    use crate::sys::Errno;

    fn action(src: usize, src_offset: u64, dst: usize, dst_offset: u64, len: u64) -> Action {
        Action {
            src: FileId(src),
            src_offset,
            dst: FileId(dst),
            dst_offset,
            len,
            src_alloc: AllocId(0),
            src_alloc_offset: 0,
            dst_alloc_offset: 0,
        }
    }

    /// (source, source offset, length, [(action, destination offset)]).
    type Shape = (usize, u64, u64, Vec<(usize, u64)>);

    fn shape(calls: &[Call]) -> Vec<Shape> {
        (calls.iter())
            .map(|c| {
                let dests = c.dests.iter().map(|d| (d.action, d.offset)).collect();
                (c.src.0, c.src_offset, c.len, dests)
            })
            .collect()
    }

    #[test]
    fn chunks_cut_long_actions_and_keep_the_tail_last() {
        let calls = plan_calls(&[action(0, 8, 1, 16, 20)], 8, 64);
        assert_eq!(
            shape(&calls),
            [
                (0, 8, 8, vec![(0, 16)]),
                (0, 16, 8, vec![(0, 24)]),
                (0, 24, 4, vec![(0, 32)]),
            ]
        );
    }

    #[test]
    fn same_source_ranges_share_calls_up_to_the_limit() {
        let actions = [
            action(0, 0, 1, 0, 8),
            action(0, 0, 2, 0, 8),
            action(0, 8, 3, 0, 8), // another source range
            action(0, 0, 4, 0, 8),
            action(5, 0, 6, 0, 8), // another source
        ];
        let calls = plan_calls(&actions, 16, 2);
        assert_eq!(
            shape(&calls),
            [
                (0, 0, 8, vec![(0, 0), (1, 0)]),
                (0, 0, 8, vec![(3, 0)]),
                (0, 8, 8, vec![(2, 0)]),
                (5, 0, 8, vec![(4, 0)]),
            ]
        );
    }

    #[test]
    fn every_action_byte_is_requested_once() {
        let actions = [
            action(0, 0, 1, 0, 100),
            action(0, 0, 2, 32, 100),
            action(1, 0, 2, 0, 32),
        ];
        let calls = plan_calls(&actions, 16, 64);
        for (i, a) in actions.iter().enumerate() {
            let mut covered = 0;
            for c in &calls {
                for d in c.dests.iter().filter(|d| d.action == i) {
                    assert_eq!(c.src, a.src);
                    assert_eq!(c.src_offset - a.src_offset, d.offset - a.dst_offset);
                    assert_eq!(d.offset, a.dst_offset + covered, "in order");
                    covered += c.len;
                }
            }
            assert_eq!(covered, a.len);
        }
    }

    #[test]
    fn failures_that_stop_the_run() {
        let failure = |errno| Failure {
            errno,
            top_level: false,
        };
        for errno in [
            Errno::AGAIN,
            Errno::PERM,
            Errno::TXTBSY,
            Errno::INVAL,
            Errno::DQUOT,
        ] {
            assert!(!failure(errno).stops_run(), "{errno:?}");
        }
        for errno in [
            Errno::IO,
            Errno::NOSPC,
            Errno::ROFS,
            Errno::NOMEM,
            Errno::XDEV,
        ] {
            assert!(failure(errno).stops_run(), "{errno:?}");
        }
    }

    #[test]
    fn chunk_is_one_btrfs_piece_and_dests_fit_a_call() {
        const { assert!(MAX_DESTS <= sys::MAX_DEDUPE_DESTS) };
        assert_eq!(CHUNK_LEN, 16 << 20);
    }
}
