//! Issuing a group's dedupe calls and recording their outcomes.

use std::os::fd::{AsFd, OwnedFd};

use super::{
    ActionOutcome, ActionResult, Cause, Context, Failure, Files, GroupState, Options, Stage, Stop,
    stops_run,
};
use crate::plan::{Action, FileId, Group, Source};
use crate::scan::ContentMarker;
use crate::sys::{self, DedupeStatus, Errno};

/// Longest call: one btrfs remap piece (`BTRFS_MAX_DEDUPE_LEN`,
/// fs/btrfs/reflink.c:20), so a cancelled run stops soon. (A piece is not
/// atomic: `btrfs_clone` remaps item by item, so a call failing midway may
/// have remapped part of its range.)
pub const CHUNK_LEN: u64 = 16 << 20;

pub(super) struct Ran {
    pub state: GroupState,
    pub stop: Option<Stop>,
}

/// The dedupe calls for `actions`, as (index of the action, where in it, length):
/// one action after the other, in chunks of at most `chunk` bytes (a multiple of
/// the block size, so only an action's last chunk can end in a partial block).
fn calls<S>(actions: &[Action<S>], chunk: u64) -> impl Iterator<Item = (usize, u64, u64)> {
    (actions.iter().enumerate()).flat_map(move |(i, action)| {
        let chunks = (0..action.len.div_ceil(chunk)).map(move |n| n * chunk);
        chunks.map(move |at| (i, at, chunk.min(action.len - at)))
    })
}

/// Issues group `g`'s calls on `files` (from preflight), recording each
/// action's result in `results`, until the first that isn't `Same`, or
/// cancellation.
pub(super) fn run(
    ctx: &Context<'_>,
    g: usize,
    group: &Group<Source>,
    files: &Files,
    scratch: Option<&OwnedFd>,
    options: &Options<'_>,
    results: &mut [ActionResult],
) -> Ran {
    for (n, (i, at, len)) in calls(&group.actions, CHUNK_LEN).enumerate() {
        options.hook(Stage::Call { group: g, call: n });
        if options.cancelled() {
            return Ran {
                state: GroupState::Stopped(Cause::Cancelled),
                stop: Some(Stop::Cancelled { group: g }),
            };
        }
        let (action, result) = (&group.actions[i], &mut results[i]);
        let src = match action.src {
            Source::File(src) => &files[&src],
            Source::Scratch => scratch.expect("a group that copies has scratch"),
        };
        let status = sys::dedupe_range(
            src.as_fd(),
            action.src_offset + at,
            len,
            files[&action.dst].as_fd(),
            action.dst_offset + at,
        );
        let cause = match status {
            Ok(DedupeStatus::Same) => {
                // If not, the kernel may have left out a partial last block.
                let whole = len.is_multiple_of(ctx.block)
                    || (unchanged(ctx, files, action.dst)
                        && match action.src {
                            Source::File(src) => unchanged(ctx, files, src),
                            Source::Scratch => true, // nobody else has it
                        });
                let tail = if whole { 0 } else { len % ctx.block };
                result.deduped += len - tail;
                result.uncertain += tail;
                if at + len == action.len {
                    result.outcome = ActionOutcome::Ok;
                }
                continue;
            }
            Ok(DedupeStatus::Differs) => {
                result.outcome = ActionOutcome::Different;
                Cause::Different
            }
            Ok(DedupeStatus::Failed(errno)) => {
                // It may have remapped a part.
                result.uncertain += len;
                failed(result, errno, false)
            }
            Err(errno) => failed(result, errno, true),
        };
        return stopped(g, cause);
    }
    Ran {
        state: GroupState::Completed,
        stop: None,
    }
}

fn failed(result: &mut ActionResult, errno: Errno, top_level: bool) -> Cause {
    let failure = Failure { errno, top_level };
    result.outcome = ActionOutcome::Failed(failure);
    Cause::Failed(failure)
}

/// Whether `file` still has the content the plan rests on, by its marker. A
/// dedupe doesn't change it.
fn unchanged(ctx: &Context<'_>, files: &Files, file: FileId) -> bool {
    sys::statx(files[&file].as_fd()).is_ok_and(|s| ContentMarker::of(&s) == ctx.marker(file))
}

fn stopped(g: usize, cause: Cause) -> Ran {
    let stop = match cause {
        Cause::Failed(failure) if stops_run(failure.errno) => Some(Stop::Fatal {
            group: g,
            errno: failure.errno,
        }),
        _ => None,
    };
    Ran {
        state: GroupState::Stopped(cause),
        stop,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::AllocId;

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

    #[test]
    fn chunks_cut_long_actions_and_keep_the_tail_last() {
        let actions = [action(0, 8, 1, 16, 20), action(0, 8, 2, 0, 16)];
        assert_eq!(
            calls(&actions, 8).collect::<Vec<_>>(),
            [(0, 0, 8), (0, 8, 8), (0, 16, 4), (1, 0, 8), (1, 8, 8)]
        );
    }

    #[test]
    fn a_chunk_is_one_btrfs_piece() {
        assert_eq!(CHUNK_LEN, 16 << 20);
    }
}
