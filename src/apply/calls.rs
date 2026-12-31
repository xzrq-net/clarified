//! Issuing a group's dedupe calls and recording their outcomes.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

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

/// Which of a group's calls to prefetch, and when: before each call, it and those
/// after it that start less than [`CHUNK_LEN`] after its start, counting the bytes
/// that calls cover. So of full chunks one is prefetched at a time, and of short
/// calls many.
struct Ahead<I> {
    calls: I,
    /// Bytes of the calls taken from `calls`.
    asked: u64,
}

impl<I: Iterator<Item = (usize, u64, u64)>> Ahead<I> {
    fn new(calls: I) -> Ahead<I> {
        Ahead { calls, asked: 0 }
    }

    /// The next call to prefetch, if there is one to prefetch now that calls for
    /// `done` bytes are over.
    fn next(&mut self, done: u64) -> Option<(usize, u64, u64)> {
        if self.asked >= done + CHUNK_LEN {
            return None;
        }
        let call = self.calls.next()?;
        self.asked += call.2;
        Some(call)
    }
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
    let ends = |action: &Action<Source>| -> (BorrowedFd<'_>, BorrowedFd<'_>) {
        let src = match action.src {
            Source::File(src) => &files[&src],
            Source::Scratch => scratch.expect("a group that copies has scratch"),
        };
        (src.as_fd(), files[&action.dst].as_fd())
    };
    let mut ahead = Ahead::new(calls(&group.actions, CHUNK_LEN));
    let mut done = 0;
    for (n, (i, at, len)) in calls(&group.actions, CHUNK_LEN).enumerate() {
        // Before the check for cancellation, so that none waits for it.
        while let Some((i, at, len)) = ahead.next(done) {
            let action = &group.actions[i];
            let (src, dst) = ends(action);
            sys::prefetch(src, action.src_offset + at, len);
            sys::prefetch(dst, action.dst_offset + at, len);
        }
        done += len;
        options.hook(Stage::Call { group: g, call: n });
        if options.cancelled() {
            return Ran {
                state: GroupState::Stopped(Cause::Cancelled),
                stop: Some(Stop::Cancelled { group: g }),
            };
        }
        let (action, result) = (&group.actions[i], &mut results[i]);
        let (src, dst) = ends(action);
        let (src_offset, dst_offset) = (action.src_offset + at, action.dst_offset + at);
        let status = sys::dedupe_range(src, src_offset, len, dst, dst_offset);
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
    fn calls_are_prefetched_once_in_order_and_a_chunk_ahead() {
        const MIB: u64 = 1 << 20;
        let actions = [
            action(0, 0, 1, 0, 40 * MIB),
            action(0, 0, 2, 0, 3 * MIB),
            action(0, 0, 3, 0, 5 * MIB),
            action(0, 0, 4, 0, 30 * MIB),
        ];
        let mut ahead = Ahead::new(calls(&actions, CHUNK_LEN));
        let (mut asked, mut done) = (Vec::new(), 0);
        let mut asked_before_call = Vec::new();
        for (_, _, len) in calls(&actions, CHUNK_LEN) {
            asked.extend(std::iter::from_fn(|| ahead.next(done)));
            asked_before_call.push(asked.len());
            done += len;
        }
        // The calls are of 16, 16, 8, 3, 5, 16 and 14 MiB.
        assert_eq!(asked_before_call, [1, 2, 5, 6, 6, 6, 7]);
        assert_eq!(asked, calls(&actions, CHUNK_LEN).collect::<Vec<_>>());
    }

    #[test]
    fn a_chunk_is_one_btrfs_piece() {
        assert_eq!(CHUNK_LEN, 16 << 20);
    }
}
