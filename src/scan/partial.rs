//! Partial matching, root mode only (docs/design.md "Nominate":
//! extent-level): what the scan samples for the matcher of [`crate::extent`],
//! and what becomes of the matches that it finds.
//!
//! The matcher sees one file per content: files with the same extents (a
//! snapshot's unchanged copy, a reflink) were never told apart, and of contents
//! whose digests turned out equal, all but one are taken out again. A match
//! then stands for all files of its two contents, at the same offsets.

use std::collections::HashSet;

use super::allocations::Allocations;
use super::layout::Place;
use super::model::{ModelFile, Run};
use super::read::{Known, Sampling};
use super::table::{Contents, seen};
use super::windows::{Cancelled, Source};
use super::{SamplingReport, Scanner};
use crate::extent::{self, Match, Matcher};
use crate::plan::{self, Compat, Role};
use crate::walk;
use std::ops::Range;

impl<'a> Scanner<'a> {
    /// What to sample, for an index of `max_entries`: the contents of
    /// compatibilities with a possible destination among them.
    pub(super) fn sampling(&self, contents: &Contents, max_entries: usize) -> Sampling {
        let files = self.files;
        let first = |c: u32| contents.rows_of(c as usize)[0];
        let compat = |c: u32| files.compat(first(c).file, seen(&first(c)).nodatasum);
        let all = 0..contents.contents.len() as u32;
        let useful: HashSet<Compat> = (all.clone())
            .filter(|&c| {
                let mut ids = contents.files(c as usize);
                ids.any(|id| files.role(id) == Role::Both)
            })
            .map(compat)
            .collect();
        let mut sampled: Vec<u32> = all.filter(|&c| useful.contains(&compat(c))).collect();
        // Which files are compared depends on their order. That of the walk, which
        // also decides which is a content's first, must not show.
        let identity = |id| files.inventory.file(id).identity;
        sampled.sort_by_cached_key(|&c| contents.files(c as usize).map(identity).min());

        let block = files.block();
        let data = |&c: &u32| contents.survey(c as usize).outline.data / block;
        let blocks = sampled.iter().map(data).fold(0, u64::saturating_add);
        let min_size = files.options.min_size.max(block);
        let options = extent::Options {
            block_size: block,
            min_size,
            stretch: extent::stretch(blocks, min_size / block, max_entries),
            max_entries,
        };
        Sampling {
            options,
            contents: sampled,
            matcher: Matcher::new(options).expect("scan checks the sizes first"),
        }
    }

    /// The matches in what was sampled, as files.
    /// `equal` are sets of contents whose digests are equal.
    pub(super) fn partial(
        &mut self,
        contents: &Contents,
        equal: &[Vec<u32>],
        sampling: Sampling,
        known: &[Option<Known<'a>>],
    ) -> (Vec<Run>, SamplingReport) {
        let Sampling {
            options,
            contents: sampled,
            matcher,
        } = sampling;
        let mut report = SamplingReport::new(&options);
        report.files = self.stats.extent_files;
        report.mirrors = self.stats.extent_mirrors;
        if self.cancel_now() {
            return (Vec::new(), report);
        }
        let mut index = match self.matcher_problem.map_or_else(|| matcher.index(), Err) {
            Ok(index) => index,
            Err(problem) => {
                // What was sampled contradicts what was declared: a bug here,
                // never a property of the files. Whole-file results stand.
                report.failed = Some(problem.to_string());
                return (Vec::new(), report);
            }
        };
        let stands_for = stands_for(&sampled, equal);
        let stands = |i: usize| (stands_for[i].iter()).map(|&content| content as usize);
        index.forget(
            (0..sampled.len())
                .filter(|&i| stands_for[i].is_empty())
                .map(plan::FileId),
        );

        self.stats.pass = None;
        let mut found = Vec::new();
        let mut source = Source::new(self, contents, &sampled, &stands_for, known);
        match index.find(&mut source, |m| found.push(m)) {
            Ok(coverage) => report.coverage = Some(coverage),
            Err(extent::Error::Source(Cancelled)) => return (Vec::new(), report),
            Err(extent::Error::Input(problem)) => {
                report.failed = Some(problem.to_string());
                return (Vec::new(), report);
            }
        }
        // The matcher bounds its matches; the files that they stand for
        // multiply them.
        let mut room = options.max_entries;
        let files = |i: usize| stands(i).flat_map(|content| contents.files(content));
        let count = |i: usize| {
            stands(i)
                .map(|content| contents.files(content).len())
                .sum::<usize>()
        };
        let mut runs = Vec::new();
        for Match { a, b, len } in found {
            let ends = [a, b];
            let mut all = ends.iter().flat_map(|m| files(m.file.0));
            if !all.any(|file| self.files.role(file) == Role::Both) {
                continue;
            }
            let members = ends.iter().map(|m| count(m.file.0)).sum();
            let Some(left) = room.checked_sub(members) else {
                report.matches_over_budget += 1;
                continue;
            };
            room = left;
            runs.push(Run {
                members: (ends.iter())
                    .flat_map(|m| files(m.file.0).map(move |file| (file, m.offset)))
                    .collect(),
                len,
            });
        }
        (runs, report)
    }
}

/// Per matcher file, the contents that it stands for: itself, or if it is the
/// first of an `equal` set to be sampled, all of the set; the others stand for
/// none.
fn stands_for<'c>(sampled: &'c [u32], equal: &'c [Vec<u32>]) -> Vec<&'c [u32]> {
    let mut stands_for: Vec<&[u32]> = sampled.iter().map(std::slice::from_ref).collect();
    let mut by_content: Vec<(u32, usize)> = (sampled.iter().copied()).zip(0..).collect();
    by_content.sort_unstable();
    let matcher_file = |content: &u32| {
        let at = by_content.binary_search_by_key(content, |&(c, _)| c).ok()?;
        Some(by_content[at].1)
    };
    for set in equal {
        let Some(first) = set.iter().filter_map(matcher_file).min() else {
            continue;
        };
        for i in set.iter().filter_map(matcher_file) {
            stands_for[i] = if i == first { set } else { &[] };
        }
    }
    stands_for
}

/// Steps [`unshared`] may take for one run.
const CUT_WORK: usize = 1 << 26;

/// `[start, end)` of a run, relative to the member's offset, where it
/// references the allocation of row `alloc` from `offset`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Piece {
    start: u64,
    end: u64,
    alloc: u32,
    offset: u64,
}

impl Piece {
    fn at(&self, position: u64) -> (u32, u64) {
        (self.alloc, self.offset + (position - self.start))
    }
}

/// The written data of `file` in the `len` bytes from `offset`, where its
/// allocation is identified.
fn pieces<'a>(
    file: &'a ModelFile,
    allocations: &'a Allocations,
    offset: u64,
    len: u64,
) -> impl Iterator<Item = Piece> + 'a {
    let end = offset + len;
    let extents = &file.layout.extents;
    let first = extents.partition_point(|e| e.end() <= offset);
    let within = extents[first..].iter().zip(&file.rows[first..]);
    let within = within.take_while(move |(e, _)| e.offset < end);
    within.filter_map(move |(e, &row)| {
        let Place::Item { offset: from, .. } = e.place else {
            return None;
        };
        if e.prealloc || allocations.get(row).generation.is_err() {
            return None;
        }
        let start = e.offset.max(offset);
        Some(Piece {
            start: start - offset,
            end: e.end().min(end) - offset,
            alloc: row,
            offset: from + (start - e.offset),
        })
    })
}

/// Appends `piece`, joined to the last one if it continues that.
fn push(pieces: &mut Vec<Piece>, piece: Piece) {
    match pieces.last_mut() {
        Some(last) if last.end == piece.start && last.at(last.end) == piece.at(piece.start) => {
            last.end = piece.end;
        }
        _ => pieces.push(piece),
    }
}

/// `run` without the ranges where every member references the same bytes
/// already: nothing can be retired there. `member` gives the members, whose
/// `allocations` are identified. Each piece lists all members, so take no more
/// than there is room for.
pub(super) fn unshared<'m>(
    run: Run,
    allocations: &'m Allocations,
    member: impl Fn(walk::FileId) -> &'m ModelFile,
) -> impl Iterator<Item = Run> {
    let ranges = unshared_ranges(&run, allocations, member);
    ranges.into_iter().map(move |range| Run {
        members: (run.members.iter())
            .map(|&(file, offset)| (file, offset + range.start))
            .collect(),
        len: range.end - range.start,
    })
}

fn unshared_ranges<'m>(
    run: &Run,
    allocations: &'m Allocations,
    member: impl Fn(walk::FileId) -> &'m ModelFile,
) -> Vec<Range<u64>> {
    // Where the members so far all reference the same.
    let mut shared: Vec<Piece> = Vec::new();
    let mut work = 0;
    for (i, &(file, offset)) in run.members.iter().enumerate() {
        let mut theirs = pieces(member(file), allocations, offset, run.len).peekable();
        if i == 0 {
            theirs.for_each(|piece| push(&mut shared, piece));
            continue;
        }
        let mut ours = shared.iter().peekable();
        let mut both = Vec::new();
        while let (Some(a), Some(b)) = (ours.peek(), theirs.peek()) {
            let (start, end) = (a.start.max(b.start), a.end.min(b.end));
            if start < end && a.at(start) == b.at(start) {
                let (alloc, offset) = a.at(start);
                push(
                    &mut both,
                    Piece {
                        start,
                        end,
                        alloc,
                        offset,
                    },
                );
            }
            if a.end <= b.end {
                ours.next();
            } else {
                theirs.next();
            }
            work += 1;
        }
        // If it takes too long, the run stays whole: the planner finds nothing
        // to retire in what is shared, either.
        if both.is_empty() || work > CUT_WORK {
            return vec![Range {
                start: 0,
                end: run.len,
            }];
        }
        shared = both;
    }
    let mut ranges = Vec::new();
    let mut at = 0;
    let end = Piece {
        start: run.len,
        end: run.len,
        alloc: 0,
        offset: 0,
    };
    for piece in shared.into_iter().chain([end]) {
        if at < piece.start {
            ranges.push(at..piece.start);
        }
        at = piece.end;
    }
    ranges
}

#[cfg(test)]
mod tests {
    use super::super::ContentMarker;
    use super::super::allocations::Allocation;
    use super::super::census::CensusGap;
    use super::super::layout::{Extent, Layout};
    use super::*;
    use crate::layout::AllocAddr;
    use crate::sys::Timestamp;
    use proptest::prelude::*;

    #[test]
    fn the_first_file_sampled_stands_for_its_equals() {
        let equal = [vec![2, 5, 7], vec![3, 4]];
        let sampled = [7, 9, 2, 5];
        let stands_for = stands_for(&sampled, &equal);
        assert_eq!(stands_for, [&[2, 5, 7][..], &[9], &[], &[]]);
    }

    const BLOCK: u64 = 4096;

    /// Three allocations, the last of which isn't identified.
    fn allocations() -> Allocations {
        let generations = [Ok(1), Ok(2), Err(CensusGap::Delayed)];
        let allocation = |(row, generation)| Allocation {
            addr: address(row),
            generation,
        };
        Allocations::new((0..).zip(generations).map(allocation).collect())
    }

    fn address(row: u32) -> AllocAddr {
        AllocAddr {
            disk_bytenr: u64::from(row + 1) << 20,
            disk_num_bytes: 1 << 20,
        }
    }

    /// Per block of a file, the block of the allocation of `row` that it
    /// references; `None` for a hole.
    fn file(blocks: &[Option<u64>], row: u32, prealloc: bool) -> ModelFile {
        let extents = (0..).zip(blocks).filter_map(|(i, &block)| {
            Some(Extent {
                offset: i * BLOCK,
                len: BLOCK,
                prealloc,
                place: Place::Item {
                    alloc: address(row),
                    offset: block? * BLOCK,
                },
            })
        });
        let layout = Layout {
            extents: extents.collect(),
            shared: false,
        };
        let never = Timestamp { sec: 0, nsec: 0 };
        ModelFile {
            ino: 257,
            role: Role::Both,
            compat: Compat {
                owner: None,
                nodatasum: false,
            },
            marker: ContentMarker {
                size: blocks.len() as u64 * BLOCK,
                mtime: never,
                ctime: never,
            },
            rows: vec![row; layout.extents.len()],
            layout,
        }
    }

    fn cut(files: &[ModelFile], offsets: &[u64], len: u64) -> Vec<(Vec<u64>, u64)> {
        let inventory: Vec<walk::FileId> = walk::FileId::sequence(files.len());
        let run = Run {
            members: (inventory.iter().copied())
                .zip(offsets.iter().copied())
                .collect(),
            len,
        };
        (unshared(run, &allocations(), |file| &files[file.index()]))
            .map(|run| (run.members.iter().map(|m| m.1).collect(), run.len))
            .collect()
    }

    #[test]
    fn only_identified_data_counts_as_shared() {
        let blocks: Vec<_> = (0..4).map(Some).collect();
        let whole = [(vec![0, 0], 4 * BLOCK)];
        let two = |row, prealloc| [(); 2].map(|()| file(&blocks, row, prealloc));
        assert_eq!(cut(&two(0, false), &[0, 0], 4 * BLOCK), []);
        assert_eq!(cut(&two(2, false), &[0, 0], 4 * BLOCK), whole);
        assert_eq!(cut(&two(0, true), &[0, 0], 4 * BLOCK), whole);
        let apart = [file(&blocks, 0, false), file(&blocks, 1, false)];
        assert_eq!(cut(&apart, &[0, 0], 4 * BLOCK), whole);
    }

    proptest! {
        /// Against a look at every block: what is cut out is shared by all,
        /// what is left isn't, and nothing is lost at the end.
        #[test]
        fn cuts_are_what_all_members_share(
            files in prop::collection::vec(
                (0u64..3, prop::collection::vec(prop::option::weighted(0.9, 0u64..3), 11)), 2..5),
            blocks in 1u64..8,
            tail in 1..=BLOCK,
        ) {
            // Blocks near their place in the file, so that some are shared.
            let place = |i: usize, b: Option<u64>| b.map(|b| i as u64 + b / 2);
            let files: Vec<(u64, Vec<Option<u64>>)> = (files.into_iter())
                .map(|(at, f)| (at, (0..).zip(f).map(|(i, b)| place(i, b)).collect()))
                .collect();
            let mapped: Vec<ModelFile> =
                files.iter().map(|(_, f)| file(f, 0, false)).collect();
            let offsets: Vec<u64> = files.iter().map(|(at, _)| at * BLOCK).collect();
            let len = (blocks - 1) * BLOCK + tail;
            let slices = cut(&mapped, &offsets, len);

            let mut kept = vec![false; blocks as usize];
            for (starts, slice_len) in &slices {
                let start = starts[0] - offsets[0];
                prop_assert!(starts.iter().zip(&offsets).all(|(s, o)| s - o == start));
                prop_assert!(start.is_multiple_of(BLOCK) && *slice_len > 0);
                prop_assert!(slice_len.is_multiple_of(BLOCK) || start + slice_len == len);
                for block in start / BLOCK..(start + slice_len).div_ceil(BLOCK) {
                    prop_assert!(!std::mem::replace(&mut kept[block as usize], true));
                }
            }
            for (block, kept) in (0..blocks).zip(kept) {
                let at = |(first, f): &(u64, Vec<Option<u64>>)| f[(first + block) as usize];
                let first = at(&files[0]);
                let shared = first.is_some() && files.iter().all(|f| at(f) == first);
                prop_assert_eq!(kept, !shared);
            }
            prop_assert!(slices.windows(2).all(|w| w[0].0[0] + w[0].1 < w[1].0[0]));
        }
    }
}
