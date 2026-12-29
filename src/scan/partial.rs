//! Partial matching, root mode only (docs/design.md "Nominate":
//! extent-level): what the scan samples for the matcher of [`crate::extent`],
//! and what becomes of the matches that it finds.
//!
//! The matcher sees one file per content: files with the same extents (a
//! snapshot's unchanged copy, a reflink) were never told apart, and of contents
//! whose digests turned out equal, all but one are taken out again. A match
//! then stands for all files of its two contents, at the same offsets.

use std::collections::HashSet;

use super::model::Run;
use super::read::{Known, Sampling};
use super::table::{Contents, seen};
use super::windows::{Cancelled, Source};
use super::{SamplingReport, Scanner, Stage};
use crate::extent::{self, Match, Matcher};
use crate::plan::{self, Compat, Role};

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

        if let Some(&content) = sampled.first() {
            let first = contents.rows_of(content as usize)[0];
            self.files.hook(Stage::Match, first.file);
        }
        self.stats.pass = None;
        let mut found = Vec::new();
        let mut source = Source::new(self, contents, &sampled, known);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_file_sampled_stands_for_its_equals() {
        let equal = [vec![2, 5, 7], vec![3, 4]];
        let sampled = [7, 9, 2, 5];
        let stands_for = stands_for(&sampled, &equal);
        assert_eq!(stands_for, [&[2, 5, 7][..], &[9], &[], &[]]);
    }
}
