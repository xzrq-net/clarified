//! The files worth comparing: a compact row each, first in candidate sets
//! (files of one size and owner), then, once surveyed, in *contents*: files
//! known to be equal without reading them. All of it pure.

use std::ops::Range;

use super::files::{Expected, Files};
use super::layout::{CsumLeaf, Outline};
use super::model::Run;
use super::{Compared, Digest, NotModelled, Unmodelled};
use crate::plan::Role;
use crate::walk;

/// A file, and what the survey found of it.
#[derive(Clone, Copy, Debug)]
pub(super) struct Row {
    pub file: walk::FileId,
    /// `None` until surveyed, and for a file left out.
    pub seen: Option<Survey>,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Survey {
    pub nodatasum: bool,
    /// Where to read it, not what it is: files with equal outlines have the
    /// same, others may.
    pub csums: CsumLeaf,
    pub outline: Outline,
}

/// Files of one size and owner (or, under `--cross-owner`, of one size).
struct Set {
    rows: Range<usize>,
    /// Worth comparing whole: two files, one of them a possible destination.
    compared: bool,
}

/// The rows to survey, by candidate set.
pub(super) struct Table {
    pub rows: Vec<Row>,
    sets: Vec<Set>,
}

impl Table {
    /// The files of candidate sets worth comparing, and those long enough for
    /// partial matching. Sets without a possible destination are
    /// [`Unmodelled`]. Nothing is read.
    pub fn new(files: &Files<'_>, unmodelled: &mut Vec<Unmodelled>) -> Table {
        let mut candidates: Vec<(u64, u32, walk::FileId)> = (files.inventory.files())
            .map(|(id, record)| {
                let owner = if files.options.cross_owner {
                    0
                } else {
                    record.uid
                };
                (record.marker().size, owner, id)
            })
            .collect();
        candidates.sort_unstable();
        let mut table = Table {
            rows: Vec::new(),
            sets: Vec::new(),
        };
        for set in candidates.chunk_by(|a, b| (a.0, a.1) == (b.0, b.1)) {
            let size = set[0].0;
            let ids = || set.iter().map(|c| c.2);
            let destination = ids().any(|id| files.role(id) == Role::Both);
            let compared = set.len() >= 2 && destination;
            if set.len() >= 2 && !destination {
                unmodelled.push(Unmodelled {
                    files: ids().collect(),
                    size,
                    why: NotModelled::NoDestination,
                    compared: Compared::Size,
                });
            }
            if compared || files.matches_partially(size) {
                let start = table.rows.len();
                (table.rows).extend(ids().map(|file| Row { file, seen: None }));
                table.sets.push(Set {
                    rows: start..table.rows.len(),
                    compared,
                });
            }
        }
        table.rows.shrink_to_fit();
        table
    }

    /// The files' contents, once the rows are surveyed. Groups of one
    /// compatibility whose files can't lead to a retirement are
    /// [`Unmodelled`].
    pub fn into_contents(self, files: &Files<'_>, unmodelled: &mut Vec<Unmodelled>) -> Contents {
        let Table { rows, sets } = self;
        let mut out = Contents {
            rows,
            contents: Vec::new(),
            groups: Vec::new(),
        };
        // Rows of files left out are overwritten with those that follow.
        let mut kept = 0;
        // Files whose data can't change while they reference it, and which
        // reference the same, are equal ([`Outline::key`]).
        let key = |s: &Survey| (files.root && !s.nodatasum).then_some(s.outline.key);
        for set in sets {
            let start = kept;
            for i in set.rows {
                if out.rows[i].seen.is_some() {
                    out.rows[kept] = out.rows[i];
                    kept += 1;
                }
            }
            let sorted = |row: &Row| {
                let seen = row.seen.as_ref().expect("filtered");
                (seen.nodatasum, key(seen), row.file)
            };
            out.rows[start..kept].sort_unstable_by_key(sorted);
            let mut at = start;
            while at < kept {
                let nodatasum = sorted(&out.rows[at]).0;
                let len = out.rows[at..kept].partition_point(|r| sorted(r).0 == nodatasum);
                let group = at..at + len;
                let first = out.contents.len();
                for content in out.rows[group.clone()].chunk_by(|a, b| {
                    let (a, b) = (sorted(a).1, sorted(b).1);
                    a.is_some() && a == b
                }) {
                    out.contents.push(Content {
                        rows: at..at + content.len(),
                        compared: false,
                    });
                    at += content.len();
                }
                if set.compared
                    && is_worthwhile(files, &out.rows[group], Compared::Size, unmodelled)
                {
                    out.groups.push(first..out.contents.len());
                    out.contents[first..]
                        .iter_mut()
                        .for_each(|c| c.compared = true);
                }
            }
        }
        out.rows.truncate(kept);
        out
    }
}

/// Files known to be equal without reading them, by [`walk::FileId`]: often
/// one.
#[derive(Clone, Debug)]
pub(super) struct Content {
    /// Indexes into [`Contents::rows`].
    pub rows: Range<usize>,
    /// In one of the [`Contents::groups`].
    pub compared: bool,
}

/// All surveyed files by content.
pub(super) struct Contents {
    pub rows: Vec<Row>,
    pub contents: Vec<Content>,
    /// The contents of one size and compatibility worth comparing, as indexes
    /// into `contents`.
    pub groups: Vec<Range<usize>>,
}

impl Contents {
    /// Bytes held.
    pub fn bytes(&self) -> usize {
        size_of_val(&self.rows[..]) + size_of_val(&self.contents[..])
    }

    /// The files of content `i`.
    pub fn files(&self, i: usize) -> impl ExactSizeIterator<Item = walk::FileId> + '_ {
        self.rows_of(i).iter().map(|row| row.file)
    }

    pub fn rows_of(&self, i: usize) -> &[Row] {
        &self.rows[self.contents[i].rows.clone()]
    }

    /// The sets of contents of a group that turned out equal, by `digests` (one
    /// per content that was read).
    pub fn equal(&self, digests: &[Option<Digest>]) -> Vec<Vec<u32>> {
        let mut equal = Vec::new();
        for group in &self.groups {
            if group.len() == 1 {
                equal.push(vec![group.start as u32]);
                continue;
            }
            let mut read: Vec<(Digest, u32)> = (group.clone())
                .filter_map(|content| Some((digests[content]?, content as u32)))
                .collect();
            read.sort_unstable();
            let sets = read.chunk_by(|a, b| a.0 == b.0);
            equal.extend(sets.map(|set| set.iter().map(|&(_, content)| content).collect()));
        }
        equal
    }

    /// The whole-file classes of `equal` sets of contents. Those that can't
    /// lead to a retirement are [`Unmodelled`].
    pub fn whole_files(
        &self,
        files: &Files<'_>,
        equal: &[Vec<u32>],
        unmodelled: &mut Vec<Unmodelled>,
    ) -> Vec<Run> {
        let mut runs = Vec::new();
        for set in equal {
            let rows: Vec<Row> = (set.iter())
                .flat_map(|&content| self.rows_of(content as usize).iter().copied())
                .collect();
            if is_worthwhile(files, &rows, Compared::Csum, unmodelled) {
                runs.push(Run {
                    members: rows.iter().map(|r| (r.file, 0)).collect(),
                    len: files.marker(rows[0].file).size,
                });
            }
        }
        runs
    }

    /// What was found so far of each file of content `i`, for
    /// [`Files::open_as_surveyed`]. `hashed`: something is known of its data.
    pub fn expected(&self, i: usize, hashed: bool) -> Expected {
        Expected {
            survey: *self.survey(i),
            shared: self.rows_of(i).len() > 1,
            hashed,
        }
    }

    /// The survey of content `i`'s first file; all have the same `nodatasum`,
    /// data and extents, unless there is just one.
    pub fn survey(&self, i: usize) -> &Survey {
        seen(&self.rows_of(i)[0])
    }
}

/// The survey of a row of [`Contents`], which all have one.
pub(super) fn seen(row: &Row) -> &Survey {
    row.seen
        .as_ref()
        .expect("only surveyed files have contents")
}

/// The planner could retire this file's data: it may be a destination, and
/// (unprivileged) FIEMAP showed nothing shared and no prealloc, so its census
/// is asserted complete.
fn destination(files: &Files<'_>, row: &Row) -> bool {
    let outline = &seen(row).outline;
    let unshared = files.root || !(outline.shared || outline.prealloc);
    files.role(row.file) == Role::Both && unshared
}

/// Whether the files of `rows`, of one size and compatibility, all reference
/// the same data right now. Unprivileged, if FIEMAP shows them shared and
/// nothing compressed: equal physical addresses observed in one scan are then
/// the same blocks. (Address reuse in between could only mislabel files that
/// are no destinations anyway.)
fn already_shared(files: &Files<'_>, rows: &[Row]) -> bool {
    let first = seen(&rows[0]);
    let known = if files.root {
        !first.nodatasum
    } else {
        first.outline.shared && !first.outline.encoded
    };
    known && first.outline.extents > 0 && (rows.iter()).all(|r| seen(r).outline == first.outline)
}

/// Whether a retirement may come of `rows`, files of one size and
/// compatibility, `compared` so far: there are two, one is a possible
/// destination, and they don't all reference the same data already. Otherwise
/// they are [`Unmodelled`], but for a single file.
fn is_worthwhile(
    files: &Files<'_>,
    rows: &[Row],
    compared: Compared,
    unmodelled: &mut Vec<Unmodelled>,
) -> bool {
    let (why, compared) = if rows.len() < 2 {
        return false;
    } else if already_shared(files, rows) {
        (NotModelled::AlreadyShared, Compared::Extents)
    } else if rows.iter().any(|row| destination(files, row)) {
        return true;
    } else {
        // Unprivileged, a file that may be a destination by its role may still
        // not be one: its data shows as shared (or preallocated). Shared is
        // the cause only if it is every such file's.
        let mut eligible = rows.iter().filter(|r| files.role(r.file) == Role::Both);
        let shared = eligible.next().is_some_and(|r| seen(r).outline.shared)
            && eligible.all(|r| seen(r).outline.shared);
        let why = if shared {
            NotModelled::Shared
        } else {
            NotModelled::NoDestination
        };
        (why, compared)
    };
    let mut ids: Vec<_> = rows.iter().map(|r| r.file).collect();
    ids.sort_unstable();
    unmodelled.push(Unmodelled {
        size: files.marker(ids[0]).size,
        files: ids,
        why,
        compared,
    });
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    /// There can be tens of millions.
    #[test]
    fn rows_are_compact() {
        assert_eq!((size_of::<Outline>(), size_of::<Survey>()), (32, 40));
        assert_eq!(size_of::<Row>(), 48);
    }
}
