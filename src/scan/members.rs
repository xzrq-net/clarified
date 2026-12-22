//! The files that the classes are made of: their layouts, with the allocations
//! identified, which only the model needs.

use std::os::fd::AsFd;
use std::sync::atomic::{AtomicBool, Ordering};

use super::files::Files;
use super::layout::Layout;
use super::model::{ModelFile, Run};
use super::table::{Contents, seen};
use super::{Problem, ScanError, Scanner, Stage, pool};
use crate::plan::Compat;
use crate::walk;

/// Bytes accounted per extent of a member's layout: the layout's own entry,
/// and the planner's extent and segment.
const EXTENT_BYTES: usize = 256;
/// Layouts read at a time.
const BATCH: usize = 32;

/// A file that some class has.
#[derive(Clone, Copy)]
pub(super) struct Member {
    file: walk::FileId,
    compat: Compat,
    /// As surveyed.
    extents: u32,
    /// [`Contents::shared_key`].
    shared_key: Option<[u64; 2]>,
    /// In a whole-file class.
    whole: bool,
}

/// The files of whole-file classes and those of partial matching's, by id.
pub(super) fn members(
    files: &Files<'_>,
    contents: &Contents,
    whole: &[Run],
    partial: &[Run],
) -> Vec<Member> {
    let ids = |runs: &[Run]| {
        let mut ids: Vec<_> = (runs.iter())
            .flat_map(|run| run.members.iter().map(|m| m.0))
            .collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    };
    let (whole, partial) = (ids(whole), ids(partial));
    let mut members: Vec<Member> = (0..contents.contents.len())
        .flat_map(|i| {
            let shared_key = contents.shared_key(i);
            contents.rows_of(i).iter().map(move |row| (row, shared_key))
        })
        .filter_map(|(row, shared_key)| {
            let is_whole = whole.binary_search(&row.file).is_ok();
            let survey = seen(row);
            (is_whole || partial.binary_search(&row.file).is_ok()).then(|| Member {
                file: row.file,
                compat: files.compat(row.file, survey.nodatasum),
                extents: survey.outline.extents,
                shared_key,
                whole: is_whole,
            })
        })
        .collect();
    members.sort_unstable_by_key(|m| m.file);
    members
}

impl Scanner<'_> {
    /// Reads the members' layouts, each with its marker still the walk's, in
    /// the order of their inodes; by id. A file whose layout is missing takes
    /// no part. That is one left out, or one that only partial matching has,
    /// where the layouts wouldn't fit `budget` bytes: also returns how many of
    /// those there are. (Whole-file classes come first, and take what they
    /// need.)
    pub(super) fn layouts(
        &mut self,
        mut members: Vec<Member>,
        budget: usize,
    ) -> Result<(Vec<(walk::FileId, ModelFile)>, u64), ScanError> {
        let files = self.files;
        members.retain(|m| !self.left.contains(&m.file));
        members.sort_unstable_by_key(|m| files.inventory.file(m.file).identity);
        let bytes = |m: &Member| (m.extents as usize).saturating_mul(EXTENT_BYTES);
        let whole = members.iter().filter(|m| m.whole).map(bytes);
        let mut room = budget.saturating_sub(whole.fold(0, usize::saturating_add));
        let mut over_budget = 0;
        members.retain(|m| {
            let left = room.checked_sub(bytes(m));
            if !m.whole {
                match left {
                    Some(left) => room = left,
                    None => over_budget += 1,
                }
            }
            m.whole || left.is_some()
        });

        let cancelled = AtomicBool::new(self.cancel_now());
        let batches = (members.chunks(BATCH)).take_while(|_| !cancelled.load(Ordering::Relaxed));
        let work = |batch: &[Member]| -> Vec<Result<Layout, Problem>> {
            batch.iter().map(|m| layout(files, m)).collect()
        };
        let mut read = Vec::with_capacity(members.len());
        let mut done = members.iter();
        pool::in_order(batches, work, |layouts| {
            for layout in layouts.into_iter().flatten() {
                let &Member { file, compat, .. } = done.next().expect("one per member");
                match layout {
                    Ok(layout) => {
                        let file_of_model = ModelFile {
                            role: files.role(file),
                            compat,
                            marker: files.marker(file),
                            layout,
                        };
                        read.push((file, file_of_model));
                    }
                    Err(problem) => self.leave_out(file, problem),
                }
            }
            cancelled.store(self.cancel_now(), Ordering::Relaxed);
        })
        .map_err(ScanError::Thread)?;
        read.sort_unstable_by_key(|(file, _)| *file);
        Ok((read, over_budget))
    }
}

/// The layout of `member`, with its marker the walk's before and after.
fn layout(files: &Files<'_>, member: &Member) -> Result<Layout, Problem> {
    let id = member.file;
    files.hook(Stage::Layout, id);
    let fd = files.open_as_surveyed(id, member.shared_key)?;
    let fd = fd.as_fd();
    let block = files.block();
    let layout = if files.root {
        let identity = files.inventory.file(id).identity;
        Layout::from_items(fd, identity.subvol, identity.ino, block, true)?
    } else {
        Layout::from_fiemap(fd, 0..u64::MAX, block)?
    };
    files.still_unchanged(fd, id)?;
    Ok(layout)
}
