//! A first look at the files worth comparing: whether they are `NODATASUM`,
//! and an [`Outline`](super::layout::Outline) of where their data is. No data
//! or csum is read. Most files' items have told already (`admit.rs`); the
//! others are opened for it here.

use std::os::fd::AsFd;
use std::sync::atomic::{AtomicBool, Ordering};

use super::admit::Surveyed;
use super::files::Files;
use super::fingerprint::is_nodatasum;
use super::layout::{CsumLeaf, Layout};
use super::table::{Survey, Table};
use super::{Code, ContentMarker, Pass, Phase, Problem, ScanError, Scanner, Stage, pool};
use crate::sys;
use crate::walk::{self, Attributes, Reason, Reasons};

/// Files opened at a time.
const BATCH: usize = 256;

impl Scanner<'_> {
    /// Completes the rows of `table`: with the `surveys` there are, by
    /// [`walk::FileId`], and for the others by opening the files, in the order
    /// of their inodes, which is how the metadata is stored. A file that
    /// changed since it was admitted is left out.
    pub(super) fn survey(
        &mut self,
        table: &mut Table,
        surveys: Vec<Surveyed>,
    ) -> Result<(), ScanError> {
        let files = self.files;
        let mut order: Vec<u32> = Vec::new();
        for (i, row) in (0..).zip(&mut table.rows) {
            match surveys[row.file.index()] {
                Some(Ok(survey)) => row.seen = Some(survey),
                Some(Err(problem)) => self.leave_out(row.file, problem),
                None => order.push(i),
            }
        }
        drop(surveys);
        if order.is_empty() {
            return Ok(());
        }
        let identity = |file| files.inventory.file(file).identity;
        let size = |file| files.marker(file).size;
        order.sort_unstable_by_key(|&i| identity(table.rows[i as usize].file));
        let ids: Vec<walk::FileId> = (order.iter())
            .map(|&i| table.rows[i as usize].file)
            .collect();
        self.stats.pass = Some(Pass::over(ids.iter().map(|&id| size(id))));
        let cancelled = AtomicBool::new(self.cancel_now());
        let batches = (ids.chunks(BATCH)).take_while(|_| !cancelled.load(Ordering::Relaxed));
        // Cut short if cancelled.
        let work = |batch: &[walk::FileId]| -> Vec<Result<Survey, Problem>> {
            (batch.iter())
                .take_while(|_| !cancelled.load(Ordering::Relaxed))
                .map(|&id| survey(files, id))
                .collect()
        };
        let mut rows = order.iter().zip(&ids);
        pool::in_order(batches, work, |surveyed| {
            // Batches may be cut short from now on.
            if self.cancelled {
                return;
            }
            for found in surveyed.into_iter().flatten() {
                let (&row, &id) = rows.next().expect("one per file");
                match found {
                    Ok(seen) => table.rows[row as usize].seen = Some(seen),
                    Err(problem) => self.leave_out(id, problem),
                }
                self.stats.done(size(id));
            }
            self.observer.progress(Phase::Survey, &self.stats);
            cancelled.store(self.cancel_now(), Ordering::Relaxed);
        })
        .map_err(ScanError::Thread)
    }
}

/// Surveys an open file, with its marker the admitted one before and after.
fn survey(files: &Files<'_>, id: walk::FileId) -> Result<Survey, Problem> {
    if !files.root {
        // In root mode, the hook was called at admission.
        files.hook(Stage::Survey, id);
    }
    let (fd, stat) = files.reopen(id)?;
    let fd = fd.as_fd();
    let record = files.inventory.file(id);
    if (ContentMarker::of(&stat), stat.uid) != (record.marker(), record.uid) {
        return Err(Code::Changed.into());
    }
    // The one fact that admission couldn't have without an open file, so
    // checked before anything else is done with it.
    let ineligible = |reason, errno| Problem {
        code: Code::Ineligible(Reasons::from_iter([reason])),
        errno,
    };
    let flags =
        sys::inode_flags(fd).map_err(|errno| ineligible(Reason::Unclassified, Some(errno)))?;
    if Attributes::of_stat(&stat, Some(flags)).nocow
        && Reason::Nocow.limit(files.inventory.policy()).is_none()
    {
        return Err(ineligible(Reason::Nocow, None));
    }
    let block = files.block();
    let (outline, csums) = if files.root {
        sys::sync_extents(fd)?;
        files.outline_of_items(fd, id)?
    } else {
        let layout = Layout::from_fiemap(fd, 0..u64::MAX, block)?;
        (layout.outline(stat.size, block)?, CsumLeaf::default())
    };
    let nodatasum = is_nodatasum(fd, &files.fs)?;
    files.still_unchanged(fd, id)?;
    Ok(Survey {
        nodatasum,
        csums,
        outline,
    })
}
