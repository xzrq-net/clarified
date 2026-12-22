//! A first look at the files worth comparing: whether they are `NODATASUM`,
//! and an [`Outline`] of where their data is. No data or csum is read.

use std::os::fd::AsFd;
use std::sync::atomic::{AtomicBool, Ordering};

use super::files::Files;
use super::fingerprint::is_nodatasum;
use super::layout::{Layout, Outliner};
use super::table::{Survey, Table};
use super::{Code, ContentMarker, Pass, Phase, Problem, ScanError, Scanner, Stage, pool};
use crate::layout::{self as shared, InodePart};
use crate::sys;
use crate::walk;

/// Files surveyed at a time.
const BATCH: usize = 256;

impl Scanner<'_> {
    /// Surveys the files of `table`, in the order of their inodes, which is how
    /// the metadata is stored. A file that changed since the walk is left out.
    pub(super) fn survey(&mut self, table: &mut Table) -> Result<(), ScanError> {
        let files = self.files;
        let identity = |file| files.inventory.file(file).identity;
        let size = |file| files.marker(file).size;
        self.stats.pass = Some(Pass::over(table.rows.iter().map(|r| size(r.file))));
        let mut order: Vec<u32> = (0..table.rows.len() as u32).collect();
        order.sort_unstable_by_key(|&i| identity(table.rows[i as usize].file));
        let cancelled = AtomicBool::new(self.cancel_now());
        let ids: Vec<walk::FileId> = (order.iter())
            .map(|&i| table.rows[i as usize].file)
            .collect();
        let batches = ids
            .chunk_by(|&a, &b| identity(a).subvol == identity(b).subvol)
            .flat_map(|subvolume| subvolume.chunks(BATCH))
            .take_while(|_| !cancelled.load(Ordering::Relaxed));
        let work = |batch| {
            for &id in batch {
                files.hook(Stage::Survey, id);
            }
            survey(files, batch, &cancelled)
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

/// Surveys `batch`, files of one subvolume by inode number, each as of the
/// walk's marker; not all of them if `cancelled`.
fn survey(
    files: &Files<'_>,
    batch: &[walk::FileId],
    cancelled: &AtomicBool,
) -> Vec<Result<Survey, Problem>> {
    let mut found = if files.root && files.synced {
        survey_by_items(files, batch)
    } else {
        vec![None; batch.len()]
    };
    // Whatever the items don't settle, the file itself does.
    (batch.iter().zip(&mut found))
        .map_while(|(&id, found)| match found.take() {
            Some(found) => Some(found),
            None if cancelled.load(Ordering::Relaxed) => None,
            None => Some(survey_by_opening(files, id)),
        })
        .collect()
}

/// Root mode: surveys files by their items alone, with one search for all of
/// them. After the sync, those of a file unchanged since the walk are current,
/// its inode item included, unless a write was under way in all that time
/// ([`Files::synced`]): `None` if that has another marker than the walk's, or
/// wasn't found.
fn survey_by_items(
    files: &Files<'_>,
    batch: &[walk::FileId],
) -> Vec<Option<Result<Survey, Problem>>> {
    struct Current {
        index: usize,
        nodatasum: bool,
        outline: Result<Outliner, Problem>,
    }
    let block = files.block();
    let identity = |i: usize| files.inventory.file(batch[i]).identity;
    let inos: Vec<u64> = (0..batch.len()).map(|i| identity(i).ino).collect();
    let mut found = vec![None; batch.len()];
    let mut finish = |current: Option<Current>| {
        if let Some(c) = current {
            let outline = c.outline.and_then(Outliner::finish);
            found[c.index] = Some(outline.map(|outline| Survey {
                nodatasum: c.nodatasum,
                outline,
            }));
        }
    };
    let mut current: Option<Current> = None;
    let searched = shared::inodes(
        files.inventory.scope().fs_fd(),
        identity(0).subvol,
        &inos,
        |index, part| match part {
            InodePart::Inode(inode) => {
                let marker = ContentMarker {
                    size: inode.size,
                    mtime: inode.mtime,
                    ctime: inode.ctime,
                };
                let same = marker == files.marker(batch[index])
                    && inode.generation as u32 == identity(index).generation;
                let next = same.then(|| Current {
                    index,
                    nodatasum: inode.is_nodatasum(),
                    outline: Ok(Outliner::new(marker.size, block)),
                });
                finish(std::mem::replace(&mut current, next));
            }
            InodePart::Extent(item) => {
                if let Some(c) = current.as_mut().filter(|c| c.index == index)
                    && let Ok(outline) = &mut c.outline
                    && let Err(problem) = outline.item(&item)
                {
                    c.outline = Err(problem);
                }
            }
        },
    );
    // Cut short by an error, the last one may lack items.
    finish(current.filter(|_| searched.is_ok()));
    found
}

/// Surveys an open file, with its marker the walk's before and after.
fn survey_by_opening(files: &Files<'_>, id: walk::FileId) -> Result<Survey, Problem> {
    let (fd, stat) = files.reopen(id)?;
    let fd = fd.as_fd();
    let record = files.inventory.file(id);
    if (ContentMarker::of(&stat), stat.uid) != (record.marker(), record.uid) {
        return Err(Code::Changed.into());
    }
    let block = files.block();
    let outline = if files.root {
        sys::sync_extents(fd)?;
        files.outline_of_items(fd, id)?
    } else {
        Layout::from_fiemap(fd, 0..u64::MAX, block)?.outline(stat.size, block)?
    };
    let nodatasum = is_nodatasum(fd, &files.fs)?;
    files.still_unchanged(fd, id)?;
    Ok(Survey { nodatasum, outline })
}
