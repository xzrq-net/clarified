//! Partial matching's lookups: windows of the block hashes of the contents it
//! sampled.

use std::collections::HashMap;
use std::fmt;
use std::os::fd::{AsFd, OwnedFd};

use super::fingerprint::Blocks;
use super::layout::{Layout, Span};
use super::read::{Known, matcher_hash};
use super::table::Contents;
use super::{Phase, Problem, Scanner, Stats};
use crate::extent::{BlockHash, BlockSource, FileIssue, ReadError, WINDOW};
use crate::plan;
use crate::walk;

/// Windows kept, which take up to 32 MiB.
const KEPT: usize = (32 << 20) / (WINDOW as usize * size_of::<BlockHash>());
/// Files kept open: a walk alternates between two.
const OPEN: usize = 2;

/// The lookups were stopped by [`super::Observer::cancelled`].
#[derive(Debug)]
pub(super) struct Cancelled;

impl fmt::Display for Cancelled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("cancelled")
    }
}

/// Windows looked up before, by (matcher file, window), as walks come back to
/// many: all dropped once there are too many.
struct Windows {
    kept: HashMap<(usize, u64), Vec<BlockHash>>,
    most: usize,
}

impl Windows {
    fn new(most: usize) -> Windows {
        Windows {
            kept: HashMap::new(),
            most,
        }
    }

    fn insert(&mut self, key: (usize, u64), window: &[BlockHash]) {
        if self.kept.len() >= self.most {
            self.kept.clear();
        }
        self.kept.insert(key, window.to_vec());
    }
}

/// The matcher's [`BlockSource`]. Every lookup is bracketed by the content
/// marker of the file it reads, whose writes were waited for before.
pub(super) struct Source<'s, 'a> {
    scanner: &'s mut Scanner<'a>,
    contents: &'s Contents,
    /// [`super::read::Sampling::contents`].
    sampled: &'s [u32],
    known: &'s [Option<Known<'a>>],
    windows: Windows,
    /// The last used last.
    open: Vec<(walk::FileId, OwnedFd)>,
}

impl<'s, 'a> Source<'s, 'a> {
    pub fn new(
        scanner: &'s mut Scanner<'a>,
        contents: &'s Contents,
        sampled: &'s [u32],
        known: &'s [Option<Known<'a>>],
    ) -> Self {
        Source {
            scanner,
            contents,
            sampled,
            known,
            windows: Windows::new(KEPT),
            open: Vec::new(),
        }
    }

    /// Reads window `window` of matcher file `i` through the file that it was
    /// sampled from: the first of its content that isn't left out.
    fn read(&mut self, i: usize, window: u64, into: &mut Vec<BlockHash>) -> Option<()> {
        let left = &self.scanner.left;
        let mut files = self.contents.files(self.sampled[i] as usize);
        let file = files.find(|file| !left.contains(file))?;
        let read = self.read_file(i, file, window, into);
        read.map_err(|problem| self.scanner.leave_out(file, problem))
            .ok()
    }

    fn read_file(
        &mut self,
        i: usize,
        file: walk::FileId,
        window: u64,
        into: &mut Vec<BlockHash>,
    ) -> Result<(), Problem> {
        let files = self.scanner.files;
        let fd = match self.open.iter().position(|(open, _)| *open == file) {
            Some(at) => {
                let (_, fd) = self.open.remove(at);
                files.still_unchanged(fd.as_fd(), file)?;
                fd
            }
            None => files.reopen_unchanged(file)?,
        };
        let block = files.block();
        let size = files.marker(file).size;
        let start = window * WINDOW * block;
        let end = (size.next_multiple_of(block)).min(start + WINDOW * block);
        let nodatasum = self.contents.survey(self.sampled[i] as usize).nodatasum;
        let data = if nodatasum {
            Layout::from_fiemap(fd.as_fd(), start..end, block)?.data_spans(end)
        } else {
            vec![Span {
                start,
                end,
                pieces: 1,
            }]
        };
        let mut blocks = Blocks::new(fd.as_fd(), size, nodatasum, &files.fs)
            .knowing(self.known[i].as_ref().map(Known::hashes));
        into.resize(((end - start) / block) as usize, BlockHash::Unwritten);
        let hashed = data.into_iter().try_for_each(|mut span| {
            span.start = span.start.max(start);
            let mut at = ((span.start - start) / block) as usize;
            blocks.span(span, &mut |hash| {
                let run = matcher_hash(hash);
                let next = at + run.blocks as usize;
                into[at..next].fill(run.hash);
                at = next;
            })
        });
        self.scanner.stats.extent_bytes_read += blocks.bytes_read();
        drop(blocks);
        hashed?;
        files.still_unchanged(fd.as_fd(), file)?;
        if self.open.len() == OPEN {
            self.open.remove(0);
        }
        self.open.push((file, fd));
        Ok(())
    }
}

impl BlockSource for Source<'_, '_> {
    type Error = Cancelled;

    fn window(
        &mut self,
        file: plan::FileId,
        window: u64,
        into: &mut Vec<BlockHash>,
    ) -> Result<(), ReadError<Cancelled>> {
        let i = file.0;
        // Also where every lookup is a hit.
        if self.scanner.cancel_now() {
            return Err(ReadError::Fatal(Cancelled));
        }
        if let Some(kept) = self.windows.kept.get(&(i, window)) {
            into.extend_from_slice(kept);
            return Ok(());
        }
        if self.read(i, window, into).is_none() {
            return Err(ReadError::File(FileIssue::Unavailable));
        }
        self.windows.insert((i, window), into);
        self.scanner.stats.extent_windows += 1;
        if self.scanner.stats.extent_windows.is_multiple_of(256) {
            // How many lookups there will be isn't known.
            let stats = Stats {
                pass: None,
                ..self.scanner.stats
            };
            self.scanner.observer.progress(Phase::Match, &stats);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::csum::Checksum;
    use crate::extent::{self, FileInfo, HashSpan, Matcher, Sampler};
    use crate::plan::Compat;

    /// A source with [`Source`]'s windows, over synthetic files: file pairs
    /// `2i`, `2i + 1` hold the same `blocks` blocks, unique to the pair.
    struct Fake {
        blocks: u64,
        windows: Windows,
        lookups: u64,
        fills: u64,
    }

    impl Fake {
        fn hash(file: usize, block: u64) -> BlockHash {
            let mut sum = [0; 8];
            sum[..4].copy_from_slice(&((file / 2) as u32).to_le_bytes());
            sum[4..].copy_from_slice(&(block as u32).to_le_bytes());
            BlockHash::Data(Checksum::from_stored(&sum))
        }
    }

    impl BlockSource for Fake {
        type Error = ();
        fn window(
            &mut self,
            file: plan::FileId,
            window: u64,
            into: &mut Vec<BlockHash>,
        ) -> Result<(), ReadError<()>> {
            self.lookups += 1;
            let first = window * WINDOW;
            let end = self.blocks.min(first + WINDOW);
            if let Some(kept) = self.windows.kept.get(&(file.0, window)) {
                into.extend_from_slice(kept);
                return Ok(());
            }
            self.fills += 1;
            into.extend((first..end).map(|block| Fake::hash(file.0, block)));
            self.windows.insert((file.0, window), into);
            Ok(())
        }
    }

    /// Window fills per block compared, when `pairs` file pairs sharing
    /// `blocks` blocks are matched with room for `kept` windows.
    fn fills_per_comparison(pairs: usize, blocks: u64, kept: usize) -> f64 {
        let options = extent::Options {
            block_size: 4096,
            min_size: 128 << 10,
            stretch: if blocks > 256 { 128 } else { 32 },
            max_entries: 1 << 24,
        };
        let mut matcher = Matcher::new(options).unwrap();
        for i in 0..2 * pairs {
            let file = FileInfo {
                id: plan::FileId(i),
                size: blocks * 4096,
                compat: Compat {
                    owner: Some(0),
                    nodatasum: false,
                },
            };
            let mut sampler = Sampler::new(file, options);
            for block in 0..blocks {
                let hash = Fake::hash(i, block);
                sampler.push(HashSpan { hash, blocks: 1 });
            }
            matcher.add(sampler.finish().unwrap()).unwrap();
        }
        let mut fake = Fake {
            blocks,
            windows: Windows::new(kept),
            lookups: 0,
            fills: 0,
        };
        let mut matches = 0;
        let index = matcher.index().unwrap();
        let coverage = index.find(&mut fake, |_| matches += 1).unwrap();
        assert!(
            matches * 100 >= pairs * 99,
            "{matches} of {pairs} pairs found"
        );
        assert!(fake.fills <= fake.lookups);
        fake.fills as f64 / coverage.steps as f64
    }

    /// More pairs than windows are kept: fills stay a small fraction of the
    /// blocks compared.
    #[test]
    fn window_fills_stay_bounded_however_many_pairs_there_are() {
        let rate = fills_per_comparison(2048, 64, 1024);
        assert!(rate < 0.05, "{rate} fills per comparison");
        let rate = fills_per_comparison(16, 4096, 2);
        assert!(rate < 0.05, "{rate} fills per comparison");
    }
}
