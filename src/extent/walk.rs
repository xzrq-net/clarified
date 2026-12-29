//! Walking diagonals: from each seed, both ways for as long as blocks are
//! equal.
use super::index::Seed;
use super::*;
use std::cmp::Reverse;

/// Blocks `start..end` of file `a` equal those `delta` further on in file `b`.
/// Files are positions in id order.
#[derive(Clone, Copy, Debug)]
pub(super) struct Run {
    pub a: u32,
    pub b: u32,
    pub delta: i64,
    pub start: u64,
    pub end: u64,
}

pub(super) fn walk_all<S: BlockSource>(
    files: &[FileInfo],
    written: &[u64],
    seeds: Vec<Seed>,
    options: Options,
    source: &mut S,
    coverage: &mut Coverage,
) -> Result<Vec<Run>, Error<S::Error>> {
    let mut walker = Walker {
        files,
        options,
        source,
        failed: vec![false; files.len()],
        sides: Default::default(),
        steps: 0,
        allowance: 0,
        cut_short: false,
    };
    let room = options.max_entries / ENTRIES_PER_MATCH;
    let mut runs: Vec<Run> = Vec::new();
    for seeds in seeds.chunk_by(|x, y| x.b == y.b) {
        let mut diagonals: Vec<&[Seed]> = seeds
            .chunk_by(|x, y| (x.a, x.delta) == (y.a, y.delta))
            .collect();
        // The likeliest matches first, in case the allowance runs out.
        diagonals.sort_by_key(|d| (Reverse(d.len()), d[0].a, d[0].delta));
        walker.allowance = STEPS_PER_BLOCK * written[seeds[0].b as usize];
        walker.steps = 0;
        walker.cut_short = false;
        for seeds in diagonals {
            let mut end = 0;
            for seed in seeds {
                // Walked already.
                if seed.block < end {
                    continue;
                }
                if runs.len() == room {
                    coverage.matches_dropped += 1;
                    break;
                }
                let run = walker.run(seed)?;
                end = run.end;
                if walker.bytes(&run) >= options.min_size {
                    runs.push(run);
                }
                if walker.cut_short {
                    coverage.diagonals_cut_short += 1;
                    break;
                }
            }
        }
        coverage.steps += walker.steps;
    }
    runs.retain(|run| !walker.failed[run.a as usize] && !walker.failed[run.b as usize]);
    Ok(runs)
}

struct Walker<'a, S> {
    files: &'a [FileInfo],
    options: Options,
    source: &'a mut S,
    /// Files that couldn't supply their blocks: nothing about them counts.
    failed: Vec<bool>,
    /// The windows last looked at on either side of a diagonal: a walk goes
    /// along both.
    sides: [Side; 2],
    /// Comparisons made for the current later file, and how many it may take.
    steps: u64,
    allowance: u64,
    /// It wanted more than that.
    cut_short: bool,
}

/// A window of a file's hashes.
#[derive(Default)]
struct Side {
    /// The file and the window.
    of: Option<(u32, u64)>,
    hashes: Vec<BlockHash>,
}

impl<S: BlockSource> Walker<'_, S> {
    /// The equal blocks around `seed`: none if only its key is equal. They end
    /// early if the allowance does.
    fn run(&mut self, seed: &Seed) -> Result<Run, Error<S::Error>> {
        let &Seed { a, b, delta, block } = seed;
        let blocks = |f: u32| {
            self.files[f as usize]
                .size
                .div_ceil(self.options.block_size)
        };
        let last = blocks(a).min(blocks(b).saturating_add_signed(-delta));
        let first = u64::try_from(-delta).unwrap_or(0);
        let mut run = Run {
            a,
            b,
            delta,
            start: block,
            end: block,
        };
        while run.end < last && self.equal(&run, run.end)? {
            run.end += 1;
        }
        while run.end > block && run.start > first && self.equal(&run, run.start - 1)? {
            run.start -= 1;
        }
        Ok(run)
    }

    fn bytes(&self, run: &Run) -> u64 {
        bytes(&self.files[run.a as usize], self.options.block_size, run)
    }

    /// Whether block `i` of `run.a` holds the same data as its counterpart, as
    /// far as the allowance lets it look.
    fn equal(&mut self, run: &Run, i: u64) -> Result<bool, Error<S::Error>> {
        if self.steps == self.allowance {
            self.cut_short = true;
            return Ok(false);
        }
        self.steps += 1;
        let j = i.wrapping_add_signed(run.delta);
        let bs = self.options.block_size;
        let visible = |f: u32, i| visible(self.files[f as usize].size, i, bs);
        if visible(run.a, i) != visible(run.b, j) {
            return Ok(false);
        }
        let (Some(x), Some(y)) = (self.block(0, run.a, i)?, self.block(1, run.b, j)?) else {
            return Ok(false);
        };
        Ok(x == y && x != BlockHash::Unwritten)
    }

    /// Block `i` of a file, by way of the window on `side`; `None` if the
    /// file failed.
    fn block(
        &mut self,
        side: usize,
        file: u32,
        i: u64,
    ) -> Result<Option<BlockHash>, Error<S::Error>> {
        if self.failed[file as usize] {
            return Ok(None);
        }
        let of = (file, i / WINDOW);
        let side = &mut self.sides[side];
        if side.of != Some(of) {
            side.of = None;
            side.hashes.clear();
            let id = self.files[file as usize].id;
            match self.source.window(id, of.1, &mut side.hashes) {
                Ok(()) => side.of = Some(of),
                Err(ReadError::Fatal(e)) => return Err(Error::Source(e)),
                Err(ReadError::File(_)) => {
                    self.failed[file as usize] = true;
                    return Ok(None);
                }
            }
        }
        Ok(Some(side.hashes[(i % WINDOW) as usize]))
    }
}

/// How many bytes the blocks of `run` hold, by its file `a` (or `b`: the last
/// block of a run is as long in both).
pub(super) fn bytes(a: &FileInfo, block_size: u64, run: &Run) -> u64 {
    (run.end * block_size).min(a.size) - run.start * block_size
}
