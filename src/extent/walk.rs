//! Walking diagonals: from each seed, compare block by block in both
//! directions, across gaps.
use super::index::Seed;
use super::*;
use std::cmp::Reverse;
use std::ops::Range;

/// The equal blocks found on one diagonal: for every block `i` of the
/// segments, block `i` of file `a` equals block `i + delta` of file `b`.
/// Files are positions in id order.
pub(super) struct Match {
    pub a: usize,
    pub b: usize,
    pub delta: i64,
    /// Blocks in all segments.
    pub equal: u64,
    /// Ascending, disjoint, not touching.
    pub segments: Vec<Range<u64>>,
}

pub(super) fn walk_all<S: BlockSource>(
    files: &[FileInfo],
    written: &[u64],
    seeds: Vec<Seed>,
    options: Options,
    source: &mut S,
    coverage: &mut Coverage,
) -> Result<Vec<Match>, Error<S::Error>> {
    let mut walker = Walker {
        files,
        options,
        source,
        failed: vec![false; files.len()],
        sides: Default::default(),
        steps: 0,
        allowance: 0,
        cut_short: false,
        room: options.max_entries / policy::ENTRIES_PER_RANGE,
        out_of_room: false,
    };
    let mut matches: Vec<Match> = Vec::new();
    for seeds in seeds.chunk_by(|x, y| x.b == y.b) {
        let mut diagonals: Vec<&[Seed]> = seeds
            .chunk_by(|x, y| (x.a, x.delta) == (y.a, y.delta))
            .collect();
        // The likeliest matches first, in case the allowance runs out.
        diagonals.sort_by_key(|d| (Reverse(d.len()), d[0].a, d[0].delta));
        let b = seeds[0].b as usize;
        walker.allowance = STEPS_PER_BLOCK * written[b];
        walker.steps = 0;
        for seeds in diagonals {
            (walker.cut_short, walker.out_of_room) = (false, false);
            let room = walker.room;
            match walker.diagonal(seeds)? {
                Some(found) => matches.push(found),
                None => walker.room = room,
            }
            coverage.diagonals_cut_short += u64::from(walker.cut_short);
            coverage.matches_dropped += u64::from(walker.out_of_room);
        }
        coverage.steps += walker.steps;
    }
    matches.retain(|m| !walker.failed[m.a] && !walker.failed[m.b]);
    Ok(matches)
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
    /// A walk ended for lack of allowance.
    cut_short: bool,
    /// How many more segments fit in memory.
    room: usize,
    /// A walk ended for lack of room.
    out_of_room: bool,
}

/// A window of a file's hashes.
#[derive(Default)]
struct Side {
    /// The file and the window.
    of: Option<(usize, u64)>,
    hashes: Vec<BlockHash>,
}

impl<S: BlockSource> Walker<'_, S> {
    /// What the walks from `seeds`, all on one diagonal and in order, find;
    /// `None` if that is less than `min_size` in all.
    fn diagonal(&mut self, seeds: &[Seed]) -> Result<Option<Match>, Error<S::Error>> {
        let Seed { a, b, delta, .. } = seeds[0];
        let mut found = Match {
            a: a as usize,
            b: b as usize,
            delta,
            equal: 0,
            segments: Vec::new(),
        };
        let mut walked = 0;
        for seed in seeds {
            if seed.block < walked {
                continue;
            }
            walked = self.walk(&mut found, seed.block, walked)?;
            if self.failed[found.a] || self.failed[found.b] {
                return Ok(None);
            }
        }
        let bs = self.options.block_size;
        let size = self.files[found.a].size;
        let bytes: u64 = (found.segments.iter())
            .map(|s| (s.end * bs).min(size) - s.start * bs)
            .sum();
        Ok((bytes >= self.options.min_size).then_some(found))
    }

    /// Adds the equal segments around block `seed` of `m.a`, no further left
    /// than `floor`, to `m`; returns where the walk to the right ended. Each
    /// direction goes on until a file ends, or more blocks in a row aren't
    /// equal than [`MAX_GAP`] and than `m` has equal ones so far, or the
    /// allowance or the room is used up.
    fn walk(&mut self, m: &mut Match, seed: u64, floor: u64) -> Result<u64, Error<S::Error>> {
        let bs = self.options.block_size;
        let max_gap = MAX_GAP.div_ceil(bs);
        let blocks = |f: usize| self.files[f].size.div_ceil(bs);
        let end = blocks(m.a).min((blocks(m.b) as i64 - m.delta) as u64);
        let mut right: Vec<Range<u64>> = Vec::new();
        let (mut at, mut gap) = (seed, 0);
        while at < end && gap <= max_gap.max(m.equal) && self.may_step() {
            if self.equal(m, at)? {
                match right.last_mut() {
                    Some(s) if s.end == at => s.end = at + 1,
                    _ => {
                        right.push(at..at + 1);
                        self.room -= 1;
                    }
                }
                m.equal += 1;
                gap = 0;
            } else {
                gap += 1;
            }
            at += 1;
        }
        let floor = floor.max(u64::try_from(-m.delta).unwrap_or(0));
        let mut left: Vec<Range<u64>> = Vec::new();
        let (mut from, mut gap) = (seed, 0);
        while from > floor && gap <= max_gap.max(m.equal) && self.may_step() {
            from -= 1;
            if self.equal(m, from)? {
                match left.last_mut().or(right.first_mut()) {
                    Some(s) if s.start == from + 1 => s.start = from,
                    _ => {
                        left.push(from..from + 1);
                        self.room -= 1;
                    }
                }
                m.equal += 1;
                gap = 0;
            } else {
                gap += 1;
            }
        }
        m.segments.extend(left.into_iter().rev().chain(right));
        Ok(at)
    }

    fn may_step(&mut self) -> bool {
        let (spent, full) = (self.steps >= self.allowance, self.room == 0);
        self.cut_short |= spent;
        self.out_of_room |= full;
        !spent && !full
    }

    /// Whether block `i` of `m.a` holds the same data as its counterpart.
    fn equal(&mut self, m: &Match, i: u64) -> Result<bool, Error<S::Error>> {
        self.steps += 1;
        let j = i.wrapping_add_signed(m.delta);
        let bs = self.options.block_size;
        if visible(self.files[m.a].size, i, bs) != visible(self.files[m.b].size, j, bs) {
            return Ok(false);
        }
        let (Some(x), Some(y)) = (self.block(0, m.a, i)?, self.block(1, m.b, j)?) else {
            return Ok(false);
        };
        Ok(x == y && x != BlockHash::Unwritten)
    }

    /// Block `i` of a file, by way of the window on `side`; `None` if the
    /// file failed.
    fn block(
        &mut self,
        side: usize,
        file: usize,
        i: u64,
    ) -> Result<Option<BlockHash>, Error<S::Error>> {
        if self.failed[file] {
            return Ok(None);
        }
        let of = (file, i / WINDOW);
        let side = &mut self.sides[side];
        if side.of != Some(of) {
            side.of = None;
            side.hashes.clear();
            match (self.source).window(self.files[file].id, of.1, &mut side.hashes) {
                Ok(()) => side.of = Some(of),
                Err(ReadError::Fatal(e)) => return Err(Error::Source(e)),
                Err(ReadError::File(_)) => {
                    self.failed[file] = true;
                    return Ok(None);
                }
            }
        }
        Ok(Some(side.hashes[(i % WINDOW) as usize]))
    }
}
