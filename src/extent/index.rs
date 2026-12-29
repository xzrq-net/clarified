//! The index: which picked blocks share a key, and the diagonals to walk.
use super::pick::{self, Picker};
use super::*;
use std::collections::HashMap;

/// Which picked blocks may be linked: those of equal key, in files that may be
/// paired.
fn key(compat: Compat, picked: u64) -> u128 {
    let files = u64::from(compat.owner.unwrap_or(0))
        | u64::from(compat.owner.is_some()) << 32
        | u64::from(compat.nodatasum) << 33;
    u128::from(picked) << 64 | u128::from(files)
}

/// One file's blocks, being sampled from its hash sequence.
pub struct Sampler {
    options: Options,
    at: u64,
    picker: Picker,
    /// Blocks sampled per key, up to [`PER_FILE_CAP`].
    seen: HashMap<u128, usize>,
    problem: Option<InvalidInput>,
    sample: Sample,
}

/// What a [`Matcher`] indexes of a file.
pub struct Sample {
    file: FileInfo,
    options: Options,
    written: u64,
    /// Key and block, by block.
    blocks: Vec<(u128, u64)>,
    common_dropped: u64,
    memory_dropped: u64,
}

impl Sampler {
    pub fn new(file: FileInfo, options: Options) -> Sampler {
        Sampler {
            options,
            at: 0,
            picker: Picker::new(options.stretch),
            seen: HashMap::new(),
            problem: None,
            sample: Sample {
                file,
                options,
                written: 0,
                blocks: Vec::new(),
                common_dropped: 0,
                memory_dropped: 0,
            },
        }
    }

    /// Takes the hashes that follow in the file.
    pub fn push(&mut self, span: HashSpan) {
        let (size, block_size) = (self.sample.file.size, self.options.block_size);
        if span.blocks > size.div_ceil(block_size) - self.at {
            self.problem = Some(InvalidInput("block stream exceeds EOF"));
        }
        if self.problem.is_some() || span.blocks == 0 {
            return;
        }
        let blocks = self.at..self.at + span.blocks;
        self.at = blocks.end;
        let BlockHash::Data(hash) = span.hash else {
            self.picker.gap();
            return;
        };
        let before = self.sample.written;
        self.sample.written += span.blocks;
        // A partial last block isn't picked: a match of `min_size` has a
        // stretch of whole ones.
        for block in blocks.start..blocks.end.min(size / block_size) {
            if let Some((key, at)) = self.picker.block(block, hash) {
                let written = before + (block - blocks.start) + 1;
                self.insert(key, at, written);
            }
        }
    }

    /// Samples `block`, picked after `written` written blocks.
    fn insert(&mut self, picked: u64, block: u64, written: u64) {
        let key = key(self.sample.file.compat, picked);
        let seen = self.seen.get(&key).copied().unwrap_or(0);
        let sampled = self.sample.blocks.len();
        if seen == PER_FILE_CAP || sampled as u64 >= pick::most_of(written, self.options.stretch) {
            self.sample.common_dropped += 1;
        } else if sampled >= self.options.max_entries {
            self.sample.memory_dropped += 1;
        } else {
            self.seen.insert(key, seen + 1);
            self.sample.blocks.push((key, block));
        }
    }

    /// The sample, once the hashes have reached EOF.
    pub fn finish(self) -> Result<Sample, InvalidInput> {
        match self.problem {
            Some(problem) => Err(problem),
            None if self.at != self.sample.file.size.div_ceil(self.options.block_size) => {
                Err(InvalidInput("block stream ends before EOF"))
            }
            None => Ok(self.sample),
        }
    }
}

/// A sampled block. Blocks with equal keys are in the same bucket.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Occurrence {
    key: u128,
    file: u32,
    block: u64,
}

/// Block `block` of file `a` has the key of block `block + delta` of file
/// `b`, the later file (or the later block of the same file). Files are
/// positions in id order. Sorted, seeds of one diagonal are adjacent and in
/// block order, and so are the diagonals of one `b`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Seed {
    pub b: u32,
    pub a: u32,
    pub delta: i64,
    pub block: u64,
}

/// Collects the files' samples, in any order: the index depends on their ids
/// alone.
pub struct Matcher {
    options: Options,
    /// In the order they came.
    files: Vec<FileInfo>,
    /// Per file, its written blocks.
    written: Vec<u64>,
    /// `file` is a position in `files`.
    occurrences: Vec<Occurrence>,
    /// What is at or past this block of this file has no room: set once the
    /// index was full, and only ever lowered.
    cut: Option<(FileId, u64)>,
    coverage: Coverage,
}

impl Matcher {
    pub fn new(options: Options) -> Result<Matcher, InvalidInput> {
        if !options.block_size.is_power_of_two() {
            return Err(InvalidInput("unsupported block size"));
        }
        if options.min_size == 0 || !options.min_size.is_multiple_of(options.block_size) {
            return Err(InvalidInput(
                "min_size must be a positive multiple of the block size",
            ));
        }
        if options.stretch < pick::stretch(0, options.min_size / options.block_size, 0) {
            return Err(InvalidInput("the stretch is shorter than a match"));
        }
        Ok(Matcher {
            options,
            files: Vec::new(),
            written: Vec::new(),
            occurrences: Vec::new(),
            cut: None,
            coverage: Coverage::default(),
        })
    }

    /// Takes the sample of a file. There is room for the first
    /// [`Options::max_entries`] blocks of all samples, by file id and block.
    pub fn add(&mut self, sample: Sample) -> Result<(), InvalidInput> {
        if sample.options != self.options {
            return Err(InvalidInput("sampled with other options"));
        }
        if i64::try_from(sample.file.size).is_err() {
            return Err(InvalidInput("file too large"));
        }
        let file = u32::try_from(self.files.len()).map_err(|_| InvalidInput("too many files"))?;
        let id = sample.file.id;
        self.files.push(sample.file);
        self.written.push(sample.written);
        self.coverage.common_blocks_dropped += sample.common_dropped;
        self.coverage.memory_blocks_dropped += sample.memory_dropped;
        // Cutting takes time in proportion to the index, so not for each file.
        let max = self.options.max_entries;
        let most = max.saturating_add(max / 4).saturating_add(1);
        let mut blocks = &sample.blocks[..];
        loop {
            let fits = |&(_, block): &(u128, u64)| self.cut.is_none_or(|cut| (id, block) < cut);
            let fit = blocks.partition_point(fits);
            self.coverage.memory_blocks_dropped += (blocks.len() - fit) as u64;
            let (now, later) = blocks[..fit].split_at(fit.min(most - self.occurrences.len()));
            (self.occurrences).extend(now.iter().map(|&(key, block)| Occurrence {
                key,
                file,
                block,
            }));
            if later.is_empty() {
                return Ok(());
            }
            self.cut_to_fit();
            blocks = later;
        }
    }

    /// Drops what there is no room for.
    fn cut_to_fit(&mut self) {
        let max = self.options.max_entries;
        if self.occurrences.len() <= max {
            return;
        }
        let files = &self.files;
        let place = |o: &Occurrence| (files[o.file as usize].id, o.block);
        let (_, first_out, _) = (self.occurrences).select_nth_unstable_by_key(max, place);
        self.cut = Some(place(first_out));
        self.coverage.memory_blocks_dropped += (self.occurrences.len() - max) as u64;
        self.occurrences.truncate(max);
    }

    /// The index, once every sample is in. Fails if a file came twice.
    pub fn index(mut self) -> Result<Index, InvalidInput> {
        self.cut_to_fit();
        // What was cut off counts as long as it is allocated.
        self.occurrences.shrink_to_fit();
        let Matcher {
            options,
            mut files,
            mut written,
            mut occurrences,
            coverage,
            ..
        } = self;
        if !files.is_sorted_by_key(|f| f.id) {
            let mut order: Vec<u32> = (0..files.len() as u32).collect();
            order.sort_unstable_by_key(|&i| files[i as usize].id);
            let mut position = vec![0; files.len()];
            for (to, &from) in (0..).zip(&order) {
                position[from as usize] = to;
            }
            for o in &mut occurrences {
                o.file = position[o.file as usize];
            }
            files = order.iter().map(|&i| files[i as usize]).collect();
            written = order.iter().map(|&i| written[i as usize]).collect();
        }
        if files.windows(2).any(|w| w[0].id == w[1].id) {
            return Err(InvalidInput("a file was sampled twice"));
        }
        Ok(Index {
            options,
            files,
            written,
            occurrences,
            coverage,
        })
    }
}

/// The index of all files' samples, and what finds equal ranges by it.
pub struct Index {
    options: Options,
    /// Sorted by id.
    files: Vec<FileInfo>,
    /// Per file, its written blocks: 0 for one forgotten.
    written: Vec<u64>,
    occurrences: Vec<Occurrence>,
    coverage: Coverage,
}

impl Index {
    /// Takes files out again: matches of the others don't involve them. (What
    /// had no room beside them stays out.)
    pub fn forget(&mut self, ids: impl IntoIterator<Item = FileId>) {
        let mut gone = vec![false; self.files.len()];
        for id in ids {
            if let Ok(i) = self.files.binary_search_by_key(&id, |f| f.id) {
                gone[i] = true;
                self.written[i] = 0;
            }
        }
        self.occurrences.retain(|o| !gone[o.file as usize]);
    }

    /// The blocks indexed, in order.
    #[cfg(test)]
    pub(super) fn blocks(&self) -> Vec<(FileId, u64)> {
        let place = |o: &Occurrence| (self.files[o.file as usize].id, o.block);
        let mut blocks: Vec<_> = self.occurrences.iter().map(place).collect();
        blocks.sort_unstable();
        blocks
    }

    /// Finds equal ranges, looking up blocks in `source`. They come in a
    /// deterministic order, after all lookups; none do on an error.
    pub fn find<S: BlockSource>(
        self,
        source: &mut S,
        mut emit: impl FnMut(Match),
    ) -> Result<Coverage, Error<S::Error>> {
        let Index {
            options,
            files,
            written,
            mut occurrences,
            mut coverage,
        } = self;
        coverage.written_blocks = written.iter().sum();
        coverage.indexed_blocks = occurrences.len() as u64;
        occurrences.sort_unstable();
        let seeds = seeds(&occurrences, options, &mut coverage);
        drop(occurrences);
        let runs = walk::walk_all(&files, &written, seeds, options, source, &mut coverage)?;
        coverage.matches = runs.len() as u64;
        for run in runs {
            let at = |file: u32, block: u64| FilePos {
                file: files[file as usize].id,
                offset: block * options.block_size,
            };
            emit(Match {
                a: at(run.a, run.start),
                b: at(run.b, run.start.wrapping_add_signed(run.delta)),
                len: walk::bytes(&files[run.a as usize], options.block_size, &run),
            });
        }
        Ok(coverage)
    }
}

/// Links each block of a bucket to the bucket's first and to the one before
/// it: linear in the bucket, and one diverging copy (even the first) doesn't
/// cut the others off from each other.
fn seeds(occurrences: &[Occurrence], options: Options, coverage: &mut Coverage) -> Vec<Seed> {
    let buckets = || occurrences.chunk_by(|x, y| x.key == y.key);
    // Allocated once: growing would need the old and the new at a time.
    let links = |bucket: &[Occurrence]| match bucket.len().min(BUCKET_CAP) {
        1 => 0,
        n => 2 * n - 3,
    };
    let mut seeds = Vec::with_capacity(buckets().map(links).sum());
    for bucket in buckets() {
        coverage.common_blocks_dropped += bucket.len().saturating_sub(BUCKET_CAP) as u64;
        let bucket = &bucket[..bucket.len().min(BUCKET_CAP)];
        let mut link = |a: Occurrence, b: Occurrence| {
            let delta = b.block as i64 - a.block as i64;
            // Closer than a match is long, a file only repeats itself.
            if a.file != b.file || delta as u64 * options.block_size >= options.min_size {
                seeds.push(Seed {
                    b: b.file,
                    a: a.file,
                    delta,
                    block: a.block,
                });
            }
        };
        for i in 1..bucket.len() {
            link(bucket[i - 1], bucket[i]);
            if i > 1 {
                link(bucket[0], bucket[i]);
            }
        }
    }
    seeds.sort_unstable();
    seeds
}
