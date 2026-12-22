//! The sampled index: which blocks share a hash, and the diagonals to walk.
use super::*;
use std::collections::HashMap;

/// A sampled block. Blocks with equal keys are in the same bucket: equal
/// hash and visible length, in files that may be paired.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Occurrence {
    key: u128,
    file: u32,
    block: u64,
}

/// Block `block` of file `a` has the hash of block `block + delta` of file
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

pub(super) struct Index {
    /// Sorted.
    pub seeds: Vec<Seed>,
    /// Per file: its written blocks, or why its stream failed.
    pub written: Vec<Result<u64, FileIssue>>,
}

pub(super) fn build<S: BlockSource>(
    files: &[FileInfo],
    options: Options,
    source: &mut S,
    coverage: &mut Coverage,
) -> Result<Index, Error<S::Error>> {
    let mut occurrences = Vec::new();
    let mut written = Vec::with_capacity(files.len());
    for (i, &file) in files.iter().enumerate() {
        let i = u32::try_from(i).map_err(|_| InvalidInput("too many files"))?;
        let first = occurrences.len();
        let before = *coverage;
        let mut stream = Stream {
            file,
            index: i,
            options,
            at: 0,
            written: 0,
            seen: HashMap::new(),
            problem: None,
            occurrences: &mut occurrences,
            coverage: &mut *coverage,
        };
        let visited = source.visit(file, &mut |span| stream.push(span));
        let Stream {
            at,
            written: blocks,
            problem,
            ..
        } = stream;
        match visited {
            Err(ReadError::Fatal(e)) => return Err(Error::Source(e)),
            Err(ReadError::File(issue)) => {
                occurrences.truncate(first);
                *coverage = before;
                written.push(Err(issue));
                continue;
            }
            Ok(()) => {}
        }
        if let Some(problem) = problem {
            return Err(problem.into());
        }
        if at != file.size.div_ceil(options.block_size) {
            return Err(InvalidInput("block stream ends before EOF").into());
        }
        coverage.written_blocks += blocks;
        written.push(Ok(blocks));
    }
    coverage.indexed_blocks = occurrences.len() as u64;
    occurrences.sort_unstable();
    Ok(Index {
        seeds: seeds(&occurrences, options, coverage),
        written,
    })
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

/// One file's stream, being sampled.
struct Stream<'a> {
    file: FileInfo,
    index: u32,
    options: Options,
    at: u64,
    written: u64,
    /// Occurrences indexed per key, up to [`PER_FILE_CAP`].
    seen: HashMap<u128, u64>,
    problem: Option<InvalidInput>,
    occurrences: &'a mut Vec<Occurrence>,
    coverage: &'a mut Coverage,
}

impl Stream<'_> {
    fn push(&mut self, span: HashSpan) {
        let blocks = self.file.size.div_ceil(self.options.block_size);
        if span.blocks > blocks - self.at {
            self.problem = Some(InvalidInput("block stream exceeds EOF"));
        }
        if self.problem.is_some() || span.blocks == 0 {
            return;
        }
        let first = self.at;
        self.at += span.blocks;
        if span.hash != BlockHash::Unwritten {
            self.written += span.blocks;
        }
        let BlockHash::Data(hash) = span.hash else {
            return;
        };
        if !self.options.policy.samples(hash) {
            return;
        }
        let partial = visible(self.file.size, self.at - 1, self.options.block_size)
            != self.options.block_size;
        let full = span.blocks - u64::from(partial);
        self.insert(hash, first, full);
        if partial {
            self.insert(hash, self.at - 1, 1);
        }
    }

    /// Indexes `count` blocks from `first`, all of one hash and visible
    /// length.
    fn insert(&mut self, hash: Checksum, first: u64, count: u64) {
        let room = (self.options.max_entries - self.occurrences.len()) as u64;
        if count == 0 {
            return;
        }
        let len = visible(self.file.size, first, self.options.block_size);
        let key = key(self.file.compat, len, hash);
        let seen = self.seen.get(&key).copied().unwrap_or(0);
        let wanted = count.min(PER_FILE_CAP as u64 - seen);
        let taken = wanted.min(room);
        if taken > 0 {
            self.seen.insert(key, seen + taken);
        }
        self.coverage.common_blocks_dropped += count - wanted;
        self.coverage.memory_blocks_dropped += wanted - taken;
        self.occurrences.extend((0..taken).map(|i| Occurrence {
            key,
            file: self.index,
            block: first + i,
        }));
    }
}

fn key(compat: Compat, len: u64, hash: Checksum) -> u128 {
    let mut hasher = blake3::Hasher::new_derive_key("clarified extent bucket v1");
    hasher.update(&[u8::from(compat.nodatasum), u8::from(compat.owner.is_some())]);
    hasher.update(&compat.owner.unwrap_or(0).to_le_bytes());
    hasher.update(&len.to_le_bytes());
    hasher.update(hash.as_bytes());
    u128::from_le_bytes(hasher.finalize().as_bytes()[..16].try_into().unwrap())
}
