//! Streaming sampled index. Occurrences stay in (file, block) order.
use super::*;
use std::collections::{BTreeMap, btree_map::Entry};
use std::ops::Range;

#[derive(Clone, Copy, Debug)]
pub(super) struct Occurrence {
    pub file: usize,
    pub block: u64,
    pub hash: Checksum,
}
#[derive(Clone, Copy, Debug)]
pub(super) struct Seed {
    pub a: usize,
    pub b: usize,
    pub phase: Phase,
}
impl Seed {
    pub fn diagonal(self, nodes: &[Occurrence]) -> (usize, usize, i128) {
        let (a, b) = (nodes[self.a], nodes[self.b]);
        (a.file, b.file, i128::from(b.block) - i128::from(a.block))
    }
}
pub(super) struct Index {
    pub files: Vec<FileInfo>,
    pub nodes: Vec<Occurrence>,
    pub ranges: Vec<Range<usize>>,
    pub seeds: Vec<Seed>,
    /// Canonical bucket neighbours, including singleton buckets. Search can
    /// unlink an unavailable file's nodes without retaining the bucket map.
    pub previous: Vec<Option<usize>>,
    pub next: Vec<Option<usize>>,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    compat: Compat,
    len: u64,
    hash: [u8; 32],
    hash_len: usize,
}
impl Key {
    fn new(compat: Compat, len: u64, hash: Checksum) -> Self {
        let mut padded = [0; 32];
        padded[..hash.as_bytes().len()].copy_from_slice(hash.as_bytes());
        Self {
            compat,
            len,
            hash: padded,
            hash_len: hash.as_bytes().len(),
        }
    }
}
struct Bucket {
    members: Vec<usize>,
    last_file: usize,
    file_eligible: u64,
    last_eligible: Option<u64>,
    capped: bool,
}

pub(super) fn build<S: BlockSource>(
    files: Vec<FileInfo>,
    options: Options,
    source: &mut S,
    coverage: &mut Coverage,
) -> Result<Index, Error<S::Error>> {
    let mut buckets = BTreeMap::new();
    let mut nodes = Vec::new();
    let mut ranges = Vec::with_capacity(files.len());
    let spacing = options.min_size.div_ceil(options.block_size);
    for (file_index, &file) in files.iter().enumerate() {
        let first = nodes.len();
        let blocks = file.size.div_ceil(options.block_size);
        let mut at = 0;
        let mut problem = None;
        let result = source.visit(file, &mut |span| {
            if problem.is_some() {
                return;
            }
            if span.blocks > blocks - at {
                problem = Some(InvalidInput("block stream exceeds EOF"));
                return;
            }
            if let Err(e) = check_hash(span.hash) {
                problem = Some(e);
                return;
            }
            if span.hash == BlockHash::Zero {
                coverage.files[file_index].zero_blocks += u128::from(span.blocks);
            }
            if span.hash != BlockHash::Unwritten {
                coverage.files[file_index].written_blocks += u128::from(span.blocks);
            }
            if let BlockHash::Data(hash) = span.hash
                && options.policy.samples(hash)
                && span.blocks != 0
            {
                let end = at + span.blocks;
                let partial = end == blocks && !file.size.is_multiple_of(options.block_size);
                let full = span.blocks - u64::from(partial);
                let pos = Occurrence {
                    file: file_index,
                    block: at,
                    hash,
                };
                insert(
                    &mut buckets,
                    &mut nodes,
                    Key::new(file.compat, options.block_size, hash),
                    pos,
                    full,
                    spacing,
                    coverage,
                );
                if partial {
                    let pos = Occurrence {
                        block: end - 1,
                        ..pos
                    };
                    insert(
                        &mut buckets,
                        &mut nodes,
                        Key::new(file.compat, file.size % options.block_size, hash),
                        pos,
                        1,
                        spacing,
                        coverage,
                    );
                }
            }
            at += span.blocks;
        });
        match result {
            Err(ReadError::Fatal(e)) => return Err(Error::Source(e)),
            Err(ReadError::File(issue)) => {
                coverage.files[file_index].invalidated = Some(issue);
                coverage.files[file_index].unobserved_blocks = u128::from(blocks - at);
                rollback(
                    file,
                    options.block_size,
                    first,
                    &mut buckets,
                    &mut nodes,
                    coverage,
                );
                ranges.push(first..first);
                continue;
            }
            Ok(()) => {}
        }
        if let Some(problem) = problem {
            return Err(problem.into());
        }
        if at != blocks {
            return Err(InvalidInput("block stream ends before EOF").into());
        }
        ranges.push(first..nodes.len());
    }
    let mut seeds = Vec::new();
    let mut previous = vec![None; nodes.len()];
    let mut next = vec![None; nodes.len()];
    for bucket in buckets.values() {
        for i in 1..bucket.members.len() {
            previous[bucket.members[i]] = Some(bucket.members[i - 1]);
            next[bucket.members[i - 1]] = Some(bucket.members[i]);
            seeds.push(Seed {
                a: bucket.members[i - 1],
                b: bucket.members[i],
                phase: Phase::Predecessor,
            });
            if i > 1 {
                seeds.push(Seed {
                    a: bucket.members[0],
                    b: bucket.members[i],
                    phase: Phase::Hub,
                });
            }
        }
    }
    coverage.counts.seed_pairs = seeds.len() as u128;
    for seed in &seeds {
        coverage.files[nodes[seed.b].file].owned_seeds += 1;
    }
    for f in &mut coverage.files {
        f.lookup_limit = f
            .written_blocks
            .saturating_mul(LOOKUPS_PER_BLOCK)
            .saturating_add(4 * f.owned_seeds);
        coverage.counts.written_blocks += f.written_blocks;
        coverage.counts.neighbor_lookup_limit += f.lookup_limit;
    }
    Ok(Index {
        files,
        nodes,
        ranges,
        seeds,
        previous,
        next,
    })
}

/// The current file owns a suffix of both nodes and every touched bucket.
/// Deriving each key from that suffix avoids a scan of unrelated buckets or
/// a per-stream-record undo log; rollback costs O(retained nodes * log K).
fn rollback(
    file: FileInfo,
    block_size: u64,
    first: usize,
    buckets: &mut BTreeMap<Key, Bucket>,
    nodes: &mut Vec<Occurrence>,
    coverage: &mut Coverage,
) {
    let removed = nodes.len() - first;
    while nodes.len() > first {
        let index = nodes.len() - 1;
        let pos = nodes.pop().unwrap();
        let len = (file.size - pos.block * block_size).min(block_size);
        let key = Key::new(file.compat, len, pos.hash);
        let bucket = buckets.get_mut(&key).unwrap();
        let removed = bucket.members.pop();
        debug_assert_eq!(removed, Some(index));
        if bucket.members.is_empty() {
            buckets.remove(&key);
            coverage.counts.indexed_buckets -= 1;
        }
    }
    coverage.counts.indexed_occurrences -= removed as u128;
    coverage.counts.invalidated_occurrences += removed as u128;
}

fn insert(
    buckets: &mut BTreeMap<Key, Bucket>,
    nodes: &mut Vec<Occurrence>,
    key: Key,
    pos: Occurrence,
    count: u64,
    spacing: u64,
    coverage: &mut Coverage,
) {
    if count == 0 {
        return;
    }
    let c = &mut coverage.counts;
    c.sampled_occurrences += u128::from(count);
    let mut room = coverage.max_entries - buckets.len() - nodes.len();
    let bucket = match buckets.entry(key) {
        Entry::Occupied(e) => e.into_mut(),
        Entry::Vacant(e) => {
            if room < 2 {
                c.capacity_dropped_occurrences += u128::from(count);
                return;
            }
            c.indexed_buckets += 1;
            room -= 1;
            e.insert(Bucket {
                members: Vec::new(),
                last_file: pos.file,
                file_eligible: 0,
                last_eligible: None,
                capped: false,
            })
        }
    };
    if bucket.last_file != pos.file {
        bucket.last_file = pos.file;
        bucket.file_eligible = 0;
        bucket.last_eligible = None;
    }

    // Greedy spacing is computed arithmetically even for a billion-block
    // repeated span. Continue its eligibility sequence after a retention cap
    // so spacing and cap losses remain separate, independent of span splits.
    let first = match bucket.last_eligible {
        Some(last) => last.checked_add(spacing).map(|at| at.max(pos.block)),
        None => Some(pos.block),
    };
    let end = pos.block + count;
    let Some(first) = first.filter(|&first| first < end) else {
        c.spacing_dropped_occurrences += u128::from(count);
        return;
    };
    let eligible = 1 + (end - first - 1) / spacing;
    bucket.last_eligible = Some(first + (eligible - 1) * spacing);
    c.spacing_dropped_occurrences += u128::from(count - eligible);
    let file_room = (PER_FILE_CAP as u64).saturating_sub(bucket.file_eligible);
    if bucket.file_eligible <= PER_FILE_CAP as u64 && eligible > file_room {
        c.file_capped_groups += 1;
    }
    bucket.file_eligible += eligible;
    let in_file = eligible.min(file_room) as usize;
    c.file_dropped_occurrences += u128::from(eligible) - in_file as u128;
    let in_bucket = in_file.min(BUCKET_CAP - bucket.members.len());
    c.bucket_dropped_occurrences += (in_file - in_bucket) as u128;
    if in_bucket < in_file && !bucket.capped {
        bucket.capped = true;
        c.hot_buckets += 1;
    }
    let keep = in_bucket.min(room);
    c.capacity_dropped_occurrences += (in_bucket - keep) as u128;
    for i in 0..keep {
        bucket.members.push(nodes.len());
        nodes.push(Occurrence {
            block: first + i as u64 * spacing,
            ..pos
        });
    }
    c.indexed_occurrences += keep as u128;
}
