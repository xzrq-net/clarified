//! Fair diagonal search and invalidation. The index contains all persistent
//! per-occurrence state; extensions fetch hashes one pair at a time.
use super::components::{Components, Reach};
use super::index::{Index, Seed};
use super::*;
use std::collections::{BTreeSet, VecDeque};

#[path = "bridge.rs"]
mod bridge;
use bridge::Bridge;

#[derive(Clone, Copy)]
enum Direction {
    Seed,
    Left,
    Right,
}
struct Extension {
    seed: Seed,
    left: u64,
    right: u64,
    direction: Direction,
    lookups: u128,
    divergent: bool,
}
struct Group {
    seeds: VecDeque<Seed>,
    active: Option<Extension>,
    covered_end: u64,
    bridge: Option<Bridge>,
    bridge_floor: u64,
}
impl Group {
    fn done(&self) -> bool {
        self.seeds.is_empty() && self.active.is_none() && self.bridge.is_none()
    }
}
struct Completed {
    candidate: Pair,
    files: [usize; 2],
}
enum Step {
    More,
    Done,
    Skip(SkipReason),
}
enum Probe {
    Equal,
    Different,
    Barrier,
    Skip(SkipReason),
}

/// Extension steps per turn of a group: fairness at that granularity, and
/// lookups of one pair close together.
const SLICE: usize = 256;

pub(super) fn search<S: BlockSource>(
    index: &Index,
    options: Options,
    source: &mut S,
    coverage: &mut Coverage,
) -> Result<Vec<Pair>, Error<S::Error>> {
    let mut bucket = vec![0; index.nodes.len()];
    let mut bucket_sizes = vec![0; index.nodes.len()];
    for (i, previous) in index.previous.iter().enumerate() {
        bucket[i] = previous.map_or(i, |previous| bucket[previous]);
        bucket_sizes[bucket[i]] += 1;
    }
    for (f, range) in coverage.files.iter_mut().zip(&index.ranges) {
        f.bridge_limit = 4 * range.len() as u128;
    }
    let mut search = Search {
        index,
        options,
        source,
        coverage,
        components: Components::new(index.nodes.len()),
        retry: Vec::new(),
        completed: Vec::new(),
        previous: index.previous.clone(),
        next: index.next.clone(),
        repair: Vec::new(),
        repaired: BTreeSet::new(),
        resolved: BTreeSet::new(),
        divergent_buckets: vec![false; index.nodes.len()],
        bucket,
        bucket_sizes,
    };
    for (i, f) in search.coverage.files.iter().enumerate() {
        if f.invalidated.is_some() {
            for node in index.ranges[i].clone() {
                search.components.invalidate(node, &mut search.retry);
            }
        }
    }
    for phase in [Phase::Predecessor, Phase::Hub] {
        let seeds = index
            .seeds
            .iter()
            .copied()
            .filter(|s| s.phase == phase)
            .collect();
        search.batch(seeds)?;
        // A tainted component never becomes usable again, so each deferred
        // seed can enter this queue only once. No global rebuild is needed.
        while !search.retry.is_empty() || !search.repair.is_empty() {
            let mut retry = std::mem::take(&mut search.retry);
            search.coverage.counts.implied_seed_pairs -= retry.len() as u128;
            search.coverage.counts.retried_seed_pairs += retry.len() as u128;
            retry.append(&mut search.repair);
            search.batch(retry)?;
        }
    }
    let mut candidates = Vec::new();
    for run in search.completed {
        if run
            .files
            .iter()
            .any(|&f| search.coverage.files[f].invalidated.is_some())
        {
            search.coverage.counts.discarded_candidates += 1;
        } else {
            candidates.push(run.candidate);
        }
    }
    candidates.sort_unstable();
    let before_dedup = candidates.len();
    candidates.dedup();
    search.coverage.counts.duplicate_candidates = (before_dedup - candidates.len()) as u128;
    super::selection::report(
        index,
        &candidates,
        &search.divergent_buckets,
        &search.resolved,
        options,
        search.coverage,
    );
    search.coverage.counts.neighbor_lookups = search.coverage.files.iter().map(|f| f.lookups).sum();
    Ok(candidates)
}

struct Search<'a, S> {
    index: &'a Index,
    options: Options,
    source: &'a mut S,
    coverage: &'a mut Coverage,
    components: Components,
    retry: Vec<Seed>,
    completed: Vec<Completed>,
    previous: Vec<Option<usize>>,
    next: Vec<Option<usize>>,
    repair: Vec<Seed>,
    repaired: BTreeSet<(usize, usize)>,
    /// Directly searched (including below-minimum) or covered on this exact
    /// diagonal. Implication-only skips do not resolve selection uncertainty.
    resolved: BTreeSet<(usize, usize)>,
    bucket: Vec<usize>,
    bucket_sizes: Vec<usize>,
    divergent_buckets: Vec<bool>,
}
impl<S: BlockSource> Search<'_, S> {
    fn batch(&mut self, mut seeds: Vec<Seed>) -> Result<(), Error<S::Error>> {
        let nodes = &self.index.nodes;
        seeds.sort_unstable_by_key(|s| {
            let (a, b, delta) = s.diagonal(nodes);
            (b, a, delta, nodes[s.a].block, s.phase)
        });
        let mut owners: Vec<VecDeque<Group>> = Vec::new();
        let mut previous_owner = None;
        let mut previous_diagonal = None;
        for seed in seeds {
            let diagonal = seed.diagonal(nodes);
            if previous_owner != Some(diagonal.1) {
                owners.push(VecDeque::new());
                previous_owner = Some(diagonal.1);
            }
            let groups = owners.last_mut().unwrap();
            if previous_diagonal != Some(diagonal) {
                groups.push_back(Group {
                    seeds: VecDeque::new(),
                    active: None,
                    covered_end: 0,
                    bridge: None,
                    bridge_floor: 0,
                });
                previous_diagonal = Some(diagonal);
            }
            groups.back_mut().unwrap().seeds.push_back(seed);
        }
        let mut turn: VecDeque<_> = (0..owners.len()).collect();
        while let Some(owner) = turn.pop_front() {
            let mut group = owners[owner].pop_front().unwrap();
            self.advance(&mut group)?;
            if !group.done() {
                owners[owner].push_back(group);
            }
            if !owners[owner].is_empty() {
                turn.push_back(owner);
            }
        }
        Ok(())
    }

    // A pending bridge runs first, checking validity, file/floor boundaries,
    // segment capacity, then the lookup allowance on each comparison.
    // Otherwise check file validity first: no cached proof rehabilitates a
    // failed endpoint. Then enforce same-file distance, reuse this diagonal's exact
    // completed interval, and finally consult transitive sparse proofs. Only
    // a seed surviving all four checks starts neighbor I/O. Active extensions
    // recheck validity on every turn, before charging their owner's allowance.
    fn advance(&mut self, group: &mut Group) -> Result<(), Error<S::Error>> {
        if let Some(mut bridge) = group.bridge.take() {
            for _ in 0..SLICE {
                if self.bridge_step(&mut bridge)? {
                    group.covered_end = group.covered_end.max(bridge.covered_end());
                    group.bridge_floor = group.bridge_floor.max(bridge.covered_end());
                    return Ok(());
                }
            }
            group.bridge = Some(bridge);
            return Ok(());
        }
        if group.active.is_none() {
            let seed = group.seeds.pop_front().unwrap();
            let (a, b) = (self.index.nodes[seed.a], self.index.nodes[seed.b]);
            if let Some(reason) = self.unavailable(seed) {
                self.skip(seed, 0, reason);
                return Ok(());
            }
            if a.file == b.file
                && (b.block - a.block) * self.options.block_size < self.options.min_size
            {
                self.coverage.counts.distance_skipped_seed_pairs += 1;
                return Ok(());
            }
            if a.block < group.covered_end {
                self.coverage.counts.covered_seed_pairs += 1;
                self.resolve(seed);
                return Ok(());
            }
            if self
                .components
                .implies(seed.a, seed.b, self.options.min_size)
            {
                self.components.defer(seed);
                self.coverage.counts.implied_seed_pairs += 1;
                return Ok(());
            }
            group.active = Some(Extension {
                seed,
                left: 0,
                right: 0,
                direction: Direction::Seed,
                lookups: 0,
                divergent: false,
            });
            return Ok(());
        }
        let mut active = group.active.take().unwrap();
        // A slice of steps per turn: each pair's neighbouring blocks are
        // fetched together, so a source caching windows of them serves
        // thousands of pairs extending at once.
        for _ in 0..SLICE {
            match self.step(&mut active)? {
                Step::More => continue,
                Step::Skip(reason) => self.skip(active.seed, active.lookups, reason),
                Step::Done => {
                    self.coverage.counts.completed_seed_pairs += 1;
                    self.resolve(active.seed);
                    group.covered_end = self.index.nodes[active.seed.a].block + active.right;
                    let seed = active.seed;
                    if let Some(range) = self.complete(active) {
                        self.coverage.counts.bridge_anchors += 1;
                        group.bridge = Some(Bridge::new(seed, range, group.bridge_floor));
                    }
                }
            }
            return Ok(());
        }
        group.active = Some(active);
        Ok(())
    }

    fn step(&mut self, ext: &mut Extension) -> Result<Step, Error<S::Error>> {
        if let Some(reason) = self.unavailable(ext.seed) {
            return Ok(Step::Skip(reason));
        }
        let (a, b) = (self.index.nodes[ext.seed.a], self.index.nodes[ext.seed.b]);
        let bs = self.options.block_size;
        let (ai, bi, expected) = match ext.direction {
            Direction::Seed => (a.block, b.block, true),
            Direction::Left => {
                if ext.left == a.block.min(b.block) {
                    ext.divergent |= a.block != b.block;
                    ext.direction = Direction::Right;
                    return Ok(Step::More);
                }
                (a.block - ext.left - 1, b.block - ext.left - 1, false)
            }
            Direction::Right => {
                let remaining = (self.index.files[a.file].size.div_ceil(bs) - a.block)
                    .min(self.index.files[b.file].size.div_ceil(bs) - b.block);
                if ext.right == remaining {
                    ext.divergent |= self.index.files[a.file].size - a.block * bs
                        != self.index.files[b.file].size - b.block * bs;
                    return Ok(Step::Done);
                }
                (a.block + ext.right, b.block + ext.right, false)
            }
        };
        let before = self.coverage.files[b.file].lookups;
        let probe = self.probe(ext.seed, ai, bi, expected)?;
        ext.lookups += self.coverage.files[b.file].lookups - before;
        match probe {
            Probe::Skip(reason) => Ok(Step::Skip(reason)),
            Probe::Equal => {
                match ext.direction {
                    Direction::Seed => {
                        ext.right = 1;
                        ext.direction = Direction::Left;
                    }
                    Direction::Left => ext.left += 1,
                    Direction::Right => ext.right += 1,
                }
                Ok(Step::More)
            }
            Probe::Different | Probe::Barrier => {
                ext.divergent = true;
                match ext.direction {
                    Direction::Seed => unreachable!("seed changes are identified per endpoint"),
                    Direction::Left => {
                        ext.direction = Direction::Right;
                        Ok(Step::More)
                    }
                    Direction::Right => Ok(Step::Done),
                }
            }
        }
    }

    fn probe(
        &mut self,
        seed: Seed,
        ai: u64,
        bi: u64,
        expected: bool,
    ) -> Result<Probe, Error<S::Error>> {
        let (a, b) = (self.index.nodes[seed.a], self.index.nodes[seed.b]);
        let bs = self.options.block_size;
        if (self.index.files[a.file].size - ai * bs).min(bs)
            != (self.index.files[b.file].size - bi * bs).min(bs)
        {
            return Ok(Probe::Barrier);
        }
        let owner = &self.coverage.files[b.file];
        if owner.lookup_limit - owner.lookups < 2 {
            return Ok(Probe::Skip(SkipReason::Budget));
        }
        let mut hashes = [BlockHash::Unwritten; 2];
        for (i, (node, block)) in [(a, ai), (b, bi)].into_iter().enumerate() {
            self.coverage.files[b.file].lookups += 1;
            let hash = match self.source.block(self.index.files[node.file].id, block) {
                Ok(hash) => hash,
                Err(ReadError::Fatal(e)) => return Err(Error::Source(e)),
                Err(ReadError::File(issue)) => {
                    self.invalidate(node.file, issue);
                    return Ok(Probe::Skip(self.unavailable(seed).unwrap()));
                }
            };
            check_hash(hash)?;
            if expected && hash != BlockHash::Data(node.hash) {
                self.invalidate(node.file, FileIssue::Changed);
                return Ok(Probe::Skip(self.unavailable(seed).unwrap()));
            }
            hashes[i] = hash;
        }
        Ok(if hashes.contains(&BlockHash::Unwritten) {
            Probe::Barrier
        } else if hashes[0] == hashes[1] {
            Probe::Equal
        } else {
            Probe::Different
        })
    }

    fn invalidate(&mut self, file: usize, issue: FileIssue) {
        if self.coverage.files[file].invalidated.is_some() {
            return;
        }
        self.coverage.files[file].invalidated = Some(issue);
        for node in self.index.ranges[file].clone() {
            self.components.invalidate(node, &mut self.retry);
            let (a, b) = (self.previous[node], self.next[node]);
            if let Some(a) = a {
                self.next[a] = b;
            }
            if let Some(b) = b {
                self.previous[b] = a;
            }
            if let (Some(a), Some(b)) = (a, b)
                && self.index.nodes[a].file != file
                && self.index.nodes[b].file != file
                && self.repaired.insert((a, b))
            {
                self.repair.push(Seed {
                    a,
                    b,
                    phase: Phase::Repair,
                });
                self.coverage.counts.seed_pairs += 1;
                self.coverage.counts.repaired_seed_pairs += 1;
            }
        }
    }
    fn unavailable(&self, seed: Seed) -> Option<SkipReason> {
        for i in [seed.a, seed.b] {
            let f = &self.coverage.files[self.index.nodes[i].file];
            if let Some(issue) = f.invalidated {
                return Some(SkipReason::File {
                    file: f.file,
                    issue,
                });
            }
        }
        None
    }
    fn skip(&mut self, seed: Seed, lookups: u128, reason: SkipReason) {
        match reason {
            SkipReason::Budget => self.coverage.counts.budget_skipped_seed_pairs += 1,
            SkipReason::File { .. } => self.coverage.counts.unavailable_seed_pairs += 1,
        }
        let nodes = &self.index.nodes;
        let position = |i: usize| FilePos {
            file: self.index.files[nodes[i].file].id,
            offset: nodes[i].block * self.options.block_size,
        };
        self.coverage.skipped.push(SkippedSeed {
            members: [position(seed.a), position(seed.b)],
            owner: self.index.files[nodes[seed.b].file].id,
            phase: seed.phase,
            lookups,
            reason,
        });
    }

    fn resolve(&mut self, seed: Seed) {
        let size = self.bucket_sizes[self.bucket[seed.a]];
        // Two-member buckets cannot hide a leaf pair; large buckets are not
        // audited. Neither needs an extra record for each resolved seed.
        if (3..=super::selection::CHECKED_MEMBERS).contains(&size) {
            self.resolved.insert((seed.a, seed.b));
        }
    }

    fn complete(&mut self, ext: Extension) -> Option<(u64, u64, u64)> {
        let bucket = self.bucket[ext.seed.a];
        if ext.divergent && self.bucket_sizes[bucket] > 2 {
            self.divergent_buckets[bucket] = true;
        }
        let (a, b) = (self.index.nodes[ext.seed.a], self.index.nodes[ext.seed.b]);
        let (start_a, start_b, end_a) =
            (a.block - ext.left, b.block - ext.left, a.block + ext.right);
        let len = self.range_len(ext.seed, start_a, end_a);
        if len < self.options.min_size {
            self.coverage.counts.below_min_size_segments += 1;
            return None;
        }
        self.record_range(ext.seed, start_a, start_b, end_a);
        Some((start_a, start_b, end_a))
    }

    fn range_len(&self, seed: Seed, start_a: u64, end_a: u64) -> u64 {
        let bs = self.options.block_size;
        let size = self.index.files[self.index.nodes[seed.a].file].size;
        let byte_end = if end_a == size.div_ceil(bs) {
            size
        } else {
            end_a * bs
        };
        byte_end - start_a * bs
    }

    fn record_range(&mut self, seed: Seed, start_a: u64, start_b: u64, end_a: u64) {
        let (a, b) = (self.index.nodes[seed.a], self.index.nodes[seed.b]);
        let bs = self.options.block_size;
        let len = self.range_len(seed, start_a, end_a);
        self.completed.push(Completed {
            files: [a.file, b.file],
            candidate: Pair {
                a: FilePos {
                    file: self.index.files[a.file].id,
                    offset: start_a * bs,
                },
                b: FilePos {
                    file: self.index.files[b.file].id,
                    offset: start_b * bs,
                },
                len,
            },
        });
        // Short bridged segments must not weaken the common interval of
        // the sparse >=min_size proofs used to suppress discovery seeds.
        if len < self.options.min_size {
            return;
        }
        // Merge sorted sparse positions, not logical blocks. The successful
        // extension already paid for every position examined here.
        let nodes = &self.index.nodes;
        let (ar, br) = (
            self.index.ranges[a.file].clone(),
            self.index.ranges[b.file].clone(),
        );
        let mut ai = ar.start + nodes[ar.clone()].partition_point(|n| n.block < start_a);
        let mut bi = br.start + nodes[br.clone()].partition_point(|n| n.block < start_b);
        let blocks = end_a - start_a;
        while ai < ar.end && bi < br.end {
            let (da, db) = (nodes[ai].block - start_a, nodes[bi].block - start_b);
            if da >= blocks || db >= blocks {
                break;
            }
            match da.cmp(&db) {
                std::cmp::Ordering::Less => ai += 1,
                std::cmp::Ordering::Greater => bi += 1,
                std::cmp::Ordering::Equal => {
                    let left = da * bs;
                    self.components.join(
                        ai,
                        bi,
                        Reach {
                            left,
                            right: len - left,
                        },
                        &mut self.retry,
                    );
                    ai += 1;
                    bi += 1;
                }
            }
        }
    }
}
