//! Audit divergence against evidence, not just the bucket's number of members.
//! The fixed cutoff bounds pair queries by O(E); large buckets stay conservative.
use super::index::Index;
use super::*;
use std::collections::{BTreeMap, BTreeSet};

// Every two-file bucket fits: at most PER_FILE_CAP occurrences per file.
pub(super) const CHECKED_MEMBERS: usize = 2 * PER_FILE_CAP;
type Diagonal = (FileId, FileId, i128);

pub(super) fn report(
    index: &Index,
    pairs: &[Pair],
    divergent: &[bool],
    resolved: &BTreeSet<(usize, usize)>,
    options: Options,
    coverage: &mut Coverage,
) {
    if !divergent.iter().any(|&yes| yes) {
        return;
    }
    let mut witnessed = BTreeMap::<Diagonal, Vec<(u64, u64)>>::new();
    for pair in pairs {
        let diagonal = (
            pair.a.file,
            pair.b.file,
            i128::from(pair.b.offset) - i128::from(pair.a.offset),
        );
        witnessed
            .entry(diagonal)
            .or_default()
            .push((pair.a.offset, pair.a.offset + pair.len));
    }
    for ranges in witnessed.values_mut() {
        ranges.sort_unstable();
        let mut kept = 0;
        for i in 0..ranges.len() {
            let (start, end) = ranges[i];
            if kept != 0 && start <= ranges[kept - 1].1 {
                ranges[kept - 1].1 = ranges[kept - 1].1.max(end);
            } else {
                ranges[kept] = (start, end);
                kept += 1;
            }
        }
        ranges.truncate(kept);
    }
    for (hub, &divergent) in divergent.iter().enumerate() {
        if !divergent {
            continue;
        }
        let members: Vec<_> = std::iter::successors(Some(hub), |&i| index.next[i]).collect();
        let represented = members.len() <= CHECKED_MEMBERS
            && (0..members.len()).all(|i| {
                (i + 1..members.len()).all(|j| {
                    let (ai, bi) = (members[i], members[j]);
                    let (a, b) = (index.nodes[ai], index.nodes[bi]);
                    if coverage.files[a.file].invalidated.is_some()
                        || coverage.files[b.file].invalidated.is_some()
                    {
                        return false;
                    }
                    if resolved.contains(&(ai, bi))
                        || (a.file == b.file
                            && (b.block - a.block) * options.block_size < options.min_size)
                    {
                        return true;
                    }
                    // Implication-only skips are not direct evidence. Require
                    // an actual witness at this alignment and seed position;
                    // a different match involving either file does not suffice.
                    let start = a.block * options.block_size;
                    let diagonal = (
                        index.files[a.file].id,
                        index.files[b.file].id,
                        i128::from(b.block * options.block_size) - i128::from(start),
                    );
                    witnessed.get(&diagonal).is_some_and(|ranges| {
                        let at = ranges.partition_point(|&(lo, _)| lo <= start);
                        at != 0 && start < ranges[at - 1].1
                    })
                })
            });
        if !represented {
            coverage.counts.divergent_buckets += 1;
            for node in members {
                coverage.files[index.nodes[node].file].selection_uncertain = true;
            }
        }
    }
}
