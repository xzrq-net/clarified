//! What retiring allocations costs in metadata (rule 3).
//!
//! Snapshots of a subvolume share the leaves that hold their references until
//! one of them changes. Redirecting a reference in each, as every retirement
//! must, leaves each with a leaf of its own. So the same inode in several
//! subvolumes costs a leaf for every one but the first, unless they had come
//! apart before, which isn't known here. (Other references to the allocation,
//! such as reflinks, are in leaves that weren't shared.)

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use super::round::Refs;
use super::state::State;

/// What a leaf that snapshots stop sharing counts for. The node above it may be
/// copied as well, and btrfs by default stores metadata twice, but data once.
/// (Nodes further up have so many leaves below them that they don't matter.)
const WEIGHT: u128 = 4;

/// Shares of a leaf are summed in this part of a byte, as there can be many.
const PRECISION: u128 = 1 << 20;

/// One file's references to an allocation, as (file, segment index).
type FileRefs<'r> = &'r [(usize, usize)];

/// An allocation in several snapshots of a file.
struct Snapshotted {
    disk: u64,
    /// Per such inode, the leaves that hold the references: those of each file.
    inodes: Vec<Vec<Vec<Leaf>>>,
}

/// A file, and which of its leaves.
type Leaf = (usize, usize);

impl Snapshotted {
    fn leaves(&self) -> impl Iterator<Item = &Leaf> {
        self.inodes.iter().flatten().flatten()
    }
}

/// If `chosen` are retired in one round: those that cost as much as they free, or
/// more, with the cost.
///
/// Those that are in the same leaf share its cost, by size: a compressed file can have
/// hundreds of small ones to a leaf. What is refused pays for nothing, so then
/// the others in its leaves are looked at again. A leaf that snapshots share has the
/// same in it for each, so all but one of them are paid for in full, and by
/// each allocation with less than it frees: the round costs less than it frees.
pub(super) fn too_costly(
    st: &State,
    refs: &Refs,
    chosen: impl Iterator<Item = usize>,
) -> BTreeMap<usize, u64> {
    let mut left: BTreeMap<usize, Snapshotted> = BTreeMap::new();
    for x in chosen {
        let leaves = |refs: &FileRefs| -> Vec<Leaf> {
            let leaves = leaves_of(st, refs).into_iter();
            leaves.map(|leaf| (refs[0].0, leaf)).collect()
        };
        let inodes: Vec<Vec<Vec<Leaf>>> = (snapshots(st, &refs[x]).iter())
            .map(|files| files.iter().map(leaves).collect())
            .collect();
        if let (Some(disk), false) = (st.allocs[x].disk_bytes, inodes.is_empty()) {
            left.insert(x, Snapshotted { disk, inodes });
        }
    }
    // Per leaf, which of them it has references to, and their size.
    let mut sharers: HashMap<Leaf, (Vec<usize>, u128)> = HashMap::new();
    for (&x, a) in &left {
        for &leaf in a.leaves() {
            let (sharers, size) = sharers.entry(leaf).or_default();
            sharers.push(x);
            *size += u128::from(a.disk);
        }
    }
    let mut refused = BTreeMap::new();
    // Those that can pay for all their leaves alone always can.
    let sure: HashSet<usize> = (left.iter())
        .filter(|&(&x, a)| cost_alone(st, &refs[x]) < u128::from(a.disk))
        .map(|(&x, _)| x)
        .collect();
    let mut unsure: BTreeSet<usize> = (left.keys().copied())
        .filter(|x| !sure.contains(x))
        .collect();
    while !unsure.is_empty() {
        let mut changed: BTreeSet<Leaf> = BTreeSet::new();
        let cost = |a: &Snapshotted| {
            let share = |leaf: &Leaf| {
                let part = u128::from(st.node_size) * PRECISION * u128::from(a.disk);
                part.div_ceil(sharers[leaf].1.max(1))
            };
            let file = |leaves: &Vec<Leaf>| leaves.iter().map(share).sum::<u128>();
            let costs = a
                .inodes
                .iter()
                .map(|files| all_but_one(files.iter().map(file)));
            (WEIGHT * costs.sum::<u128>()).div_ceil(PRECISION)
        };
        let costly: Vec<(usize, u128)> = (unsure.iter())
            .filter_map(|x| Some((*x, left.get(x)?)))
            .map(|(x, a)| (x, cost(a), a.disk))
            .filter(|&(_, cost, disk)| cost >= u128::from(disk))
            .map(|(x, cost, _)| (x, cost))
            .collect();
        for (x, cost) in costly {
            refused.insert(x, u64::try_from(cost).unwrap_or(u64::MAX));
            let gone = left.remove(&x).expect("only refused once");
            for leaf in gone.leaves() {
                sharers.get_mut(leaf).expect("it is in there").1 -= u128::from(gone.disk);
                changed.insert(*leaf);
            }
        }
        unsure = (changed.iter())
            .flat_map(|leaf| sharers[leaf].0.iter().copied())
            .filter(|x| !sure.contains(x))
            .collect();
    }
    refused
}

/// What redirecting `refs`, the references to one allocation, costs if nothing
/// else in the same leaves is redirected.
pub(super) fn cost_alone(st: &State, refs: &[(usize, usize)]) -> u128 {
    let costs = snapshots(st, refs).into_iter().map(|files| {
        let leaves = |refs: &FileRefs| u128::from(st.node_size) * leaves_of(st, refs).len() as u128;
        all_but_one(files.iter().map(leaves))
    });
    WEIGHT * costs.sum::<u128>()
}

/// Of `refs`, the references to one allocation, those of the same inode in several
/// subvolumes: for each such inode, by file.
fn snapshots<'r>(st: &State, refs: &'r [(usize, usize)]) -> Vec<Vec<FileRefs<'r>>> {
    let inode = |refs: &FileRefs| st.files[refs[0].0].inode;
    let mut files: Vec<FileRefs> = refs.chunk_by(|a, b| a.0 == b.0).collect();
    files.sort_by_key(inode);
    let inodes = files.chunk_by(|a, b| inode(a) == inode(b));
    (inodes.filter(|files| files.len() > 1))
        .map(<[_]>::to_vec)
        .collect()
}

/// The sum, without the least.
fn all_but_one(costs: impl Iterator<Item = u128>) -> u128 {
    let (sum, least) = costs.fold((0, u128::MAX), |(sum, least), cost| {
        (sum + cost, least.min(cost))
    });
    sum - least
}

/// Which of its file's leaves `refs` are in, each once.
///
/// Of a leaf, the header is no item's, and a file extent takes a `btrfs_item`
/// and a `btrfs_file_extent_item`. Leaves are seldom full, so a file's extents
/// are in more of them than this tells.
fn leaves_of(st: &State, refs: FileRefs) -> Vec<usize> {
    let fit = (st.node_size.saturating_sub(101) / (25 + 53)).max(1) as usize;
    let mut leaves: Vec<usize> = refs.iter().map(|&(_, i)| i / fit).collect();
    leaves.dedup();
    leaves
}
