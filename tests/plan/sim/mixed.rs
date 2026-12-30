//! Independent block oracle for mixed retirements. Classify each reference
//! against every pair, then number the distinct copied blocks in disk order.

use super::*;
use crate::world::Kind;
use clarified::plan::{Group, Unretired};
use std::collections::BTreeMap;

pub(super) struct Copies {
    /// Scratch block -> fresh data block, and the block of the original it is of.
    writes: BTreeMap<u64, (Block, u64)>,
    /// Each destination block that must take scratch, and where.
    pub redirects: HashMap<(usize, usize), Block>,
    /// Expected reads, by original allocation block.
    content: Vec<Vec<u32>>,
    /// The first allocation that is a copy.
    first: usize,
    /// The size of scratch: it ends with the last block written, or within it.
    pub size: u64,
}

impl Copies {
    /// What has to be written to retire `x`. `None` if it can't be; an error, with
    /// its size and the bytes to write, if those alone cost too much.
    pub fn derive(
        world: &World,
        maps: &[Vec<Block>],
        sources: &[Sources],
        x: usize,
    ) -> Option<Result<Self, (u64, u64)>> {
        if world.census[x] != Kind::Complete {
            return None;
        }
        let model = world.model();
        let bs = model.block_size;
        let disk = model.allocations[x].disk_bytes?;
        let mut compat = None;
        let mut gaps = Vec::new();
        let mut known = HashSet::new();
        let mut all = HashSet::new();
        let mut has_source = false;
        // Per copied block, the lengths that its references need of it.
        let mut lengths = BTreeMap::<u64, HashSet<u64>>::new();
        for (d, map) in maps.iter().enumerate() {
            let f = &model.files[d];
            for (i, &b) in map
                .iter()
                .enumerate()
                .filter(|(_, b)| alloc_of(**b) == Some(x))
            {
                let Block::Data(_, o) = b else { return None };
                let at = i as u64 * bs;
                if at >= f.size
                    || f.role != Role::Both
                    || f.compat.nodatasum
                    || *compat.get_or_insert(f.compat) != f.compat
                {
                    return None;
                }
                all.insert(o);
                let alternatives = &sources[d][i];
                if alternatives.iter().any(|&p| p != (x, o)) {
                    known.insert(o);
                }
                if alternatives
                    .iter()
                    .any(|&(y, _)| y != x && may_hold(&model, maps, &sources[d], d, x, y))
                {
                    has_source = true;
                } else {
                    lengths.entry(o).or_default().insert(bs.min(f.size - at));
                    gaps.push((d, i, o));
                }
            }
        }
        let written = all.difference(&known).count() as u64 * bs;
        if 2 * written > disk {
            return Some(Err((disk, written)));
        }
        if !has_source || gaps.iter().any(|g| known.contains(&g.2)) {
            return None;
        }
        // A dedupe of part of a block needs both files to end there. So every
        // block but the last is needed whole, and all want the same of that.
        let last = lengths.last_key_value().map(|(&o, _)| o);
        if (lengths.iter()).any(|(&o, n)| n.len() != 1 || (Some(o) != last && !n.contains(&bs))) {
            return None;
        }
        let mut content = Vec::<Vec<u32>>::new();
        let mut writes = BTreeMap::new();
        let mut redirects = HashMap::new();
        gaps.sort_unstable_by_key(|g| g.2);
        // By original block: where in scratch, and as what.
        let mut placed = BTreeMap::<u64, (u64, Block)>::new();
        for (d, i, o) in gaps {
            if !placed.contains_key(&o) {
                // One call of the kernel takes 16 MiB: no copy is longer.
                let full = |data: &Vec<u32>| data.len() as u64 * bs == 16 << 20;
                if o == 0 || !placed.contains_key(&(o - 1)) || content.last().is_some_and(full) {
                    content.push(Vec::new());
                }
                let y = model.allocations.len() + content.len() - 1;
                // Every copy has an unused block before it.
                let at = o + content.len() as u64;
                let data = content.last_mut().unwrap();
                let block = Block::Data(y, data.len() as u64);
                data.push(world.content[x][o as usize]);
                writes.insert(at, (block, o));
                placed.insert(o, (at, block));
            }
            redirects.insert((d, i), placed[&o].1);
        }
        let size = last.map_or(0, |o| placed[&o].0 * bs + lengths[&o].iter().sum::<u64>());
        Some(Ok(Self {
            writes,
            redirects,
            content,
            first: model.allocations.len(),
            size,
        }))
    }

    /// Actually read the plan's witnesses from the old maps. Build the
    /// allocations from those reads, checking the independent prediction.
    pub fn stage<S: Copy + Into<Source>>(
        &self,
        world: &mut World,
        before: &[Vec<Block>],
        g: &Group<S>,
    ) -> Result<(), String> {
        let bs = world.bs();
        let mut writes = self.writes.iter();
        let mut actual = vec![Vec::new(); self.content.len()];
        for c in g.copies() {
            let f = c.from.file.0;
            if !(c.from.offset | c.scratch_offset | c.alloc_offset).is_multiple_of(bs)
                || c.len == 0
                || !(c.len.is_multiple_of(bs) || c.scratch_offset + c.len == self.size)
                || c.from.offset + c.len > world.model.files[f].size
            {
                return Err(format!("invalid copy {c:?}"));
            }
            for k in 0..c.len.div_ceil(bs) {
                let at = c.scratch_offset / bs + k;
                let block = Block::Data(c.alloc.0, c.alloc_offset / bs + k);
                let i = c.from.offset / bs + k;
                let write = writes.next();
                if write.map(|(&at, w)| (at, w.0)) != Some((at, block))
                    || Some(before[f][i as usize])
                        != write.map(|(_, w)| Block::Data(g.retires.0, w.1))
                    || self.redirects.get(&(f, i as usize)) != Some(&block)
                {
                    return Err(format!("wrong scratch write at {at}: {c:?}"));
                }
                actual[c.alloc.0 - world.content.len()].push(world.content_at(f, &before[f], i).0);
            }
        }
        if actual != self.content
            || writes.next().is_some()
            || g.written_bytes != self.writes.len() as u64 * bs
        {
            return Err("wrong scratch contents or write total".into());
        }
        for data in actual {
            world.plain(&data);
        }
        Ok(())
    }

    /// What is in a block of scratch.
    pub fn at(&self, block: u64) -> Option<Block> {
        self.writes.get(&block).map(|w| w.0)
    }

    pub fn made(&self, y: usize) -> bool {
        (self.first..self.first + self.content.len()).contains(&y)
    }

    /// Add exactly the new sources for a file.
    pub fn add_sources(&self, d: usize, sources: &mut Sources) {
        for (i, choices) in sources.iter_mut().enumerate() {
            if let Some(&Block::Data(y, o)) = self.redirects.get(&(d, i)) {
                choices.push((y, o));
            }
        }
    }
}

/// What is left of the freed space after the writes and leaves has to be as much
/// again as was written, and 128 KiB for each piece that files gain. A leaf is
/// four tree blocks: itself and the node above it, each stored twice.
pub(super) fn affordable(freed: u64, written: u64, added: u64, leaves: u64) -> bool {
    freed
        .checked_sub(written + 4 * leaves)
        .is_some_and(|net| net >= written && (net - written) / (128 * 1024) >= added)
}

/// At the final fixed point, no allocation could be retired by copying. The
/// plan says so of exactly those that only the cost keeps, and what it is.
pub(super) fn check_refusals(world: &World, maps: &[Vec<Block>], p: &Plan<Source>) {
    let model = world.model();
    let equal = related(&equal_pairs(&model));
    let sources: Vec<_> = (0..maps.len())
        .map(|d| sources_of(&model, maps, &equal, d))
        .collect();
    let mut costs = HashMap::new();
    for x in 0..world.content.len() {
        let copies = match Copies::derive(world, maps, &sources, x) {
            None => continue,
            Some(Err((freed, written))) => {
                costs.insert(x, (freed, written, None));
                continue;
            }
            Some(Ok(copies)) => copies,
        };
        if let Some(added) = alone_retirable(&model, maps, &sources, x, Some(&copies)) {
            let written = copies.writes.len() as u64 * model.block_size;
            let freed = model.allocations[x].disk_bytes.unwrap();
            let leaves = leaves(&model, maps, &equal, x, true);
            assert!(
                !affordable(freed, written, added, leaves),
                "allocation {x} is still retirable by copying after {p:#?}"
            );
            costs.insert(x, (freed, written, Some((added, 4 * leaves))));
        }
    }
    for u in &p.unretired {
        let Obstacle::CopyCost(cost) = u.obstacle else {
            continue;
        };
        let (freed, written, layout) = costs.remove(&u.alloc.0).unwrap();
        let layout_found = cost.layout.map(|l| (l.pieces, l.metadata));
        assert_eq!((cost.written, layout_found), (written, layout), "{u:?}");
        assert!(cost.total() > freed, "{u:?}");
    }
    // The rest have no equal data anywhere else, or need nothing written: then it
    // is an ordinary rule that they fail, too.
    let ordinary = [Obstacle::Fragmentation, Obstacle::Metadata];
    let explained = |u: &Unretired| {
        (costs.get(&u.alloc.0)).is_none_or(|c| c.1 == 0 && ordinary.contains(&u.obstacle))
    };
    assert!(
        p.unretired.iter().all(explained),
        "not explained: {costs:?} by {p:#?}"
    );
}
