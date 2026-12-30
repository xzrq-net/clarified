//! Which allocations a file may take as sources (rule 3).
//!
//! btrfs keeps an allocation whole for as long as anything references any part
//! of it. That is why the planner redirects every reference to one or none; it
//! also means that a file's first reference to its source holds on to all of
//! that, once the source's other files are gone, and counts in full towards a
//! quota.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::rc::Rc;

use super::model::ExtentKind;
use super::state::State;

/// Answers for one state of the plan.
pub(super) struct Holding<'a> {
    st: &'a State,
    asked: RefCell<Asked>,
}

/// The allocations that a file has a use for.
type Useful = Rc<HashSet<usize>>;

#[derive(Default)]
struct Asked {
    files: HashMap<usize, Useful>,
    /// By a hash of what the answer rests on, the first file with that: there can be
    /// many reflinks and snapshots of one, whose sources are in many pieces.
    alike: HashMap<u64, Vec<(usize, Useful)>>,
}

impl<'a> Holding<'a> {
    pub fn new(st: &'a State) -> Holding<'a> {
        Holding {
            st,
            asked: RefCell::default(),
        }
    }

    /// Whether file `d` may reference allocation `source`, whatever that is for:
    ///
    /// - `source` is identified, and none of it is preallocated, as a reference
    ///   from elsewhere makes later writes there copy-on-write: its owner would
    ///   lose the space it reserved;
    /// - `d` references `source` already, or could make use of at least half of it.
    pub fn allows(&self, d: usize, source: usize) -> bool {
        !self.st.allocs[source].unfit && self.asked.borrow_mut().about(self.st, d).contains(&source)
    }
}

impl Asked {
    fn about(&mut self, st: &State, d: usize) -> &Useful {
        self.files.entry(d).or_insert_with(|| {
            let facts = |f: usize| (st.files[f].compat, &st.files[f].segs, st.edges[f].all());
            let mut hasher = DefaultHasher::new();
            facts(d).hash(&mut hasher);
            let alike = self.alike.entry(hasher.finish()).or_default();
            if let Some((_, useful)) = alike.iter().find(|(f, _)| facts(*f) == facts(d)) {
                return useful.clone();
            }
            let useful = Rc::new(useful_to(st, d));
            alike.push((d, useful.clone()));
            useful
        })
    }
}

/// The allocations that file `d` references, or has equal data for at least
/// half of: as many of the allocation's blocks are equal to one of the file's, and as
/// many of the file's to one of those. (Where blocks are equal among themselves, that can be
/// more than it could reference at once.) The half is of
/// the size on disk, so of a compressed allocation it takes less than half of
/// the data; one of unknown size will do.
fn useful_to(st: &State, d: usize) -> HashSet<usize> {
    // Per allocation, ranges of its blocks and the file's that are equal.
    let mut ranges: HashMap<usize, [Vec<(u64, u64)>; 2]> = HashMap::new();
    let compat = st.files[d].compat;
    for e in (st.edges[d].all().iter()).filter(|e| st.files[e.src].compat == compat) {
        let (from, to) = (e.src_start, e.src_start + (e.end - e.start));
        let segs = &st.files[e.src].segs;
        let first = segs.partition_point(|s| s.end() <= from);
        for s in segs[first..].iter().take_while(|s| s.start < to) {
            if s.kind == ExtentKind::Data {
                let (start, end) = (s.start.max(from), s.end().min(to));
                let [theirs, own] = ranges.entry(s.alloc).or_default();
                theirs.push((
                    s.alloc_off + (start - s.start),
                    s.alloc_off + (end - s.start),
                ));
                own.push((e.start + (start - from), e.start + (end - from)));
            }
        }
    }
    let useful = ranges.into_iter().filter_map(|(alloc, [theirs, own])| {
        let blocks = |ranges| -> u64 {
            let ranges = merged(ranges);
            ranges.iter().map(|(start, end)| end - start).sum()
        };
        let used = blocks(theirs).min(blocks(own)) * st.block_size;
        let half = |size| size <= used.saturating_mul(2);
        (st.allocs[alloc].disk_bytes.is_none_or(half)).then_some(alloc)
    });
    useful
        .chain(st.files[d].segs.iter().map(|s| s.alloc))
        .collect()
}

/// What of `ranges` isn't in `taken`, both sorted and disjoint.
pub(super) fn without(ranges: &[(u64, u64)], taken: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut left = Vec::new();
    for &(mut start, end) in ranges {
        let first = taken.partition_point(|t| t.1 <= start);
        for t in taken[first..].iter().take_while(|t| t.0 < end) {
            if start < t.0 {
                left.push((start, t.0));
            }
            start = t.1;
        }
        if start < end {
            left.push((start, end));
        }
    }
    left
}

/// The union of `ranges`: sorted and disjoint.
pub(super) fn merged(mut ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    ranges.sort_unstable();
    ranges.dedup_by(|next, last| {
        let joins = next.0 <= last.1;
        if joins {
            last.1 = last.1.max(next.1);
        }
        joins
    });
    ranges
}
