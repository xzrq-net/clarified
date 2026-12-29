//! Which allocations a file may take as sources (rule 3).
//!
//! btrfs keeps an allocation whole for as long as anything references any part
//! of it. That is why the planner redirects every reference to one or none; it
//! also means that a file's first reference to its source holds on to all of
//! that, once the source's other files are gone, and counts in full towards a
//! quota.

use std::cell::RefCell;
use std::collections::HashMap;

use super::model::ExtentKind;
use super::state::State;

/// Answers for one state of the plan.
pub(super) struct Holding<'a> {
    st: &'a State,
    /// The files asked about.
    files: RefCell<HashMap<usize, Asked>>,
}

/// What of a file the answers rest on, and those given.
struct Asked {
    /// Per allocation it references, the blocks that do.
    refs: HashMap<usize, Vec<(u64, u64)>>,
    /// Per allocation it has equal data for.
    uses: HashMap<usize, Use>,
    /// Per allocation to retire and source.
    allowed: HashMap<(usize, usize), bool>,
}

/// What use a file has for an allocation.
struct Use {
    /// How much of the allocation it could reference at once, in blocks: at
    /// most as much as it has equal data for, nor more than `own`.
    blocks: u64,
    /// Its blocks that are equal to some of the allocation's: sorted, disjoint
    /// ranges.
    own: Vec<(u64, u64)>,
}

impl<'a> Holding<'a> {
    pub fn new(st: &'a State) -> Holding<'a> {
        Holding {
            st,
            files: RefCell::default(),
        }
    }

    /// Whether file `d` may reference allocation `source` so that allocation
    /// `x` can be retired:
    ///
    /// - `source` is identified, and none of it is preallocated, as a reference
    ///   from elsewhere makes later writes there copy-on-write: its owner would
    ///   lose the space it reserved;
    /// - `d` references `source` already; or no more of it would lie unused, if
    ///   only `d` were left to hold it, than its share of what retiring `x`
    ///   frees: the part of `d`'s references to `x` that it has equal data for.
    ///   What `d` can use is all that is equal, whatever is retired now.
    ///
    /// So sources that each serve another part of `x` together waste no more
    /// than it frees. (Where they could serve the same part, they may waste more:
    /// ruling that out would make each choice depend on the others.)
    ///
    /// Sizes that aren't known don't count against a source. (Nor does all of
    /// a compressed one that is used in part, since that is compared by its
    /// size on disk.)
    pub fn allows(&self, d: usize, x: usize, source: usize) -> bool {
        let allocs = &self.st.allocs;
        if allocs[source].unfit {
            return false;
        }
        let (Some(size), Some(freed)) = (allocs[source].disk_bytes, allocs[x].disk_bytes) else {
            return true;
        };
        let mut files = self.files.borrow_mut();
        let file = files.entry(d).or_insert_with(|| Asked::new(self.st, d));
        *(file.allowed.entry((x, source))).or_insert_with(|| {
            if file.refs.contains_key(&source) {
                return true;
            }
            let (Some(used), Some(refs)) = (file.uses.get(&source), file.refs.get(&x)) else {
                return false;
            };
            let waste = size.saturating_sub(used.blocks.saturating_mul(self.st.block_size));
            let (of, served) = (blocks(refs), common(refs, &used.own));
            u128::from(waste) * u128::from(of) <= u128::from(freed) * u128::from(served)
        })
    }
}

impl Asked {
    fn new(st: &State, d: usize) -> Asked {
        let mut refs: HashMap<usize, Vec<(u64, u64)>> = HashMap::new();
        for seg in &st.files[d].segs {
            refs.entry(seg.alloc)
                .or_default()
                .push((seg.start, seg.end()));
        }
        Asked {
            refs,
            uses: uses_of(st, d),
            allowed: HashMap::new(),
        }
    }
}

/// File `d`'s use for each allocation that it has equal data for.
fn uses_of(st: &State, d: usize) -> HashMap<usize, Use> {
    // Per allocation, ranges of its blocks and the file's that are equal.
    let mut ranges: HashMap<usize, [Vec<(u64, u64)>; 2]> = HashMap::new();
    let mut edges = Vec::new();
    st.edges[d].overlapping(0, u64::MAX, &mut edges);
    let compat = st.files[d].compat;
    for e in edges.iter().filter(|e| st.files[e.src].compat == compat) {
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
    (ranges.into_iter())
        .map(|(alloc, equal)| {
            let [theirs, own] = equal.map(merged);
            let blocks = blocks(&theirs).min(blocks(&own));
            (alloc, Use { blocks, own })
        })
        .collect()
}

fn blocks(ranges: &[(u64, u64)]) -> u64 {
    ranges.iter().map(|(start, end)| end - start).sum()
}

/// How many blocks `a` and `b`, both sorted and disjoint, have in common.
fn common(a: &[(u64, u64)], b: &[(u64, u64)]) -> u64 {
    let (mut a, mut b) = (a.iter().peekable(), b.iter().peekable());
    let mut blocks = 0;
    while let (Some(x), Some(y)) = (a.peek(), b.peek()) {
        blocks += x.1.min(y.1).saturating_sub(x.0.max(y.0));
        if x.1 <= y.1 {
            a.next()
        } else {
            b.next()
        };
    }
    blocks
}

/// The union of `ranges`: sorted and disjoint.
fn merged(mut ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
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
