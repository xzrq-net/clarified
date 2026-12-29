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
    /// Per file asked about, its use for each allocation.
    uses: RefCell<HashMap<usize, HashMap<usize, Use>>>,
}

/// What use a file has for an allocation.
#[derive(Clone, Copy, Default)]
struct Use {
    /// It has a reference already.
    held: bool,
    /// The blocks it references or has equal data for.
    blocks: u64,
}

impl<'a> Holding<'a> {
    pub fn new(st: &'a State) -> Holding<'a> {
        Holding {
            st,
            uses: RefCell::default(),
        }
    }

    /// Whether file `d` may reference allocation `source` so that allocation
    /// `x` can be retired:
    ///
    /// - `source` is identified, and none of it is preallocated, as a reference from elsewhere makes
    ///   later writes there copy-on-write: its owner would lose the space it
    ///   reserved;
    /// - `d` references `source` already; or no more of it would lie unused, if
    ///   only `d` were left to hold it, than retiring `x` frees. What `d` can
    ///   use is all that it has equal data for, whatever is retired now.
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
        // Mostly, copies are as large as each other.
        if size <= freed {
            return true;
        }
        let used = self.of(d, source);
        used.held || size.saturating_sub(used.blocks.saturating_mul(self.st.block_size)) <= freed
    }

    fn of(&self, d: usize, source: usize) -> Use {
        let mut uses = self.uses.borrow_mut();
        let of_file = uses.entry(d).or_insert_with(|| uses_of(self.st, d));
        of_file.get(&source).copied().unwrap_or_default()
    }
}

/// File `d`'s use for each allocation that it references or has equal data for.
fn uses_of(st: &State, d: usize) -> HashMap<usize, Use> {
    let mut ranges: Vec<(usize, u64, u64)> = (st.files[d].segs.iter())
        .map(|s| (s.alloc, s.alloc_off, s.alloc_off + s.len))
        .collect();
    let mut edges = Vec::new();
    st.edges[d].overlapping(0, u64::MAX, &mut edges);
    let compat = st.files[d].compat;
    for e in edges.iter().filter(|e| st.files[e.src].compat == compat) {
        let (from, to) = (e.src_start, e.src_start + (e.end - e.start));
        let segs = &st.files[e.src].segs;
        let first = segs.partition_point(|s| s.end() <= from);
        for s in segs[first..].iter().take_while(|s| s.start < to) {
            if s.kind == ExtentKind::Data {
                let off = |block: u64| s.alloc_off + (block - s.start);
                ranges.push((s.alloc, off(s.start.max(from)), off(s.end().min(to))));
            }
        }
    }
    ranges.sort_unstable();
    let mut uses: HashMap<usize, Use> = HashMap::new();
    for of_one in ranges.chunk_by(|a, b| a.0 == b.0) {
        let (mut blocks, mut reach) = (0, 0);
        for &(_, start, end) in of_one {
            blocks += end.saturating_sub(start.max(reach));
            reach = reach.max(end);
        }
        let held = false;
        uses.insert(of_one[0].0, Use { held, blocks });
    }
    for seg in &st.files[d].segs {
        uses.entry(seg.alloc).or_default().held = true;
    }
    uses
}
