//! Which allocations a file may take as sources, and how much of a file has
//! copies elsewhere (rule 3).
//!
//! btrfs keeps an allocation whole for as long as anything references any part
//! of it. That is why the planner redirects every reference to one or none; it
//! also means that a file's first reference to its source holds on to all of
//! that, once the source's other files are gone, and counts in full towards a
//! quota.

use std::cell::RefCell;
use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};

use super::model::ExtentKind;
use super::state::{Seg, State};

/// Answers for one state of the plan.
pub(super) struct Holding<'a> {
    st: &'a State,
    asked: RefCell<Asked>,
}

#[derive(Default)]
struct Asked {
    /// Per file asked about, the first that was like it: there can be many
    /// reflinks and snapshots of a file, and what is known of one is as large
    /// as its sources are fragmented.
    like: HashMap<usize, usize>,
    /// Those, by a hash of what makes them alike.
    firsts: HashMap<u64, Vec<usize>>,
    files: HashMap<usize, Known>,
}

/// What of a file the answers rest on, and those given.
struct Known {
    /// Per allocation it references, the blocks that do.
    refs: HashMap<usize, Vec<(u64, u64)>>,
    /// Per allocation it has equal data for.
    uses: HashMap<usize, Use>,
    /// Per allocation to retire and source.
    allowed: HashMap<(usize, usize, u64), bool>,
    /// [`Known::elsewhere`], once asked for.
    elsewhere: Option<Vec<(u64, u64)>>,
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
            asked: RefCell::default(),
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
    /// So sources that each serve another part of `d`'s references waste no more
    /// together than is freed. This is an estimate: it takes each file by
    /// itself, sources that could serve the same part may waste more, and with
    /// blocks that are equal among themselves `d` may have less use for
    /// `source` than is counted. To be exact, choices would have to depend on
    /// each other.
    ///
    /// Sizes that aren't known don't count against a source. (Nor does all of
    /// a compressed one that is used in part, since that is compared by its
    /// size on disk.)
    pub fn allows(&self, d: usize, x: usize, source: usize, written: u64) -> bool {
        let allocs = &self.st.allocs;
        if allocs[source].unfit {
            return false;
        }
        let (Some(size), Some(freed)) = (allocs[source].disk_bytes, allocs[x].disk_bytes) else {
            return true;
        };
        let mut asked = self.asked.borrow_mut();
        let file = asked.about(self.st, d);
        *(file.allowed.entry((x, source, written))).or_insert_with(|| {
            if file.refs.contains_key(&source) {
                return true;
            }
            let (Some(used), Some(refs)) = (file.uses.get(&source), file.refs.get(&x)) else {
                return false;
            };
            let waste = size.saturating_sub(used.blocks.saturating_mul(self.st.block_size));
            if waste == 0 {
                return true;
            }
            let (of, served) = (blocks(refs), common(refs, &used.own));
            u128::from(waste) * u128::from(of) <= u128::from(freed - written) * u128::from(served)
        })
    }

    /// The blocks of file `d` around `seg`, up to the first on either side
    /// without equal data in an allocation that it doesn't reference: just those
    /// of `seg` if some of them have none.
    pub fn stretch(&self, d: usize, seg: &Seg) -> (u64, u64) {
        let mut asked = self.asked.borrow_mut();
        let elsewhere = asked.about(self.st, d).elsewhere();
        let around = elsewhere.get(elsewhere.partition_point(|r| r.1 < seg.end()));
        match around {
            Some(&around) if around.0 <= seg.start => around,
            _ => (seg.start, seg.end()),
        }
    }
}

impl Asked {
    fn about(&mut self, st: &State, d: usize) -> &mut Known {
        let like = *(self.like.entry(d)).or_insert_with(|| {
            let facts = |f: usize| (st.files[f].compat, &st.files[f].segs, st.edges[f].all());
            let mut hasher = DefaultHasher::new();
            facts(d).hash(&mut hasher);
            let firsts = self.firsts.entry(hasher.finish()).or_default();
            let like = firsts.iter().copied().find(|&f| facts(f) == facts(d));
            like.unwrap_or_else(|| {
                firsts.push(d);
                d
            })
        });
        (self.files.entry(like)).or_insert_with(|| Known::new(st, like))
    }
}

impl Known {
    fn new(st: &State, d: usize) -> Known {
        let mut refs: HashMap<usize, Vec<(u64, u64)>> = HashMap::new();
        for seg in &st.files[d].segs {
            refs.entry(seg.alloc)
                .or_default()
                .push((seg.start, seg.end()));
        }
        Known {
            refs,
            uses: uses_of(st, d),
            allowed: HashMap::new(),
            elsewhere: None,
        }
    }

    /// The file's blocks with equal data in an allocation that they don't
    /// reference: sorted, disjoint ranges.
    fn elsewhere(&mut self) -> &[(u64, u64)] {
        self.elsewhere.get_or_insert_with(|| {
            let ranges = self.uses.iter().flat_map(|(alloc, used)| {
                let refs = self.refs.get(alloc).map_or(&[][..], Vec::as_slice);
                without(&used.own, refs)
            });
            merged(ranges.collect())
        })
    }
}

/// File `d`'s use for each allocation that it has equal data for.
fn uses_of(st: &State, d: usize) -> HashMap<usize, Use> {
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

/// How many blocks `few` and `many`, both sorted and disjoint, have in common.
/// Takes a search in `many` for each of `few`, as this is asked for all the
/// allocations of a file.
fn common(few: &[(u64, u64)], many: &[(u64, u64)]) -> u64 {
    let mut blocks = 0;
    for &(start, end) in few {
        let first = many.partition_point(|r| r.1 <= start);
        let within = many[first..].iter().take_while(|r| r.0 < end);
        blocks += within.map(|r| r.1.min(end) - r.0.max(start)).sum::<u64>();
    }
    blocks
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
