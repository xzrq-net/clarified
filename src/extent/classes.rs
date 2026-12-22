//! Closing pairwise matches into classes. The planner pairs files only within
//! a class, so if A = B and B = C over a range, all three should be members of
//! one class there. ([`emit`] says when they aren't.)
use super::walk::Match;
use super::*;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

/// Files joined by matches, each with its position relative to the others:
/// a union-find where `origin(x) = origin(parent(x)) + weight(x)`. Union by
/// size bounds `find`. In `i128`: a chain of files adds up offsets that each
/// take most of an `i64`.
struct Origins {
    parent: Vec<usize>,
    size: Vec<usize>,
    weight: Vec<i128>,
}

impl Origins {
    fn new(n: usize) -> Self {
        Self {
            parent: (0..n).collect(),
            size: vec![1; n],
            weight: vec![0; n],
        }
    }

    fn find(&self, mut x: usize) -> (usize, i128) {
        let mut origin = 0;
        while self.parent[x] != x {
            origin += self.weight[x];
            x = self.parent[x];
        }
        (x, origin)
    }

    /// Makes `origin(b) - origin(a) = delta`, or returns whether it is
    /// already so if the two are joined.
    fn join(&mut self, a: usize, b: usize, delta: i128) -> bool {
        let ((a, ao), (b, bo)) = (self.find(a), self.find(b));
        if a == b {
            return bo - ao == delta;
        }
        let weight = delta + ao - bo;
        let (child, parent, weight) = if self.size[a] >= self.size[b] {
            (b, a, weight)
        } else {
            (a, b, -weight)
        };
        self.parent[child] = parent;
        self.weight[child] = weight;
        self.size[parent] += self.size[child];
        true
    }
}

/// An equal range between two files, in its component's coordinates.
struct Edge {
    a: usize,
    b: usize,
    start: i128,
    end: i128,
}

/// The largest matches decide how files line up. Those consistent with that
/// are closed into classes; the rest (a file matching itself, or another
/// file at a second offset) are classes of two.
pub(super) fn emit(
    files: &[FileInfo],
    mut matches: Vec<Match>,
    block_size: u64,
    mut emit: impl FnMut(Candidate),
) {
    matches.sort_by_key(|m| (Reverse(m.equal), m.a, m.b, m.delta));
    let mut origins = Origins::new(files.len());
    let (aligned, separate): (Vec<Match>, Vec<Match>) = (matches.into_iter())
        .partition(|m| m.a != m.b && origins.join(m.a, m.b, -i128::from(m.delta)));
    for m in &separate {
        for s in &m.segments {
            let (at_a, at_b) = (s.start, s.start.wrapping_add_signed(m.delta));
            emit(candidate(
                files,
                block_size,
                [(m.a, at_a), (m.b, at_b)],
                s.end - s.start,
            ));
        }
    }
    // Blocks and partial blocks at EOF apart: only the latter's ranges may
    // have a partial length, and only equal ones are equal content.
    let mut full: BTreeMap<usize, Vec<Edge>> = BTreeMap::new();
    let mut tails: BTreeMap<(usize, i128, u64), Vec<Edge>> = BTreeMap::new();
    for m in aligned {
        let (root, origin) = origins.find(m.a);
        let (a, b) = (m.a, m.b);
        for s in m.segments {
            let (start, end) = (i128::from(s.start) + origin, i128::from(s.end) + origin);
            let last = visible(files[a].size, s.end - 1, block_size);
            let whole = if last == block_size { end } else { end - 1 };
            if start < whole {
                let edges = full.entry(root).or_default();
                edges.push(Edge {
                    a,
                    b,
                    start,
                    end: whole,
                });
            }
            if whole < end {
                let edges = tails.entry((root, whole, last)).or_default();
                edges.push(Edge {
                    a,
                    b,
                    start: whole,
                    end,
                });
            }
        }
    }
    let at = |file: usize, at: i128| (file, (at - origins.find(file).1) as u64);
    for edges in full.into_values().chain(tails.into_values()) {
        sweep(&edges, |members, start, end| {
            let members = members.iter().map(|&f| at(f, start));
            emit(candidate(files, block_size, members, (end - start) as u64));
        });
    }
}

/// The class of `blocks` blocks from each (file, block) of `members`.
fn candidate(
    files: &[FileInfo],
    block_size: u64,
    members: impl IntoIterator<Item = (usize, u64)>,
    blocks: u64,
) -> Candidate {
    let mut len = blocks * block_size;
    let members = (members.into_iter())
        .map(|(f, block)| {
            let offset = block * block_size;
            len = len.min(files[f].size - offset);
            FilePos {
                file: files[f].id,
                offset,
            }
        })
        .collect();
    Candidate { members, len }
}

/// Between each two consecutive ends of `edges`, the groups of files that
/// the edges there connect. Ends are whole blocks, so the edges visited in all
/// are at most the blocks the walk found equal: [`STEPS_PER_BLOCK`] bounds this
/// too.
fn sweep(edges: &[Edge], mut emit: impl FnMut(&[usize], i128, i128)) {
    let mut events: Vec<(i128, bool, usize)> = (edges.iter().enumerate())
        .flat_map(|(i, e)| [(e.start, true, i), (e.end, false, i)])
        .collect();
    events.sort_unstable();
    let mut active = BTreeSet::new();
    let mut events = events.chunk_by(|x, y| x.0 == y.0).peekable();
    while let Some(here) = events.next() {
        for &(_, begins, i) in here {
            if begins {
                active.insert(i);
            } else {
                active.remove(&i);
            }
        }
        if let Some(next) = events.peek() {
            for members in connected(active.iter().map(|&i| &edges[i])) {
                emit(&members, here[0].0, next[0].0);
            }
        }
    }
}

fn connected<'a>(edges: impl Iterator<Item = &'a Edge> + Clone) -> Vec<Vec<usize>> {
    let files: BTreeSet<usize> = edges.clone().flat_map(|e| [e.a, e.b]).collect();
    let files: Vec<usize> = files.into_iter().collect();
    let position = |f| files.binary_search(&f).expect("an edge's file");
    let mut joined = Origins::new(files.len());
    for e in edges {
        joined.join(position(e.a), position(e.b), 0);
    }
    let mut groups: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (i, &f) in files.iter().enumerate() {
        groups.entry(joined.find(i).0).or_default().push(f);
    }
    groups.into_values().collect()
}
