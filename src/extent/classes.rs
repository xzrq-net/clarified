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
///
/// Classes may have `room` members in all; returns how many didn't fit, up to
/// where none can.
pub(super) fn emit(
    files: &[FileInfo],
    matches: Vec<Match>,
    block_size: u64,
    room: usize,
    emit: impl FnMut(Candidate),
) -> u64 {
    let mut out = Emitter {
        files,
        block_size,
        room,
        dropped: 0,
        emit,
    };
    // Every class takes room, or ends this.
    let _ = close(files, matches, &mut out);
    out.dropped
}

/// Hands out classes while they fit.
struct Emitter<'a, F> {
    files: &'a [FileInfo],
    block_size: u64,
    room: usize,
    dropped: u64,
    emit: F,
}

/// No further class can fit.
struct Full;

impl<F: FnMut(Candidate)> Emitter<'_, F> {
    /// The class of `blocks` blocks from each (file, block) of `members`.
    fn class(
        &mut self,
        members: impl ExactSizeIterator<Item = (usize, u64)>,
        blocks: u64,
    ) -> Result<(), Full> {
        let Some(room) = self.room.checked_sub(members.len()) else {
            self.dropped += 1;
            return if self.room < 2 { Err(Full) } else { Ok(()) };
        };
        self.room = room;
        let mut len = blocks * self.block_size;
        let members = members
            .map(|(f, block)| {
                let offset = block * self.block_size;
                len = len.min(self.files[f].size - offset);
                FilePos {
                    file: self.files[f].id,
                    offset,
                }
            })
            .collect();
        (self.emit)(Candidate { members, len });
        Ok(())
    }
}

fn close(
    files: &[FileInfo],
    mut matches: Vec<Match>,
    out: &mut Emitter<'_, impl FnMut(Candidate)>,
) -> Result<(), Full> {
    let block_size = out.block_size;
    matches.sort_by_key(|m| (Reverse(m.equal), m.a, m.b, m.delta));
    let mut origins = Origins::new(files.len());
    let (aligned, separate): (Vec<Match>, Vec<Match>) = (matches.into_iter())
        .partition(|m| m.a != m.b && origins.join(m.a, m.b, -i128::from(m.delta)));
    for m in separate {
        for s in &m.segments {
            let (at_a, at_b) = (s.start, s.start.wrapping_add_signed(m.delta));
            out.class([(m.a, at_a), (m.b, at_b)].into_iter(), s.end - s.start)?;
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
    let mut groups = Groups::new(files.len());
    for edges in full.into_values().chain(tails.into_values()) {
        sweep(&edges, &mut groups, |members, start, end| {
            let at = |&(_, f): &(usize, usize)| (f, (start - origins.find(f).1) as u64);
            out.class(members.iter().map(at), (end - start) as u64)
        })?;
    }
    Ok(())
}

/// Between each two consecutive ends of `edges`, the groups of files that
/// the edges there connect, as [`Groups`] has them. Ends are whole blocks, so
/// the edges visited in all are at most the blocks the walk found equal:
/// [`STEPS_PER_BLOCK`] bounds this too.
///
/// Neighbouring ranges can have the same groups, when an edge that ends or
/// starts between them connects files that others connect anyway. They stay
/// apart: the planner groups the members of a run by where their extents are
/// cut, up to a limit of different ways, so what it finds in one long run isn't
/// always what it finds in its parts.
fn sweep(
    edges: &[Edge],
    groups: &mut Groups,
    mut emit: impl FnMut(&[(usize, usize)], i128, i128) -> Result<(), Full>,
) -> Result<(), Full> {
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
            let connected = groups.connected(active.iter().map(|&i| (edges[i].a, edges[i].b)));
            for members in connected {
                emit(members, here[0].0, next[0].0)?;
            }
        }
    }
    Ok(())
}

/// Finds connected files, over and over: kept, so as not to allocate for each
/// range of a sweep.
struct Groups {
    /// Each file's own index, but while files are being connected, that of a
    /// lower or equal file of its group.
    parent: Vec<usize>,
    /// (lowest file of its group, file), sorted.
    members: Vec<(usize, usize)>,
}

impl Groups {
    fn new(files: usize) -> Groups {
        Groups {
            parent: (0..files).collect(),
            members: Vec::new(),
        }
    }

    /// The groups that `pairs` connect, by their lowest files.
    fn connected(
        &mut self,
        pairs: impl Iterator<Item = (usize, usize)>,
    ) -> impl Iterator<Item = &[(usize, usize)]> {
        self.members.clear();
        for (a, b) in pairs {
            self.members.extend([(0, a), (0, b)]);
            let (a, b) = (self.lowest(a), self.lowest(b));
            self.parent[a.max(b)] = a.min(b);
        }
        for i in 0..self.members.len() {
            self.members[i].0 = self.lowest(self.members[i].1);
        }
        for &(_, file) in &self.members {
            self.parent[file] = file;
        }
        self.members.sort_unstable();
        self.members.dedup();
        self.members.chunk_by(|x, y| x.0 == y.0)
    }

    /// The lowest file connected to `x` so far; halves the way there.
    fn lowest(&mut self, mut x: usize) -> usize {
        while self.parent[x] != x {
            self.parent[x] = self.parent[self.parent[x]];
            x = self.parent[x];
        }
        x
    }
}
