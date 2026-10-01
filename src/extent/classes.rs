//! Close witnessed equality before handing it to the planner. Weighted file
//! origins handle consistent translations; a sweep closes each common interval.
//! The sweep visits only active edges, never all files or all logical blocks.
use super::*;
use std::collections::{BTreeMap, BTreeSet};

/// origin(x) = origin(parent(x)) + weight(x). Union by size bounds find by
/// log F without extra mutable traversal state. Also used with zero weights
/// for the small active graphs reconstructed by the sweep.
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
        let mut offset = 0;
        while self.parent[x] != x {
            offset += self.weight[x];
            x = self.parent[x];
        }
        (x, offset)
    }
    /// Enforce origin(b) - origin(a) = delta. False means a periodic cycle,
    /// not a false equality: keep that evidence outside this coordinate map.
    fn join(&mut self, a: usize, b: usize, delta: i128) -> bool {
        let (a, ao) = self.find(a);
        let (b, bo) = self.find(b);
        if a == b {
            return bo - ao == delta;
        }
        let offset = delta + ao - bo;
        if self.size[a] >= self.size[b] {
            self.parent[b] = a;
            self.weight[b] = offset;
            self.size[a] += self.size[b];
        } else {
            self.parent[a] = b;
            self.weight[a] = -offset;
            self.size[b] += self.size[a];
        }
        true
    }
}
#[derive(Clone, Copy)]
struct Edge {
    a: usize,
    b: usize,
    start: i128,
    end: i128,
}

pub(super) fn emit(
    files: &[FileInfo],
    pairs: Vec<Pair>,
    options: Options,
    coverage: &mut Coverage,
    mut emit: impl FnMut(Candidate),
) {
    let ids: BTreeMap<_, _> = files.iter().enumerate().map(|(i, f)| (f.id, i)).collect();
    let mut origins = Origins::new(files.len());
    let mut aligned = Vec::new();
    let mut separate = Vec::new();
    let mut conflicts = Vec::new();
    let mut periodic = BTreeMap::<usize, usize>::new();
    for pair in pairs {
        let (a, b) = (ids[&pair.a.file], ids[&pair.b.file]);
        if a == b {
            *periodic.entry(a).or_default() += 1;
            separate.push(pair);
        } else if origins.join(a, b, i128::from(pair.a.offset) - i128::from(pair.b.offset)) {
            aligned.push((pair, a, b));
        } else {
            conflicts.push(a);
            coverage.counts.conflicting_alignments += 1;
            separate.push(pair);
        }
    }
    // Propagate ambiguity through the FINAL component, not just the two
    // endpoints: later unions may have added files whose opportunities depend
    // on the unclosed relation. Interacting periodic classes have the same limit.
    let mut uncertain: BTreeSet<_> = conflicts.into_iter().map(|f| origins.find(f).0).collect();
    for (f, count) in periodic {
        let root = origins.find(f).0;
        if count > 1 || origins.size[root] > 1 {
            uncertain.insert(root);
        }
    }
    for (i, f) in coverage.files.iter_mut().enumerate() {
        f.closure_uncertain = uncertain.contains(&origins.find(i).0);
    }
    let mut output = |candidate: Candidate| {
        coverage.counts.emitted_candidates += 1;
        coverage.counts.output_member_bytes +=
            u128::from(candidate.len_bytes()) * u128::from(candidate.member_count());
        emit(candidate);
    };
    for pair in separate {
        tiles_or_pair(pair, &mut output);
    }

    let bs = options.block_size;
    let mut full = BTreeMap::<usize, Vec<Edge>>::new();
    let mut tails = BTreeMap::<(usize, i128, u64), Vec<Edge>>::new();
    for (pair, a, b) in aligned {
        let (root, origin) = origins.find(a);
        let start = i128::from(pair.a.offset) + origin;
        let whole = pair.len / bs * bs;
        if whole != 0 {
            full.entry(root).or_default().push(Edge {
                a,
                b,
                start,
                end: start + i128::from(whole),
            });
        }
        let tail = pair.len % bs;
        if tail != 0 {
            let start = start + i128::from(whole);
            tails.entry((root, start, tail)).or_default().push(Edge {
                a,
                b,
                start,
                end: start + i128::from(tail),
            });
        }
    }
    for edges in full.into_values() {
        sweep(&edges, files, &origins, &mut output);
    }
    // EOF remainders never split full blocks or other EOF lengths. Each group
    // is one visible terminal block, processed once rather than byte by byte.
    for ((_, start, len), edges) in tails {
        connected(edges.iter(), start, len, files, &origins, &mut output);
    }
}

fn tiles_or_pair(pair: Pair, emit: &mut impl FnMut(Candidate)) {
    let distance = pair.b.offset.abs_diff(pair.a.offset);
    if pair.a.file != pair.b.file || pair.len < distance {
        emit(Candidate {
            members: Members::Explicit(vec![pair.a, pair.b]),
            len: pair.len,
        });
        return;
    }
    // Equality at distance d proves d-periodicity over [a, b+len).
    // Two residue slices cover that interval exactly, including its tail.
    let total = pair.len + distance;
    let (count, remainder) = (total / distance, total % distance);
    if remainder != 0 {
        emit(Candidate {
            members: Members::Tiles {
                first: pair.a,
                step: distance,
                count: count + 1,
            },
            len: remainder,
        });
    }
    if count >= 2 {
        emit(Candidate {
            members: Members::Tiles {
                first: FilePos {
                    offset: pair.a.offset + remainder,
                    ..pair.a
                },
                step: distance,
                count,
            },
            len: distance - remainder,
        });
    }
}

fn sweep(edges: &[Edge], files: &[FileInfo], origins: &Origins, emit: &mut impl FnMut(Candidate)) {
    let mut events = Vec::with_capacity(2 * edges.len());
    for (i, e) in edges.iter().enumerate() {
        events.push((e.start, true, i));
        events.push((e.end, false, i));
    }
    events.sort_unstable();
    let mut active = BTreeSet::new();
    let mut at = 0;
    while at < events.len() {
        let start = events[at].0;
        while at < events.len() && events[at].0 == start {
            let (_, begin, i) = events[at];
            if begin {
                active.insert(i);
            } else {
                active.remove(&i);
            }
            at += 1;
        }
        if let Some(&(end, _, _)) = events.get(at) {
            connected(
                active.iter().map(|&i| &edges[i]),
                start,
                (end - start) as u64,
                files,
                origins,
                emit,
            );
        }
    }
}

fn connected<'a>(
    edges: impl Iterator<Item = &'a Edge> + Clone,
    start: i128,
    len: u64,
    files: &[FileInfo],
    origins: &Origins,
    emit: &mut impl FnMut(Candidate),
) {
    let vertices: BTreeSet<_> = edges.clone().flat_map(|e| [e.a, e.b]).collect();
    let vertices: Vec<_> = vertices.into_iter().collect();
    let mut graph = Origins::new(vertices.len());
    for e in edges {
        let a = vertices.binary_search(&e.a).unwrap();
        let b = vertices.binary_search(&e.b).unwrap();
        graph.join(a, b, 0);
    }
    let mut groups = BTreeMap::<usize, Vec<FilePos>>::new();
    for (i, &file) in vertices.iter().enumerate() {
        let local = start - origins.find(file).1;
        let offset = u64::try_from(local).expect("active edge lies within its file");
        groups.entry(graph.find(i).0).or_default().push(FilePos {
            file: files[file].id,
            offset,
        });
    }
    for members in groups.into_values() {
        debug_assert!(members.len() >= 2);
        emit(Candidate {
            members: Members::Explicit(members),
            len,
        });
    }
}
