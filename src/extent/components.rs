//! Sparse equality proofs. Direct labels make implication checks constant time;
//! merging smaller membership lists costs O(E log E) total relabeling.
use super::index::Seed;

#[derive(Clone, Copy)]
pub(super) struct Reach {
    pub left: u64,
    pub right: u64,
}
#[derive(Clone, Copy)]
struct Component {
    tail: usize,
    size: usize,
    reach: Reach,
    tainted: bool,
    pending_head: Option<usize>,
    pending_tail: Option<usize>,
}
struct Deferred {
    seed: Seed,
    next: Option<usize>,
}
pub(super) struct Components {
    label: Vec<usize>,
    next: Vec<Option<usize>>,
    groups: Vec<Component>,
    deferred: Vec<Deferred>,
}
impl Components {
    pub fn new(n: usize) -> Self {
        Self {
            label: (0..n).collect(),
            next: vec![None; n],
            deferred: Vec::new(),
            groups: (0..n)
                .map(|i| Component {
                    tail: i,
                    size: 1,
                    reach: Reach {
                        left: u64::MAX,
                        right: u64::MAX,
                    },
                    tainted: false,
                    pending_head: None,
                    pending_tail: None,
                })
                .collect(),
        }
    }
    pub fn implies(&self, a: usize, b: usize, min_size: u64) -> bool {
        let g = self.groups[self.label[a]];
        self.label[a] == self.label[b]
            && !g.tainted
            && u128::from(g.reach.left) + u128::from(g.reach.right) >= u128::from(min_size)
    }
    pub fn defer(&mut self, seed: Seed) {
        let root = self.label[seed.a];
        let at = self.deferred.len();
        self.deferred.push(Deferred { seed, next: None });
        if let Some(tail) = self.groups[root].pending_tail {
            self.deferred[tail].next = Some(at);
        } else {
            self.groups[root].pending_head = Some(at);
        }
        self.groups[root].pending_tail = Some(at);
    }
    pub fn invalidate(&mut self, node: usize, retry: &mut Vec<Seed>) {
        let root = self.label[node];
        self.groups[root].tainted = true;
        self.drain(root, retry);
    }
    pub fn join(&mut self, a: usize, b: usize, reach: Reach, retry: &mut Vec<Seed>) {
        let (mut big, mut small) = (self.label[a], self.label[b]);
        if big == small {
            return;
        }
        if self.groups[big].size < self.groups[small].size {
            std::mem::swap(&mut big, &mut small);
        }
        let (mut large, little) = (self.groups[big], self.groups[small]);
        let mut member = Some(small);
        while let Some(i) = member {
            self.label[i] = big;
            member = self.next[i];
        }
        self.next[large.tail] = Some(small);
        large.tail = little.tail;
        large.size += little.size;
        large.reach = Reach {
            left: large.reach.left.min(little.reach.left).min(reach.left),
            right: large.reach.right.min(little.reach.right).min(reach.right),
        };
        large.tainted |= little.tainted;
        if let Some(head) = little.pending_head {
            if let Some(tail) = large.pending_tail {
                self.deferred[tail].next = Some(head);
            } else {
                large.pending_head = Some(head);
            }
            large.pending_tail = little.pending_tail;
        }
        self.groups[big] = large;
        if large.tainted {
            self.drain(big, retry);
        }
    }
    fn drain(&mut self, root: usize, retry: &mut Vec<Seed>) {
        let mut pending = self.groups[root].pending_head.take();
        self.groups[root].pending_tail = None;
        while let Some(i) = pending {
            retry.push(self.deferred[i].seed);
            pending = self.deferred[i].next;
        }
    }
}
