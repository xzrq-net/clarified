//! How the threads of a walk share its work and its fds.
//!
//! Work isn't divided up front, as no one knows where a tree is large. Each
//! thread goes depth-first through what it has ([`Crew::next`]), and gives some
//! away once another has nothing left ([`Crew::wants`]).
//!
//! Each open directory takes a [`Slot`] of the [`Fds`]. There are `shared` slots
//! for whoever comes first, and once they are taken, threads wait for one. If
//! all did, none would ever finish and give one back: so the last one goes on,
//! alone, with slots of its own, until there are shared ones again. That is a
//! walk on one thread, which needs as many as the tree is deep.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

/// The state stays whole if a thread panics, and the others are to end then.
pub(super) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn wait<'a, T>(condvar: &Condvar, guard: MutexGuard<'a, T>) -> MutexGuard<'a, T> {
    condvar.wait(guard).unwrap_or_else(PoisonError::into_inner)
}

/// The fds for open directories.
pub(super) struct Fds {
    shared: usize,
    open: AtomicUsize,
    /// Threads waiting for a slot: as in `state`, to be read without the lock.
    waiting: AtomicUsize,
    state: Mutex<FdState>,
    freed: Condvar,
}

#[derive(Default)]
struct FdState {
    /// Threads with work, whether or not they wait.
    working: usize,
    waiting: usize,
    /// A thread goes on beyond the shared slots.
    beyond: bool,
    stopped: bool,
}

/// The fd of an open directory: free again once this is dropped.
pub(super) struct Slot<'f>(&'f Fds);

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        let open = self.0.open.fetch_sub(1, SeqCst);
        // Either this sees a thread that begins to wait, or that sees the slot:
        // it looks once more after it is counted.
        if open <= self.0.shared && self.0.waiting.load(SeqCst) != 0 {
            drop(lock(&self.0.state));
            self.0.freed.notify_all();
        }
    }
}

/// What a thread has of the [`Fds`].
pub(super) struct Share<'f> {
    fds: &'f Fds,
    working: bool,
    /// It is the one that goes on beyond the shared slots.
    beyond: bool,
}

impl Fds {
    pub fn new(shared: usize) -> Fds {
        Fds {
            shared,
            open: AtomicUsize::new(0),
            waiting: AtomicUsize::new(0),
            state: Mutex::default(),
            freed: Condvar::new(),
        }
    }

    pub fn share(&self) -> Share<'_> {
        Share {
            fds: self,
            working: false,
            beyond: false,
        }
    }

    fn take_shared(&self) -> bool {
        let take = |open: usize| (open < self.shared).then_some(open + 1);
        self.open.try_update(SeqCst, SeqCst, take).is_ok()
    }

    /// Whether a shared slot is free.
    fn has_room(&self) -> bool {
        self.open.load(SeqCst) < self.shared
    }

    fn stop(&self) {
        lock(&self.state).stopped = true;
        self.freed.notify_all();
    }
}

impl<'f> Share<'f> {
    /// The thread has work from now on, or none (and holds no slot any more).
    fn set_working(&mut self, working: bool) {
        if self.working == working {
            return;
        }
        self.working = working;
        let mut state = lock(&self.fds.state);
        if working {
            state.working += 1;
            return;
        }
        state.working -= 1;
        if std::mem::take(&mut self.beyond) {
            state.beyond = false;
        }
        if state.waiting != 0 {
            // One of those may be the last now.
            self.fds.freed.notify_all();
        }
    }

    /// Waits for a slot to open a directory with; `None` if the walk was
    /// stopped.
    pub fn open(&mut self) -> Option<Slot<'f>> {
        debug_assert!(self.working);
        let fds = self.fds;
        if fds.take_shared() {
            if std::mem::take(&mut self.beyond) {
                lock(&fds.state).beyond = false;
            }
            return Some(Slot(fds));
        }
        if !self.beyond {
            let mut state = lock(&fds.state);
            state.waiting += 1;
            fds.waiting.store(state.waiting, SeqCst);
            let slot = loop {
                if state.stopped {
                    break None;
                }
                if fds.take_shared() {
                    break Some(Slot(fds));
                }
                if !state.beyond && state.waiting == state.working {
                    state.beyond = true;
                    self.beyond = true;
                    break None;
                }
                state = wait(&fds.freed, state);
            };
            state.waiting -= 1;
            fds.waiting.store(state.waiting, SeqCst);
            if !self.beyond {
                return slot;
            }
        }
        fds.open.fetch_add(1, SeqCst);
        Some(Slot(fds))
    }
}

/// The threads of a walk, and the jobs `J` that they have for each other.
pub(super) struct Crew<'f, J> {
    fds: &'f Fds,
    jobs: Mutex<Jobs<J>>,
    added: Condvar,
    ended: Condvar,
    /// Threads that wait for a job, less the jobs there are.
    wanted: AtomicUsize,
    stopped: AtomicBool,
}

struct Jobs<J> {
    queue: VecDeque<J>,
    idle: usize,
    working: usize,
    over: bool,
}

impl<J> Jobs<J> {
    fn wanted(&self) -> usize {
        self.idle.saturating_sub(self.queue.len())
    }
}

impl<'f, J> Crew<'f, J> {
    pub fn new(fds: &'f Fds, jobs: impl IntoIterator<Item = J>) -> Self {
        Crew {
            fds,
            jobs: Mutex::new(Jobs {
                queue: jobs.into_iter().collect(),
                idle: 0,
                working: 0,
                over: false,
            }),
            added: Condvar::new(),
            ended: Condvar::new(),
            wanted: AtomicUsize::new(0),
            stopped: AtomicBool::new(false),
        }
    }

    /// The next job, for a thread that is done with the one it had. `None` once
    /// all are done, and no thread can add another, or if the walk was stopped.
    pub fn next(&self, share: &mut Share<'_>) -> Option<J> {
        let was_working = share.working;
        share.set_working(false);
        let mut jobs = lock(&self.jobs);
        jobs.working -= usize::from(was_working);
        let job = loop {
            if jobs.over || self.is_stopped() {
                break None;
            }
            if let Some(job) = jobs.queue.pop_front() {
                jobs.working += 1;
                // The queue has one less for those that wait still.
                self.wanted.store(jobs.wanted(), SeqCst);
                break Some(job);
            }
            if jobs.working == 0 {
                jobs.over = true;
                self.added.notify_all();
                self.ended.notify_all();
                break None;
            }
            jobs.idle += 1;
            self.wanted.store(jobs.wanted(), SeqCst);
            jobs = wait(&self.added, jobs);
            jobs.idle -= 1;
            self.wanted.store(jobs.wanted(), SeqCst);
        };
        drop(jobs);
        share.set_working(job.is_some());
        job
    }

    /// Whether another thread has nothing to do, and could do something: not
    /// without fds.
    pub fn wants(&self) -> bool {
        self.wanted.load(SeqCst) != 0 && self.fds.has_room()
    }

    pub fn give(&self, job: J) {
        let mut jobs = lock(&self.jobs);
        jobs.queue.push_back(job);
        self.wanted.store(jobs.wanted(), SeqCst);
        drop(jobs);
        self.added.notify_one();
    }

    /// Lets every thread end as soon as it looks.
    pub fn stop(&self) {
        self.stopped.store(true, SeqCst);
        self.fds.stop();
        // So that none is between looking and waiting.
        drop(lock(&self.jobs));
        self.added.notify_all();
        self.ended.notify_all();
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped.load(SeqCst)
    }

    /// Waits until all jobs are done, or the walk is stopped, or `time` has
    /// passed; returns whether it is over.
    pub fn wait_for_end(&self, time: Duration) -> bool {
        let running = |jobs: &mut Jobs<J>| !jobs.over && !self.is_stopped();
        let (jobs, _) = (self.ended)
            .wait_timeout_while(lock(&self.jobs), time, running)
            .unwrap_or_else(PoisonError::into_inner);
        jobs.over || self.is_stopped()
    }
}

/// Stops the crew if the thread that holds this panics: the others would wait
/// for it.
pub(super) struct StopOnPanic<'a, 'f, J>(pub &'a Crew<'f, J>);

impl<J> Drop for StopOnPanic<'_, '_, J> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.stop();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::thread;

    use proptest::prelude::*;

    use super::*;

    /// A tree by its nodes' parents: node 0 is the root.
    struct Nodes(Vec<Vec<usize>>);

    impl Nodes {
        fn new(parents: &[usize]) -> Nodes {
            let mut children = vec![Vec::new(); parents.len() + 1];
            for (i, &parent) in parents.iter().enumerate() {
                children[parent].push(i + 1);
            }
            Nodes(children)
        }

        fn depth(&self, node: usize) -> usize {
            1 + (self.0[node].iter())
                .map(|&c| self.depth(c))
                .max()
                .unwrap_or(0)
        }
    }

    /// An open node, and children to go to.
    type Frame<'f> = (Arc<Slot<'f>>, Vec<usize>);

    /// Goes through the tree as the walk does, and returns how often each node
    /// was visited, and the most that were open at once.
    fn go(nodes: &Nodes, threads: usize, shared: usize) -> (Vec<usize>, usize) {
        enum Job<'f> {
            Root,
            Frame(Frame<'f>),
        }
        let fds = Fds::new(shared);
        let crew = Crew::new(&fds, [Job::Root]);
        let visits: Vec<AtomicUsize> = nodes.0.iter().map(|_| AtomicUsize::new(0)).collect();
        let most = AtomicUsize::new(0);
        let visit = |slot, node: usize| {
            visits[node].fetch_add(1, SeqCst);
            most.fetch_max(fds.open.load(SeqCst), SeqCst);
            thread::yield_now();
            (Arc::new(slot), nodes.0[node].clone())
        };
        thread::scope(|scope| {
            for _ in 0..threads {
                scope.spawn(|| {
                    let _stop = StopOnPanic(&crew);
                    let mut share = fds.share();
                    while let Some(job) = crew.next(&mut share) {
                        let mut stack = vec![match job {
                            Job::Root => visit(share.open().unwrap(), 0),
                            Job::Frame(frame) => frame,
                        }];
                        while let Some((_, children)) = stack.last_mut() {
                            if children.len() > 1 && crew.wants() {
                                let half = children.split_off(children.len() / 2);
                                let (slot, _) = stack.last().unwrap();
                                crew.give(Job::Frame((Arc::clone(slot), half)));
                                continue;
                            }
                            let Some(child) = children.pop() else {
                                stack.pop();
                                continue;
                            };
                            stack.push(visit(share.open().unwrap(), child));
                        }
                    }
                });
            }
            assert!(crew.wait_for_end(Duration::from_secs(60)), "stuck");
        });
        assert_eq!(fds.open.load(SeqCst), 0);
        let visits = visits.iter().map(|v| v.load(SeqCst)).collect();
        (visits, most.into_inner())
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        /// Whatever the shape, threads and fds, everything is done once, no
        /// thread waits forever, and no more is open than there are shared
        /// slots and levels.
        #[test]
        fn all_is_done_within_the_fds(
            // Each node's parent, some nodes back: from a chain to a star.
            back in prop::collection::vec(0usize..100, 1..300),
            reach in prop::sample::select(vec![1usize, 2, 3, 10, 100]),
            threads in 1usize..9,
            shared in 0usize..12,
        ) {
            let parents: Vec<usize> = (back.iter().enumerate())
                .map(|(i, b)| i - (b % reach).min(i))
                .collect();
            let nodes = Nodes::new(&parents);
            let (visits, most) = go(&nodes, threads, shared);
            prop_assert!(visits.iter().all(|&v| v == 1));
            let depth = nodes.depth(0);
            prop_assert!(most <= shared + depth, "{} open, {} deep", most, depth);
        }
    }

    fn wait_until(what: &str, is: impl Fn() -> bool) {
        let start = std::time::Instant::now();
        while !is() {
            assert!(start.elapsed() < Duration::from_secs(60), "{what}");
            thread::yield_now();
        }
    }

    /// One thread has the only slot, another waits for it, and two for a job.
    #[test]
    fn stopping_wakes_everyone() {
        let fds = Fds::new(1);
        let crew = Crew::new(&fds, [0, 1]);
        let took = AtomicBool::new(false);
        thread::scope(|scope| {
            let _stop = StopOnPanic(&crew);
            for _ in 0..4 {
                scope.spawn(|| {
                    let mut share = fds.share();
                    while crew.next(&mut share).is_some() {
                        let slot = share.open();
                        // The one that waits gets none.
                        let first = !took.swap(true, SeqCst);
                        assert_eq!(slot.is_some(), first);
                        wait_until("not stopped", || crew.is_stopped());
                        // Nor by this one's.
                        wait_until("still waits", || lock(&fds.state).waiting == 0);
                        drop(slot);
                    }
                });
            }
            wait_until("not all wait", || {
                lock(&crew.jobs).idle == 2 && lock(&fds.state).waiting == 1
            });
            assert!(!crew.wait_for_end(Duration::from_millis(5)));
            crew.stop();
            assert!(crew.wait_for_end(Duration::ZERO));
        });
    }

    /// A thread that still waits when another has got a job is wanted for more.
    #[test]
    fn those_left_waiting_are_known() {
        let fds = Fds::new(1);
        let crew = Crew::new(&fds, [0]);
        thread::scope(|scope| {
            let _stop = StopOnPanic(&crew);
            for _ in 0..3 {
                scope.spawn(|| {
                    let mut share = fds.share();
                    while crew.next(&mut share).is_some() {
                        wait_until("not stopped", || crew.is_stopped());
                    }
                });
            }
            wait_until("two wait", || crew.wanted.load(SeqCst) == 2);
            crew.give(1);
            wait_until("one waits", || {
                let jobs = lock(&crew.jobs);
                jobs.queue.is_empty() && jobs.idle == 1
            });
            assert!(crew.wants());
            crew.stop();
        });
    }
}
