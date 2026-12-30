//! How the threads of a walk share its work.
//!
//! Work isn't divided up front, as no one knows where a tree is large. Each
//! thread goes depth-first through what it has ([`Crew::next`]), and gives some
//! away once another has nothing left ([`Crew::wants`]). Fewer of the jobs given wait
//! to be taken than there are threads: of those that see one wanted, each gives one
//! before it looks again.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

/// The state stays whole if a thread panics, and the others are to end then.
pub(super) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The threads of a walk, and the jobs `J` that they have for each other.
pub(super) struct Crew<J> {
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

impl<J> Crew<J> {
    pub fn new(jobs: impl IntoIterator<Item = J>) -> Self {
        Crew {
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

    /// The next job, for a thread that is done with the one it `had`, if any.
    /// `None` once all are done, and no thread can add another, or if the walk was
    /// stopped.
    pub fn next(&self, had: bool) -> Option<J> {
        let mut jobs = lock(&self.jobs);
        jobs.working -= usize::from(had);
        loop {
            if jobs.over || self.is_stopped() {
                return None;
            }
            if let Some(job) = jobs.queue.pop_front() {
                jobs.working += 1;
                // The queue has one less for those that wait still.
                self.wanted.store(jobs.wanted(), SeqCst);
                return Some(job);
            }
            if jobs.working == 0 {
                jobs.over = true;
                self.added.notify_all();
                self.ended.notify_all();
                return None;
            }
            jobs.idle += 1;
            self.wanted.store(jobs.wanted(), SeqCst);
            jobs = (self.added.wait(jobs)).unwrap_or_else(PoisonError::into_inner);
            jobs.idle -= 1;
            self.wanted.store(jobs.wanted(), SeqCst);
        }
    }

    /// Whether another thread has nothing to do.
    pub fn wants(&self) -> bool {
        self.wanted.load(SeqCst) != 0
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
pub(super) struct StopOnPanic<'a, J>(pub &'a Crew<J>);

impl<J> Drop for StopOnPanic<'_, J> {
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

    /// Counts itself while it is there, as the fd of an open directory.
    struct Open<'c>(&'c AtomicUsize);

    impl Drop for Open<'_> {
        fn drop(&mut self) {
            self.0.fetch_sub(1, SeqCst);
        }
    }

    /// An open node, and children to go to.
    type Frame<'c> = (Arc<Open<'c>>, Vec<usize>);

    /// Goes through the tree as the walk does, and returns how often each node
    /// was visited, and the most that were open at once.
    fn go(nodes: &Nodes, threads: usize) -> (Vec<usize>, usize) {
        enum Job<'c> {
            Root,
            Frame(Frame<'c>),
        }
        // Before the crew, whose jobs have it.
        let open = &AtomicUsize::new(0);
        let crew = Crew::new([Job::Root]);
        let visits: Vec<AtomicUsize> = nodes.0.iter().map(|_| AtomicUsize::new(0)).collect();
        let most = AtomicUsize::new(0);
        let visit = |node: usize| {
            visits[node].fetch_add(1, SeqCst);
            most.fetch_max(open.fetch_add(1, SeqCst) + 1, SeqCst);
            thread::yield_now();
            (Arc::new(Open(open)), nodes.0[node].clone())
        };
        thread::scope(|scope| {
            for _ in 0..threads {
                scope.spawn(|| {
                    let _stop = StopOnPanic(&crew);
                    let mut had = false;
                    while let Some(job) = crew.next(had) {
                        had = true;
                        let mut stack = vec![match job {
                            Job::Root => visit(0),
                            Job::Frame(frame) => frame,
                        }];
                        while !stack.is_empty() {
                            if stack.len() > 1 && crew.wants() {
                                crew.give(Job::Frame(stack.remove(0)));
                            }
                            let (open, children) = stack.last_mut().unwrap();
                            if children.len() > 1 && crew.wants() {
                                let half = children.split_off(children.len() / 2);
                                crew.give(Job::Frame((Arc::clone(open), half)));
                                continue;
                            }
                            let Some(child) = children.pop() else {
                                stack.pop();
                                continue;
                            };
                            stack.push(visit(child));
                        }
                    }
                });
            }
            assert!(crew.wait_for_end(Duration::from_secs(60)), "stuck");
        });
        assert_eq!(open.load(SeqCst), 0);
        let visits = visits.iter().map(|v| v.load(SeqCst)).collect();
        (visits, most.into_inner())
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        /// Whatever the shape and threads, everything is done once, no thread waits
        /// forever, and no more is open than the levels for each thread, and one
        /// each to give away.
        #[test]
        fn all_is_done_within_the_fds(
            // Each node's parent, some nodes back: from a chain to a star.
            back in prop::collection::vec(0usize..100, 1..300),
            reach in prop::sample::select(vec![1usize, 2, 3, 10, 100]),
            threads in 1usize..9,
        ) {
            let parents: Vec<usize> = (back.iter().enumerate())
                .map(|(i, b)| i - (b % reach).min(i))
                .collect();
            let nodes = Nodes::new(&parents);
            let (visits, most) = go(&nodes, threads);
            prop_assert!(visits.iter().all(|&v| v == 1));
            let depth = nodes.depth(0);
            prop_assert!(most <= threads * (depth + 1), "{} open, {} deep", most, depth);
        }
    }

    fn wait_until(what: &str, is: impl Fn() -> bool) {
        let start = std::time::Instant::now();
        while !is() {
            assert!(start.elapsed() < Duration::from_secs(60), "{what}");
            thread::yield_now();
        }
    }

    /// Two threads have a job each, and two wait for one.
    #[test]
    fn stopping_wakes_everyone() {
        let crew = Crew::new([0, 1]);
        thread::scope(|scope| {
            let _stop = StopOnPanic(&crew);
            for _ in 0..4 {
                scope.spawn(|| {
                    let mut had = false;
                    while crew.next(had).is_some() {
                        had = true;
                        wait_until("not stopped", || crew.is_stopped());
                    }
                });
            }
            wait_until("not all wait", || lock(&crew.jobs).idle == 2);
            assert!(!crew.wait_for_end(Duration::from_millis(5)));
            crew.stop();
            assert!(crew.wait_for_end(Duration::ZERO));
        });
    }

    /// A thread that still waits when another has got a job is wanted for more.
    #[test]
    fn those_left_waiting_are_known() {
        let crew = Crew::new([0]);
        thread::scope(|scope| {
            let _stop = StopOnPanic(&crew);
            for _ in 0..3 {
                scope.spawn(|| {
                    let mut had = false;
                    while crew.next(had).is_some() {
                        had = true;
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
