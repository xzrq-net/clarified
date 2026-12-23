//! Threads that work ahead of the walk. They only ever look at things
//! ([`super::look`]); the walk takes what they found in its own order, so
//! what it does with it doesn't depend on their timing.

use std::any::Any;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};

use super::classify::Rules;

/// Looking is system calls that wait for metadata, or, once that is cached,
/// contend for the filesystem's trees: a few threads do.
pub(super) const THREADS: usize = 4;
/// Tasks queued before those already taken are weeded out.
const WEED: usize = 1024;

type Work<T> = Box<dyn FnOnce(&Rules) -> T + Send>;

enum State<T> {
    Waiting(Work<T>),
    Running,
    Done(T),
    Panicked(Box<dyn Any + Send>),
    Taken,
}

struct Slot<T> {
    state: Mutex<State<T>>,
    done: Condvar,
}

impl<T> Slot<T> {
    fn lock(&self) -> MutexGuard<'_, State<T>> {
        self.state.lock().expect("no panic while the state is held")
    }

    /// The work, if nobody has started it.
    fn start(&self) -> Option<Work<T>> {
        let mut state = self.lock();
        match std::mem::replace(&mut *state, State::Running) {
            State::Waiting(work) => Some(work),
            other => {
                *state = other;
                None
            }
        }
    }
}

trait Task: Send + Sync {
    fn run(&self, rules: &Rules);
    fn is_waiting(&self) -> bool;
}

impl<T: Send> Task for Slot<T> {
    fn run(&self, rules: &Rules) {
        let Some(work) = self.start() else { return };
        let done = match catch_unwind(AssertUnwindSafe(|| work(rules))) {
            Ok(result) => State::Done(result),
            Err(panic) => State::Panicked(panic),
        };
        *self.lock() = done;
        self.done.notify_one();
    }

    fn is_waiting(&self) -> bool {
        matches!(*self.lock(), State::Waiting(_))
    }
}

/// Work that may have been done by the time its result is needed.
pub(super) struct Later<T>(Arc<Slot<T>>);

impl<T> Later<T> {
    /// The result: waited for if a thread is at it, and worked out here if
    /// none has started.
    pub fn get(self, rules: &Rules) -> T {
        if let Some(work) = self.0.start() {
            return work(rules);
        }
        let mut state = self.0.lock();
        loop {
            match std::mem::replace(&mut *state, State::Taken) {
                State::Done(result) => return result,
                State::Panicked(panic) => {
                    drop(state);
                    resume_unwind(panic);
                }
                running => {
                    *state = running;
                    state = (self.0.done.wait(state)).expect("no panic while the state is held");
                }
            }
        }
    }
}

struct Queue {
    /// The most urgent last.
    tasks: Vec<Arc<dyn Task>>,
    stop: bool,
}

struct Shared {
    rules: Arc<Rules>,
    queue: Mutex<Queue>,
    wake: Condvar,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().expect("no panic while the queue is held")
    }

    fn work(&self) {
        loop {
            let mut queue = self.lock();
            let task = loop {
                if queue.stop {
                    return;
                }
                match queue.tasks.pop() {
                    Some(task) => break task,
                    None => {
                        queue = (self.wake.wait(queue)).expect("no panic while the queue is held");
                    }
                }
            };
            drop(queue);
            task.run(&self.rules);
        }
    }
}

/// The threads. They take the credentials of the one that starts them, and
/// end when this is dropped, after the task each is at.
pub(super) struct Ahead {
    shared: Arc<Shared>,
    threads: Vec<JoinHandle<()>>,
}

impl Ahead {
    /// `None` if no thread can be started.
    pub fn new(rules: Arc<Rules>) -> Option<Ahead> {
        let shared = Arc::new(Shared {
            rules,
            queue: Mutex::new(Queue {
                tasks: Vec::new(),
                stop: false,
            }),
            wake: Condvar::new(),
        });
        let threads: Vec<_> = (0..THREADS)
            .map_while(|_| {
                let shared = Arc::clone(&shared);
                thread::Builder::new().spawn(move || shared.work()).ok()
            })
            .collect();
        (!threads.is_empty()).then_some(Ahead { shared, threads })
    }

    pub fn rules(&self) -> &Rules {
        &self.shared.rules
    }

    /// Queues `work`, before all that is queued already: the walk is
    /// depth-first, so it needs last what it came by first.
    pub fn submit<T: Send + 'static>(
        &self,
        work: impl FnOnce(&Rules) -> T + Send + 'static,
    ) -> Later<T> {
        let slot = Arc::new(Slot {
            state: Mutex::new(State::Waiting(Box::new(work))),
            done: Condvar::new(),
        });
        let mut queue = self.shared.lock();
        if queue.tasks.len() >= WEED {
            queue.tasks.retain(|task| task.is_waiting());
        }
        queue.tasks.push(Arc::clone(&slot) as Arc<dyn Task>);
        self.shared.wake.notify_one();
        Later(slot)
    }
}

impl Drop for Ahead {
    fn drop(&mut self) {
        let mut queue = self.shared.lock();
        queue.stop = true;
        queue.tasks.clear();
        drop(queue);
        self.shared.wake.notify_all();
        for thread in self.threads.drain(..) {
            // Tasks' panics are caught, and passed on by `Later::get`.
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ahead() -> (Arc<Rules>, Ahead) {
        let rules = Arc::new(Rules::default());
        let ahead = Ahead::new(Arc::clone(&rules)).unwrap();
        (rules, ahead)
    }

    #[test]
    fn every_result_arrives_whoever_works_it_out() {
        let (rules, ahead) = ahead();
        // More than `WEED`, taken oldest first: mostly not started yet.
        let later: Vec<_> = (0..3000).map(|i| ahead.submit(move |_| i)).collect();
        for (i, later) in later.into_iter().enumerate() {
            assert_eq!(later.get(&rules), i);
        }
    }

    #[test]
    fn panics_reach_the_one_who_asks() {
        let (rules, ahead) = ahead();
        let (started, wait) = std::sync::mpsc::channel();
        let later = ahead.submit(move |_| {
            started.send(()).unwrap();
            panic!("work")
        });
        wait.recv().unwrap();
        let got = catch_unwind(AssertUnwindSafe(|| -> () { later.get(&rules) }));
        assert_eq!(got.unwrap_err().downcast_ref(), Some(&"work"));
        assert_eq!(ahead.submit(|_| 7).get(&rules), 7);
    }

    #[test]
    fn unclaimed_work_is_dropped() {
        let (_, ahead) = ahead();
        let token = Arc::new(());
        for _ in 0..100 {
            let token = Arc::clone(&token);
            let _ = ahead.submit(move |_| drop(token));
        }
        drop(ahead);
        assert_eq!(Arc::strong_count(&token), 1);
    }
}
