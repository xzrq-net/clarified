//! A few threads for work on files.

use std::collections::BTreeMap;
use std::io;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Duration;

/// Work on files is system calls on btrfs metadata: bound by the CPU when that
/// is cached, else by seeks or the device's latency. More threads than this
/// mostly contend in the kernel (docs/design.md "Pipeline", Threads).
pub(super) const THREADS: usize = 4;

/// How long [`in_order`] waits for a result before it calls `step` anyway.
const TICK: Duration = Duration::from_millis(50);

/// Items taken at most before an unfinished one's result has been passed on:
/// results wait in memory for those before them.
const AHEAD: usize = 16 * THREADS;

/// The items left to take, and how many results have been passed on.
struct Feed<I> {
    items: I,
    taken: usize,
    passed_on: usize,
    /// No more are taken: they ran out, or a thread panicked.
    closed: bool,
}

struct Gate<I> {
    feed: Mutex<Feed<I>>,
    moved: Condvar,
}

impl<I: Iterator> Gate<I> {
    /// Also after a panic in the iterator, which leaves the feed closed or
    /// usable.
    fn lock(&self) -> MutexGuard<'_, Feed<I>> {
        self.feed.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The next item and its number, once it isn't too far ahead.
    fn take(&self) -> Option<(usize, I::Item)> {
        let mut feed = self.lock();
        while !feed.closed && feed.taken >= feed.passed_on + AHEAD {
            feed = (self.moved.wait(feed)).unwrap_or_else(PoisonError::into_inner);
        }
        if feed.closed {
            return None;
        }
        let Some(item) = feed.items.next() else {
            feed.closed = true;
            self.moved.notify_all();
            return None;
        };
        let i = feed.taken;
        feed.taken += 1;
        Some((i, item))
    }

    fn passed_on(&self) {
        self.lock().passed_on += 1;
        self.moved.notify_all();
    }
}

/// Lets waiting threads go when the one that holds this panics: its item never
/// comes.
struct CloseOnPanic<'a, I: Iterator>(&'a Gate<I>);

impl<I: Iterator> Drop for CloseOnPanic<'_, I> {
    fn drop(&mut self) {
        if thread::panicking() {
            self.0.lock().closed = true;
            self.0.moved.notify_all();
        }
    }
}

/// Runs `work` on each of `items` on [`THREADS`] threads, and `step` on this
/// one: with each result, in the order of `items`, and with `None` while the
/// next one isn't there yet, at least every [`TICK`]. An item is taken from
/// the iterator when a thread is free for it, up to [`AHEAD`] ahead. Fails,
/// with nothing run, if no thread can be started; makes do with fewer if some
/// can't.
pub(super) fn in_order<I: Iterator + Send, R: Send>(
    items: I,
    work: impl Fn(I::Item) -> R + Sync,
    mut step: impl FnMut(Option<R>),
) -> io::Result<()> {
    let gate = Gate {
        feed: Mutex::new(Feed {
            items,
            taken: 0,
            passed_on: 0,
            closed: false,
        }),
        moved: Condvar::new(),
    };
    let (gate, work) = (&gate, &work);
    let (done, results) = mpsc::channel();
    thread::scope(move |scope| {
        for started in 0..THREADS {
            let done = done.clone();
            let run = move || {
                let _close = CloseOnPanic(gate);
                while let Some((i, item)) = gate.take() {
                    if done.send((i, work(item))).is_err() {
                        return;
                    }
                }
            };
            match thread::Builder::new().spawn_scoped(scope, run) {
                Err(error) if started == 0 => return Err(error),
                Err(_) => break,
                Ok(_) => {}
            }
        }
        drop(done);
        let _close = CloseOnPanic(gate);
        let mut early = BTreeMap::new();
        let mut next = 0;
        loop {
            match results.recv_timeout(TICK) {
                Ok((i, result)) => {
                    early.insert(i, result);
                    if i != next {
                        step(None);
                    }
                    while let Some(result) = early.remove(&next) {
                        step(Some(result));
                        next += 1;
                        gate.passed_on();
                    }
                }
                Err(RecvTimeoutError::Timeout) => step(None),
                Err(RecvTimeoutError::Disconnected) => return Ok(()),
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Instant;

    use super::*;

    #[test]
    fn results_come_in_the_order_of_the_items() {
        let work = |i: u64| {
            // The first is the slowest.
            thread::sleep(Duration::from_millis(if i == 0 { 120 } else { i % 3 }));
            i * 2
        };
        let (mut results, mut ticks) = (Vec::new(), 0);
        in_order(0..50, work, |result| match result {
            Some(result) => results.push(result),
            None => ticks += 1,
        })
        .unwrap();
        assert_eq!(results, (0..50).map(|i| i * 2).collect::<Vec<_>>());
        assert!(ticks >= 1);
    }

    /// `step` is called (and can end the work) also while a slow item holds
    /// back the results of a steady stream of quick ones.
    #[test]
    fn a_slow_item_does_not_hold_back_step() {
        let stop = AtomicBool::new(false);
        let started = Instant::now();
        let work = |i: u64| {
            while i == 0 && !stop.load(Ordering::SeqCst) {
                assert!(started.elapsed() < Duration::from_secs(10), "never stopped");
                thread::sleep(Duration::from_millis(1));
            }
            thread::sleep(Duration::from_millis(1));
        };
        let items = (0..).take_while(|_| !stop.load(Ordering::SeqCst));
        in_order(items, work, |_| stop.store(true, Ordering::SeqCst)).unwrap();
    }

    #[test]
    fn a_panic_ends_the_work() {
        let worked = AtomicUsize::new(0);
        let work = |_| {
            worked.fetch_add(1, Ordering::SeqCst);
            thread::sleep(Duration::from_millis(1));
        };
        let run = || in_order(0..100_000, work, |_| panic!("step"));
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)).is_err());
        assert!(worked.load(Ordering::SeqCst) < 1000);

        let work = |i| assert_ne!(i, 7, "work");
        let run = || in_order(0..100, work, |_| {});
        assert!(std::panic::catch_unwind(run).is_err());
    }

    /// Results that can't be passed on yet are few, however long the first
    /// takes; and a panic doesn't leave threads waiting for it.
    #[test]
    fn a_slow_item_bounds_what_is_taken() {
        let taken = AtomicUsize::new(0);
        let release = AtomicBool::new(false);
        let work = |i: usize| {
            taken.fetch_add(1, Ordering::SeqCst);
            while i == 0 && !release.load(Ordering::SeqCst) {
                thread::sleep(Duration::from_millis(1));
            }
        };
        let (mut ticks, mut passed_on) = (0, 0);
        in_order(0..1000, work, |result| {
            passed_on += usize::from(result.is_some());
            if passed_on == 0 {
                assert!(taken.load(Ordering::SeqCst) <= AHEAD);
                ticks += 1;
                // Long after the others could take no more.
                release.store(ticks > AHEAD + 3, Ordering::SeqCst);
            }
        })
        .unwrap();
        assert_eq!(passed_on, 1000);

        let work = |i: usize| {
            if i == 0 {
                thread::sleep(Duration::from_millis(50));
                panic!("work");
            }
        };
        let run = || in_order(0..1000, work, |_| {});
        assert!(std::panic::catch_unwind(run).is_err());
    }
}
