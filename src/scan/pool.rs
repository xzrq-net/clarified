//! A few threads for work on files and metadata.

use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Condvar, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use crate::THREADS;

/// How long [`unordered`] waits for a result before it calls `step` anyway.
const TICK: Duration = Duration::from_millis(50);

/// Results that may wait for `step`, besides the one that each thread has.
const WAITING: usize = 32;

/// Items that [`in_order`] may be ahead of a slow one: many, as what they come
/// to is small, but no more, as `step` may have little to keep of them.
const AHEAD: usize = 1024;

/// How many results [`in_order`] has passed on, for the threads that are too far
/// ahead.
#[derive(Default)]
struct Passed(Mutex<usize>, Condvar);

impl Passed {
    fn set(&self, passed: usize) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = passed;
        self.1.notify_all();
    }

    /// Waits until item `i` is less than [`AHEAD`] ahead, or `stop` is set.
    fn wait_for(&self, i: usize, stop: &AtomicBool) {
        let mut passed = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        while i - *passed >= AHEAD && !stop.load(Ordering::Relaxed) {
            let woken = self.1.wait_timeout(passed, TICK);
            passed = woken.unwrap_or_else(PoisonError::into_inner).0;
        }
    }
}

/// Set when a thread panics, so that the others take no more items.
struct FlagPanic<'a>(&'a AtomicBool);

impl Drop for FlagPanic<'_> {
    fn drop(&mut self) {
        if thread::panicking() {
            self.0.store(true, Ordering::Relaxed);
        }
    }
}

/// Runs `work` on each of `items` on [`THREADS`] threads, and `step` on this
/// one: with each result and the position of its item, as they come, which is
/// in no particular order; and with `None` if none has come for a [`TICK`]. No
/// item, however slow, holds up the others or their results. An item is taken
/// from the iterator when a thread is free for it, and threads wait while
/// `step` is behind by [`WAITING`] results. Fails, with nothing run, if no
/// thread can be started; makes do with fewer if some can't.
pub(super) fn unordered<I: Iterator + Send, R: Send>(
    items: I,
    work: impl Fn(I::Item) -> R + Sync,
    step: impl FnMut(Option<(usize, R)>),
) -> io::Result<()> {
    run(items, work, step, None)
}

fn run<I: Iterator + Send, R: Send>(
    items: I,
    work: impl Fn(I::Item) -> R + Sync,
    mut step: impl FnMut(Option<(usize, R)>),
    passed: Option<&Passed>,
) -> io::Result<()> {
    let items = Mutex::new(items.enumerate().fuse());
    let panicked = AtomicBool::new(false);
    let (items, panicked, work) = (&items, &panicked, &work);
    let (done, results) = mpsc::sync_channel(WAITING);
    thread::scope(move |scope| {
        let _flag = FlagPanic(panicked);
        for started in 0..THREADS {
            let done = done.clone();
            let run = move || {
                let _flag = FlagPanic(panicked);
                while !panicked.load(Ordering::Relaxed) {
                    let next = items.lock().unwrap_or_else(PoisonError::into_inner).next();
                    let Some((i, item)) = next else { return };
                    if let Some(passed) = passed {
                        passed.wait_for(i, panicked);
                        if panicked.load(Ordering::Relaxed) {
                            return;
                        }
                    }
                    // Refused only once `step` has panicked, which drops `results`.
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
        loop {
            match results.recv_timeout(TICK) {
                Ok(result) => step(Some(result)),
                Err(RecvTimeoutError::Timeout) => step(None),
                Err(RecvTimeoutError::Disconnected) => return Ok(()),
            }
        }
    })
}

/// [`unordered`], but `step` gets the results in the order of `items`. Those
/// that come early are held for it, and threads wait once they are [`AHEAD`] of
/// a slow item.
pub(super) fn in_order<I: Iterator + Send, R: Send>(
    items: I,
    work: impl Fn(I::Item) -> R + Sync,
    mut step: impl FnMut(Option<R>),
) -> io::Result<()> {
    let mut early = BTreeMap::new();
    let mut next = 0;
    let passed = Passed::default();
    let step = |result| {
        early.extend(result);
        let mut passed_on = false;
        while let Some(result) = early.remove(&next) {
            step(Some(result));
            passed_on = true;
            next += 1;
        }
        if passed_on {
            passed.set(next);
        } else {
            step(None);
        }
    };
    run(items, work, step, Some(&passed))
}

#[cfg(test)]
mod tests {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::atomic::AtomicUsize;
    use std::time::Instant;

    use super::*;

    #[test]
    fn every_item_has_its_result() {
        let mut results = Vec::new();
        unordered(100..200u64, |i| i * 2, |result| results.extend(result)).unwrap();
        results.sort_unstable();
        let expected: Vec<_> = (0..100).map(|at| (at, (at as u64 + 100) * 2)).collect();
        assert_eq!(results, expected);
    }

    /// The first is the slowest, and `step` is called while it is waited for.
    #[test]
    fn results_can_come_in_the_order_of_the_items() {
        let work = |i: u64| {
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

    /// While one item takes long, `step` gets the results of all others, and
    /// is called also when there are none.
    #[test]
    fn a_slow_item_holds_up_nothing() {
        let release = AtomicBool::new(false);
        let started = Instant::now();
        let work = |i: usize| {
            while i == 0 && !release.load(Ordering::SeqCst) {
                assert!(started.elapsed() < Duration::from_secs(10), "held up");
                thread::sleep(Duration::from_millis(1));
            }
        };
        let mut done = Vec::new();
        unordered(0..1000, work, |result| match result {
            Some((i, ())) => done.push(i),
            None => release.store(done.len() == 999, Ordering::SeqCst),
        })
        .unwrap();
        assert_eq!(done.len(), 1000);
        assert_eq!(done.last(), Some(&0));
    }

    /// However many results there could be, few wait for a slow `step`.
    #[test]
    fn a_slow_step_bounds_what_is_taken() {
        let taken = AtomicUsize::new(0);
        let work = |_| taken.fetch_add(1, Ordering::SeqCst);
        let mut passed_on = 0;
        unordered(0..500, work, |result| {
            if passed_on < 5 {
                thread::sleep(Duration::from_millis(10));
            }
            // One that waits, or is worked on, per thread.
            assert!(taken.load(Ordering::SeqCst) <= passed_on + 1 + WAITING + THREADS);
            passed_on += usize::from(result.is_some());
        })
        .unwrap();
        assert_eq!(passed_on, 500);
    }

    #[test]
    fn a_panic_ends_the_work() {
        let worked = AtomicUsize::new(0);
        let work = |_| {
            worked.fetch_add(1, Ordering::SeqCst);
            thread::sleep(Duration::from_millis(1));
        };
        let run = || unordered(0..100_000, work, |_| panic!("step"));
        assert!(catch_unwind(AssertUnwindSafe(run)).is_err());
        assert!(worked.load(Ordering::SeqCst) < 1000);

        worked.store(0, Ordering::SeqCst);
        let work = |i| {
            assert_ne!(i, 7, "work");
            worked.fetch_add(1, Ordering::SeqCst);
            thread::sleep(Duration::from_millis(1));
        };
        let run = || unordered(0..100_000, work, |_| {});
        assert!(catch_unwind(AssertUnwindSafe(run)).is_err());
        assert!(worked.load(Ordering::SeqCst) < 1000);
    }

    /// Results held for a slow item don't pile up, and a panic ends threads that
    /// wait for it.
    #[test]
    fn no_one_gets_too_far_ahead() {
        let taken = AtomicUsize::new(0);
        let most = AtomicUsize::new(0);
        let items = (0..3 * AHEAD).inspect(|_| {
            taken.fetch_add(1, Ordering::Relaxed);
        });
        let work = |i| {
            if i == 0 {
                // Until the others can get no further.
                let mut last = 0;
                while taken.load(Ordering::Relaxed) != last || last < AHEAD {
                    last = taken.load(Ordering::Relaxed);
                    thread::sleep(Duration::from_millis(20));
                }
                most.store(last, Ordering::Relaxed);
            }
        };
        let mut results = 0;
        in_order(items, work, |result| {
            results += usize::from(result.is_some())
        })
        .unwrap();
        assert_eq!(results, 3 * AHEAD);
        assert!(most.into_inner() <= AHEAD + THREADS);

        let work = |i| {
            if i == 0 {
                thread::sleep(Duration::from_millis(100));
                panic!("as a test");
            }
        };
        let run = || in_order(0..3 * AHEAD, work, |_| {});
        assert!(catch_unwind(AssertUnwindSafe(run)).is_err());
    }
}
