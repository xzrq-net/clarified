//! A few threads for per-file work.

use std::collections::BTreeMap;
use std::io;
use std::sync::Mutex;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::Duration;

/// Per-file work is system calls on btrfs metadata: bound by the CPU when that
/// is cached, else by seeks or the device's latency. More threads than this
/// mostly contend in the kernel (docs/design.md "Pipeline", Threads).
pub(super) const THREADS: usize = 4;

/// How long [`in_order`] waits for a result before it calls `step` anyway.
const TICK: Duration = Duration::from_millis(50);

/// Runs `work` on each of `items` on [`THREADS`] threads, and `step` on this
/// one: with each result, in the order of `items`, and with `None` while the
/// next one isn't there yet, at least every [`TICK`]. An item is taken from the iterator when a thread is
/// free for it. Fails, with nothing run, if no thread can be started; makes do
/// with fewer if some can't.
pub(super) fn in_order<T: Send, R: Send>(
    items: impl Iterator<Item = T> + Send,
    work: impl Fn(T) -> R + Sync,
    mut step: impl FnMut(Option<R>),
) -> io::Result<()> {
    let items = Mutex::new(items.enumerate());
    let (items, work) = (&items, &work);
    let (done, results) = mpsc::channel();
    // Owns `results`: if `step` panics, the threads' next send fails and they
    // stop.
    thread::scope(move |scope| {
        for started in 0..THREADS {
            let done = done.clone();
            let run = move || {
                loop {
                    let next = items.lock().unwrap().next();
                    let Some((i, item)) = next else { return };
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
}
