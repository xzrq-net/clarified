//! SIGINT and SIGTERM during apply: finish the call in progress, stop,
//! verify, report, exit 1 (docs/design.md "Apply"). SIGXFSZ: ignored.

use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};

/// Set by the handler; apply checks it before each group and each call.
pub static CANCEL: AtomicBool = AtomicBool::new(false);
/// The first signal received, or 0.
static SIGNAL: AtomicI32 = AtomicI32::new(0);

extern "C" fn on_signal(signal: libc::c_int) {
    // Only lock-free atomics, sigaction and raise: async-signal-safe.
    let first = SIGNAL.compare_exchange(0, signal, Ordering::SeqCst, Ordering::SeqCst);
    CANCEL.store(true, Ordering::SeqCst);
    // Either signal again, of either kind, now takes the default action.
    for signal in SIGNALS {
        let _ = set(signal, libc::SIG_DFL);
    }
    // The second one, handled by another thread before the first one's handler
    // got to the reset. Delivered once this handler returns, to the default.
    if first.is_err() {
        // SAFETY: no preconditions.
        unsafe { libc::raise(signal) };
    }
}

const SIGNALS: [libc::c_int; 2] = [libc::SIGINT, libc::SIGTERM];

/// `sigaction`'s return value (it can't fail for these signals).
fn set(signal: libc::c_int, handler: libc::sighandler_t) -> libc::c_int {
    // SAFETY: a zeroed sigaction is a valid starting point, and sa_mask is
    // initialized by sigaddset; the handler only does async-signal-safe
    // things. Both signals are blocked in its thread while it runs, so the
    // other one can't interrupt it before the reset (it is delivered after, to
    // the default, or to another thread: see the end of `on_signal`).
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = handler;
        action.sa_flags = libc::SA_RESTART;
        libc::sigemptyset(&mut action.sa_mask);
        for blocked in SIGNALS {
            libc::sigaddset(&mut action.sa_mask, blocked);
        }
        libc::sigaction(signal, &action, std::ptr::null_mut())
    }
}

/// Installs the handlers, before the walk. Until then the default
/// disposition applies: a signal during startup kills the process, which is
/// safe because nothing has been modified yet.
///
/// - The first SIGINT or SIGTERM sets [`CANCEL`] and restores the default
///   action for both, so a second one of either kind kills the process at
///   once. That is the escape hatch if finishing up stalls (a dedupe call
///   or verify blocked in the kernel); killing is content-safe at any point,
///   and a JSONL consumer sees no `run_finished`, which means the
///   outcome is unknown.
/// - `SA_RESTART`: a handled signal must not turn a dedupe call or a probe
///   into `EINTR`, which apply would treat as a failure that stops the run.
pub fn install() {
    let handler = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
    // Blocked while installing, or a SIGINT handled between the two calls
    // would reset both and the second call would re-arm SIGTERM. Pending
    // ones are delivered when the old mask is restored.
    // SAFETY: the sets are initialized by sigemptyset before use.
    unsafe {
        let mut both: libc::sigset_t = std::mem::zeroed();
        let mut old: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut both);
        for signal in SIGNALS {
            libc::sigaddset(&mut both, signal);
        }
        let ret = libc::pthread_sigmask(libc::SIG_BLOCK, &both, &mut old);
        assert_eq!(ret, 0, "pthread_sigmask");
        for signal in SIGNALS {
            assert_eq!(set(signal, handler), 0, "sigaction({signal})");
        }
        let ret = libc::pthread_sigmask(libc::SIG_SETMASK, &old, std::ptr::null_mut());
        assert_eq!(ret, 0, "pthread_sigmask");
    }
}

/// Ignores SIGXFSZ, whose default action kills the process: a write past
/// `RLIMIT_FSIZE` then fails with `EFBIG` like any other failed write, so a
/// cache too large to save costs a warning, not the report of what an apply
/// did.
pub fn ignore_file_size_signal() {
    // SAFETY: SIG_IGN runs no handler.
    let previous = unsafe { libc::signal(libc::SIGXFSZ, libc::SIG_IGN) };
    assert_ne!(previous, libc::SIG_ERR, "signal(SIGXFSZ)");
}

/// The signal that set [`CANCEL`], if any.
pub fn received() -> Option<u64> {
    match SIGNAL.load(Ordering::SeqCst) {
        0 => None,
        signal => Some(signal as u64),
    }
}
