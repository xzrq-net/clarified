//! Test-only (feature `vm-tests`): pausing apply so that VM tests can send
//! real signals at a deterministic point. Absent from normal builds.

use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use clarified::apply::Stage;

use super::signals::CANCEL;

/// From `CLARIFIED_TEST_PAUSE_DIR` and `CLARIFIED_TEST_PAUSE_AT`, which is
/// `call:N` (before dedupe call `N` of group 0) or `observe:N` (before
/// verify observes group `N`): at that stage, create `DIR/paused`, wait for
/// a signal to set the cancel flag, create `DIR/cancelled`, and return,
/// unless `DIR/hold` exists, in which case wait (for a second, fatal
/// signal).
pub struct Pause {
    dir: PathBuf,
    at: Stage,
}

impl Pause {
    pub fn from_env() -> Option<Pause> {
        let dir = std::env::var_os("CLARIFIED_TEST_PAUSE_DIR")?;
        let at = std::env::var("CLARIFIED_TEST_PAUSE_AT").expect("CLARIFIED_TEST_PAUSE_AT");
        let (kind, n) = at.split_once(':').expect("KIND:N");
        let n = n.parse().expect("a number");
        let at = match kind {
            "call" => Stage::Call { group: 0, call: n },
            "observe" => Stage::Observe { group: n },
            _ => panic!("unknown pause stage {kind}"),
        };
        Some(Pause {
            dir: dir.into(),
            at,
        })
    }

    pub fn at(&self, stage: Stage) {
        if stage != self.at {
            return;
        }
        std::fs::write(self.dir.join("paused"), "").unwrap();
        let deadline = Instant::now() + Duration::from_secs(60);
        while !CANCEL.load(Ordering::SeqCst) {
            assert!(Instant::now() < deadline, "no signal within 60 s");
            std::thread::sleep(Duration::from_millis(5));
        }
        std::fs::write(self.dir.join("cancelled"), "").unwrap();
        while self.dir.join("hold").exists() {
            assert!(Instant::now() < deadline, "no second signal within 60 s");
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

/// The scan's test hook, if the environment asks for one:
///
/// - `CLARIFIED_TEST_SCAN_PAUSE_DIR`: before the scan surveys its first
///   file, create `DIR/paused` and wait for a signal (the cancel flag);
/// - `CLARIFIED_TEST_WRITE_DURING_SCAN=PATH`: append a block to the file at
///   PATH (as admitted) when the scan surveys it, and again when it is
///   looked at again at the end of the scan: a file being written (only
///   the first time if `CLARIFIED_TEST_WRITE_ONCE` is set: a file that
///   changed, then settled; `confirm` there means when the scan first
///   confirms it, instead).
///
/// The hook is a plain `fn`, so it reads the environment each time.
pub fn scan_hook()
-> Option<fn(clarified::scan::Stage, &clarified::walk::Inventory, clarified::walk::FileId)> {
    if std::env::var_os("CLARIFIED_TEST_SCAN_PAUSE_DIR").is_none()
        && std::env::var_os("CLARIFIED_TEST_WRITE_DURING_SCAN").is_none()
    {
        return None;
    }
    Some(|stage, inventory, id| {
        use clarified::scan::Stage;
        if let Some(path) = std::env::var_os("CLARIFIED_TEST_WRITE_DURING_SCAN")
            && match std::env::var("CLARIFIED_TEST_WRITE_ONCE").as_deref() {
                Err(_) => matches!(stage, Stage::Survey | Stage::Settle),
                Ok("confirm") => stage == Stage::Confirm,
                Ok(_) => stage == Stage::Survey,
            }
            && inventory.path(id) == path.as_encoded_bytes()
        {
            use std::io::Write;
            let mut file = std::fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap();
            file.write_all(&[0x5a; 4096]).unwrap();
        }
        let Some(dir) = std::env::var_os("CLARIFIED_TEST_SCAN_PAUSE_DIR") else {
            return;
        };
        if stage != Stage::Survey {
            return;
        }
        let dir = PathBuf::from(dir);
        let paused = dir.join("paused");
        if paused.exists() {
            return;
        }
        std::fs::write(&paused, "").unwrap();
        let deadline = Instant::now() + Duration::from_secs(60);
        while !CANCEL.load(Ordering::SeqCst) {
            assert!(Instant::now() < deadline, "no signal within 60 s");
            std::thread::sleep(Duration::from_millis(5));
        }
    })
}

/// From `CLARIFIED_TEST_RESOLVED_PAUSE_DIR`: once the scope is resolved,
/// before the walk, create `DIR/paused` and wait for `DIR/go` to exist.
pub fn resolved_pause() {
    let Some(dir) = std::env::var_os("CLARIFIED_TEST_RESOLVED_PAUSE_DIR") else {
        return;
    };
    let dir = PathBuf::from(dir);
    std::fs::write(dir.join("paused"), "").unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    while !dir.join("go").exists() {
        assert!(Instant::now() < deadline, "no go within 60 s");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// From `CLARIFIED_TEST_SHUTDOWN_AT_VERIFY=PATH`: shut down the btrfs PATH
/// is on before verification, so that its commit fails.
pub fn shutdown_at_verify(stage: Stage) {
    let Some(path) = std::env::var_os("CLARIFIED_TEST_SHUTDOWN_AT_VERIFY") else {
        return;
    };
    if stage != Stage::Verify {
        return;
    }
    // include/uapi/linux/btrfs.h: _IOR('X', 125, __u32).
    const BTRFS_IOC_SHUTDOWN: libc::Ioctl = libc::_IOR::<u32>(b'X' as u32, 125);
    const NO_LOG_FLUSH: u32 = 2;
    let root = std::fs::File::open(path).unwrap();
    // SAFETY: the ioctl reads one u32.
    let ret = unsafe {
        use std::os::fd::AsRawFd;
        libc::ioctl(root.as_raw_fd(), BTRFS_IOC_SHUTDOWN, &NO_LOG_FLUSH)
    };
    assert_eq!(ret, 0, "{}", std::io::Error::last_os_error());
}
