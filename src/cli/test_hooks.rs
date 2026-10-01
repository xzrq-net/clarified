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
