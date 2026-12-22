//! The cache's part in a run (docs/design.md "Cache"): opened before the
//! scan, which gets its hints; the run's findings folded back in and saved
//! before the finish. Any failure is reported and the run goes on without
//! the cache: it only ever holds hints.

use std::path::Path;

use clarified::apply::Rejection;
use clarified::cache::{self, Cache, FileFingerprint, Findings, Invalid, LoadStatus};
use clarified::events::{self, CacheSave, EventPath, Notice, ReasonCode};
use clarified::lock::LockError;
use clarified::scan::{self, Scan};
use clarified::sys::FsInfo;
use clarified::walk::Identity;

/// How the cache began, for `run_started`.
pub struct Opened {
    /// `None` if disabled or unavailable.
    pub cache: Option<Cache>,
    pub status: events::Cache,
    pub warning: Option<Notice>,
}

pub fn open(disabled: bool, fs: &FsInfo) -> Opened {
    if disabled {
        return Opened {
            cache: None,
            status: events::Cache::Disabled,
            warning: None,
        };
    }
    let cache = match Cache::open(fs) {
        Ok(cache) => cache,
        Err(error) => {
            let reason = error_reason(&error);
            let message = format!("cache: {}; running without it", error_text(&error));
            return Opened {
                cache: None,
                status: events::Cache::Unavailable { reason },
                warning: Some(Notice { reason, message }),
            };
        }
    };
    let warning = match cache.load_status() {
        LoadStatus::Missing | LoadStatus::Loaded => None,
        LoadStatus::Ignored(invalid) => Some(Notice {
            reason: match invalid {
                Invalid::Version(_) | Invalid::Checksums => ReasonCode::CacheVersion,
                Invalid::Corrupt(_) => ReasonCode::CacheCorrupt,
            },
            message: format!("cache {}: {invalid}; starting it over", shown(cache.path())),
        }),
    };
    Opened {
        status: events::Cache::Ready {
            location: EventPath(cache.path().as_os_str().as_encoded_bytes().to_vec()),
            entries: entries(&cache.data),
        },
        warning,
        cache: Some(cache),
    }
}

impl Opened {
    pub fn hints(&self) -> scan::Cached<'_> {
        self.cache.as_ref().map(Cache::hints).unwrap_or_default()
    }

    /// Folds in what `scan` established and the kernel's `rejections`, and
    /// saves: what became of the cache, for `run_finished`.
    pub fn save(&mut self, scan: &Scan, rejections: &[Rejection]) -> CacheSave {
        let Some(cache) = &mut self.cache else {
            return CacheSave::Unused;
        };
        let fingerprints = (scan.fingerprints.iter())
            .filter(|(id, _)| !scan.hinted.contains(id))
            .map(|&(id, fingerprint)| FileFingerprint {
                identity: scan.inventory.file(id).identity,
                fingerprint,
            })
            .collect();
        let findings = Findings {
            fingerprints,
            hashes: scan.block_hashes.clone(),
            rejections: rejections.to_vec(),
        };
        let seen = |file: Identity| {
            (scan.inventory.find(file.subvol, file.ino))
                .is_some_and(|id| scan.inventory.file(id).identity == file)
        };
        if !cache.record(findings, seen) {
            return CacheSave::Unchanged {
                entries: entries(&cache.data),
            };
        }
        match cache.save() {
            Ok(report) => CacheSave::Saved {
                entries: entries(&cache.data),
                expired: report.expired as u64,
                evicted: report.evicted as u64,
            },
            Err(error) => CacheSave::Failed {
                reason: error_reason(&error),
                message: error_text(&error),
            },
        }
    }
}

fn entries(data: &cache::Data) -> u64 {
    (data.fingerprints.len() + data.rejections.len() + data.hashes.len()) as u64
}

/// A path in a message, reversibly escaped like every other path.
fn shown(path: &Path) -> String {
    events::escape(path.as_os_str().as_encoded_bytes())
}

/// `error`'s message, with its path escaped (its `Display` shows it lossily).
fn error_text(error: &LockError) -> String {
    match error {
        LockError::NoHome => error.to_string(),
        LockError::Held { path } => format!("{}: in use by another run", shown(path)),
        LockError::Io { path, errno } => {
            format!("{}: {}", shown(path), super::report::strerror(*errno))
        }
    }
}

fn error_reason(error: &LockError) -> ReasonCode {
    match error {
        LockError::NoHome => ReasonCode::CacheLocation,
        LockError::Held { .. } => ReasonCode::CacheLocked,
        LockError::Io { .. } => ReasonCode::IoError,
    }
}
