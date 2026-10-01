//! The cache's part in a run (docs/design.md "Cache"): opened before the
//! scan, which gets its hints; the run's findings folded back in and saved
//! before the finish. Any failure is reported and the run goes on without
//! the cache: it only ever holds hints.

use std::collections::HashMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use clarified::apply::Rejection;
use clarified::cache::{self, Cache, Error, Invalid, LoadStatus, Observed};
use clarified::events::{self, CacheSave, EventPath, Notice, ReasonCode};
use clarified::extent::SamplingPolicy;
use clarified::lock::LockError;
use clarified::scan::{self, Scan};
use clarified::sys::{Errno, FsInfo};

pub enum State {
    /// `--no-cache`.
    Disabled,
    /// It couldn't be opened.
    Unavailable,
    /// Open and locked, but its file isn't ours to use or replace (another
    /// version's, another filesystem's, not a cache at all). Held so that
    /// the walk still leaves the cache's files alone.
    Held(Cache),
    Ready(Cache),
}

/// How the cache began, for `run_started`.
pub struct Opened {
    pub state: State,
    pub status: events::Cache,
    pub warning: Option<Notice>,
    /// Records derived from checksums were dropped on load: a notice for
    /// the stream, once the run has started.
    pub dropped: Option<events::Diagnostic>,
}

/// The notice for checksum-derived records dropped on load.
fn dropped_notice(cache: &Cache) -> Option<events::Diagnostic> {
    let why = match cache.data.dropped_derived? {
        cache::Dropped::OlderFormat => "written by an older clarified, which didn't record them",
        cache::Dropped::OtherChecksum => {
            "made for another checksum algorithm or sector size than the filesystem's now"
        }
    };
    Some(events::Diagnostic {
        reason: ReasonCode::CacheDerivedDropped,
        severity: events::Severity::Info,
        kind: events::DiagnosticKind::Notice,
        count: 1,
        file: None,
        errno: None,
        message: format!(
            "cache {}: its fingerprints, range digests and block hashes were dropped ({why}); \
             files are read once more to rebuild them",
            shown(cache.path())
        ),
    })
}

/// A path in a message, reversibly escaped like every other path, with
/// the `DIR/..` of trust checks resolved.
fn shown(path: &Path) -> String {
    super::shown_dir(path)
}

/// `error`'s message, with its paths escaped (its `Display` shows them
/// lossily).
fn error_text(error: &Error) -> String {
    let errno = |e: Errno| crate::cli::report::strerror(e);
    match error {
        Error::Held(path) => format!("{}: cache is locked by another run", shown(path)),
        Error::Io { path, errno: e } => format!("{}: {}", shown(path), errno(*e)),
        Error::Preserve { path, reason } => {
            format!("{}: refusing replacement: {reason}", shown(path))
        }
        Error::Trust(LockError::Untrusted { path, problem }) => {
            format!("{}: untrusted: {problem}", shown(path))
        }
        Error::Trust(LockError::Held { path }) => format!("{}: lock is held", shown(path)),
        Error::Trust(LockError::Io { path, errno: e }) => format!("{}: {}", shown(path), errno(*e)),
        Error::NoHome | Error::Clock | Error::Trust(LockError::NoRuntimeDir) => error.to_string(),
    }
}

fn location(cache: &Cache) -> EventPath {
    EventPath(cache.path().as_os_str().as_encoded_bytes().to_vec())
}

fn entries(data: &cache::Data) -> u64 {
    (data.fingerprints.len() + data.rejections.len() + data.ranges.len() + data.hashes.len()) as u64
}

pub fn open(disabled: bool, fs: &FsInfo) -> Opened {
    if disabled {
        return Opened {
            state: State::Disabled,
            status: events::Cache::Disabled,
            warning: None,
            dropped: None,
        };
    }
    let cache = match Cache::open(fs) {
        Ok(cache) => cache,
        Err(error) => {
            let reason = error_reason(&error);
            return Opened {
                state: State::Unavailable,
                status: events::Cache::Unavailable {
                    location: None,
                    reason,
                },
                warning: Some(Notice {
                    reason,
                    message: format!("cache: {}; running without it", error_text(&error)),
                }),
                dropped: None,
            };
        }
    };
    match cache.load_status().clone() {
        LoadStatus::Missing | LoadStatus::Loaded => Opened {
            status: events::Cache::Ready {
                location: location(&cache),
                entries: entries(&cache.data),
            },
            warning: cache.data.superseded_policy.map(|version| Notice {
                reason: ReasonCode::CacheVersion,
                message: format!(
                    "cache {}: its partial-matching policy v{version} is from an older \
                     clarified; choosing one again (pinned when the cache is saved)",
                    shown(cache.path())
                ),
            }),
            dropped: dropped_notice(&cache),
            state: State::Ready(cache),
        },
        LoadStatus::Ignored(invalid @ Invalid::Corrupt(_)) => Opened {
            warning: Some(Notice {
                reason: ReasonCode::CacheCorrupt,
                message: format!("cache {}: {invalid}; starting it over", shown(cache.path())),
            }),
            status: events::Cache::Ready {
                location: location(&cache),
                entries: 0,
            },
            dropped: None,
            state: State::Ready(cache),
        },
        LoadStatus::Ignored(invalid) => {
            let reason = invalid_reason(&invalid);
            Opened {
                warning: Some(Notice {
                    reason,
                    message: match invalid {
                        Invalid::Version(_) | Invalid::Section { .. } | Invalid::Policy { .. } => {
                            format!(
                                "cache {}: {invalid}; left alone, running without it (use that \
                                 version of clarified, or delete the file to start over with \
                                 this one)",
                                shown(cache.path())
                            )
                        }
                        _ => format!(
                            "cache {}: {invalid}; left alone, running without it",
                            shown(cache.path())
                        ),
                    },
                }),
                status: events::Cache::Unavailable {
                    location: Some(location(&cache)),
                    reason,
                },
                dropped: None,
                state: State::Held(cache),
            }
        }
    }
}

fn invalid_reason(invalid: &Invalid) -> ReasonCode {
    match invalid {
        Invalid::WrongMagic | Invalid::Filesystem => ReasonCode::CacheForeign,
        Invalid::Version(_) | Invalid::Section { .. } | Invalid::Policy { .. } => {
            ReasonCode::CacheVersion
        }
        Invalid::TooLarge => ReasonCode::CacheTooLarge,
        Invalid::Corrupt(_) => ReasonCode::CacheCorrupt,
    }
}

fn error_reason(error: &Error) -> ReasonCode {
    match error {
        Error::NoHome => ReasonCode::CacheLocation,
        Error::Trust(LockError::Untrusted { .. }) => ReasonCode::CacheUntrusted,
        Error::Held(_) => ReasonCode::CacheLocked,
        Error::Trust(LockError::Io { .. }) | Error::Io { .. } => ReasonCode::IoError,
        Error::Preserve { reason, .. } => invalid_reason(reason),
        Error::Trust(LockError::NoRuntimeDir | LockError::Held { .. }) | Error::Clock => {
            ReasonCode::Error
        }
    }
}

impl State {
    /// The sampling policy the cache pins, if it is in use and pins one.
    pub fn pinned_sampling(&self) -> Option<SamplingPolicy> {
        match self {
            State::Ready(cache) => cache.data.sampling,
            _ => None,
        }
    }

    /// Pins `policy`, if the cache is in use and pins none yet; saved with
    /// the run's other findings.
    pub fn pin_sampling(&mut self, policy: SamplingPolicy) {
        if let State::Ready(cache) = self {
            cache.data.sampling.get_or_insert(policy);
        }
    }

    /// Replaces the pinned policy, if the cache is in use: the budget no
    /// longer holds the pinned one.
    pub fn repin_sampling(&mut self, policy: SamplingPolicy) {
        if let State::Ready(cache) = self {
            cache.data.sampling = Some(policy);
        }
    }

    /// What the scan may use: the cache's own files to leave alone, and
    /// (if ready) its hints.
    pub fn hints(&self) -> scan::Cached<'_> {
        match self {
            State::Ready(cache) => cache.hints(),
            State::Held(cache) => scan::Cached {
                own_files: cache.files().collect(),
                ..scan::Cached::default()
            },
            State::Disabled | State::Unavailable => scan::Cached::default(),
        }
    }

    /// Folds in what `scan` established and the kernel's `rejections`, and
    /// saves: what became of the cache, for `run_finished`.
    pub fn save(&mut self, scan: &Scan, rejections: &[Rejection]) -> CacheSave {
        let State::Ready(cache) = self else {
            return CacheSave::Unused;
        };
        let confirmed: HashMap<_, _> = scan.confirmed.iter().copied().collect();
        let observed: Vec<Observed> = (scan.fingerprints.iter())
            .map(|&(id, fingerprint)| Observed {
                identity: scan.inventory.file(id).identity,
                fingerprint,
                derived: !scan.hinted.contains(&id),
                confirmed: confirmed.get(&id).copied(),
            })
            .collect();
        // A clock before 1970 fails the save below, with its own message.
        let now = (SystemTime::now().duration_since(UNIX_EPOCH)).map_or(0, |d| d.as_secs());
        cache.data.record(
            now,
            &observed,
            &scan.range_digests,
            &scan.block_hashes,
            rejections,
        );
        match cache.save() {
            Ok(report) => CacheSave::Saved {
                entries: entries(&cache.data),
                expired: report.expired as u64,
                invalid: report.invalid as u64,
                evicted: report.evicted as u64,
            },
            Err(error) => CacheSave::Failed {
                reason: error_reason(&error),
                message: error_text(&error),
            },
        }
    }
}
