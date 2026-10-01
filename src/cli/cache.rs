//! The cache's part in a run (docs/design.md "Cache"): opened before the
//! scan, which gets its hints; the run's findings folded back in and saved
//! before the finish. Any failure is reported and the run goes on without
//! the cache: it only ever holds hints.

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use clarified::apply::Rejection;
use clarified::cache::{self, Cache, Error, Invalid, LoadStatus, Observed};
use clarified::events::{self, CacheSave, EventPath, Notice, ReasonCode};
use clarified::extent::SamplingPolicy;
use clarified::lock::LockError;
use clarified::scan::{self, Scan};
use clarified::sys::FsInfo;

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
                    message: format!("cache: {error}; running without it"),
                }),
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
                    cache.path().display()
                ),
            }),
            state: State::Ready(cache),
        },
        LoadStatus::Ignored(invalid @ Invalid::Corrupt(_)) => Opened {
            warning: Some(Notice {
                reason: ReasonCode::CacheCorrupt,
                message: format!(
                    "cache {}: {invalid}; starting it over",
                    cache.path().display()
                ),
            }),
            status: events::Cache::Ready {
                location: location(&cache),
                entries: 0,
            },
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
                                cache.path().display()
                            )
                        }
                        _ => format!(
                            "cache {}: {invalid}; left alone, running without it",
                            cache.path().display()
                        ),
                    },
                }),
                status: events::Cache::Unavailable {
                    location: Some(location(&cache)),
                    reason,
                },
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
                message: format!("{error}"),
            },
        }
    }
}
