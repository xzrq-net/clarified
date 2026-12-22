//! What earlier runs learned about a filesystem's files by reading their data,
//! kept to save doing so again (docs/design.md "Cache"). Hints only, never
//! evidence for correctness or authorization, so a file that can't be used is
//! just started over.
//!
//! [`Cache::open`] locks and loads one filesystem's cache, [`Cache::hints`]
//! gives a scan its hints, [`Data::record`] folds a run's findings back in
//! (`merge.rs`), and [`Cache::save`] writes them. `format.rs` is the file.

mod format;
mod merge;
mod storage;

use std::fmt;

use crate::apply::Rejection;
use crate::scan::{BlockHashes, ContentMarker, Fingerprint};
use crate::walk::Identity;

pub use merge::Findings;
pub use storage::Cache;

/// The largest file written or read (1 GiB).
pub const MAX_FILE_BYTES: usize = 1024 * 1024 * 1024;
/// Entries whose file no run has seen unchanged for this many seconds expire.
pub const MAX_AGE: u64 = 30 * 24 * 60 * 60;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Data {
    /// Digests of files whose data had to be read for it, unless their block
    /// hashes are here.
    pub fingerprints: Vec<Seen<FileFingerprint>>,
    pub rejections: Vec<Seen<Rejection>>,
    pub hashes: Vec<Seen<FileHashes>>,
}

/// Records a save dropped: too old, or to fit the size limit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[must_use = "report what was dropped"]
pub struct SaveReport {
    pub expired: usize,
    pub evicted: usize,
}

/// A record, and when (UTC seconds since 1970) a run last saw its files. A
/// run renews it only once it is past half of [`MAX_AGE`], so that one that
/// learns nothing new seldom has to save.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Seen<T> {
    pub last_seen: u64,
    pub value: T,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileFingerprint {
    pub identity: Identity,
    pub fingerprint: Fingerprint,
}

/// A file's block hashes that partial matching could only get by reading it
/// ([`BlockHashes`]), as of `marker` and its `NODATASUM` flag: native
/// csums of content, so independent of the sampling policy and
/// `--min-size`. Hold while the marker does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileHashes {
    pub identity: Identity,
    pub marker: ContentMarker,
    pub nodatasum: bool,
    pub hashes: BlockHashes,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoadStatus {
    Missing,
    Loaded,
    /// There is a file, but this run can't use it: a save replaces it.
    Ignored(Invalid),
}

/// Why a cache file is of no use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Invalid {
    /// Another format version.
    Version(u32),
    /// The filesystem's checksum algorithm or sector size is no longer the
    /// one the hashes are in (`btrfstune --csum` keeps the uuid and every
    /// file's marker).
    Checksums,
    Corrupt(&'static str),
}

impl fmt::Display for Invalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Version(v) => write!(f, "format version {v}, from another version of clarified"),
            Self::Checksums => {
                f.write_str("made for another checksum algorithm or block size than now")
            }
            Self::Corrupt(problem) => write!(f, "corrupt: {problem}"),
        }
    }
}
