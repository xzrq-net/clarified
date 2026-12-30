//! What earlier runs learned about a filesystem's files by reading their data,
//! kept to save doing so again (docs/design.md "Cache"). Hints only, never
//! evidence for correctness or authorization, so a file that can't be used is
//! just started over.
//!
//! [`Cache::open`] locks and loads one filesystem's cache, [`Cache::hints`]
//! gives a scan its hints, [`Data::record`] folds in what a run learned
//! (`merge.rs`), and [`Cache::save`] writes them. `format.rs` is the file.

mod format;
mod merge;
mod storage;

use std::fmt;

use crate::scan::{BlockHashes, ContentMarker, Fingerprint};
use crate::walk::Identity;

pub use storage::Cache;

/// The largest file written or read (1 GiB).
pub const MAX_FILE_BYTES: usize = 1024 * 1024 * 1024;
/// Entries expire this many seconds after they were learned.
pub const MAX_AGE: u64 = 30 * 24 * 60 * 60;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Data {
    /// Digests of files whose data had to be read for it, unless their block
    /// hashes are here.
    pub fingerprints: Vec<Dated<FileFingerprint>>,
    pub hashes: Vec<Dated<FileHashes>>,
}

/// Records a save dropped: too old, or to fit the size limit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[must_use = "report what was dropped"]
pub struct SaveReport {
    pub expired: usize,
    pub evicted: usize,
}

/// A record, and when it was learned, in UTC seconds since 1970.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dated<T> {
    pub learned: u64,
    pub value: T,
}

impl<T> Dated<T> {
    /// Whether it still counts at time `now`. One from the future, by a clock that was
    /// wrong, doesn't: it could for years.
    fn is_live(&self, now: u64) -> bool {
        (now.checked_sub(self.learned)).is_some_and(|age| age < MAX_AGE)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileFingerprint {
    pub identity: Identity,
    pub fingerprint: Fingerprint,
}

/// A file's block hashes that partial matching could only get by reading it
/// ([`BlockHashes`]), as of `marker` and its `NODATASUM` flag: native
/// csums of content, so independent of `--min-size` and of how much is indexed. Hold while the marker does.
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
