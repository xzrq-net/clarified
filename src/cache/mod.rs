//! Persistent hints, never evidence for correctness or authorization.
//!
//! [`Cache::open`] locates, locks and loads one filesystem's cache. Keep the
//! handle alive across the read/update/save transaction; drop it to unlock.
//! Report both open/save errors and [`Cache::load_status`] to the user and
//! proceed uncached on failure. There is deliberately no path override.
//!
//! Root ignores the environment and uses `/var/cache/clarified`. Other users
//! use absolute `XDG_CACHE_HOME`, or `$HOME/.cache` when unset/empty/relative.
//! Every ancestor is checked through descriptors; missing user base directories
//! are created only beneath checked parents. Root requires /var/cache to exist. See [`crate::lock`] for the
//! shared trust rules. Cache files additionally must have exactly one link.
//!
//! [`Cache::hints`] gives a scan its hints and [`Cache::files`], the
//! filesystem-qualified `(subvol, ino)` keys the walk classifies as neither
//! source nor destination on its superblock; [`Data::record`] folds a run's
//! observations back in (`merge.rs`).
//! It includes the lock, initial cache inode and current cache inode (at most
//! three). Initial pins live until drop; intermediate replacements are unpinned
//! when superseded. Refresh keys after save. The cache's
//! filesystem can differ from the filesystem whose hints it holds.
//!
//! Format and upgrade policy are documented in `format.rs`. Version 2 added
//! the pinned sampling policy ([`Data::sampling`]), version 3 range
//! confirmation digests ([`Data::ranges`]), version 4 per-file block
//! hashes ([`Data::hashes`]), version 5 the checksum algorithm and sector
//! size those are made for; older versions are read as "none yet" (and
//! their checksum-derived records dropped). Old readers refuse to save
//! unknown versions/sections, so they cannot silently erase what a newer
//! build wrote.

mod format;
mod merge;
mod storage;

use std::fmt;
use std::path::{Path, PathBuf};

use crate::apply::Rejection;
use crate::extent::SamplingPolicy;
use crate::lock::LockError;
use crate::scan::{BlockHashes, ConfirmKey, ContentMarker, Digest, Fingerprint};
use crate::sys::{Errno, Superblock};
use crate::walk::Identity;

pub use merge::{Observed, ObservedHashes};
pub use storage::Cache;

/// Maximum serialized file size, including framing and BLAKE3 trailer.
/// Both read and save enforce this limit (1 GiB).
pub const MAX_FILE_BYTES: usize = 1024 * 1024 * 1024;
/// Entries last derived this many seconds ago or more expire when saved
/// (using an entry doesn't renew it; `merge.rs`).
pub const MAX_AGE: u64 = 30 * 24 * 60 * 60;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Data {
    /// The key of every `FileFingerprint::confirmed` digest. Secret: it is
    /// why the cache must be private. Chosen at random for a new cache.
    pub confirm_key: ConfirmKey,
    /// The extent matcher's sampling policy, pinned by the first run that
    /// sampled (docs/design.md "Nominate", P5): later runs reuse it rather
    /// than choosing again from the memory available then. Never expires.
    pub sampling: Option<SamplingPolicy>,
    /// Not stored: the version of a pinned policy the file held that this
    /// build replaces (an older algorithm's), so the run can say it chose
    /// again.
    pub superseded_policy: Option<u32>,
    /// Not stored: why the file's checksum-derived records (fingerprints,
    /// range digests, block hashes) were dropped on load, if they were.
    pub dropped_derived: Option<Dropped>,
    pub fingerprints: Vec<Seen<FileFingerprint>>,
    pub rejections: Vec<Seen<Rejection>>,
    /// Confirmation digests of ranges partial matching read.
    pub ranges: Vec<Seen<RangeDigest>>,
    /// Block hashes partial matching could only get by reading.
    pub hashes: Vec<Seen<FileHashes>>,
}

impl Data {
    /// No records, and a fresh random confirm key. (Deliberately no
    /// `Default`: an empty cache's key must be secret, not a default value.)
    #[allow(clippy::new_without_default)]
    pub fn new() -> Data {
        Data {
            confirm_key: ConfirmKey::random(),
            sampling: None,
            superseded_policy: None,
            dropped_derived: None,
            fingerprints: Vec::new(),
            rejections: Vec::new(),
            ranges: Vec::new(),
            hashes: Vec::new(),
        }
    }
}

/// Records removed during save preparation. Report nonzero `invalid` and
/// `evicted` counts: they represent discarded hints, not corrupt disk data.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[must_use = "report invalid or capacity-evicted cache records"]
pub struct SaveReport {
    pub expired: usize,
    pub invalid: usize,
    pub evicted: usize,
}

/// `last_seen` is UTC seconds since the Unix epoch at which a run last
/// derived the record (read the file, or recorded the kernel's verdict);
/// using a record as a hint doesn't renew it (`merge.rs`). Future
/// timestamps are clamped to the save time (clock rollback cannot make an
/// entry immortal); an age of exactly 30 days expires, and such a record
/// is no longer a hint even before a save drops it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Seen<T> {
    pub last_seen: u64,
    pub value: T,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileFingerprint {
    pub identity: Identity,
    pub fingerprint: Fingerprint,
    /// The file's confirmation digest under [`Data::confirm_key`], if one
    /// was taken. Holds while `fingerprint.marker` does.
    pub confirmed: Option<Digest>,
}

/// The confirmation digest of `len` bytes of a file from `offset`, as of
/// `marker`: keyed under [`Data::confirm_key`] on a weak csum, of the
/// range's native block hashes on a strong one. Holds while the marker does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RangeDigest {
    pub identity: Identity,
    pub marker: ContentMarker,
    pub offset: u64,
    pub len: u64,
    pub digest: Digest,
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

/// Why a cache file's checksum-derived records were not used: they could
/// be in another checksum algorithm or sector size than the filesystem's
/// now (`btrfstune --csum` keeps the uuid and every file's marker).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dropped {
    /// Written by a version that didn't record them (formats 1 to 4).
    OlderFormat,
    /// Made for another checksum algorithm or sector size.
    OtherChecksum,
}

/// A pinned inode of the cache infrastructure, on its *actual* filesystem.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CacheFile {
    pub superblock: Superblock,
    pub subvol: Option<u64>,
    pub ino: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoadStatus {
    Missing,
    Loaded,
    /// Data is empty. Report this diagnostic; see [`Invalid`] for save rules.
    Ignored(Invalid),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Invalid {
    /// This is not ours; never replace it, including a truncated magic.
    WrongMagic,
    /// A newer/different format; never overwrite it with older semantics.
    Version(u32),
    /// An unknown section or section revision; never overwrite it.
    Section { kind: u32, version: u32 },
    /// A pinned sampling policy of a newer algorithm version: a newer
    /// build's; never overwrite it.
    Policy { version: u32 },
    /// The file belongs to another filesystem; never overwrite it.
    Filesystem,
    /// Too large to read or write; existing files are preserved.
    TooLarge,
    /// Recognizable v1/v2 cache, but damaged. Ignored and replaceable on save.
    Corrupt(&'static str),
}

impl fmt::Display for Invalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongMagic => f.write_str("not a clarified cache (wrong magic)"),
            Self::Version(v) => write!(f, "cache format version {v}, from a newer clarified"),
            Self::Section { kind, version } => {
                write!(f, "unsupported cache section {kind} version {version}")
            }
            Self::Policy { version } => write!(
                f,
                "cache holds partial-matching policy v{version}, from a newer clarified"
            ),
            Self::Filesystem => f.write_str("cache belongs to another filesystem"),
            Self::TooLarge => f.write_str("cache exceeds 1 GiB"),
            Self::Corrupt(problem) => write!(f, "corrupt cache: {problem}"),
        }
    }
}

#[derive(Debug)]
pub enum Error {
    NoHome,
    Trust(LockError),
    Held(PathBuf),
    Io {
        path: PathBuf,
        errno: Errno,
    },
    /// Existing data cannot safely be replaced.
    Preserve {
        path: PathBuf,
        reason: Invalid,
    },
    /// The clock predates the Unix epoch; no replacement occurred.
    Clock,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoHome => f.write_str("HOME is not set to an absolute path"),
            Self::Trust(e) => e.fmt(f),
            Self::Held(p) => write!(f, "{}: cache is locked by another run", p.display()),
            Self::Io { path, errno } => write!(f, "{}: {errno}", path.display()),
            Self::Preserve { path, reason } => {
                write!(f, "{}: refusing replacement: {reason}", path.display())
            }
            Self::Clock => f.write_str("system clock predates the Unix epoch"),
        }
    }
}
impl std::error::Error for Error {}
impl From<LockError> for Error {
    fn from(value: LockError) -> Self {
        Self::Trust(value)
    }
}

fn io(path: &Path, errno: Errno) -> Error {
    Error::Io {
        path: path.to_owned(),
        errno,
    }
}

fn untrusted(path: &Path, problem: &'static str) -> Error {
    LockError::Untrusted {
        path: path.to_owned(),
        problem,
    }
    .into()
}
