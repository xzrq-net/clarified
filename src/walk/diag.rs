//! Walk diagnostics: values for the event stream to render, never printed
//! here.

use crate::sys::Errno;

/// Something the walk skipped or could not do, at `path`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diagnostic {
    pub code: Code,
    /// The full display path (bytes, as named on disk).
    pub path: Vec<u8>,
    /// The failing call's errno, when one caused this.
    pub errno: Option<Errno>,
    /// The entry's owner, where the walk knows it and it matters: a
    /// directory it could not enter (`PermissionDenied`, `Error`).
    pub owner: Option<u32>,
}

impl Diagnostic {
    pub fn severity(&self) -> Severity {
        self.code.severity()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// Skipped by design; coverage is as requested.
    Info,
    /// Coverage is less than requested (a subtree or file was not examined
    /// as it should have been).
    Warning,
}

/// Stable diagnostic codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Code {
    /// Symlinks are never followed.
    Symlink,
    Fifo,
    CharDevice,
    BlockDevice,
    Socket,
    /// A file type statx reports as none of the above.
    UnknownType,
    /// Something is mounted here (a mount point, or a bind-mounted file or
    /// directory); the walk stays on the starting mount.
    MountPoint,
    /// An excluded directory; its subtree is not walked.
    Excluded,
    /// A directory that is itself a PATH argument; it is walked as that root
    /// rather than again here.
    NestedRoot,
    /// A directory deeper than the fd budget allows; its subtree is skipped.
    TooDeep,
    /// A directory reached again (moved during the walk); it is walked once.
    Revisited,
    /// The entry disappeared between listing and pinning it.
    Vanished,
    /// A directory or entry the user may not open or search.
    PermissionDenied,
    /// An `--exclude` path never reached by the walk, so it excluded nothing.
    ExcludeUnreached,
    /// `--filesystem`: a deleted subvolume waiting for the cleaner; not
    /// walked.
    DeletedSubvolume,
    /// `--filesystem`: a subvolume the walk did not reach: not linked from
    /// the top level, or under a directory the walk skipped (too deep, or
    /// failed). Its files are not admitted.
    UnreachedSubvolume,
    /// Any other failure; `errno` says which.
    Error,
}

impl Code {
    pub fn as_str(self) -> &'static str {
        match self {
            Code::Symlink => "symlink",
            Code::Fifo => "fifo",
            Code::CharDevice => "char_device",
            Code::BlockDevice => "block_device",
            Code::Socket => "socket",
            Code::UnknownType => "unknown_type",
            Code::MountPoint => "mount_point",
            Code::Excluded => "excluded",
            Code::NestedRoot => "nested_root",
            Code::TooDeep => "too_deep",
            Code::Revisited => "revisited",
            Code::Vanished => "vanished",
            Code::PermissionDenied => "permission_denied",
            Code::ExcludeUnreached => "exclude_unreached",
            Code::DeletedSubvolume => "pending_deletion",
            Code::UnreachedSubvolume => "unreached_subvolume",
            Code::Error => "error",
        }
    }

    pub fn severity(self) -> Severity {
        match self {
            Code::Symlink
            | Code::Fifo
            | Code::CharDevice
            | Code::BlockDevice
            | Code::Socket
            | Code::MountPoint
            | Code::Excluded
            | Code::NestedRoot
            | Code::Revisited
            | Code::Vanished
            | Code::DeletedSubvolume => Severity::Info,
            Code::UnknownType
            | Code::TooDeep
            | Code::PermissionDenied
            | Code::ExcludeUnreached
            | Code::UnreachedSubvolume
            | Code::Error => Severity::Warning,
        }
    }
}
