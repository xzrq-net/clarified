//! `--copy-rest[=DIR]`: where to copy to, and whether that can work, established
//! before the scan (docs/design.md "Copying").

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;

use clarified::apply::{Copying, Layout, NotCopied, RESERVE, UNCONFIRMED, Unready};
use clarified::events::{self, EventPath, ReasonCode, iec_bytes};
use clarified::sys::{self, Errno, FsInfo};
use clarified::walk::Scope;

use super::Fatal;
use super::report::strerror;

/// A directory of the scanned filesystem.
pub struct Directory {
    fd: OwnedFd,
    path: Vec<u8>,
}

impl Directory {
    /// `named`, or else the first PATH that will do. Refuses what no run could
    /// copy with.
    ///
    /// Creates nothing, so a report-only run comes to the same directory as one
    /// that applies.
    pub fn choose(named: Option<&Path>, scope: &Scope) -> Result<Directory, Fatal> {
        if !scope.mode().is_root() {
            return Err(Fatal::usage(
                "--copy-rest needs root: otherwise it can't be told what copying would free",
            ));
        }
        match named {
            Some(dir) => Directory::open(dir, scope),
            None => Directory::among_roots(scope),
        }
    }

    fn open(dir: &Path, scope: &Scope) -> Result<Directory, Fatal> {
        use rustix::fs::{Mode, OFlags};
        let shown = events::escape(dir.as_os_str().as_encoded_bytes());
        let failed = |errno: Errno| format!("--copy-rest={shown}: {}", strerror(errno));
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let fd = rustix::fs::open(dir, flags, Mode::empty()).map_err(|errno| match errno {
            Errno::NOENT | Errno::NOTDIR | Errno::LOOP | Errno::NAMETOOLONG => {
                Fatal::usage(failed(errno))
            }
            _ => Fatal::new(failed(errno)),
        })?;
        let superblock = |mnt_id| sys::mount_info(mnt_id).map(|m| m.superblock);
        let same = sys::statx(fd.as_fd())
            .and_then(|stat| Ok(superblock(stat.mnt_id)? == superblock(scope.roots()[0].mnt_id())?))
            .map_err(|errno| Fatal::new(failed(errno)))?;
        if !same {
            return Err(Fatal::usage(format!(
                "--copy-rest={shown}: not on the same filesystem as the first PATH, so files \
                 couldn't share what is copied there"
            )));
        }
        match unsuitable(fd.as_fd()).map_err(|errno| Fatal::new(failed(errno)))? {
            None => {}
            Some(Unsuitable::Unwritable(errno)) => return Err(Fatal::usage(failed(errno))),
            Some(Unsuitable::Nocow) => {
                return Err(Fatal::usage(format!(
                    "--copy-rest={shown}: new files there have no checksums (NOCOW), so files \
                     that have them couldn't share the copies"
                )));
            }
        }
        let path = sys::fd_path(fd.as_fd()).map_err(|errno| Fatal::new(failed(errno)))?;
        Ok(Directory { fd, path })
    }

    fn among_roots(scope: &Scope) -> Result<Directory, Fatal> {
        for root in scope.roots().iter().filter(|r| r.is_dir()) {
            let failed = |errno| {
                let shown = events::escape(root.path());
                Fatal::new(format!("--copy-rest: {shown}: {}", strerror(errno)))
            };
            if unsuitable(root.fd()).map_err(failed)?.is_none() {
                return Ok(Directory {
                    fd: rustix::io::fcntl_dupfd_cloexec(root.fd(), 0).map_err(failed)?,
                    path: root.path().to_vec(),
                });
            }
        }
        Err(Fatal::usage(
            "--copy-rest: no PATH is a directory to copy to: one that is writable and not \
             NOCOW. Name one on the same filesystem with --copy-rest=DIR",
        ))
    }

    pub fn copying(&self) -> Copying<'_> {
        Copying::new(self.fd.as_fd())
    }

    pub fn location(&self) -> EventPath {
        EventPath(self.path.clone())
    }

    /// Whether copying could start now. That creates an unnamed file, so it is
    /// for runs that apply.
    pub fn check(&self, fs: &FsInfo) -> Result<(), Fatal> {
        if let Some((_, problem)) = self.unready(fs)? {
            return Err(Fatal::new(format!("--copy-rest: {problem}")));
        }
        (self.copying().check()).map_err(|why| {
            let problem = match why {
                NotCopied::NoChecksums => "new files there have no checksums (NOCOW, or mounted \
                     with nodatasum), so files that have them couldn't share the copies"
                    .into(),
                NotCopied::NoRoom => "no room to create a file, or a quota is used up. \
                     --copy-rest=DIR names another directory"
                    .into(),
                NotCopied::Write(errno) => format!(
                    "create a file: {}. --copy-rest=DIR names another directory",
                    strerror(errno)
                ),
                why => format!("create a file: {why:?}"),
            };
            let shown = events::escape(&self.path);
            Fatal::new(format!("--copy-rest: {shown}: {problem}"))
        })
    }

    /// What to say if the filesystem is in no state to copy in.
    pub fn unready(&self, fs: &FsInfo) -> Result<Option<(ReasonCode, String)>, Fatal> {
        let unready = (self.copying().unready(fs)).map_err(|errno| {
            Fatal::new(format!(
                "--copy-rest: read the free space: {}",
                strerror(errno)
            ))
        })?;
        let Some(unready) = unready else {
            let unsummed = sys::statx(self.fd.as_fd())
                .and_then(|stat| sys::without_datasum(stat.mnt_id))
                .map_err(|errno| {
                    let why = strerror(errno);
                    Fatal::new(format!("--copy-rest: read the mount options: {why}"))
                })?;
            return Ok(unsummed.then(|| {
                let problem = "the filesystem is mounted with nodatasum (or nodatacow), so copies \
                     would have no checksums, and files that have them couldn't share those. \
                     Mount it without that option, or run without --copy-rest";
                (ReasonCode::CopyNoChecksums, problem.into())
            }));
        };
        let reason = match unready {
            Unready::Space { .. } | Unready::Metadata => ReasonCode::CopyNoRoom,
            _ => ReasonCode::CopyUnsettled,
        };
        let first = "Run without --copy-rest first, which frees space without writing any data";
        let problem = match unready {
            Unready::Space { missing } => format!(
                "the filesystem is nearly full: copying takes {} of free space, {} more than \
                 there is. {first}",
                iec_bytes(RESERVE + UNCONFIRMED),
                iec_bytes(missing)
            ),
            Unready::Metadata => format!(
                "there is little room for metadata: less than {} is free in its block groups \
                 (see \"btrfs filesystem usage\"). btrfs makes more as they fill up. {first}",
                iec_bytes(UNCONFIRMED)
            ),
            Unready::Layout(Layout::Profiles) => "the filesystem's data is in several \
                 profiles (see \"btrfs filesystem usage\"), so a copy could take more space \
                 than it frees. Finish the conversion first, or run without --copy-rest"
                .into(),
            Unready::Layout(Layout::Parity) => "the filesystem's data is in RAID5 or RAID6, \
                 which takes more or less space for the same data, so a copy could take more \
                 than it frees. Run without --copy-rest"
                .into(),
            Unready::Layout(Layout::Seed) => "the filesystem has a seed device, on which \
                 nothing can be freed. Run without --copy-rest"
                .into(),
            Unready::Relocating(operation) => format!(
                "btrfs is busy with an operation that can move data ({operation}), so it \
                 can't be told what copying frees. Wait until that is done, or run without \
                 --copy-rest"
            ),
            Unready::SimpleQuotas => "this filesystem has simple quotas, which would charge \
                 what is copied to the subvolume it was written in for as long as any file \
                 uses it. Run without --copy-rest"
                .into(),
            Unready::Unknown => "/sys/fs/btrfs doesn't tell about this filesystem's quotas \
                 or balances. Run without --copy-rest"
                .into(),
        };
        Ok(Some((reason, problem)))
    }
}

/// Why files can't be copied to a directory of the scanned filesystem.
enum Unsuitable {
    /// No file can be created there: read-only, or immutable.
    Unwritable(Errno),
    /// Files created there have no checksums.
    Nocow,
}

/// What a look at the directory tells. Left to [`Directory::unready`]: what holds for
/// the whole filesystem. Left to [`Directory::check`]: quotas, and ID-mapped mounts
/// that don't map root.
fn unsuitable(dir: BorrowedFd<'_>) -> sys::Result<Option<Unsuitable>> {
    match sys::write_access(dir) {
        Err(errno @ (Errno::ROFS | Errno::PERM | Errno::ACCESS)) => {
            return Ok(Some(Unsuitable::Unwritable(errno)));
        }
        other => other?,
    }
    let nocow = sys::inode_flags(dir)?.contains(rustix::fs::IFlags::NOCOW);
    Ok(nocow.then_some(Unsuitable::Nocow))
}
