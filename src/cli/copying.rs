//! `--copy-rest DIR`: where to copy to, and whether that can work, established
//! before the scan (docs/design.md "Copying").

use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;

use clarified::apply::{Copying, NotCopied, RESERVE, UNCONFIRMED, Unready};
use clarified::events::{self, EventPath, ReasonCode, iec_bytes};
use clarified::sys::{self, Errno, FsInfo};
use clarified::walk::Scope;

use super::report::strerror;
use super::{Fatal, Quotas};

/// A directory of the scanned filesystem.
pub struct Directory {
    fd: OwnedFd,
    path: Vec<u8>,
}

impl Directory {
    /// Opens `dir`, and refuses what no run could copy with.
    pub fn open(dir: &Path, scope: &Scope, quotas: Option<Quotas>) -> Result<Directory, Fatal> {
        use rustix::fs::{Mode, OFlags};
        let shown = events::escape(dir.as_os_str().as_encoded_bytes());
        let failed = |errno: Errno| format!("--copy-rest {shown}: {}", strerror(errno));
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
                "--copy-rest {shown}: not on the same filesystem as the first PATH, so files \
                 couldn't share what is copied there"
            )));
        }
        if !scope.mode().is_root() {
            return Err(Fatal::usage(
                "--copy-rest needs root: otherwise it can't be told what copying would free",
            ));
        }
        if quotas == Some(Quotas::Unknown) {
            return Err(Fatal::new(
                "--copy-rest: /sys/fs/btrfs doesn't tell which kind of quotas this filesystem \
                 has, and with simple ones copies would stay charged to DIR's subvolume. Run \
                 without --copy-rest",
            ));
        }
        if quotas == Some(Quotas::Simple) {
            return Err(Fatal::new(
                "--copy-rest: this filesystem has simple quotas, which would charge what is \
                 copied to DIR's subvolume for as long as any file uses it. Run without \
                 --copy-rest",
            ));
        }
        let path = sys::fd_path(fd.as_fd()).map_err(|errno| Fatal::new(failed(errno)))?;
        Ok(Directory { fd, path })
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
        let shown = events::escape(&self.path);
        if let Some((_, problem)) = self.unready(fs)? {
            return Err(Fatal::new(format!("--copy-rest: {problem}")));
        }
        (self.copying().check()).map_err(|why| {
            Fatal::new(match why {
                NotCopied::NoChecksums => format!(
                    "--copy-rest {shown}: new files there have no checksums (NOCOW, or mounted \
                     with nodatasum), so files that have them couldn't share the copies"
                ),
                NotCopied::Write(errno) => {
                    format!("--copy-rest {shown}: create a file: {}", strerror(errno))
                }
                why => format!("--copy-rest {shown}: create a file: {why:?}"),
            })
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
            return Ok(None);
        };
        let reason = match unready {
            Unready::Space { .. } | Unready::Metadata => ReasonCode::CopyNoRoom,
            Unready::Profiles | Unready::Relocating(_) | Unready::Unknown => {
                ReasonCode::CopyUnsettled
            }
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
                "the filesystem is nearly full: there is little room for metadata, and too \
                 little unallocated space to make more (see \"btrfs filesystem usage\"). \
                 {first}, or have a balance compact the data"
            ),
            Unready::Profiles => "the filesystem's data is in several profiles (see \"btrfs \
                 filesystem usage\"), so a copy could take more space than it frees. Finish \
                 the conversion first, or run without --copy-rest"
                .into(),
            Unready::Relocating(operation) => format!(
                "btrfs is busy with an operation that can move data ({operation}), so it \
                 can't be told what copying frees. Wait until that is done, or run without \
                 --copy-rest"
            ),
            Unready::Unknown => "/sys/fs/btrfs doesn't tell whether a balance is running, and \
                 then it can't be told what copying frees. Run without --copy-rest"
                .into(),
        };
        Ok(Some((reason, problem)))
    }
}
