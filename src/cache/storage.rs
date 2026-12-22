use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use super::{Data, LoadStatus, MAX_FILE_BYTES, SaveReport, format};
use crate::lock::{self, LockError};
use crate::scan::Cached;
use crate::sys::FsInfo;

/// One filesystem's cache, locked from before it is read until dropped.
#[derive(Debug)]
pub struct Cache {
    path: PathBuf,
    /// A file of its own, because saving replaces the cache's.
    _lock: File,
    owner: format::Owner,
    status: LoadStatus,
    /// What was loaded; empty if the file was missing or unusable.
    pub data: Data,
}

impl Cache {
    /// Locks the cache of filesystem `fs`, failing if another run holds it,
    /// and loads it.
    pub fn open(fs: &FsInfo) -> Result<Cache, LockError> {
        let dir = lock::directory()?;
        let path = dir.join(format!("{}.cache", fs.uuid()));
        let lock = lock::lock(&dir.join(format!("{}.cache.lock", fs.uuid())))?;
        let owner = format::Owner::of(fs);
        let (status, data) = match read(&path).map_err(|e| lock::io_error(&path, &e))? {
            None => (LoadStatus::Missing, Data::default()),
            Some(bytes) => match format::decode(&bytes, owner) {
                Ok(data) => (LoadStatus::Loaded, data),
                Err(invalid) => (LoadStatus::Ignored(invalid), Data::default()),
            },
        };
        Ok(Cache {
            path,
            _lock: lock,
            owner,
            status,
            data,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn load_status(&self) -> &LoadStatus {
        &self.status
    }

    /// What a scan may use.
    pub fn hints(&self) -> Cached<'_> {
        self.data.hints(now())
    }

    /// Replaces the file with `data`, without the entries that expired or
    /// don't fit. If that fails, the file is as it was.
    pub fn save(&mut self) -> Result<SaveReport, LockError> {
        let report = format::prepare(&mut self.data, now(), MAX_FILE_BYTES);
        // One name is enough under the lock. A run that was killed may have
        // left the file: removed, as writing to it would reach any other link.
        let temp = self.path.with_extension("cache.tmp");
        let _ = fs::remove_file(&temp);
        let replaced = self
            .write(&temp)
            .and_then(|()| fs::rename(&temp, &self.path));
        replaced.map_err(|e| {
            let _ = fs::remove_file(&temp);
            lock::io_error(&self.path, &e)
        })?;
        Ok(report)
    }

    fn write(&self, path: &Path) -> io::Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true).mode(0o600);
        let mut file = options.open(path)?;
        format::encode(&self.data, self.owner, &mut file)?;
        // So that a crash leaves the old file or the new one.
        file.sync_all()
    }
}

/// UTC seconds since 1970 (0 if the clock is earlier).
pub(super) fn now() -> u64 {
    (SystemTime::now().duration_since(UNIX_EPOCH)).map_or(0, |d| d.as_secs())
}

/// The file's contents, up to one byte past the limit.
fn read(path: &Path) -> io::Result<Option<Vec<u8>>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut bytes = Vec::new();
    file.take(MAX_FILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    Ok(Some(bytes))
}
