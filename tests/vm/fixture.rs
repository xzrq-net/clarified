//! Scratch btrfs filesystems for VM tests: one per test, torn down on drop.
//!
//! Tests run as root inside the guest, in parallel threads. File data is
//! written with plain write(2): coreutils `cp` and `cat` reflink on btrfs and
//! would make "copies" that already share extents.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::ops::{Deref, DerefMut};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

pub const BLOCK: u64 = 4096;
pub const BLOCK_USIZE: usize = BLOCK as usize;

/// An unprivileged uid/gid for [`as_user`] (no passwd entry needed).
pub const USER: u32 = 1000;

static SPAWN: Mutex<()> = Mutex::new(());

/// Held to drop the guest's page cache, which is that of all tests.
static PAGE_CACHE: Mutex<()> = Mutex::new(());

/// Runs `f` while no other test drops the page cache.
pub fn without_dropped_caches<T>(f: impl FnOnce() -> T) -> T {
    let _guard = PAGE_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    f()
}

/// Writes `what` to `/proc/sys/vm/drop_caches`.
fn drop_caches(what: &str) {
    without_dropped_caches(|| fs::write("/proc/sys/vm/drop_caches", what).unwrap());
}

/// Excludes fork/exec while lock descriptors are opened or closed. CLOEXEC
/// alone leaves a window in which a child keeps another thread's flock alive.
/// Also used around concurrent lock-acquisition tests, so their contenders
/// can race each other while no child can inherit the resulting descriptors.
/// Do not run commands inside `f`; thread creation is fine.
pub fn without_spawning<T>(f: impl FnOnce() -> T) -> T {
    let _guard = SPAWN.lock().unwrap_or_else(|e| e.into_inner());
    f()
}

/// Every VM test command goes through here. Rust's spawn waits for exec (or
/// failure); waiting for the running child must happen outside the mutex.
pub fn spawn(command: &mut Command) -> io::Result<Child> {
    without_spawning(|| command.spawn())
}

/// Runs a command with null stdin and captured stdout/stderr.
pub fn output(command: &mut Command) -> io::Result<Output> {
    spawn(
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    )?
    .wait_with_output()
}

pub fn status(command: &mut Command) -> io::Result<ExitStatus> {
    spawn(command)?.wait()
}

/// Test-owned locks use these aliases so both acquisition and destruction
/// exclude child creation, including destruction during unwinding. The mutex
/// is not held for the lock's lifetime: tests may spawn real contenders.
pub type RunLock = Guarded<clarified::lock::RunLock>;
pub type Cache = Guarded<clarified::cache::Cache>;

#[derive(Debug)]
pub struct Guarded<T>(Option<T>);

impl<T> Guarded<T> {
    fn try_new<E>(open: impl FnOnce() -> Result<T, E>) -> Result<Self, E> {
        without_spawning(|| open().map(|value| Self(Some(value))))
    }
}

impl RunLock {
    pub fn acquire(fs: &clarified::sys::FsInfo) -> Result<Self, clarified::lock::LockError> {
        Self::try_new(|| clarified::lock::RunLock::acquire(fs))
    }

    pub fn acquire_in(
        runtime: &Path,
        fs: &clarified::sys::FsInfo,
    ) -> Result<Self, clarified::lock::LockError> {
        Self::try_new(|| clarified::lock::RunLock::acquire_in(runtime, fs))
    }
}

impl Cache {
    pub fn open(fs: &clarified::sys::FsInfo) -> Result<Self, clarified::lock::LockError> {
        Self::try_new(|| clarified::cache::Cache::open(fs))
    }
}

impl<T> Deref for Guarded<T> {
    type Target = T;

    fn deref(&self) -> &T {
        self.0.as_ref().unwrap()
    }
}

impl<T> DerefMut for Guarded<T> {
    fn deref_mut(&mut self) -> &mut T {
        self.0.as_mut().unwrap()
    }
}

impl<T> Drop for Guarded<T> {
    fn drop(&mut self) {
        without_spawning(|| drop(self.0.take()));
    }
}

/// How to make and mount the filesystem.
pub struct Config {
    /// `mkfs.btrfs --csum`: crc32c, xxhash, sha256 or blake2.
    pub csum: &'static str,
    /// `mkfs.btrfs -O` items, e.g. `"^no-holes"`.
    pub features: Vec<&'static str>,
    /// `mount -o` items, e.g. `"compress-force=zstd"`, `"max_inline=0"`.
    pub mount_options: Vec<&'static str>,
    /// `mkfs.btrfs -U`: a chosen filesystem uuid (e.g. to clone one).
    pub uuid: Option<&'static str>,
    /// The sparse image's size (the guest's tmpfs holds what is written).
    pub image_bytes: u64,
    /// `mkfs.btrfs --nodesize` (default 16 KiB).
    pub nodesize: Option<u32>,
    /// A second device of this size, for metadata to be mirrored on. Data is on
    /// either.
    pub mirror_bytes: Option<u64>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            csum: "crc32c",
            features: Vec::new(),
            mount_options: Vec::new(),
            uuid: None,
            image_bytes: 1 << 30,
            nodesize: None,
            mirror_bytes: None,
        }
    }
}

/// Serializes loop device setup and teardown. mkfs.btrfs checks whether its
/// image backs a mounted loop device by opening every /dev/loopN, which fails
/// (ENXIO, ENODEV) when another test's mount or umount changes one meanwhile.
/// Each caller opens its own file description, so the flock covers threads
/// and child processes, including private mount namespaces sharing /tmp.
/// Never unlink the lock file: all callers must keep locking the same inode.
fn lock_loop_devices() -> File {
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open("/tmp/clarified-loop-devices.lock")
        .unwrap();
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::LockExclusive).unwrap();
    lock
}

/// A fresh btrfs on a sparse image in the guest's /tmp (tmpfs), loop-mounted
/// at a private directory.
pub struct Btrfs {
    scratch: PathBuf,
    mnt: PathBuf,
    /// The `mount -o` items.
    options: String,
    /// The loop device of the second image.
    mirror: Option<String>,
    root: Option<File>,
}

impl Btrfs {
    pub fn new() -> Btrfs {
        Btrfs::with(Config::default())
    }

    pub fn with(config: Config) -> Btrfs {
        assert!(
            rustix::process::geteuid().is_root(),
            "VM tests need root; run them in the VM via scripts/check"
        );
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let scratch = PathBuf::from(format!("/tmp/clarified-{}-{n}", std::process::id()));
        fs::create_dir(&scratch).unwrap();

        let sized = |name: &str, bytes: u64| {
            let image = scratch.join(name);
            File::create(&image).unwrap().set_len(bytes).unwrap();
            image
        };
        let image = sized("image", config.image_bytes);
        let mirror = config.mirror_bytes.map(|bytes| sized("mirror", bytes));
        let mut mkfs = vec!["-q", "--csum", config.csum];
        for feature in &config.features {
            mkfs.extend(["-O", feature]);
        }
        if let Some(uuid) = config.uuid {
            mkfs.extend(["-U", uuid]);
        }
        let nodesize = config.nodesize.map(|n| n.to_string());
        if let Some(n) = &nodesize {
            mkfs.extend(["--nodesize", n]);
        }
        mkfs.push(image.to_str().unwrap());
        if let Some(mirror) = &mirror {
            mkfs.extend(["-d", "single", "-m", "raid1", mirror.to_str().unwrap()]);
        }
        let loop_guard = lock_loop_devices();
        run("mkfs.btrfs", &mkfs);

        let mnt = scratch.join("mnt");
        fs::create_dir(&mnt).unwrap();
        // `loop` sets up an autoclear loop device, detached by umount.
        let mirror = mirror.map(|image| {
            let args = ["--find", "--show", image.to_str().unwrap()];
            run("losetup", &args).trim().to_owned()
        });
        let device = mirror.as_ref().map(|m| format!("device={m}"));
        let options =
            (["loop"].iter().chain(&config.mount_options).copied()).chain(device.as_deref());
        let options = options.collect::<Vec<_>>().join(",");
        let mut fs = Btrfs {
            scratch,
            mnt,
            options,
            mirror,
            root: None,
        };
        fs.mount();
        drop(loop_guard);
        fs
    }

    /// The caller holds the lock of the loop devices.
    fn mount(&mut self) {
        let image = self.scratch.join("image");
        let (image, mnt) = (image.to_str().unwrap(), self.mnt.to_str().unwrap());
        run("mount", &["-t", "btrfs", "-o", &self.options, image, mnt]);
        self.root = Some(File::open(&self.mnt).unwrap());
    }

    /// What a power cut leaves: from now on, nothing more gets to the disk.
    pub fn shutdown(&self) {
        // include/uapi/linux/btrfs.h: _IOR('X', 125, __u32).
        const BTRFS_IOC_SHUTDOWN: libc::Ioctl = libc::_IOR::<u32>(b'X' as u32, 125);
        const NO_LOG_FLUSH: u32 = 2;
        // SAFETY: the ioctl reads one u32.
        let ret = unsafe {
            use std::os::fd::AsRawFd;
            libc::ioctl(
                self.root_fd().as_raw_fd(),
                BTRFS_IOC_SHUTDOWN,
                &NO_LOG_FLUSH,
            )
        };
        assert_eq!(ret, 0, "{}", io::Error::last_os_error());
    }

    /// Unmounts, checks the filesystem's consistency, and mounts it again.
    pub fn restart(&mut self) {
        assert!(self.unmount(), "fd still open?");
        let loop_guard = lock_loop_devices();
        let image = self.scratch.join("image");
        run("btrfs", &["check", "--readonly", image.to_str().unwrap()]);
        self.mount();
        drop(loop_guard);
    }

    /// The mount point.
    pub fn root(&self) -> &Path {
        &self.mnt
    }

    /// An fd for the mount point (the top-level subvolume's root directory).
    pub fn root_fd(&self) -> BorrowedFd<'_> {
        self.root.as_ref().unwrap().as_fd()
    }

    pub fn path(&self, rel: &str) -> PathBuf {
        self.mnt.join(rel)
    }

    /// Creates (or truncates) `rel` and writes `data` with write(2).
    pub fn write(&self, rel: &str, data: &[u8]) -> PathBuf {
        let path = self.path(rel);
        File::create(&path).unwrap().write_all(data).unwrap();
        path
    }

    /// Writes `data` at `offset` with pwrite(2), creating `rel` if needed.
    /// Writing at separate offsets leaves holes between.
    pub fn write_at(&self, rel: &str, offset: u64, data: &[u8]) -> PathBuf {
        let path = self.path(rel);
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .unwrap();
        file.write_all_at(data, offset).unwrap();
        path
    }

    pub fn open(&self, rel: &str) -> File {
        File::open(self.path(rel)).unwrap()
    }

    pub fn mkdir(&self, rel: &str) -> PathBuf {
        let path = self.path(rel);
        fs::create_dir(&path).unwrap();
        path
    }

    pub fn subvolume(&self, rel: &str) -> PathBuf {
        let path = self.path(rel);
        run("btrfs", &["subvolume", "create", path.to_str().unwrap()]);
        path
    }

    pub fn snapshot(&self, src: &str, dst: &str, readonly: bool) -> PathBuf {
        let (src, dst) = (self.path(src), self.path(dst));
        let mut args = vec!["subvolume", "snapshot"];
        if readonly {
            args.push("-r");
        }
        args.extend([src.to_str().unwrap(), dst.to_str().unwrap()]);
        run("btrfs", &args);
        dst
    }

    /// `chattr FLAGS rel`, e.g. `"+C"` (NOCOW, set while empty) or `"+i"`.
    pub fn chattr(&self, rel: &str, flags: &str) {
        run("chattr", &[flags, self.path(rel).to_str().unwrap()]);
    }

    pub fn chown(&self, rel: &str, uid: u32, gid: u32) {
        std::os::unix::fs::chown(self.path(rel), Some(uid), Some(gid)).unwrap();
    }

    /// Has file `rel` end in `count` references to its last block, instead of one.
    pub fn repeat_last_block(&self, rel: &str, count: usize) {
        let mut options = fs::OpenOptions::new();
        let file = options.read(true).write(true).open(self.path(rel)).unwrap();
        let first = file.metadata().unwrap().len() - BLOCK;
        let mut blocks = 1;
        while blocks < count {
            // btrfs clones what it can.
            let more = blocks.min(count - blocks);
            let (mut from, mut to) = (first, first + blocks as u64 * BLOCK);
            let len = more * BLOCK_USIZE;
            let done =
                rustix::fs::copy_file_range(&file, Some(&mut from), &file, Some(&mut to), len);
            assert_eq!(done, Ok(len));
            blocks += more;
        }
    }

    /// Makes `dst` a reflink copy of `src` (FICLONE): same extents.
    pub fn reflink(&self, src: &str, dst: &str) -> PathBuf {
        let src = self.open(src);
        let path = self.path(dst);
        let dst = File::create(&path).unwrap();
        rustix::fs::ioctl_ficlone(&dst, &src).unwrap();
        path
    }

    /// Preallocates `[offset, offset + len)` of `rel` (created if needed).
    /// With `keep_size`, the file size doesn't grow (`fallocate -k`).
    pub fn fallocate(&self, rel: &str, offset: u64, len: u64, keep_size: bool) -> PathBuf {
        use rustix::fs::FallocateFlags;
        let path = self.path(rel);
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .unwrap();
        let mode = if keep_size {
            FallocateFlags::KEEP_SIZE
        } else {
            FallocateFlags::empty()
        };
        rustix::fs::fallocate(&file, mode, offset, len).unwrap();
        path
    }

    /// Damages one copy on disk of `block` (a file's block, stored
    /// uncompressed), so that reading it fails its checksum with `EIO`.
    pub fn corrupt(&self, block: &[u8]) {
        assert_eq!(block.len(), BLOCK_USIZE);
        self.sync();
        let image = OpenOptions::new()
            .read(true)
            .write(true)
            .open(self.scratch.join("image"))
            .unwrap();
        let mut found = vec![0; BLOCK_USIZE];
        let at = (0..image.metadata().unwrap().len())
            .step_by(BLOCK_USIZE)
            .find(|&at| {
                image.read_exact_at(&mut found, at).unwrap();
                found == block
            });
        let at = at.expect("the block is in the image");
        image.write_all_at(&[0xbd; 16], at).unwrap();
        drop_caches("1");
    }

    /// Damages every copy on disk of the metadata that holds `bytes`, such as
    /// the value of an xattr, so that its tree block can't be read.
    pub fn corrupt_metadata(&self, bytes: &[u8]) {
        self.sync();
        let path = self.scratch.join("image");
        let image = OpenOptions::new().write(true).open(&path).unwrap();
        // The parts of a sparse image that have data.
        let (mut at, mut found) = (0, 0);
        while let Ok(start) = rustix::fs::seek(&image, rustix::fs::SeekFrom::Data(at)) {
            let end = rustix::fs::seek(&image, rustix::fs::SeekFrom::Hole(start)).unwrap();
            let mut data = vec![0; (end - start) as usize];
            (File::open(&path).unwrap())
                .read_exact_at(&mut data, start)
                .unwrap();
            for (i, _) in (data.windows(bytes.len()).enumerate()).filter(|w| w.1 == bytes) {
                image.write_all_at(&[0xbd; 16], start + i as u64).unwrap();
                found += 1;
            }
            at = end;
        }
        assert_ne!(found, 0, "the bytes are in the image");
        drop_caches("3");
    }

    /// Remounts with `options` added, e.g. `"compress-force=zstd"`. Applies
    /// to data written afterwards.
    pub fn remount(&self, options: &str) {
        let options = format!("remount,{options}");
        run("mount", &["-o", &options, self.mnt.to_str().unwrap()]);
    }

    /// Commits the running transaction (syncfs), so delayed refs are in the
    /// extent tree and file extent items are final.
    pub fn sync(&self) {
        rustix::fs::syncfs(self.root_fd()).unwrap();
    }
}

impl Btrfs {
    /// Whether it could be unmounted.
    fn unmount(&mut self) -> bool {
        drop(self.root.take());
        // -R: also whatever a test mounted inside. --all-targets removes
        // aliases outside the fixture (e.g. /var/cache) too, so their last
        // unmount cannot detach the loop device later, outside the lock.
        // Another test's thread spawning a process copies every fd of
        // ours into the child until it execs (which closes them, all being
        // close-on-exec): a brief EBUSY. Retried for a second, so that only
        // an fd really left open fails.
        for _ in 0..50 {
            let loop_guard = lock_loop_devices();
            let status = status(
                Command::new("umount")
                    .args(["-R", "--all-targets"])
                    .arg(&self.mnt),
            );
            drop(loop_guard);
            if status.is_ok_and(|s| s.success()) {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        false
    }
}

impl Drop for Btrfs {
    fn drop(&mut self) {
        if !self.unmount() {
            // Leave the scratch dir behind; the VM is disposable anyway.
            let msg = format!("umount {} failed (fd still open?)", self.mnt.display());
            if std::thread::panicking() {
                eprintln!("{msg}");
            } else {
                panic!("{msg}");
            }
            return;
        }
        if let Some(mirror) = &self.mirror {
            let loop_guard = lock_loop_devices();
            run("losetup", &["--detach", mirror]);
            drop(loop_guard);
        }
        fs::remove_dir_all(&self.scratch).unwrap();
    }
}

/// Runs `f` on a new thread whose credentials are `uid`/`gid`, with no
/// supplementary groups and no capabilities (leaving uid 0 clears them).
///
/// Linux credentials are per thread; libc's setuid() broadcasts the change
/// to every thread of the process, but the raw syscalls behind rustix's
/// `set_thread_*` affect only the caller. So the change is confined to the
/// thread, which ends when `f` returns, and the parallel tests keep root.
///
/// One process-wide effect remains: changing euid marks the shared mm
/// non-dumpable (`commit_creds`, kernel/cred.c:381-388), so the test process
/// can't dump core or be ptraced by non-root afterwards.
pub fn as_user<T: Send>(uid: u32, gid: u32, f: impl FnOnce() -> T + Send) -> T {
    use rustix::thread::{Gid, Uid, set_thread_groups, set_thread_res_gid, set_thread_res_uid};
    std::thread::scope(|scope| {
        let thread = scope.spawn(|| {
            let (uid, gid) = (Uid::from_raw(uid), Gid::from_raw(gid));
            set_thread_groups(&[]).unwrap();
            set_thread_res_gid(gid, gid, gid).unwrap();
            // Leaving uid 0 for good clears the thread's capability sets.
            set_thread_res_uid(uid, uid, uid).unwrap();
            f()
        });
        thread
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
}

/// Runs a command, panicking with its output if it fails.
pub fn run(program: &str, args: &[&str]) -> String {
    let output =
        output(Command::new(program).args(args)).unwrap_or_else(|e| panic!("{program}: {e}"));
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        panic!("{program} {args:?}: {}\n{stdout}{stderr}", output.status);
    }
    stdout
}

/// Incompressible bytes, the same for the same seed.
pub fn random_bytes(seed: u64, len: usize) -> Vec<u8> {
    // xorshift64*: plenty for test data.
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        out.extend(state.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes());
    }
    out.truncate(len);
    out
}

/// Highly compressible bytes.
pub fn compressible_bytes(len: usize) -> Vec<u8> {
    b"clarified ".iter().copied().cycle().take(len).collect()
}

/// Takes a write lease on `file`, which no one else may have open. Whoever
/// opens it then starts breaking the lease.
pub fn take_write_lease(file: &fs::File) {
    use std::os::fd::AsRawFd;
    // F_SETSIG (include/uapi/asm-generic/fcntl.h); not in the libc crate.
    const F_SETSIG: libc::c_int = 10;
    let fd = file.as_raw_fd();
    // SAFETY: fcntl on an fd we own. The break notification goes to
    // SIGWINCH, which is ignored by default (SIGIO would kill the process).
    unsafe {
        assert_eq!(libc::fcntl(fd, F_SETSIG, libc::SIGWINCH), 0);
        assert_eq!(libc::fcntl(fd, libc::F_SETLEASE, libc::F_WRLCK), 0);
    }
}

/// Waits until the coarse clock is past all timestamps given so far. A scan
/// started then takes the inode items of files last changed before at their
/// word.
pub fn next_tick() {
    use rustix::time::{ClockId, clock_gettime};
    let time = |clock| {
        let now = clock_gettime(clock);
        (now.tv_sec, now.tv_nsec)
    };
    let start = time(ClockId::Realtime);
    while time(ClockId::RealtimeCoarse) <= start {
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}
