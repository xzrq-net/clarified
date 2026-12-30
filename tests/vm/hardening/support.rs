use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::fd::AsFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crate::cli::{Output, command};
use crate::fixture::{self, Btrfs, run};

pub fn apply(scope: &Path) -> Command {
    command(&[
        std::ffi::OsStr::new("--min-size=4K"),
        std::ffi::OsStr::new("--apply"),
        std::ffi::OsStr::new("--json"),
        std::ffi::OsStr::new("--no-cache"),
        scope.as_os_str(),
    ])
}

/// Output goes to tmpfs files, so a full pipe cannot deadlock the deadline.
/// Killing the process group on drop also reaps strace's tracee on failure.
pub struct Process {
    child: Child,
    stdout: PathBuf,
    stderr: PathBuf,
    deadline: Instant,
}

impl Process {
    pub fn start(mut command: Command, mount: &Path, name: &str) -> Self {
        use std::os::unix::process::CommandExt;
        let stdout = mount.with_file_name(format!("{name}.stdout"));
        let stderr = mount.with_file_name(format!("{name}.stderr"));
        command
            .stdin(Stdio::null())
            .stdout(File::create(&stdout).unwrap())
            .stderr(File::create(&stderr).unwrap())
            .process_group(0);
        Self {
            child: fixture::spawn(&mut command).unwrap(),
            stdout,
            stderr,
            deadline: Instant::now() + Duration::from_secs(25),
        }
    }

    pub fn wait_for(&mut self, path: &Path) {
        while !path.exists() {
            assert!(
                self.child.try_wait().unwrap().is_none(),
                "child exited before {}: {}",
                path.display(),
                fs::read_to_string(&self.stderr).unwrap()
            );
            self.tick();
        }
    }

    fn tick(&self) {
        assert!(
            Instant::now() < self.deadline,
            "process timed out: {}\n{}",
            fs::read_to_string(&self.stdout).unwrap(),
            fs::read_to_string(&self.stderr).unwrap()
        );
        std::thread::sleep(Duration::from_millis(5));
    }

    pub fn finish(mut self) -> Output {
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            self.tick();
        };
        Output {
            status,
            stdout: fs::read(&self.stdout).unwrap(),
            stderr: fs::read_to_string(&self.stderr).unwrap(),
        }
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            // SAFETY: this child leads a private process group; the negative
            // pid targets that group, never the test runner's group.
            unsafe {
                libc::kill(-(self.child.id() as i32), libc::SIGKILL);
            }
            let _ = self.child.wait();
        }
    }
}

pub fn assert_bytes(path: &Path, expected: &[u8], context: &str) {
    let actual = fs::read(path).unwrap_or_else(|e| panic!("{context}: {}: {e}", path.display()));
    assert!(
        actual == expected,
        "P1 {context}: {}: length {} expected {}, first difference {:?}",
        path.display(),
        actual.len(),
        expected.len(),
        actual.iter().zip(expected).position(|(a, b)| a != b)
    );
}

#[derive(Debug, PartialEq, Eq)]
pub struct State {
    bytes: Vec<u8>,
    times: [(i64, i64); 3],
    layout: Vec<(u64, u64, u64)>,
}

pub fn state(path: &Path) -> State {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOATIME)
        .open(path)
        .unwrap();
    let m = file.metadata().unwrap();
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).unwrap();
    let layout = clarified::sys::fiemap(file.as_fd(), 0, u64::MAX)
        .unwrap()
        .into_iter()
        .map(|e| (e.logical, e.physical, e.length))
        .collect();
    State {
        bytes,
        times: [
            (m.atime(), m.atime_nsec()),
            (m.mtime(), m.mtime_nsec()),
            (m.ctime(), m.ctime_nsec()),
        ],
        layout,
    }
}

pub fn health(fs: &Btrfs) {
    fs.sync();
    run(
        "btrfs",
        &["scrub", "start", "-B", "-r", fs.root().to_str().unwrap()],
    );
    // The fixture retains a root fd, so it cannot be unmounted here. A
    // read-only remount commits and prevents writes during the forced,
    // read-only check of the backing image. No repair is ever requested.
    fs.remount("ro");
    run(
        "btrfs",
        &[
            "check",
            "--readonly",
            "--force",
            fs.root().with_file_name("image").to_str().unwrap(),
        ],
    );
}

pub fn trace_command(trace: &Path) -> Command {
    let mut command = Command::new("strace");
    command
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap())
        .args([
            "-f",
            "-qq",
            "-yy",
            "-s",
            "4096",
            "-e",
            "trace=open,openat,openat2,open_by_handle_at",
            "-o",
        ])
        .arg(trace);
    command
}

fn annotation(text: &str) -> Option<&str> {
    let (_, rest) = text.split_once('<')?;
    let (path, _) = rest.split_once('>')?;
    // -yy can append a nested device annotation: 4</scope/char<char 1:3>>.
    Some(path.split('<').next().unwrap())
}

/// Parse *attempts*, including errors, and reopens by /proc/self/fd or by an
/// empty path (`O_EMPTYPATH`). strace -yy
/// supplies dirfd and successful handle targets. Unknown syntax/handles fail
/// closed. The fixture deliberately uses simple ASCII names (no C escapes).
pub fn violations(trace: &Path, scope: &Path, forbidden: &[&PathBuf]) -> Vec<String> {
    let text = fs::read_to_string(trace).unwrap();
    let mut pending = BTreeMap::new();
    let mut pins = BTreeMap::new();
    let mut bad = Vec::new();
    let mut opens = 0;
    for raw in text.lines() {
        let (pid, rest) = raw.split_once(char::is_whitespace).expect("strace PID");
        let rest = rest.trim();
        if rest.starts_with("---") || rest.starts_with("+++") {
            continue;
        }
        if let Some(start) = rest.strip_suffix(" <unfinished ...>") {
            assert!(pending.insert(pid.to_owned(), start.to_owned()).is_none());
            continue;
        }
        let resumed;
        let call = if rest.starts_with("<...") {
            resumed = pending.remove(pid).expect("entry for resumed syscall")
                + rest.split_once("resumed>").unwrap().1.trim_start();
            &resumed
        } else {
            rest
        };
        let (args, result) = call
            .rsplit_once(" = ")
            .unwrap_or_else(|| panic!("unparsed trace: {raw}"));
        let (kind, args) = args.split_once('(').unwrap();
        assert!(
            ["open", "openat", "openat2", "open_by_handle_at"].contains(&kind),
            "{raw}"
        );
        opens += 1;
        let target = if kind == "open_by_handle_at" {
            // A failed unknown handle must not silently evade the observer.
            PathBuf::from(
                annotation(result).unwrap_or_else(|| panic!("unresolved handle attempt: {raw}")),
            )
        } else {
            let (prefix, quoted) = args.split_once('"').unwrap();
            let (name, _) = quoted.split_once('"').unwrap();
            assert!(!name.contains('\\'), "escaped path needs decoding: {raw}");
            let path = PathBuf::from(name);
            if path.is_absolute() {
                path
            } else {
                let base =
                    annotation(prefix).unwrap_or_else(|| panic!("unresolved relative open: {raw}"));
                match name {
                    // The file itself: not `base/`, which only a directory has.
                    "" => PathBuf::from(base),
                    _ => Path::new(base).join(path),
                }
            }
        };
        let proc_fd = target.to_str().unwrap().starts_with("/proc/")
            && target
                .parent()
                .unwrap()
                .file_name()
                .is_some_and(|s| s == "fd");
        let target = if proc_fd {
            let fd = target.file_name().unwrap().to_str().unwrap();
            pins.get(&(pid.to_owned(), fd.to_owned()))
                .cloned()
                .unwrap_or_else(|| panic!("unknown fd reopen: {raw}"))
        } else {
            target
        };
        if proc_fd && let Some(opened) = annotation(result) {
            let resolved = fs::canonicalize(&target).unwrap_or_else(|_| target.clone());
            assert_eq!(resolved, Path::new(opened), "stale fd mapping: {raw}");
        }
        if let Some((fd, _)) = result.split_once('<') {
            pins.insert(
                (pid.to_owned(), fd.to_owned()),
                PathBuf::from(annotation(result).unwrap()),
            );
        }
        let lock = target.parent() == Some(Path::new("/var/cache/clarified"))
            && target.extension().is_some_and(|e| e == "lock");
        if lock {
            continue;
        }
        if args.contains("O_WRONLY")
            || args.contains("O_RDWR")
            || args.contains("O_TRUNC")
            || args.contains("O_APPEND")
        {
            bad.push(raw.to_owned());
            continue;
        }
        if args.contains("O_PATH") {
            continue;
        }
        let resolved = fs::canonicalize(&target).unwrap_or_else(|_| target.clone());
        let special = fs::symlink_metadata(&target).is_ok_and(|m| {
            let t = m.file_type();
            t.is_fifo() || t.is_char_device() || t.is_block_device() || t.is_socket()
        });
        // Check every component before canonicalization: following a directory
        // symlink is forbidden even when its final target lands back in scope.
        let symlink = target
            .ancestors()
            .any(|p| fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink()));
        let excluded = forbidden
            .iter()
            .any(|p| target.starts_with(p) || resolved.starts_with(p));
        let in_scope = target.starts_with(scope) && resolved.starts_with(scope);
        // Runtime dependencies are explicit and read-only. The filesystem
        // root is opened for btrfs metadata ioctls, never listed as a scope.
        let runtime = target.starts_with("/nix/store")
            || target.starts_with(std::env::current_dir().unwrap().join("outputs/out/lib"))
            || target == Path::new("/etc/ld.so.cache")
            || target == Path::new("/proc/self/maps")
            || target == Path::new("/proc/swaps")
            || target == Path::new("/proc/self/uid_map")
            || target == Path::new("/proc/self/mountinfo")
            || target == Path::new("/proc/filesystems")
            // glibc's malloc counts the CPUs once more than eight threads
            // want an arena.
            || target == Path::new("/sys/devices/system/cpu/online")
            // The partial-matching memory budget: this process's cgroup
            // and its memory limits.
            || target == Path::new("/proc/self/cgroup")
            || (target.starts_with("/sys/fs/cgroup")
                && target.file_name().is_some_and(|n| n == "memory.max"))
            // Whether btrfs moves extents.
            || (target.starts_with("/sys/fs/btrfs")
                && target.file_name().is_some_and(|n| n == "exclusive_operation"))
            || target == Path::new("/var/cache/clarified")
            || target == scope.parent().unwrap();
        if special || (symlink && !runtime) || excluded || (!in_scope && !runtime) {
            bad.push(raw.to_owned());
        }
    }
    assert!(opens > 0, "empty open observer");
    assert!(pending.is_empty(), "unfinished open attempts: {pending:?}");
    bad
}
