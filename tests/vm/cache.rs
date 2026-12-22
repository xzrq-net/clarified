//! Cache storage in private mount namespaces, including adversarial paths.
//! Child test processes avoid process-global environment/umask interference.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown, lchown, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use clarified::apply::Rejection;
use clarified::cache::{
    Data, Error, FileFingerprint, Invalid, LoadStatus, MAX_AGE, MAX_FILE_BYTES, Seen,
};
use clarified::lock::LockError;
use clarified::scan::{ConfirmKey, ContentMarker, Digest, Fingerprint};
use clarified::sys::{self, FsInfo, Timestamp};
use clarified::walk::Identity;

use crate::fixture::{self, Btrfs, Cache, RunLock, USER, as_user, run};

fn child(case: &str) -> Command {
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args(["--exact", "cache::cache_child", "--nocapture"])
        .env("CLARIFIED_CACHE_CASE", case)
        .env(
            "CLARIFIED_CACHE_NOW",
            std::env::var("CLARIFIED_CACHE_NOW").unwrap_or_else(|_| now().to_string()),
        )
        .env_remove("XDG_CACHE_HOME")
        .env_remove("HOME");
    cmd
}
fn success(mut cmd: Command) {
    let out = fixture::output(&mut cmd).unwrap();
    assert!(
        out.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
fn case(name: &str) {
    success(child(name));
}

#[test]
fn cache_roundtrip_atomic_replace_and_exclusion_keys() {
    case("roundtrip");
}
#[test]
fn cache_root_ignores_xdg() {
    let mut cmd = child("roundtrip");
    cmd.env("XDG_CACHE_HOME", "/tmp/must-not-be-used")
        .env("HOME", "/tmp/must-not-be-used");
    success(cmd);
}
#[test]
fn cache_root_rejects_untrusted_ancestors() {
    case("ancestors");
}
#[test]
fn cache_rejects_unsafe_directory_and_files() {
    case("files");
}
#[test]
fn cache_noncache_and_unknown_files_are_never_replaced() {
    case("preserve");
}
#[test]
fn cache_corruption_is_reported_and_replaced() {
    case("corrupt");
}
#[test]
fn cache_rechecks_trust_and_magic_before_save() {
    case("recheck");
}
#[test]
fn cache_concurrent_savers_and_process_death() {
    case("concurrent");
}
#[test]
fn cache_unprivileged_xdg_and_home_default() {
    case("xdg");
}
#[test]
fn cache_reclaims_only_locked_uuid_temps() {
    case("temps");
}
#[test]
fn cache_expiry_is_applied_on_save() {
    case("expiry");
}

#[test]
fn cache_failed_replace_preserves_old_file_and_cleans_temp() {
    case("failed_replace");
}

#[test]
fn cache_child() {
    let Ok(case) = std::env::var("CLARIFIED_CACHE_CASE") else {
        return;
    };
    // Nested children inherit their parent's namespace and cache filesystem.
    if case == "held"
        || case == "saved"
        || case == "holder"
        || case == "user"
        || case == "user_default"
        || case == "user_refused"
        || case == "parked"
        || case == "crash_save"
        || case == "user_policy"
    {
        let info = sys::fs_info(File::open("/var/cache").unwrap().as_fd()).unwrap();
        match case.as_str() {
            "held" => assert!(matches!(Cache::open(&info), Err(Error::Held(_)))),
            "saved" => {
                let mut cache = Cache::open(&info).unwrap();
                assert_eq!(cache.load_status(), &LoadStatus::Loaded);
                assert_eq!(cache.data, data());
                cache.data.fingerprints[0].value.fingerprint.digest = Digest([9; 32]);
                let _ = cache.save().unwrap();
            }
            "crash_save" => {
                let mut cache = Cache::open(&info).unwrap();
                cache.data = data();
                let _ = cache.save_with_hook(|| {
                    println!("TEMP_READY");
                    std::io::stdout().flush().unwrap();
                    loop {
                        std::thread::park();
                    }
                });
            }
            "parked" => {
                println!("EXEC_READY");
                std::io::stdout().flush().unwrap();
                loop {
                    std::thread::park();
                }
            }
            "holder" => {
                let _cache = Cache::open(&info).unwrap();
                println!("LOCKED");
                std::io::stdout().flush().unwrap();
                loop {
                    std::thread::park();
                }
            }
            _ => as_user(USER, USER, || {
                if case == "user_refused" {
                    let problem = std::env::var("CLARIFIED_CACHE_PROBLEM").unwrap();
                    trust(Cache::open(&info), &problem);
                    return;
                }
                if case == "user_policy" {
                    user_policy(&info);
                    return;
                }
                rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o377));
                let mut cache = Cache::open(&info).unwrap();
                let expected = if case == "user_default" {
                    "/var/home/.cache/clarified"
                } else {
                    "/var/user/new/cache/clarified"
                };
                assert_eq!(cache.path().parent().unwrap(), Path::new(expected));
                for path in if case == "user_default" {
                    vec!["/var/home/.cache"]
                } else {
                    vec!["/var/user/new", "/var/user/new/cache"]
                } {
                    let m = fs::metadata(path).unwrap();
                    assert_eq!((m.uid(), m.mode() & 0o7777), (USER, 0o700));
                }
                // Cache and apply locks must coexist at the same base.
                let runtime = Path::new(expected).parent().unwrap();
                let _run_lock = RunLock::acquire_in(runtime, &info).unwrap();
                cache.data = data();
                let _ = cache.save().unwrap();
                let path = cache.path().to_owned();
                drop(cache);
                assert_eq!(Cache::open(&info).unwrap().data, data());
                let m = fs::metadata(path).unwrap();
                assert_eq!((m.uid(), m.mode() & 0o7777, m.nlink()), (USER, 0o600, 1));
            }),
        }
        return;
    }

    // SAFETY: only the mount namespace is unshared, not the fd table.
    unsafe { rustix::thread::unshare_unsafe(rustix::thread::UnshareFlags::NEWNS) }.unwrap();
    run("mount", &["--make-rprivate", "/"]);
    fs::create_dir_all("/var").unwrap();
    run(
        "mount",
        &["-t", "tmpfs", "-o", "mode=0755", "tmpfs", "/var"],
    );
    fs::create_dir("/var/cache").unwrap();
    let fs = Btrfs::new();
    run(
        "mount",
        &["--bind", fs.root().to_str().unwrap(), "/var/cache"],
    );
    let info = sys::fs_info(fs.root_fd()).unwrap();
    match case.as_str() {
        "roundtrip" => roundtrip(&info, &fs),
        "ancestors" => ancestors(&info),
        "files" => unsafe_files(&info),
        "preserve" => preserve(&info),
        "corrupt" => corruption(&info),
        "recheck" => recheck(&info),
        "concurrent" => concurrent(&info),
        "xdg" => xdg(&info),
        "temps" => temps(&info),
        "expiry" => expiry(&info),
        "failed_replace" => failed_replace(&info),
        "cloexec" => cloexec(&info),
        "root_parent" => root_parent(&info),
        "changes" => changes(&info),
        "user_symlinks" => user_symlinks(&info),
        "user_groups" => user_groups(&info),
        "empty" => empty(&info),
        other => panic!("unknown case {other}"),
    }
}

fn data() -> Data {
    // Every nested child inherits the scenario's observation time.
    let marker = ContentMarker {
        size: 8192,
        mtime: Timestamp { sec: 3, nsec: 4 },
        ctime: Timestamp { sec: 5, nsec: 6 },
    };
    let src = Identity {
        subvol: 256,
        ino: 999,
        generation: 1,
    };
    let dst = Identity { ino: 1000, ..src };
    let now = std::env::var("CLARIFIED_CACHE_NOW")
        .unwrap()
        .parse()
        .unwrap();
    Data {
        confirm_key: ConfirmKey([3; 32]),
        sampling: Some(clarified::extent::SamplingPolicy::new(2).unwrap()),
        superseded_policy: None,
        ranges: Vec::new(),
        hashes: Vec::new(),
        dropped_derived: false,
        fingerprints: vec![Seen {
            last_seen: now,
            value: FileFingerprint {
                identity: src,
                fingerprint: Fingerprint {
                    marker,
                    nodatasum: false,
                    digest: Digest([7; 32]),
                },
                confirmed: Some(Digest([6; 32])),
            },
        }],
        rejections: vec![Seen {
            last_seen: now,
            value: Rejection {
                src,
                src_marker: marker,
                src_offset: 0,
                dst,
                dst_marker: marker,
                dst_offset: 4096,
                len: 4096,
            },
        }],
    }
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
fn perms(path: impl AsRef<Path>, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}
fn private_file(path: &Path, bytes: &[u8]) {
    File::create(path).unwrap().write_all(bytes).unwrap();
    perms(path, 0o600);
}
fn paths(info: &FsInfo) -> (PathBuf, PathBuf) {
    let cache = Cache::open(info).unwrap();
    (cache.path().to_owned(), cache.lock_path().to_owned())
}
fn trust<T: std::fmt::Debug>(result: Result<T, Error>, expected: &str) {
    match result {
        Err(Error::Trust(LockError::Untrusted { problem, .. })) => assert_eq!(problem, expected),
        other => panic!("expected trust failure {expected:?}: {other:?}"),
    }
}
fn refused(info: &FsInfo, expected: &str) {
    trust(Cache::open(info), expected);
}

fn roundtrip(info: &FsInfo, fs: &Btrfs) {
    // Isolated process: ensure creation corrects a restrictive umask.
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o777));
    let mut cache = Cache::open(info).unwrap();
    assert_eq!(
        cache.path().parent().unwrap(),
        Path::new("/var/cache/clarified")
    );
    assert_eq!(cache.load_status(), &LoadStatus::Missing);
    assert_eq!(cache.files().count(), 1);
    let lock_inode = fs::metadata(cache.lock_path()).unwrap().ino();
    cache.data = data();
    let _ = cache.save().unwrap();
    let sb = sys::superblock(sys::statx(fs.root_fd()).unwrap().mnt_id).unwrap();
    let own: Vec<_> = cache.files().collect();
    assert_eq!(own.len(), 2);
    assert!(
        own.iter()
            .all(|k| k.superblock == sb && k.subvol == Some(5))
    );
    let mut old = File::open(cache.path()).unwrap();
    let first = fs::read(cache.path()).unwrap();
    cache.data.fingerprints[0].value.fingerprint.digest = Digest([8; 32]);
    let _ = cache.save().unwrap();
    let new = fs::read(cache.path()).unwrap();
    let mut old_bytes = Vec::new();
    old.read_to_end(&mut old_bytes).unwrap();
    assert_eq!(old_bytes, first);
    assert_ne!(new, first);
    let own: Vec<_> = cache.files().collect();
    assert_eq!(own.len(), 3);
    assert_ne!(own[1].ino, own[2].ino);
    assert_eq!(fs::metadata(cache.lock_path()).unwrap().ino(), lock_inode);
    for p in [cache.path(), cache.lock_path()] {
        let m = fs::metadata(p).unwrap();
        assert_eq!((m.uid(), m.mode() & 0o7777), (0, 0o600));
    }
    assert_eq!(
        fs::metadata(cache.path().parent().unwrap()).unwrap().mode() & 0o7777,
        0o700
    );
    let expected = cache.data.clone();
    drop(cache);
    let cache = Cache::open(info).unwrap();
    assert_eq!(cache.load_status(), &LoadStatus::Loaded);
    assert_eq!(cache.data, expected);
}

fn ancestors(info: &FsInfo) {
    // /var is an ancestor of the held base. Sticky does not excuse write bits.
    for mode in [0o775, 0o777, 0o1777] {
        perms("/var", mode);
        refused(info, "writable by group or others");
    }
    perms("/var", 0o755);
    chown("/var", Some(USER), None).unwrap();
    refused(info, "owned by another user");
    chown("/var", Some(0), None).unwrap();
    run("umount", &["/var/cache"]);
    fs::rename("/var/cache", "/var/real").unwrap();
    symlink("/var/real", "/var/cache").unwrap();
    refused(info, "a symlink on the path");
    assert!(!Path::new("/var/real/clarified").exists());
}

fn unsafe_files(info: &FsInfo) {
    let (path, lock_path) = paths(info);
    let dir = path.parent().unwrap();
    perms(dir, 0o750);
    refused(info, "mode is not 0700");
    perms(dir, 0o700);
    chown(dir, Some(USER), None).unwrap();
    refused(info, "owned by another user");
    chown(dir, Some(0), None).unwrap();
    fs::rename(dir, "/var/cache/kept").unwrap();
    symlink("/var/cache/kept", dir).unwrap();
    refused(info, "not a directory");
    fs::remove_file(dir).unwrap();
    fs::rename("/var/cache/kept", dir).unwrap();
    for target in [&path, &lock_path] {
        if target.exists() {
            fs::remove_file(target).unwrap();
        }
        symlink("/dev/zero", target).unwrap();
        refused(
            info,
            if target == &lock_path {
                "a symlink"
            } else {
                "not a regular file"
            },
        );
        fs::remove_file(target).unwrap();
        rustix::fs::mknodat(
            rustix::fs::CWD,
            target,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        refused(info, "not a regular file");
        fs::remove_file(target).unwrap();
        // A device is pinned and rejected without executing its open handler.
        rustix::fs::mknodat(
            rustix::fs::CWD,
            target,
            rustix::fs::FileType::CharacterDevice,
            rustix::fs::Mode::from_raw_mode(0o600),
            rustix::fs::makedev(1, 5),
        )
        .unwrap();
        refused(info, "not a regular file");
        fs::remove_file(target).unwrap();
        private_file(target, b"not ours");
        perms(target, 0o640);
        refused(info, "mode is not 0600");
        perms(target, 0o600);
        chown(target, Some(USER), None).unwrap();
        refused(info, "owned by another user");
        chown(target, Some(0), None).unwrap();
        let alias = Path::new("/var/cache/alias");
        fs::hard_link(target, alias).unwrap();
        refused(info, "link count is not one");
        fs::remove_file(alias).unwrap();
        fs::remove_file(target).unwrap();
    }
}

fn preserve(info: &FsInfo) {
    let (path, _) = paths(info);
    for bytes in [b"user data".as_slice(), b"CLARIFIED-CAC"] {
        private_file(&path, bytes);
        let ino = fs::metadata(&path).unwrap().ino();
        let mut cache = Cache::open(info).unwrap();
        assert_eq!(
            cache.load_status(),
            &LoadStatus::Ignored(Invalid::WrongMagic)
        );
        assert!(cache.data.fingerprints.is_empty() && cache.data.rejections.is_empty());
        cache.data = data();
        assert!(matches!(cache.save(), Err(Error::Preserve { .. })));
        assert_eq!(fs::read(&path).unwrap(), bytes);
        assert_eq!(fs::metadata(&path).unwrap().ino(), ino);
    }
    fs::remove_file(&path).unwrap();
    let mut cache = Cache::open(info).unwrap();
    cache.data = data();
    let _ = cache.save().unwrap();
    drop(cache);
    let valid = fs::read(&path).unwrap();
    // A newer format version, an unknown section, another section revision,
    // and a pinned sampling policy of another algorithm version.
    for (offset, value) in [
        (16, 7u32),
        (88, 8),
        (92, 2),
        (422, clarified::extent::SamplingPolicy::VERSION + 1),
    ] {
        let mut bytes = valid.clone();
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        reseal(&mut bytes);
        private_file(&path, &bytes);
        let mut cache = Cache::open(info).unwrap();
        assert!(matches!(
            cache.load_status(),
            LoadStatus::Ignored(
                Invalid::Version(_) | Invalid::Section { .. } | Invalid::Policy { .. }
            )
        ));
        assert!(matches!(cache.save(), Err(Error::Preserve { .. })));
        assert_eq!(fs::read(&path).unwrap(), bytes);
    }
    let mut other_fs = valid.clone();
    other_fs[24] ^= 1;
    reseal(&mut other_fs);
    private_file(&path, &other_fs);
    let mut cache = Cache::open(info).unwrap();
    assert_eq!(
        cache.load_status(),
        &LoadStatus::Ignored(Invalid::Filesystem)
    );
    assert!(matches!(cache.save(), Err(Error::Preserve { .. })));
    assert_eq!(fs::read(&path).unwrap(), other_fs);
    drop(cache);
    private_file(&path, &valid);
    File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(MAX_FILE_BYTES as u64 + 1)
        .unwrap();
    let mut cache = Cache::open(info).unwrap();
    assert_eq!(cache.load_status(), &LoadStatus::Ignored(Invalid::TooLarge));
    assert!(matches!(cache.save(), Err(Error::Preserve { .. })));
}
fn reseal(bytes: &mut [u8]) {
    let end = bytes.len() - 32;
    let hash = blake3::hash(&bytes[..end]);
    bytes[end..].copy_from_slice(hash.as_bytes());
}
fn corruption(info: &FsInfo) {
    let mut cache = Cache::open(info).unwrap();
    cache.data = data();
    let _ = cache.save().unwrap();
    let path = cache.path().to_owned();
    drop(cache);
    let mut bytes = fs::read(&path).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    private_file(&path, &bytes);
    let mut cache = Cache::open(info).unwrap();
    assert!(matches!(
        cache.load_status(),
        LoadStatus::Ignored(Invalid::Corrupt(_))
    ));
    assert!(cache.data.fingerprints.is_empty() && cache.data.rejections.is_empty());
    cache.data = data();
    let _ = cache.save().unwrap();
    drop(cache);
    assert_eq!(Cache::open(info).unwrap().data, data());
    // An older format version is started over just the same.
    let mut old = fs::read(&path).unwrap();
    old[16..20].copy_from_slice(&5u32.to_le_bytes());
    reseal(&mut old);
    private_file(&path, &old);
    let mut cache = Cache::open(info).unwrap();
    assert_eq!(
        cache.load_status(),
        &LoadStatus::Ignored(Invalid::OldVersion(5))
    );
    assert!(cache.data.fingerprints.is_empty() && cache.data.rejections.is_empty());
    cache.data = data();
    let _ = cache.save().unwrap();
    drop(cache);
    assert_eq!(Cache::open(info).unwrap().data, data());
}

fn recheck(info: &FsInfo) {
    let mut cache = Cache::open(info).unwrap();
    cache.data = data();
    let _ = cache.save().unwrap();
    let path = cache.path().to_owned();
    let original = fs::read(&path).unwrap();
    perms("/var", 0o777);
    trust(cache.save(), "writable by group or others");
    perms("/var", 0o755);
    perms(path.parent().unwrap(), 0o750);
    trust(cache.save(), "directory owner or mode changed");
    perms(path.parent().unwrap(), 0o700);
    perms(&path, 0o640);
    trust(cache.save(), "mode is not 0600");
    perms(&path, 0o600);
    chown(&path, Some(USER), None).unwrap();
    trust(cache.save(), "owned by another user");
    chown(&path, Some(0), None).unwrap();
    assert_eq!(fs::read(&path).unwrap(), original);
    private_file(&path, b"now a different application owns this file");
    assert!(matches!(cache.save(), Err(Error::Preserve { .. })));
    assert_eq!(
        fs::read(&path).unwrap(),
        b"now a different application owns this file"
    );
    fs::remove_file(&path).unwrap();
    symlink("/etc/passwd", &path).unwrap();
    trust(cache.save(), "not a regular file");
    fs::remove_file(&path).unwrap();
    fs::remove_file(cache.lock_path()).unwrap();
    private_file(cache.lock_path(), b"");
    trust(cache.save(), "link count is not one");
}

fn concurrent(info: &FsInfo) {
    let mut cache = Cache::open(info).unwrap();
    cache.data = data();
    let _ = cache.save().unwrap();
    success(child("held"));
    let _ = cache.save().unwrap();
    success(child("held")); // rename did not replace the lock
    let lock_ino = fs::metadata(cache.lock_path()).unwrap().ino();
    drop(cache);
    success(child("saved"));
    let cache = Cache::open(info).unwrap();
    assert_eq!(
        cache.data.fingerprints[0].value.fingerprint.digest,
        Digest([9; 32])
    );
    assert_eq!(fs::metadata(cache.lock_path()).unwrap().ino(), lock_ino);
    drop(cache);
    use std::io::BufRead;
    let mut holder = fixture::spawn(child("holder").stdout(std::process::Stdio::piped())).unwrap();
    let stdout = holder.stdout.take().unwrap();
    let mut lines = std::io::BufReader::new(stdout).lines();
    assert!(lines.any(|l| l.unwrap() == "LOCKED"));
    assert!(matches!(Cache::open(info), Err(Error::Held(_))));
    holder.kill().unwrap();
    holder.wait().unwrap();
    let _ = Cache::open(info).unwrap().save().unwrap();
}

fn xdg(_info: &FsInfo) {
    for dir in ["/var/user", "/var/home"] {
        fs::create_dir(dir).unwrap();
        chown(dir, Some(USER), Some(USER)).unwrap();
        perms(dir, 0o700);
    }
    let mut cmd = child("user");
    cmd.env("XDG_CACHE_HOME", "/var/user/new/cache")
        .env("CLARIFIED_CACHE_PROBLEM", "writable by group or others");
    success(cmd);
    for xdg in [None, Some(""), Some("relative")] {
        let mut cmd = child("user_default");
        cmd.env("HOME", "/var/home");
        if let Some(value) = xdg {
            cmd.env("XDG_CACHE_HOME", value);
        }
        success(cmd);
    }
    for (path, problem) in [
        ("/tmp/cache", "writable by group or others"),
        ("/var/user/../user/cache", "not an absolute path without .."),
    ] {
        let mut cmd = child("user_refused");
        cmd.env("XDG_CACHE_HOME", path)
            .env("CLARIFIED_CACHE_PROBLEM", problem);
        success(cmd);
    }
    // Every ancestor matters even when the final parent is privately owned.
    fs::create_dir("/var/foreign").unwrap();
    perms("/var/foreign", 0o755);
    chown("/var/foreign", Some(USER + 1), None).unwrap();
    fs::create_dir("/var/foreign/private").unwrap();
    chown("/var/foreign/private", Some(USER), None).unwrap();
    let mut cmd = child("user_refused");
    cmd.env("XDG_CACHE_HOME", "/var/foreign/private")
        .env("CLARIFIED_CACHE_PROBLEM", "owned by another user");
    success(cmd);
    symlink("/var/user", "/var/link").unwrap();
    lchown("/var/link", Some(USER + 1), None).unwrap();
    let mut cmd = child("user_refused");
    cmd.env("XDG_CACHE_HOME", "/var/link/new")
        .env("CLARIFIED_CACHE_PROBLEM", "symlink owned by another user");
    success(cmd);
    chown("/var/user", None, Some(USER + 1)).unwrap();
    perms("/var/user", 0o775);
    let mut cmd = child("user_refused");
    cmd.env("XDG_CACHE_HOME", "/var/user/new/cache")
        .env("CLARIFIED_CACHE_PROBLEM", "writable by group or others");
    success(cmd);
    // A directory bound onto its own child has equal parent/child (dev,
    // ino) on different mounts. That must not hide an unsafe grandparent.
    fs::create_dir_all("/var/unsafe/owned/self").unwrap();
    chown("/var/unsafe/owned", Some(USER), Some(USER)).unwrap();
    perms("/var/unsafe/owned", 0o700);
    perms("/var/unsafe", 0o777);
    run(
        "mount",
        &["--bind", "/var/unsafe/owned", "/var/unsafe/owned/self"],
    );
    let mut cmd = child("user_refused");
    cmd.env("XDG_CACHE_HOME", "/var/unsafe/owned/self")
        .env("CLARIFIED_CACHE_PROBLEM", "writable by group or others");
    success(cmd);
    // Missing directories below that alias must not be created, either.
    let mut cmd = child("user_refused");
    cmd.env("XDG_CACHE_HOME", "/var/unsafe/owned/self/missing")
        .env("CLARIFIED_CACHE_PROBLEM", "writable by group or others");
    success(cmd);
    assert!(!Path::new("/var/unsafe/owned/missing").exists());
    // Other users cannot read root's fingerprint file or its directory.
    let root_info = sys::fs_info(File::open("/var/cache").unwrap().as_fd()).unwrap();
    let mut root = Cache::open(&root_info).unwrap();
    root.data = data();
    let _ = root.save().unwrap();
    as_user(USER, USER, || {
        assert_eq!(
            File::open(root.path()).unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            fs::read_dir(root.path().parent().unwrap())
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::PermissionDenied
        );
    });
}

fn temps(info: &FsInfo) {
    let cache = Cache::open(info).unwrap();
    let dir = cache.path().parent().unwrap().to_owned();
    let prefix = format!(".cache-{}-", info.uuid());
    let victim = Path::new("/var/victim");
    private_file(victim, b"untouched");
    let own = dir.join(format!("{prefix}123-0.tmp"));
    let own_link = dir.join(format!("{prefix}123-1.tmp"));
    private_file(&own, b"interrupted write");
    symlink(victim, &own_link).unwrap();
    let mut other_info = *info;
    other_info.fsid[0] ^= 1;
    let other = Cache::open(&other_info).unwrap();
    let live_other = dir.join(format!(".cache-{}-123-0.tmp", other_info.uuid()));
    private_file(&live_other, b"another uuid's active write");
    let lookalike = dir.join(format!("{prefix}123-2.tmp.extra"));
    private_file(&lookalike, b"not a temp");
    success(child("held")); // A contender must not clean the holder's temps.
    assert!(own.exists());
    assert!(own_link.is_symlink());
    drop(cache);
    let mut cache = Cache::open(info).unwrap();
    assert!(!own.exists());
    assert!(!own_link.is_symlink());
    assert!(live_other.exists());
    assert!(lookalike.exists());
    assert_eq!(fs::read(victim).unwrap(), b"untouched");
    cache.data = data();
    let _ = cache.save().unwrap();
    drop(cache);
    // An actual SIGKILL after temp fsync leaves a temp that the next holder removes.
    let mut writer = ready_child("crash_save", "TEMP_READY");
    writer.kill().unwrap();
    writer.wait().unwrap();
    let count = || {
        fs::read_dir(&dir)
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with(&prefix)
            })
            .count()
    };
    assert_eq!(count(), 2); // lookalike + orphan
    let cache = Cache::open(info).unwrap();
    assert_eq!(count(), 1);
    assert_eq!(cache.data, data());
    drop(other);
}

fn expiry(info: &FsInfo) {
    let mut cache = Cache::open(info).unwrap();
    cache.data = data();
    let expired = Seen {
        last_seen: now() - MAX_AGE,
        ..cache.data.fingerprints[0]
    };
    cache.data.fingerprints.push(expired);
    cache.data.rejections[0].last_seen = now() - MAX_AGE;
    let _ = cache.save().unwrap();
    assert_eq!(cache.data.fingerprints.len(), 1);
    assert!(cache.data.rejections.is_empty());
    drop(cache);
    let cache = Cache::open(info).unwrap();
    assert_eq!(cache.data.fingerprints.len(), 1);
    assert!(cache.data.rejections.is_empty());
}

fn failed_replace(info: &FsInfo) {
    let mut cache = Cache::open(info).unwrap();
    cache.data = data();
    let _ = cache.save().unwrap();
    let original = fs::read(cache.path()).unwrap();
    let inode = fs::metadata(cache.path()).unwrap().ino();
    cache.data.fingerprints[0].value.fingerprint.digest = Digest([12; 32]);
    run("chattr", &["+i", cache.path().to_str().unwrap()]);
    // The temporary file was written and fsynced, but rename is refused.
    assert!(matches!(cache.save(), Err(Error::Io { .. })));
    assert_eq!(fs::read(cache.path()).unwrap(), original);
    assert_eq!(fs::metadata(cache.path()).unwrap().ino(), inode);
    assert_eq!(
        fs::read_dir(cache.path().parent().unwrap())
            .unwrap()
            .count(),
        2
    );
    run("chattr", &["-i", cache.path().to_str().unwrap()]);
    let _ = cache.save().unwrap();
    assert_ne!(fs::read(cache.path()).unwrap(), original);
}

#[test]
fn cache_lock_and_pins_do_not_survive_exec() {
    case("cloexec");
}
#[test]
fn cache_root_does_not_create_system_parents() {
    case("root_parent");
}
#[test]
fn cache_reports_specific_concurrent_trust_changes() {
    case("changes");
}

fn ready_child(case: &str, ready: &str) -> std::process::Child {
    use std::io::BufRead;
    let mut child = fixture::spawn(child(case).stdout(std::process::Stdio::piped())).unwrap();
    let stdout = child.stdout.take().unwrap();
    assert!(
        std::io::BufReader::new(stdout)
            .lines()
            .any(|l| l.unwrap() == ready)
    );
    child
}
fn cloexec(info: &FsInfo) {
    let mut cache = Cache::open(info).unwrap();
    cache.data = data();
    let _ = cache.save().unwrap();
    let debug = format!("{cache:?}");
    assert!(debug.contains("fingerprints: 1"));
    assert!(debug.contains("rejections: 1"));
    assert!(!debug.contains("digest") && !debug.contains("ContentMarker"));
    let mut exec_child = ready_child("parked", "EXEC_READY");
    drop(cache);
    let cache = Cache::open(info); // Old non-CLOEXEC dup kept this locked.
    exec_child.kill().unwrap();
    exec_child.wait().unwrap();
    drop(cache.unwrap());
}
fn root_parent(info: &FsInfo) {
    run("umount", &["/var/cache"]);
    fs::remove_dir("/var/cache").unwrap();
    assert!(matches!(
        Cache::open(info),
        Err(Error::Trust(LockError::Io {
            errno: sys::Errno::NOENT,
            ..
        }))
    ));
    assert!(!Path::new("/var/cache").exists());
    assert_eq!(fs::metadata("/var").unwrap().mode() & 0o7777, 0o755);
}
fn changes(info: &FsInfo) {
    let mut cache = Cache::open(info).unwrap();
    cache.data = data();
    let _ = cache.save().unwrap();
    as_user(USER, USER, || trust(cache.save(), "effective user changed"));
    let path = cache.path().to_owned();
    let dir = path.parent().unwrap().to_owned();
    fs::rename(&dir, "/var/cache/old").unwrap();
    fs::create_dir(&dir).unwrap();
    perms(&dir, 0o700);
    trust(cache.save(), "directory was replaced");
    fs::remove_dir(&dir).unwrap();
    fs::rename("/var/cache/old", &dir).unwrap();
    let bytes = fs::read(&path).unwrap();
    let replacement = dir.join("replacement");
    trust(
        cache.save_with_hook(|| {
            private_file(&replacement, &bytes);
            fs::rename(&replacement, &path).unwrap();
        }),
        "changed during save",
    );
    assert_eq!(fs::read(&path).unwrap(), bytes);
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
    // Initial and current inode remain pinned; intermediate saves don't leak fds.
    let initial = cache.files().nth(1).unwrap();
    for _ in 0..16 {
        let _ = cache.save().unwrap();
        assert!(cache.files().count() <= 3);
        assert_eq!(cache.files().nth(1).unwrap(), initial);
    }
    let mut invalid = cache.data.rejections[0];
    invalid.value.len = 0;
    cache.data.rejections.push(invalid);
    assert_eq!(cache.save().unwrap().invalid, 1);
    drop(cache);
    assert_eq!(Cache::open(info).unwrap().data.rejections.len(), 1);
}

#[test]
fn cache_user_owned_symlinks_and_target_chains() {
    case("user_symlinks");
}
#[test]
fn cache_user_effective_group_exception_is_scoped() {
    case("user_groups");
}
#[test]
fn cache_empty_owned_regular_file_can_be_reset() {
    case("empty");
}

fn user_dir(path: &str, mode: u32) {
    fs::create_dir_all(path).unwrap();
    chown(path, Some(USER), Some(USER)).unwrap();
    perms(path, mode);
}
fn policy_command() -> Command {
    let mut cmd = child("user_policy");
    cmd.env("HOME", "/var/policy-home");
    cmd
}
fn user_policy(info: &FsInfo) {
    let action = std::env::var("CLARIFIED_CACHE_ACTION").unwrap_or_default();
    if action == "loop" {
        assert!(matches!(
            Cache::open(info),
            Err(Error::Io {
                errno: rustix::io::Errno::LOOP,
                ..
            })
        ));
        return;
    }
    let mut cache = Cache::open(info).unwrap();
    cache.data = data();
    let _ = cache.save().unwrap();
    if action == "retarget" {
        let original = fs::read(cache.path()).unwrap();
        trust(
            cache.save_with_hook(|| {
                fs::remove_file("/var/policy-home/.cache").unwrap();
                symlink("/var/policy-other", "/var/policy-home/.cache").unwrap();
            }),
            "directory was replaced",
        );
        assert_eq!(
            fs::read(
                Path::new("/var/policy-data/clarified").join(cache.path().file_name().unwrap())
            )
            .unwrap(),
            original
        );
        return;
    }
    if action == "empty" {
        let path = cache.path().to_owned();
        drop(cache);
        private_file(&path, b"");
        let inode = fs::metadata(&path).unwrap().ino();
        cache = Cache::open(info).unwrap();
        assert_eq!(cache.load_status(), &LoadStatus::Missing);
        assert!(cache.data.fingerprints.is_empty());
        cache.data = data();
        let _ = cache.save().unwrap();
        assert_ne!(fs::metadata(&path).unwrap().ino(), inode);
    }
    let path = cache.path().to_owned();
    drop(cache);
    let cache = Cache::open(info).unwrap();
    assert_eq!(cache.load_status(), &LoadStatus::Loaded);
    assert_eq!(cache.data, data());
    assert_eq!(
        fs::metadata(path.parent().unwrap()).unwrap().mode() & 0o7777,
        0o700
    );
    let meta = fs::metadata(&path).unwrap();
    assert_eq!((meta.uid(), meta.mode() & 0o7777), (USER, 0o600));
}

fn user_symlinks(info: &FsInfo) {
    user_dir("/var/policy-home", 0o700);
    user_dir("/var/policy-data", 0o700);
    let link = Path::new("/var/policy-home/.cache");
    symlink("/var/policy-data", link).unwrap();
    lchown(link, Some(USER), Some(USER)).unwrap();
    success(policy_command());
    assert!(Path::new("/var/policy-data/clarified").exists());
    // Root-owned symlinks and relative targets with .. are also accepted.
    fs::remove_file(link).unwrap();
    symlink("../policy-data", link).unwrap();
    success(policy_command());
    // Every link is checked, including links inside another link's target.
    symlink("policy-data", "/var/policy-alias").unwrap();
    fs::remove_file(link).unwrap();
    symlink("/var/policy-alias", link).unwrap();
    lchown(link, Some(USER), Some(USER)).unwrap();
    success(policy_command());
    lchown("/var/policy-alias", Some(USER + 1), None).unwrap();
    let mut cmd = child("user_refused");
    cmd.env("HOME", "/var/policy-home")
        .env("CLARIFIED_CACHE_PROBLEM", "symlink owned by another user");
    success(cmd);
    // A trusted link never excuses an unsafe target's ancestors.
    fs::remove_file(link).unwrap();
    fs::create_dir_all("/var/unsafe-target/private").unwrap();
    perms("/var/unsafe-target", 0o777);
    chown("/var/unsafe-target/private", Some(USER), Some(USER)).unwrap();
    perms("/var/unsafe-target/private", 0o700);
    symlink("/var/unsafe-target/private", link).unwrap();
    let mut cmd = child("user_refused");
    cmd.env("HOME", "/var/policy-home")
        .env("CLARIFIED_CACHE_PROBLEM", "writable by group or others");
    success(cmd);
    assert!(!Path::new("/var/unsafe-target/private/clarified").exists());
    // Owned links still have a finite resolution budget.
    fs::remove_file(link).unwrap();
    symlink(".cache", link).unwrap();
    lchown(link, Some(USER), Some(USER)).unwrap();
    let mut cmd = policy_command();
    cmd.env("CLARIFIED_CACHE_ACTION", "loop");
    success(cmd);
    // Owned dangling links may name a new cache tree, created through checked fds.
    fs::remove_file(link).unwrap();
    symlink("missing/cache", link).unwrap();
    lchown(link, Some(USER), Some(USER)).unwrap();
    success(policy_command());
    for p in ["/var/policy-home/missing", "/var/policy-home/missing/cache"] {
        let stat = fs::metadata(p).unwrap();
        assert_eq!((stat.uid(), stat.mode() & 0o7777), (USER, 0o700));
    }
    // The final clarified directory can itself be an owned symlink; its
    // target must still be private and owned by the effective user.
    fs::remove_file(link).unwrap();
    symlink("/var/policy-data", link).unwrap();
    fs::rename("/var/policy-data/clarified", "/var/policy-data/store").unwrap();
    symlink("store", "/var/policy-data/clarified").unwrap();
    lchown("/var/policy-data/clarified", Some(USER), Some(USER)).unwrap();
    success(policy_command());
    // A link retargeted after load must not redirect a save.
    user_dir("/var/policy-other", 0o700);
    user_dir("/var/policy-other/clarified", 0o700);
    let mut cmd = policy_command();
    cmd.env("CLARIFIED_CACHE_ACTION", "retarget");
    success(cmd);
    // The run lock retains its strict symlink policy even for owned links.
    as_user(USER, USER, || {
        assert!(matches!(
            RunLock::acquire_in(link, info),
            Err(LockError::Untrusted {
                problem: "a symlink on the path",
                ..
            })
        ));
    });
}

fn user_groups(info: &FsInfo) {
    user_dir("/var/policy-home", 0o775);
    user_dir("/var/policy-home/.cache", 0o775);
    success(policy_command());
    // The final private directory is not covered by the ancestor exception.
    perms("/var/policy-home/.cache/clarified", 0o775);
    let mut cmd = child("user_refused");
    cmd.env("HOME", "/var/policy-home")
        .env("CLARIFIED_CACHE_PROBLEM", "mode is not 0700");
    success(cmd);
    perms("/var/policy-home/.cache/clarified", 0o700);
    // A shared/secondary group is not accepted merely because the user owns
    // the directory or could access it through supplementary memberships.
    chown("/var/policy-home", None, Some(USER + 1)).unwrap();
    let mut cmd = child("user_refused");
    cmd.env("HOME", "/var/policy-home")
        .env("CLARIFIED_CACHE_PROBLEM", "writable by group or others");
    success(cmd);
    chown("/var/policy-home", None, Some(USER)).unwrap();
    as_user(USER, USER, || {
        assert!(matches!(
            RunLock::acquire_in(Path::new("/var/policy-home/.cache"), info),
            Err(LockError::Untrusted {
                problem: "writable by group or others",
                ..
            })
        ));
    });
    // Root is strict even when the writable group is root's own egid.
    chown("/var/cache", None, Some(0)).unwrap();
    perms("/var/cache", 0o775);
    trust(Cache::open(info), "writable by group or others");
    perms("/var/cache", 0o755);
}

fn empty(info: &FsInfo) {
    user_dir("/var/policy-home", 0o700);
    let mut cmd = policy_command();
    cmd.env("CLARIFIED_CACHE_ACTION", "empty");
    success(cmd);
    // Root-owned empty cache files can also be reset; ownership/mode/type
    // checks still run first and nonempty wrong-magic files stay preserved.
    let (path, _) = paths(info);
    private_file(&path, b"");
    let mut cache = Cache::open(info).unwrap();
    assert_eq!(cache.load_status(), &LoadStatus::Missing);
    cache.data = data();
    let _ = cache.save().unwrap();
    drop(cache);
    assert_eq!(Cache::open(info).unwrap().data, data());
    private_file(&path, b"");
    chown(&path, Some(USER), None).unwrap();
    trust(Cache::open(info), "owned by another user");
}
