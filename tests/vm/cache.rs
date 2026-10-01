//! Cache storage in private mount namespaces, including adversarial paths.
//! Child test processes avoid process-global environment/umask interference.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use clarified::apply::Rejection;
use clarified::cache::{
    Cache, Data, Error, FileFingerprint, Invalid, LoadStatus, MAX_AGE, MAX_FILE_BYTES, Seen,
};
use clarified::scan::{ContentMarker, Digest, Fingerprint};
use clarified::sys::{self, FsInfo, Timestamp};
use clarified::walk::Identity;

use crate::fixture::{Btrfs, USER, as_user, run};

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
    let out = cmd.output().unwrap();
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
fn cache_preexisting_temps_are_not_opened_or_removed() {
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
    {
        let info = sys::fs_info(File::open("/var/cache").unwrap().as_fd()).unwrap();
        match case.as_str() {
            "held" => assert!(matches!(Cache::open(&info), Err(Error::Held(_)))),
            "saved" => {
                let mut cache = Cache::open(&info).unwrap();
                assert_eq!(cache.load_status(), &LoadStatus::Loaded);
                assert_eq!(cache.data, data());
                cache.data.fingerprints[0].value.fingerprint.digest = Digest([9; 32]);
                cache.save().unwrap();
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
                    assert!(Cache::open(&info).is_err());
                    return;
                }
                let mut cache = Cache::open(&info).unwrap();
                let expected = if case == "user_default" {
                    "/var/home/.cache/clarified"
                } else {
                    "/var/user/new/cache/clarified"
                };
                assert_eq!(cache.path().parent().unwrap(), Path::new(expected));
                cache.data = data();
                cache.save().unwrap();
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
        fingerprints: vec![Seen {
            last_seen: now,
            value: FileFingerprint {
                identity: src,
                fingerprint: Fingerprint {
                    marker,
                    nodatasum: false,
                    digest: Digest([7; 32]),
                },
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
fn refused(info: &FsInfo) {
    assert!(
        matches!(Cache::open(info), Err(Error::Trust(_))),
        "untrusted path accepted"
    );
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
    cache.save().unwrap();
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
    cache.save().unwrap();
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
        refused(info);
    }
    perms("/var", 0o755);
    chown("/var", Some(USER), None).unwrap();
    refused(info);
    chown("/var", Some(0), None).unwrap();
    run("umount", &["/var/cache"]);
    fs::rename("/var/cache", "/var/real").unwrap();
    symlink("/var/real", "/var/cache").unwrap();
    refused(info);
    assert!(!Path::new("/var/real/clarified").exists());
}

fn unsafe_files(info: &FsInfo) {
    let (path, lock_path) = paths(info);
    let dir = path.parent().unwrap();
    perms(dir, 0o750);
    refused(info);
    perms(dir, 0o700);
    chown(dir, Some(USER), None).unwrap();
    refused(info);
    chown(dir, Some(0), None).unwrap();
    fs::rename(dir, "/var/cache/kept").unwrap();
    symlink("/var/cache/kept", dir).unwrap();
    refused(info);
    fs::remove_file(dir).unwrap();
    fs::rename("/var/cache/kept", dir).unwrap();
    for target in [&path, &lock_path] {
        if target.exists() {
            fs::remove_file(target).unwrap();
        }
        symlink("/dev/zero", target).unwrap();
        refused(info);
        fs::remove_file(target).unwrap();
        rustix::fs::mknodat(
            rustix::fs::CWD,
            target,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        refused(info);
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
        refused(info);
        fs::remove_file(target).unwrap();
        private_file(target, b"not ours");
        perms(target, 0o640);
        refused(info);
        perms(target, 0o600);
        chown(target, Some(USER), None).unwrap();
        refused(info);
        chown(target, Some(0), None).unwrap();
        let alias = Path::new("/var/cache/alias");
        fs::hard_link(target, alias).unwrap();
        refused(info);
        fs::remove_file(alias).unwrap();
        fs::remove_file(target).unwrap();
    }
}

fn preserve(info: &FsInfo) {
    let (path, _) = paths(info);
    for bytes in [b"user data".as_slice(), b"CLARIFIED-CAC", b""] {
        private_file(&path, bytes);
        let ino = fs::metadata(&path).unwrap().ino();
        let mut cache = Cache::open(info).unwrap();
        assert_eq!(
            cache.load_status(),
            &LoadStatus::Ignored(Invalid::WrongMagic)
        );
        assert_eq!(cache.data, Data::default());
        cache.data = data();
        assert!(matches!(cache.save(), Err(Error::Preserve { .. })));
        assert_eq!(fs::read(&path).unwrap(), bytes);
        assert_eq!(fs::metadata(&path).unwrap().ino(), ino);
    }
    fs::remove_file(&path).unwrap();
    let mut cache = Cache::open(info).unwrap();
    cache.data = data();
    cache.save().unwrap();
    drop(cache);
    let valid = fs::read(&path).unwrap();
    for (offset, value) in [(16, 2u32), (48, 3), (52, 2)] {
        let mut bytes = valid.clone();
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        reseal(&mut bytes);
        private_file(&path, &bytes);
        let mut cache = Cache::open(info).unwrap();
        assert!(matches!(
            cache.load_status(),
            LoadStatus::Ignored(Invalid::Version(_) | Invalid::Section { .. })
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
    cache.save().unwrap();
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
    assert_eq!(cache.data, Data::default());
    cache.data = data();
    cache.save().unwrap();
    drop(cache);
    assert_eq!(Cache::open(info).unwrap().data, data());
}

fn recheck(info: &FsInfo) {
    let mut cache = Cache::open(info).unwrap();
    cache.data = data();
    cache.save().unwrap();
    let path = cache.path().to_owned();
    let original = fs::read(&path).unwrap();
    perms("/var", 0o777);
    assert!(cache.save().is_err());
    perms("/var", 0o755);
    perms(path.parent().unwrap(), 0o750);
    assert!(cache.save().is_err());
    perms(path.parent().unwrap(), 0o700);
    perms(&path, 0o640);
    assert!(cache.save().is_err());
    perms(&path, 0o600);
    chown(&path, Some(USER), None).unwrap();
    assert!(cache.save().is_err());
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
    assert!(cache.save().is_err());
    fs::remove_file(&path).unwrap();
    fs::remove_file(cache.lock_path()).unwrap();
    private_file(cache.lock_path(), b"");
    assert!(cache.save().is_err());
}

fn concurrent(info: &FsInfo) {
    let mut cache = Cache::open(info).unwrap();
    cache.data = data();
    cache.save().unwrap();
    success(child("held"));
    cache.save().unwrap();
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
    let mut holder = child("holder")
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = holder.stdout.take().unwrap();
    let mut lines = std::io::BufReader::new(stdout).lines();
    assert!(lines.any(|l| l.unwrap() == "LOCKED"));
    assert!(matches!(Cache::open(info), Err(Error::Held(_))));
    holder.kill().unwrap();
    holder.wait().unwrap();
    Cache::open(info).unwrap().save().unwrap();
}

fn xdg(_info: &FsInfo) {
    for dir in ["/var/user", "/var/home"] {
        fs::create_dir(dir).unwrap();
        chown(dir, Some(USER), Some(USER)).unwrap();
        perms(dir, 0o700);
    }
    let mut cmd = child("user");
    cmd.env("XDG_CACHE_HOME", "/var/user/new/cache");
    success(cmd);
    for xdg in [None, Some(""), Some("relative")] {
        let mut cmd = child("user_default");
        cmd.env("HOME", "/var/home");
        if let Some(value) = xdg {
            cmd.env("XDG_CACHE_HOME", value);
        }
        success(cmd);
    }
    for path in ["/tmp/cache", "/var/user/../user/cache"] {
        let mut cmd = child("user_refused");
        cmd.env("XDG_CACHE_HOME", path);
        success(cmd);
    }
    // Every ancestor matters even when the final parent is privately owned.
    fs::create_dir("/var/foreign").unwrap();
    perms("/var/foreign", 0o755);
    chown("/var/foreign", Some(USER + 1), None).unwrap();
    fs::create_dir("/var/foreign/private").unwrap();
    chown("/var/foreign/private", Some(USER), None).unwrap();
    let mut cmd = child("user_refused");
    cmd.env("XDG_CACHE_HOME", "/var/foreign/private");
    success(cmd);
    symlink("/var/user", "/var/link").unwrap();
    let mut cmd = child("user_refused");
    cmd.env("XDG_CACHE_HOME", "/var/link/new");
    success(cmd);
    perms("/var/user", 0o775);
    let mut cmd = child("user_refused");
    cmd.env("XDG_CACHE_HOME", "/var/user/new/cache");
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
    cmd.env("XDG_CACHE_HOME", "/var/unsafe/owned/self");
    success(cmd);
    // Missing directories below that alias must not be created, either.
    let mut cmd = child("user_refused");
    cmd.env("XDG_CACHE_HOME", "/var/unsafe/owned/self/missing");
    success(cmd);
    assert!(!Path::new("/var/unsafe/owned/missing").exists());
    // Other users cannot read root's fingerprint file or its directory.
    let root_info = sys::fs_info(File::open("/var/cache").unwrap().as_fd()).unwrap();
    let mut root = Cache::open(&root_info).unwrap();
    root.data = data();
    root.save().unwrap();
    as_user(USER, USER, || {
        assert!(File::open(root.path()).is_err());
        assert!(fs::read_dir(root.path().parent().unwrap()).is_err());
    });
}

fn temps(info: &FsInfo) {
    let mut cache = Cache::open(info).unwrap();
    let dir = cache.path().parent().unwrap();
    let victim = Path::new("/var/victim");
    private_file(victim, b"untouched");
    let stale = dir.join(format!(".cache-{}-0.tmp", std::process::id()));
    symlink(victim, &stale).unwrap();
    cache.data = data();
    cache.save().unwrap();
    assert_eq!(fs::read(victim).unwrap(), b"untouched");
    assert!(stale.is_symlink());
    let entries: Vec<_> = fs::read_dir(cache.path().parent().unwrap())
        .unwrap()
        .collect();
    assert_eq!(entries.len(), 3); // cache, lock, untouched stale temp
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
    cache.save().unwrap();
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
    cache.save().unwrap();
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
    cache.save().unwrap();
    assert_ne!(fs::read(cache.path()).unwrap(), original);
}
