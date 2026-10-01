//! Shared cache/run-lock trust helpers. Each scenario has a private mount
//! namespace and process-wide umask, isolated from other VM tests.

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown};
use std::path::Path;
use std::process::Command;
use std::sync::Barrier;

use clarified::lock::LockError;
use clarified::sys::{self, FsInfo};

use crate::fixture::{self, Btrfs, RunLock, USER, as_user, run};

fn case(name: &str) {
    let output = fixture::output(
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "cache_lock::cache_lock_child", "--nocapture"])
            .env("CLARIFIED_CACHE_LOCK_CASE", name),
    )
    .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn cache_lock_ancestors_include_bind_mount_alias_parents() {
    case("alias");
}

#[test]
fn cache_lock_unprivileged_creation_with_restrictive_umask() {
    case("umask");
}

#[test]
fn cache_lock_concurrent_first_creation() {
    case("concurrent");
}

#[test]
fn cache_lock_does_not_repair_preexisting_narrow_modes() {
    case("narrow");
}

#[test]
fn cache_lock_child() {
    let Ok(case) = std::env::var("CLARIFIED_CACHE_LOCK_CASE") else {
        return;
    };
    // SAFETY: only the mount namespace is unshared, not the fd table.
    unsafe { rustix::thread::unshare_unsafe(rustix::thread::UnshareFlags::NEWNS) }.unwrap();
    run("mount", &["--make-rprivate", "/"]);
    fs::create_dir_all("/var").unwrap();
    run(
        "mount",
        &["-t", "tmpfs", "-o", "mode=0755", "tmpfs", "/var"],
    );
    let filesystem = Btrfs::new();
    let info = sys::fs_info(filesystem.root_fd()).unwrap();
    match case.as_str() {
        "alias" => alias(&info),
        "umask" => restrictive_umask(&info),
        "concurrent" => concurrent(&info),
        "narrow" => narrow(&info),
        _ => panic!("unknown scenario {case}"),
    }
}

fn mode(path: impl AsRef<Path>, bits: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(bits)).unwrap();
}

fn user_dir(path: impl AsRef<Path>) {
    fs::create_dir_all(&path).unwrap();
    mode(&path, 0o700);
    chown(path, Some(USER), Some(USER)).unwrap();
}

fn refused(path: &Path, info: &FsInfo, expected: &'static str) {
    assert!(
        matches!(
            RunLock::acquire_in(path, info),
            Err(LockError::Untrusted { problem, .. }) if problem == expected
        ),
        "expected {expected} at {}",
        path.display()
    );
}

fn alias(info: &FsInfo) {
    fs::create_dir_all("/var/unsafe/owned/self").unwrap();
    chown("/var/unsafe/owned", Some(USER), Some(USER)).unwrap();
    mode("/var/unsafe/owned", 0o700);
    mode("/var/unsafe", 0o777);
    run(
        "mount",
        &["--bind", "/var/unsafe/owned", "/var/unsafe/owned/self"],
    );
    let runtime = Path::new("/var/unsafe/owned/self");
    as_user(USER, USER, || {
        refused(runtime, info, "writable by group or others");
    });
    assert!(!runtime.join("clarified").exists());
    mode("/var/unsafe", 0o755);
    chown("/var/unsafe", Some(USER + 1), None).unwrap();
    as_user(USER, USER, || {
        refused(runtime, info, "owned by another user");
    });
    chown("/var/unsafe", Some(0), None).unwrap();
    as_user(USER, USER, || {
        drop(RunLock::acquire_in(runtime, info).unwrap());
    });
}

fn restrictive_umask(info: &FsInfo) {
    for mask in [0o377, 0o777] {
        let runtime = format!("/var/user-{mask:o}");
        user_dir(&runtime);
        rustix::process::umask(rustix::fs::Mode::from_raw_mode(mask));
        as_user(USER, USER, || {
            let lock = RunLock::acquire_in(Path::new(&runtime), info).unwrap();
            let metadata = fs::metadata(lock.path()).unwrap();
            assert_eq!((metadata.uid(), metadata.mode() & 0o7777), (USER, 0o600));
            let metadata = fs::metadata(lock.path().parent().unwrap()).unwrap();
            assert_eq!((metadata.uid(), metadata.mode() & 0o7777), (USER, 0o700));
            drop(lock);
            drop(RunLock::acquire_in(Path::new(&runtime), info).unwrap());
        });
    }
}

fn concurrent(info: &FsInfo) {
    for round in 0..16 {
        let runtime = format!("/var/concurrent-{round}");
        user_dir(&runtime);
        rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o777));
        let ready = Barrier::new(8);
        let acquired = Barrier::new(8);
        // Keep real lock creation concurrent: exclude forks for the entire
        // wave, rather than serializing the individual acquire calls.
        fixture::without_spawning(|| {
            std::thread::scope(|scope| {
                let threads: Vec<_> = (0..8)
                    .map(|_| {
                        scope.spawn(|| {
                            as_user(USER, USER, || {
                                ready.wait();
                                let result =
                                    clarified::lock::RunLock::acquire_in(Path::new(&runtime), info);
                                // Keep the successful lock alive until every contender
                                // has tried: exactly one may acquire the same inode.
                                acquired.wait();
                                match result {
                                    Ok(_) => 1,
                                    Err(LockError::Held { .. }) => 0,
                                    other => panic!("unexpected first-creation result: {other:?}"),
                                }
                            })
                        })
                    })
                    .collect();
                let holders: usize = threads.into_iter().map(|t| t.join().unwrap()).sum();
                assert_eq!(holders, 1);
            })
        });
    }
}

fn narrow(info: &FsInfo) {
    let runtime = Path::new("/var/narrow");
    user_dir(runtime);
    let dir = runtime.join("clarified");
    user_dir(&dir);
    mode(&dir, 0);
    as_user(USER, USER, || {
        refused(runtime, info, "mode is not 0700");
    });
    assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o7777, 0);
    mode(&dir, 0o700);
    let file = dir.join(format!("{}.lock", info.uuid()));
    fs::File::create(&file).unwrap();
    chown(&file, Some(USER), Some(USER)).unwrap();
    mode(&file, 0);
    as_user(USER, USER, || {
        refused(runtime, info, "mode is not 0600");
    });
    assert_eq!(fs::metadata(&file).unwrap().mode() & 0o7777, 0);
}
