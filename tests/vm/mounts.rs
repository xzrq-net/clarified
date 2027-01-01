//! PATHs on mounts of all kinds, end to end (docs/design.md "Walk and scope"): mounts
//! below a PATH, read-only and ID-mapped ones, several at once, and unmounted
//! subvolumes reached through the top level.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::cli::{Output, Stream, clarified, command, output, physical, u64_of};
use crate::fixture::{self, BLOCK_USIZE, Btrfs, random_bytes, run};

/// A mount made by a test, unmounted (and its mount point removed) on drop.
/// Declare it after the [`Btrfs`] it shows, so it goes first.
struct Mount(PathBuf);

impl Mount {
    /// A fresh, empty mount point outside the fixture's mount.
    fn point() -> PathBuf {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = PathBuf::from(format!("/tmp/clarified-alt-{}-{n}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        dir
    }

    /// Mounts subvolume `subvol` (a path from the top level) of `fs` at a
    /// new mount point: the top level and every subvolume outside `subvol`
    /// are unreachable by path from it.
    fn subvol(fs: &Btrfs, subvol: &str) -> Mount {
        Mount::subvol_with(fs, subvol, "")
    }

    /// [`Mount::subvol`] with more mount options, e.g. `",ro"`.
    fn subvol_with(fs: &Btrfs, subvol: &str, more: &str) -> Mount {
        let dir = Mount::point();
        let options = format!("subvol={subvol}{more}");
        let device = device(fs.root());
        run(
            "mount",
            &["-t", "btrfs", "-o", &options, &device, to_str(&dir)],
        );
        Mount(dir)
    }

    /// Mounts at `dir`, an existing directory, with `mount ARGS... dir`.
    fn at(dir: &Path, args: &[&str]) -> Mount {
        let mut all = args.to_vec();
        all.push(to_str(dir));
        run("mount", &all);
        Mount(dir.to_path_buf())
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

impl Drop for Mount {
    fn drop(&mut self) {
        let unmounted =
            fixture::status(Command::new("umount").arg(&self.0)).is_ok_and(|s| s.success());
        if unmounted && self.0.starts_with("/tmp/clarified-alt-") {
            let _ = fs::remove_dir(&self.0);
        }
    }
}

fn to_str(path: &Path) -> &str {
    path.to_str().unwrap()
}

/// The device mounted at `mnt` (the fixture's loop device), from
/// /proc/self/mountinfo.
fn device(mnt: &Path) -> String {
    let info = fs::read_to_string("/proc/self/mountinfo").unwrap();
    for line in info.lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        if fields[4] == to_str(mnt) {
            let sep = fields.iter().position(|f| *f == "-").unwrap();
            return fields[sep + 2].to_owned();
        }
    }
    panic!("{} is not mounted", mnt.display());
}

/// The id of the subvolume `path` is in, from btrfs-progs.
fn subvol_id(path: &Path) -> u64 {
    let out = run("btrfs", &["inspect-internal", "rootid", to_str(path)]);
    out.trim().parse().unwrap()
}

/// A root `--json` run with `args`, which must succeed.
fn json(args: &[&OsStr]) -> Stream {
    let mut all = vec![OsStr::new("--json")];
    all.extend(args);
    let out = clarified(&all);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.code(), 0, "{}{stdout}", out.stderr);
    Stream::parse(&out)
}

/// `id` → location of every `subvolume` record.
fn subvolumes(stream: &Stream) -> BTreeMap<u64, String> {
    (stream.of_type("subvolume").iter())
        .map(|s| {
            let location = s["location"]["path"].as_str().unwrap().to_owned();
            (u64_of(&s["id"]), location)
        })
        .collect()
}

/// The paths in `scope.skipped_mounts`.
fn skipped_mounts(stream: &Stream) -> Vec<String> {
    (stream.started()["scope"]["skipped_mounts"]
        .as_array()
        .unwrap()
        .iter())
    .map(|m| m["path"].as_str().unwrap().to_owned())
    .collect()
}

/// A subvolume outside a PATH's mount isn't looked for; mounting the top level
/// brings it into scope.
#[test]
fn mounting_the_top_level_reaches_unmounted_subvolumes() {
    let fs = Btrfs::new();
    for subvol in ["@", "@home"] {
        fs.subvolume(subvol);
    }
    let data = random_bytes(901, 32 * BLOCK_USIZE);
    fs.write("@/a", &data);
    fs.write("@home/b", &data);
    fs.sync();

    let one = Mount::subvol(&fs, "@");
    assert!(json(&[one.0.as_os_str()]).candidates().is_empty());

    let top = Mount::subvol(&fs, "/");
    let stream = json(&[OsStr::new("--apply"), top.0.as_os_str()]);
    assert_eq!(stream.candidates().len(), 1);
    assert_eq!(physical(&fs, "@/a"), physical(&fs, "@home/b"));
}

/// The walk stops at a mount below a PATH, so it never sees what is mounted
/// inside that; a PATH naming the inner mount includes it.
#[test]
fn mounts_below_a_path_are_not_crossed() {
    let fs = Btrfs::new();
    fs.subvolume("@");
    fs.subvolume("@data");
    fs.mkdir("@/x");
    let data = random_bytes(931, 32 * BLOCK_USIZE);
    fs.write("@/a", &data);
    fs.write("@data/b", &data);
    fs.sync();
    let outer = Mount::subvol(&fs, "@");
    let tmpfs = Mount::at(&outer.path("x"), &["-t", "tmpfs", "tmpfs"]);
    let inner = tmpfs.path("b");
    fs::create_dir(&inner).unwrap();
    let inner = Mount::at(&inner, &["--bind", to_str(&fs.path("@data"))]);

    let stream = json(&[OsStr::new("-v"), outer.0.as_os_str()]);
    assert!(stream.candidates().is_empty());
    assert_eq!(skipped_mounts(&stream), [to_str(&inner.0)]);
    let skipped = tmpfs.0.as_os_str().as_encoded_bytes().to_vec();
    assert_eq!(
        stream.reasons(),
        [("mount_point".to_owned(), skipped)].into()
    );

    let stream = json(&[outer.0.as_os_str(), inner.0.as_os_str()]);
    assert_eq!(stream.candidates().len(), 1);
    assert!(skipped_mounts(&stream).is_empty());
    drop((inner, tmpfs));
}

/// The start of a run names the mounts of the same filesystem that the walk will
/// skip: only those below a PATH that can be seen, and that no argument is about.
#[test]
fn skipped_mounts_are_named() {
    let fs = Btrfs::new();
    fs.subvolume("@");
    fs.subvolume("@backup");
    for dir in [
        "@/in",
        "@/in/backup",
        "@/in/hidden",
        "@/in-not",
        "@backup/deep",
    ] {
        fs.mkdir(dir);
    }
    let outer = Mount::subvol(&fs, "@");
    let backup = to_str(&fs.path("@backup")).to_owned();
    let bind = |at: &str| Mount::at(&outer.path(at), &["--bind", &backup]);
    let inside = bind("in/backup");
    let _beside = bind("in-not");
    let _hidden = bind("in/hidden");
    let _hiding = Mount::at(&outer.path("in/hidden"), &["-t", "tmpfs", "tmpfs"]);

    let path = outer.path("in");
    let mount = inside.0.as_os_str();
    let run = |args: &[&OsStr]| {
        let mut all = vec![path.as_os_str()];
        all.extend(args);
        skipped_mounts(&json(&all))
    };
    assert_eq!(run(&[]), [to_str(&inside.0)]);
    assert!(run(&[mount]).is_empty());
    assert!(run(&[inside.path("deep").as_os_str()]).is_empty());
    assert!(run(&[OsStr::new("--exclude"), mount]).is_empty());

    let human = clarified(&[&path]);
    let line = format!(
        "            skipped {} (separate mount, needs its own PATH)",
        to_str(&inside.0)
    );
    let stdout = String::from_utf8_lossy(&human.stdout);
    assert!(stdout.lines().any(|l| l == line), "{stdout}");
}

/// A read-only PATH mount makes every file source only, with a warning.
#[test]
fn readonly_path_mount_makes_everything_source_only() {
    let fs = Btrfs::new();
    fs.subvolume("a");
    let data = random_bytes(961, 32 * BLOCK_USIZE);
    fs.write("a/x", &data);
    fs.write("a/y", &data);
    fs.sync();
    let ro = Mount::subvol_with(&fs, "a", ",ro");
    let before = (physical(&fs, "a/x"), physical(&fs, "a/y"));

    let stream = json(&[OsStr::new("--apply"), ro.0.as_os_str()]);
    let warnings = stream.started()["warnings"].as_array().unwrap();
    assert!(
        warnings.iter().any(|w| w["reason"] == "readonly_mount"),
        "{warnings:?}"
    );
    assert!(stream.candidates().is_empty());
    // As neither file can be a destination, they were never read.
    let unretired = stream.of_type("unretired");
    assert_eq!(unretired.len(), 1, "{unretired:?}");
    assert_eq!(unretired[0]["reason"], "no_destination");
    assert_eq!(unretired[0]["equality"], "size_only");
    for progress in stream.of_type("progress") {
        assert_eq!(progress["bytes_read"], 0, "{progress}");
    }
    assert_eq!((physical(&fs, "a/x"), physical(&fs, "a/y")), before);
}

/// Owners hidden by an idmapped mount never pair files (P6): an owner
/// the mount doesn't map is unknown, so the file takes no part.
#[test]
fn idmapped_mounts_never_pair_different_owners() {
    let fs = Btrfs::new();
    let x = random_bytes(971, 32 * BLOCK_USIZE);
    let y = random_bytes(972, 32 * BLOCK_USIZE);
    for (rel, data, uid) in [
        ("p1", &x, 1000),
        ("p2", &x, 1001),
        ("q1", &y, 1000),
        ("q2", &y, 1000),
    ] {
        fs.write(rel, data);
        fs.chown(rel, uid, uid);
    }
    fs.sync();
    // Maps neither 1000 nor 1001.
    let idmapped = Mount::at(
        &Mount::point(),
        &[
            "--bind",
            "-o",
            "X-mount.idmap=b:5000:5000:1",
            to_str(fs.root()),
        ],
    );
    assert_eq!(fs::metadata(idmapped.path("p1")).unwrap().uid(), 65534);

    let out = clarified(&[
        OsStr::new("--json"),
        OsStr::new("-v"),
        idmapped.0.as_os_str(),
    ]);
    assert_eq!(out.code(), 0, "{}", out.stderr);
    let paths = Stream::parse(&out);
    assert!(paths.candidates().is_empty(), "{:?}", paths.pairs());
    let unknown = paths.reasons();
    assert!(
        unknown.iter().filter(|(r, _)| r == "unknown_owner").count() == 4,
        "{unknown:?}"
    );

    // Next to another mount, its uids can't be compared: a usage error.
    let both = clarified(&[fs.path("p1"), idmapped.0.clone()]);
    assert_eq!(both.code(), 2, "{}", both.stderr);
    let refused = format!("{} is on an ID-mapped mount", to_str(&idmapped.0));
    assert!(both.stderr.contains(&refused), "{}", both.stderr);
}

/// The owners that an ID-mapped mount does map are told apart as it maps them,
/// not as the filesystem has them: an unmapped one is unknown even if its uid
/// on disk is one that the mount gives to another.
#[test]
fn idmapped_mounts_pair_files_of_one_mapped_owner() {
    let fs = Btrfs::new();
    let x = random_bytes(974, 32 * BLOCK_USIZE);
    let y = random_bytes(975, 32 * BLOCK_USIZE);
    for (rel, data, uid) in [
        ("p1", &x, 1000),
        ("p2", &x, 1001),
        ("p3", &x, 5000), // not mapped, but what 1000 is mapped to
        ("p4", &x, 5000),
        ("q1", &y, 1000),
        ("q2", &y, 1000),
    ] {
        fs.write(rel, data);
        fs.chown(rel, uid, uid);
    }
    fs.sync();
    fixture::next_tick();
    let idmapped = Mount::at(
        &Mount::point(),
        &[
            "--bind",
            "-o",
            "X-mount.idmap=b:1000:5000:2",
            to_str(fs.root()),
        ],
    );
    let uid = |rel| fs::metadata(idmapped.path(rel)).unwrap().uid();
    assert_eq!(["p1", "p2", "p3"].map(uid), [5000, 5001, 65534]);

    let stream = json(&[
        OsStr::new("--apply"),
        OsStr::new("-v"),
        OsStr::new("--no-cache"),
        idmapped.0.as_os_str(),
    ]);
    assert_eq!(stream.candidates().len(), 1, "{:?}", stream.pairs());
    assert_eq!(physical(&fs, "q1"), physical(&fs, "q2"));
    let unknown: Vec<_> = (stream.reasons().into_iter())
        .filter(|(reason, _)| reason == "unknown_owner")
        .map(|(_, path)| path)
        .collect();
    let path = |rel| idmapped.path(rel).as_os_str().as_encoded_bytes().to_vec();
    assert_eq!(unknown, ["p3", "p4"].map(path));
}

/// `nobody` is an owner like any other where every uid is mapped. In a user
/// namespace that maps only some, its uid stands for every other owner.
#[test]
fn nobody_is_an_owner_unless_it_stands_for_unmapped_ones() {
    let fs = Btrfs::new();
    let data = random_bytes(973, 32 * BLOCK_USIZE);
    for (rel, uid) in [("a", 65534), ("b", 65534), ("c", 1000)] {
        fs.write(rel, &data);
        fs.chown(rel, uid, uid);
    }
    fs.sync();
    let args = ["--json", "-v", "--no-cache", to_str(fs.root())];
    let parsed = |out: Output| {
        assert_eq!(out.code(), 0, "{}", out.stderr);
        Stream::parse(&out)
    };
    let plain = parsed(clarified(&args));
    assert_eq!(plain.candidates().len(), 1, "{:?}", plain.pairs());
    assert!(!plain.reasons().iter().any(|(r, _)| r == "unknown_owner"));

    let mut unshare = Command::new("unshare");
    unshare.args(["--user", "--map-root-user"]);
    unshare.arg(command(&args).get_program()).args(args);
    let mapped = parsed(output(unshare));
    assert!(mapped.candidates().is_empty(), "{:?}", mapped.pairs());
    let unknown = mapped.reasons();
    assert_eq!(
        unknown.iter().filter(|(r, _)| r == "unknown_owner").count(),
        3
    );
}

/// Only a read-only mount that the files are reached through restricts them, as
/// in the kernel: one elsewhere doesn't, seen or hidden.
#[test]
fn readonly_mounts_elsewhere_do_not_matter() {
    let fs = Btrfs::new();
    fs.subvolume("@data");
    fs.mkdir("kept");
    let data = random_bytes(981, 32 * BLOCK_USIZE);
    fs.write("@data/a", &data);
    fs.write("kept/b", &data);
    fs.sync();
    let ro = Mount::subvol_with(&fs, "@data", ",ro");
    let _hiding = Mount::at(&ro.0, &["-t", "tmpfs", "tmpfs"]);
    let kept = Mount::at(
        &Mount::point(),
        &["--bind", "-o", "ro", to_str(&fs.path("kept"))],
    );
    assert!(fs::write(kept.path("probe"), b"").is_err(), "not read-only");

    let applied = json(&[OsStr::new("--apply"), fs.root().as_os_str()]);
    assert_eq!(applied.candidates().len(), 1);
    assert_eq!(applied.finished()["totals"]["groups_failed"], 0);
    assert_eq!(physical(&fs, "@data/a"), physical(&fs, "kept/b"));
}

/// With statmount refused (as some seccomp profiles do), a
/// PATH not on btrfs is still a usage error, and otherwise the missing
/// syscall is named.
#[test]
fn a_missing_mount_syscall_is_named() {
    let fs = Btrfs::new();
    let refusing = |nr: u32, args: &[&OsStr]| {
        let mut cmd = command(args);
        // SAFETY: only prctl, which is async-signal-safe, runs in the child.
        unsafe {
            std::os::unix::process::CommandExt::pre_exec(&mut cmd, move || refuse_syscall(nr));
        }
        output(cmd)
    };
    let statmount = 457;
    let out = refusing(statmount, &[OsStr::new("/proc")]);
    assert_eq!(out.code(), 2, "{}", out.stderr);
    assert!(out.stderr.contains("not on btrfs"), "{}", out.stderr);
    let out = refusing(statmount, &[fs.root().as_os_str()]);
    assert_eq!(out.code(), 1, "{}", out.stderr);
    assert!(
        out.stderr.contains("statmount(2) is unavailable"),
        "{}",
        out.stderr
    );
}

/// Installs a seccomp filter failing syscall `nr` with `ENOSYS`.
fn refuse_syscall(nr: u32) -> std::io::Result<()> {
    // struct sock_filter: code, jt, jf, k.
    const LD_NR: libc::sock_filter = libc::sock_filter {
        code: (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16,
        jt: 0,
        jf: 0,
        k: 0, // offsetof(struct seccomp_data, nr)
    };
    let program = [
        LD_NR,
        libc::sock_filter {
            code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
            jt: 0,
            jf: 1,
            k: nr,
        },
        libc::sock_filter {
            code: (libc::BPF_RET | libc::BPF_K) as u16,
            jt: 0,
            jf: 0,
            k: libc::SECCOMP_RET_ERRNO | libc::ENOSYS as u32,
        },
        libc::sock_filter {
            code: (libc::BPF_RET | libc::BPF_K) as u16,
            jt: 0,
            jf: 0,
            k: libc::SECCOMP_RET_ALLOW,
        },
    ];
    let prog = libc::sock_fprog {
        len: program.len() as u16,
        filter: program.as_ptr().cast_mut(),
    };
    // SAFETY: prog points at a valid filter for the duration of the call.
    let ret = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &raw const prog,
        )
    };
    if ret != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Each subvolume is reported at the place the walk entered it, whichever mount
/// that was through.
#[test]
fn subvolumes_are_reported_where_they_were_entered() {
    let fs = Btrfs::new();
    for subvol in ["a", "b"] {
        fs.subvolume(subvol);
        fs.write(&format!("{subvol}/f"), b"f");
    }
    fs.sync();
    let b = Mount::subvol_with(&fs, "b", ",ro");
    let a = fs.path("a");
    let found = subvolumes(&json(&[a.as_os_str(), b.0.as_os_str()]));
    let expected = [&a, &b.0].map(|path| (subvol_id(path), to_str(path).to_owned()));
    assert_eq!(found, BTreeMap::from(expected));
}
