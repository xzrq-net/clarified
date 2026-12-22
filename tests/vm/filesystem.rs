//! `--filesystem` scope end to end (docs/design.md "Scope"): every
//! subvolume, mounted or not, reached by path from the top level through a
//! private copy of the PATH's mount, with paths shown from the top level as
//! `fs:/…`.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use serde_json::Value;

use crate::cli::{Stream, clarified, command, output, physical, u64_of, user_command};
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

/// A root `--filesystem --json` run with `args`, exiting `code`.
fn json(args: &[&OsStr], code: i32) -> Stream {
    let mut all = vec![OsStr::new("--filesystem"), OsStr::new("--json")];
    all.extend(args);
    checked(command(&all), code)
}

/// Runs `command`, checks its exit code, and parses its JSONL.
fn checked(command: Command, code: i32) -> Stream {
    let out = output(command);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.code(), code, "{}{stdout}", out.stderr);
    Stream::parse(&out)
}

/// `id` → (location, access) of every `subvolume` record.
fn subvolumes(stream: &Stream) -> BTreeMap<u64, (String, Value)> {
    (stream.of_type("subvolume").iter())
        .map(|s| {
            let location = s["location"]["path"].as_str().unwrap().to_owned();
            (u64_of(&s["id"]), (location, s["access"].clone()))
        })
        .collect()
}

/// Every path a file object in the stream names (candidates, unretired,
/// diagnostics).
fn file_paths(stream: &Stream) -> BTreeSet<String> {
    fn collect(value: &Value, out: &mut BTreeSet<String>) {
        match value {
            Value::Object(map) => {
                if let Some(Value::String(path)) = map.get("path") {
                    out.insert(path.clone());
                }
                map.values().for_each(|v| collect(v, out));
            }
            Value::Array(items) => items.iter().for_each(|v| collect(v, out)),
            _ => {}
        }
    }
    let mut out = BTreeSet::new();
    for kind in ["candidate", "unretired", "diagnostic"] {
        for event in stream.of_type(kind) {
            collect(event, &mut out);
        }
    }
    out
}

/// `(destination, source)` display paths of every candidate action.
fn pairs(stream: &Stream) -> BTreeSet<(String, String)> {
    (stream.pairs().into_iter())
        .map(|(d, s)| (String::from_utf8(d).unwrap(), String::from_utf8(s).unwrap()))
        .collect()
}

fn read_write() -> Value {
    serde_json::json!({"role": "source_and_destination"})
}

fn read_only() -> Value {
    serde_json::json!({"role": "source_only", "reasons": ["readonly_subvolume"]})
}

/// The PATH's mount shows one nested subvolume; the top level, its
/// siblings and their parents are found anyway, displayed from the top
/// level, and a read-only snapshot is source only unless opted in.
#[test]
fn unmounted_subvolumes_are_found_and_shown_from_the_top_level() {
    let fs = Btrfs::new();
    for subvol in ["@", "@home", "@home/user"] {
        fs.subvolume(subvol);
    }
    fs.mkdir("@/snaps");
    let data = random_bytes(901, 16 * BLOCK_USIZE);
    fs.write("@home/user/a", &data);
    fs.snapshot("@home/user", "@/snaps/user-ro", true);
    fs.write("@/b", &data);
    fs.write("@home/c", &random_bytes(902, 16 * BLOCK_USIZE));
    fs.sync();
    let alt = Mount::subvol(&fs, "@home/user");
    let ids: BTreeMap<&str, u64> = ["@", "@home", "@home/user", "@/snaps/user-ro"]
        .into_iter()
        .map(|rel| (rel, subvol_id(&fs.path(rel))))
        .collect();

    let stream = json(&[alt.0.as_os_str()], 0);
    let scope = &stream.started()["scope"];
    assert_eq!(scope["kind"], "filesystem");
    assert_eq!(scope["paths"][0]["path"], to_str(&alt.0));
    let expected = BTreeMap::from([
        (5, ("fs:/".to_owned(), read_write())),
        (ids["@"], ("fs:/@".to_owned(), read_write())),
        (ids["@home"], ("fs:/@home".to_owned(), read_write())),
        (
            ids["@home/user"],
            ("fs:/@home/user".to_owned(), read_write()),
        ),
        (
            ids["@/snaps/user-ro"],
            ("fs:/@/snaps/user-ro".to_owned(), read_only()),
        ),
    ]);
    assert_eq!(subvolumes(&stream), expected);
    // a's allocation is pinned by the read-only snapshot, so b's is retired.
    let found = pairs(&stream);
    assert_eq!(found.len(), 1, "{found:?}");
    let (dst, src) = found.first().unwrap();
    assert_eq!(dst, "fs:/@/b");
    assert!(
        ["fs:/@home/user/a", "fs:/@/snaps/user-ro/a"].contains(&src.as_str()),
        "{src}"
    );
    assert!(
        file_paths(&stream).iter().all(|p| p.starts_with("fs:/")),
        "{:?}",
        file_paths(&stream)
    );

    let human = clarified(&[OsStr::new("--filesystem"), alt.0.as_os_str()]);
    assert_eq!(human.code(), 0, "{}", human.stderr);
    let text = human.text();
    println!("{text}");
    for line in [
        format!(
            "scope       entire filesystem of {}, including unmounted subvolumes\n",
            alt.0.display()
        ),
        "            (paths start at its top-level subvolume, fs:/)\n".to_owned(),
        "subvolume   5      fs:/\n".to_owned(),
        format!(
            "subvolume   {:<6} fs:/@/snaps/user-ro  read-only: source only\n",
            ids["@/snaps/user-ro"]
        ),
        format!("  fs:/@/b ← {src}"),
    ] {
        assert!(text.contains(&line), "{line:?} in\n{text}");
    }

    let stream = json(&[OsStr::new("--modify-readonly"), alt.0.as_os_str()], 0);
    let found = subvolumes(&stream);
    assert_eq!(found[&ids["@/snaps/user-ro"]].1, read_write());
}

/// Apply across two subvolumes neither of which is reachable from the
/// PATH; a second run plans nothing and reuses the cache, which a run in
/// path scope shares (one cache per filesystem).
#[test]
fn apply_across_unmounted_subvolumes_converges_and_shares_the_cache() {
    let fs = Btrfs::new();
    for subvol in ["a", "b", "c"] {
        fs.subvolume(subvol);
    }
    let data = random_bytes(911, 64 * BLOCK_USIZE);
    fs.write("a/x", &data);
    fs.write("b/y", &data);
    // Same size, other content: every run must fingerprint it.
    fs.write("b/z", &random_bytes(912, 64 * BLOCK_USIZE));
    fs.sync();
    let alt = Mount::subvol(&fs, "c");
    let hash = |rel: &str| blake3::hash(&fs::read(fs.path(rel)).unwrap());
    let before = (hash("a/x"), hash("b/y"));
    assert_ne!(physical(&fs, "a/x"), physical(&fs, "b/y"));

    let stream = json(&[OsStr::new("--apply"), alt.0.as_os_str()], 0);
    let found = pairs(&stream);
    assert_eq!(found.len(), 1, "{found:?}");
    let operation = &stream.operations()[0];
    assert_eq!(operation["actions"][0]["outcome"], "ok", "{operation}");
    assert_eq!(physical(&fs, "a/x"), physical(&fs, "b/y"));
    assert_eq!((hash("a/x"), hash("b/y")), before);

    let again = json(&[alt.0.as_os_str()], 0);
    assert!(again.candidates().is_empty(), "{:?}", pairs(&again));
    assert_eq!(again.started()["cache"]["status"], "ready");
    assert!(u64_of(&again.started()["cache"]["entries"]) >= 2);
    // (bytes read, cache hits) of the scan.
    let reads = |stream: &Stream| {
        let progress = stream.of_type("progress");
        let last = progress.last().unwrap();
        (u64_of(&last["bytes_read"]), u64_of(&last["cache_hits"]))
    };
    let (read, hits) = reads(&again);
    assert!(read == 0 && hits >= 1, "{:?}", again.of_type("progress"));

    // Path scope, the same filesystem: the same cache, the same identities.
    let out = clarified(&[OsStr::new("--json"), fs.root().as_os_str()]);
    assert_eq!(out.code(), 0, "{}", out.stderr);
    let paths = Stream::parse(&out);
    assert!(paths.candidates().is_empty());
    let (read, hits) = reads(&paths);
    assert!(read == 0 && hits >= 1, "{:?}", paths.of_type("progress"));
}

/// A deleted subvolume the cleaner hasn't dropped is left out with a
/// reason, before the deletion is committed (only its orphan item shows
/// it) and after (its root item has no references); its references make
/// the allocation it shares unretirable.
#[test]
fn deleted_subvolume_pending_cleanup_is_skipped() {
    let fs = Btrfs::new();
    fs.subvolume("keep");
    let data = random_bytes(921, 16 * BLOCK_USIZE);
    fs.write("keep/x", &data);
    fs.snapshot("keep", "gone", false);
    fs.write("keep/y", &data);
    let gone_id = subvol_id(&fs.path("gone"));
    // An open file keeps the cleaner from dropping the deleted subvolume
    // (`btrfs_add_dead_root` waits for its last inode to go).
    let held = fs.open("gone/x");
    run("btrfs", &["subvolume", "delete", to_str(&fs.path("gone"))]);

    let check = |stream: &Stream| {
        let gone = format!("fs:subvolid={gone_id}");
        assert!(
            stream
                .reasons()
                .contains(&("pending_deletion".to_owned(), gone.into_bytes())),
            "{:?}",
            stream.reasons()
        );
        assert!(!subvolumes(stream).contains_key(&gone_id));
        assert!(
            file_paths(stream).iter().all(|p| !p.contains("gone/")),
            "{:?}",
            file_paths(stream)
        );
        // keep/x's allocation is also the deleted snapshot's: only y's can
        // be retired.
        assert_eq!(
            pairs(stream),
            BTreeSet::from([("fs:/keep/y".to_owned(), "fs:/keep/x".to_owned())])
        );
        assert!(stream.finished()["coverage"]["status"] == "complete");
    };
    check(&json(&[fs.root().as_os_str()], 0));
    fs.sync();
    check(&json(&[fs.root().as_os_str()], 0));
    drop(held);
}

/// Mounts inside the PATH's mount are not crossed: a tmpfs and a bind
/// mount of another subvolume contribute nothing, and what the tmpfs hides
/// is walked as part of the filesystem. The bound subvolume is walked
/// once, at its own location.
#[test]
fn mounts_inside_the_scope_are_not_crossed() {
    let fs = Btrfs::new();
    fs.subvolume("@");
    fs.subvolume("@home");
    for dir in ["@/data", "@/data/mnt", "@/data/bind"] {
        fs.mkdir(dir);
    }
    let hidden = random_bytes(931, 16 * BLOCK_USIZE);
    fs.write("@/data/mnt/hidden", &hidden);
    fs.write("@/data/z", &hidden);
    let data = random_bytes(932, 16 * BLOCK_USIZE);
    fs.write("@home/a", &data);
    fs.sync();
    let alt = Mount::subvol(&fs, "@");
    let tmpfs = Mount::at(&alt.path("data/mnt"), &["-t", "tmpfs", "tmpfs"]);
    fs::write(tmpfs.path("copy"), &data).unwrap();
    let bind = Mount::at(
        &alt.path("data/bind"),
        &["--bind", to_str(&fs.path("@home"))],
    );
    assert_eq!(fs::metadata(bind.path("a")).unwrap().ino(), 257);

    let stream = json(&[alt.0.as_os_str()], 0);
    // The hidden file and its copy, in either direction; nothing else.
    let found = pairs(&stream);
    let pair: Vec<BTreeSet<&str>> = (found.iter())
        .map(|(d, s)| BTreeSet::from([d.as_str(), s.as_str()]))
        .collect();
    assert_eq!(
        pair,
        [BTreeSet::from(["fs:/@/data/z", "fs:/@/data/mnt/hidden"])]
    );
    let paths = file_paths(&stream);
    for absent in ["fs:/@/data/mnt/copy", "fs:/@/data/bind/a"] {
        assert!(!paths.contains(absent), "{absent} in {paths:?}");
    }
    let reasons: Vec<String> = stream.reasons().into_iter().map(|(r, _)| r).collect();
    assert!(!reasons.contains(&"mount_point".to_owned()), "{reasons:?}");
    // @home/a has no copy on the filesystem, so it is in no record; it was
    // walked at its own location (the stream's subvolume list).
    let found = subvolumes(&stream);
    let locations: Vec<&str> = found.values().map(|(l, _)| l.as_str()).collect();
    assert_eq!(locations, ["fs:/", "fs:/@", "fs:/@home"]);
    drop((bind, tmpfs));
}

/// `--exclude` covers subvolumes at or under the excluded directory,
/// whether or not they are reachable from the PATH.
#[test]
fn excludes_cover_nested_subvolumes() {
    let fs = Btrfs::new();
    fs.mkdir("d");
    fs.subvolume("d/sub");
    fs.subvolume("other");
    fs.subvolume("c");
    let data = random_bytes(941, 16 * BLOCK_USIZE);
    for rel in ["t", "d/sub/s", "other/o"] {
        fs.write(rel, &data);
    }
    fs.sync();
    let alt = Mount::subvol(&fs, "c");
    let exclude = |rel: &str| fs.path(rel).into_os_string();
    let args = [
        OsStr::new("-v"),
        OsStr::new("--exclude"),
        &exclude("d"),
        OsStr::new("--exclude"),
        &exclude("other"),
        alt.0.as_os_str(),
    ];
    let stream = json(&args, 0);
    let reasons = stream.reasons();
    for path in ["fs:/d", "fs:/d/sub", "fs:/other"] {
        let excluded = ("excluded".to_owned(), path.as_bytes().to_vec());
        assert!(reasons.contains(&excluded), "{path}: {reasons:?}");
    }
    assert!(
        !reasons.iter().any(|(r, _)| r == "exclude_unreached"),
        "{reasons:?}"
    );
    assert!(stream.candidates().is_empty(), "{:?}", pairs(&stream));
    let paths = file_paths(&stream);
    assert!(
        paths
            .iter()
            .all(|p| !p.ends_with("/s") && !p.ends_with("/o")),
        "{paths:?}"
    );
    let locations: BTreeSet<String> = subvolumes(&stream).into_values().map(|(l, _)| l).collect();
    assert_eq!(
        locations,
        BTreeSet::from(["fs:/".to_owned(), "fs:/c".to_owned()])
    );

    // Without the excludes, all three copies are candidates.
    let stream = json(&[alt.0.as_os_str()], 0);
    let destinations: BTreeSet<String> = pairs(&stream).into_iter().map(|(d, _)| d).collect();
    assert_eq!(destinations.len(), 2, "{destinations:?}");

    // Excluding the top level leaves nothing: a usage error, whichever
    // mount names the filesystem.
    let everything = clarified(&[
        OsStr::new("--filesystem"),
        OsStr::new("--apply"),
        OsStr::new("--exclude"),
        fs.root().as_os_str(),
        alt.0.as_os_str(),
    ]);
    assert_eq!(everything.code(), 2, "{}", everything.stderr);
    assert!(
        (everything.stderr).contains("fs:/ is excluded by --exclude"),
        "{}",
        everything.stderr
    );
}

/// `--filesystem` is root mode's, and names one filesystem.
#[test]
fn filesystem_scope_is_refused_unprivileged_and_takes_one_path() {
    let fs = Btrfs::new();
    fs.write("f", b"data");
    let out = output(user_command(&[
        OsStr::new("--filesystem"),
        fs.root().as_os_str(),
    ]));
    assert_eq!(out.code(), 2, "{}", out.stderr);
    assert!(
        out.stderr.contains("--filesystem needs root mode"),
        "{}",
        out.stderr
    );
    assert!(out.stdout.is_empty());

    let file = fs.path("f");
    let out = clarified(&[
        OsStr::new("--filesystem"),
        fs.root().as_os_str(),
        file.as_os_str(),
    ]);
    assert_eq!(out.code(), 2, "{}", out.stderr);
    assert!(out.stderr.contains("exactly one PATH"), "{}", out.stderr);

    // A file names its filesystem as well as a directory does.
    let stream = json(&[file.as_os_str()], 0);
    assert_eq!(subvolumes(&stream).len(), 1);
}

/// `--exclude` is evaluated as the walk reaches entries, so a subvolume
/// that stays under an excluded directory is never admitted, however its
/// links change meanwhile. The renames make the subvolume's `INODE_REF`
/// chain, read one link at a time, pass outside the excluded directory
/// (`fs:/oN/d/sb`, a path that never existed); admission must not depend
/// on such a read. Every directory that ever leaves `x` is empty by then.
/// (Measured: about one run in ten reads such a location outside `x`,
/// where the design before reach-time admission admitted the subvolume.)
#[test]
fn exclusion_holds_under_concurrent_renames() {
    let fs = Btrfs::new();
    fs.mkdir("x");
    fs.mkdir("x/d");
    fs.subvolume("x/d/sb");
    let data = random_bytes(951, 16 * BLOCK_USIZE);
    fs.write("x/d/sb/f", &data);
    fs.write("t", &data);
    fs.sync();
    let sb = subvol_id(&fs.path("x/d/sb"));

    let stop = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let renamer = scope.spawn(|| {
            let mut n = 0u64;
            while !stop.load(Ordering::Relaxed) {
                let (inner, outer) = (format!("x/b{n}"), format!("o{n}"));
                fs.mkdir(&inner);
                fs::rename(fs.path("x/d"), fs.path(&format!("{inner}/d"))).unwrap();
                fs::rename(fs.path(&format!("{inner}/d")), fs.path("x/d")).unwrap();
                fs::rename(fs.path(&inner), fs.path(&outer)).unwrap();
                fs::remove_dir(fs.path(&outer)).unwrap();
                n += 1;
            }
            n
        });
        let exclude = fs.path("x").into_os_string();
        for _ in 0..50 {
            let args = [
                OsStr::new("--filesystem"),
                OsStr::new("--json"),
                OsStr::new("--exclude"),
                &exclude,
                fs.root().as_os_str(),
            ];
            let out = output(command(&args));
            let stdout = String::from_utf8_lossy(&out.stdout);
            // 3: the report of the unreached subvolume may read a torn
            // location, which only makes it a warning.
            assert!([0, 3].contains(&out.code()), "{}{stdout}", out.stderr);
            let stream = Stream::parse(&out);
            assert!(!subvolumes(&stream).contains_key(&sb));
            assert!(stream.candidates().is_empty(), "{:?}", pairs(&stream));
            let paths = file_paths(&stream);
            assert!(paths.iter().all(|p| !p.contains("sb/")), "{paths:?}");
        }
        stop.store(true, Ordering::Relaxed);
        assert!(renamer.join().unwrap() > 0);
    });
}

/// A subvolume the walk can't reach (here, below the directory depth the
/// fd limit allows) is reported as a coverage warning, at its location.
#[test]
fn unreached_subvolume_is_a_coverage_warning() {
    let fs = Btrfs::new();
    let mut deep = String::from("d");
    for _ in 0..30 {
        fs.mkdir(&deep);
        deep.push_str("/d");
    }
    fs.mkdir(&deep);
    let sub = format!("{deep}/sub");
    fs.subvolume(&sub);
    fs.write(&format!("{sub}/f"), b"data");
    fs.sync();

    let mut cmd = command(&[
        OsStr::new("--filesystem"),
        OsStr::new("--json"),
        fs.root().as_os_str(),
    ]);
    // SAFETY: setrlimit is async-signal-safe.
    unsafe {
        std::os::unix::process::CommandExt::pre_exec(&mut cmd, || {
            let limit = libc::rlimit {
                rlim_cur: 48,
                rlim_max: 48,
            };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &limit) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let stream = checked(cmd, 3);
    let reasons = stream.reasons();
    assert!(reasons.iter().any(|(r, _)| r == "too_deep"), "{reasons:?}");
    let unreached = (
        "unreached_subvolume".to_owned(),
        format!("fs:/{sub}").into_bytes(),
    );
    assert!(reasons.contains(&unreached), "{reasons:?}");
    let coverage = &stream.finished()["coverage"];
    assert_eq!(coverage["status"], "incomplete", "{coverage}");
}

/// A subvolume deleted after it was listed and before the walk is
/// `vanished`, not a coverage gap.
#[test]
fn subvolume_deleted_before_the_walk_vanished() {
    let fs = Btrfs::new();
    fs.subvolume("gone");
    fs.write("gone/f", b"data");
    fs.sync();
    let gone = subvol_id(&fs.path("gone"));
    let pause = Mount::point();
    let mut cmd = command(&[
        OsStr::new("--filesystem"),
        OsStr::new("--json"),
        fs.root().as_os_str(),
    ]);
    cmd.env("CLARIFIED_TEST_RESOLVED_PAUSE_DIR", &pause);
    let child = fixture::spawn(&mut cmd).unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !pause.join("paused").exists() {
        assert!(std::time::Instant::now() < deadline, "never paused");
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    run("btrfs", &["subvolume", "delete", to_str(&fs.path("gone"))]);
    fs::write(pause.join("go"), "").unwrap();
    let out = child.wait_with_output().unwrap();
    fs::remove_dir_all(&pause).unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}{stdout}");
    let out = crate::cli::Output {
        status: out.status,
        stdout: out.stdout,
        stderr: stderr.into_owned(),
    };
    let stream = Stream::parse(&out);
    let vanished = (
        "vanished".to_owned(),
        format!("fs:subvolid={gone}").into_bytes(),
    );
    assert!(
        stream.reasons().contains(&vanished),
        "{:?}",
        stream.reasons()
    );
    assert!(!subvolumes(&stream).contains_key(&gone));
}

/// A read-only PATH mount makes every file source only, with a warning.
#[test]
fn readonly_path_mount_makes_everything_source_only() {
    let fs = Btrfs::new();
    for subvol in ["a", "b", "c"] {
        fs.subvolume(subvol);
    }
    let data = random_bytes(961, 16 * BLOCK_USIZE);
    fs.write("a/x", &data);
    fs.write("b/y", &data);
    fs.sync();
    let alt = Mount::subvol_with(&fs, "c", ",ro");
    let before = (physical(&fs, "a/x"), physical(&fs, "b/y"));

    let stream = json(&[OsStr::new("--apply"), alt.0.as_os_str()], 0);
    let warnings = stream.started()["warnings"].as_array().unwrap();
    assert!(
        warnings.iter().any(|w| w["reason"] == "readonly_mount"),
        "{warnings:?}"
    );
    // One warning: the PATH mount is also a read-only mount "elsewhere",
    // which would say the same again.
    assert!(
        !warnings
            .iter()
            .any(|w| w["reason"] == "readonly_mount_elsewhere"),
        "{warnings:?}"
    );
    // Every subvolume is marked, since every file is source only.
    for (id, (_, access)) in subvolumes(&stream) {
        assert_eq!(
            access["reasons"][0], "readonly_mount",
            "subvolume {id}: {access}"
        );
    }
    assert!(stream.candidates().is_empty(), "{:?}", pairs(&stream));
    assert_eq!((physical(&fs, "a/x"), physical(&fs, "b/y")), before);
    let human = clarified(&[OsStr::new("--filesystem"), alt.0.as_os_str()]);
    let text = human.text();
    // The warning, and the four subvolumes summarized on one line.
    assert_eq!(text.matches("read-only mount").count(), 2, "{text}");
    assert!(
        text.contains("subvolumes  4 read-only mount, source only: fs:/ … fs:/c"),
        "{text}"
    );
}

/// Owners hidden by an idmapped mount never pair files (P6). In path
/// scope, an owner the mount doesn't map is unknown, so the file takes no
/// part; `--filesystem` drops the mapping and sees the real owners.
#[test]
fn idmapped_mounts_never_pair_different_owners() {
    let fs = Btrfs::new();
    let x = random_bytes(971, 16 * BLOCK_USIZE);
    let y = random_bytes(972, 16 * BLOCK_USIZE);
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

    let stream = json(&[idmapped.0.as_os_str()], 0);
    let found = pairs(&stream);
    let pair: Vec<BTreeSet<&str>> = (found.iter())
        .map(|(d, s)| BTreeSet::from([d.as_str(), s.as_str()]))
        .collect();
    assert_eq!(pair, [BTreeSet::from(["fs:/q1", "fs:/q2"])]);
}

/// A subvolume an administrator mounted read-only somewhere is source only
/// in `--filesystem` scope, though the walk reaches it through a writable
/// mount copy; `--modify-readonly` waives it.
#[test]
fn readonly_mount_elsewhere_is_source_only() {
    let fs = Btrfs::new();
    for subvol in ["@data", "@home"] {
        fs.subvolume(subvol);
    }
    let data = random_bytes(981, 16 * BLOCK_USIZE);
    fs.write("@data/big", &data);
    fs.write("@home/copy", &data);
    fs.write("@data/other", &random_bytes(982, 16 * BLOCK_USIZE));
    fs.write("@home/other", &random_bytes(982, 16 * BLOCK_USIZE));
    fs.sync();
    let ro = Mount::subvol_with(&fs, "@data", ",ro");
    let home = Mount::subvol(&fs, "@home");
    let data_id = subvol_id(&fs.path("@data"));
    let before = physical(&fs, "@data/big");

    let stream = json(&[OsStr::new("--apply"), home.0.as_os_str()], 0);
    let warnings = stream.started()["warnings"].as_array().unwrap();
    assert!(
        warnings
            .iter()
            .any(|w| w["reason"] == "readonly_mount_elsewhere"
                && w["message"].as_str().unwrap().contains(to_str(&ro.0))),
        "{warnings:?}"
    );
    let elsewhere = serde_json::json!(
        {"role": "source_only", "reasons": ["readonly_mount_elsewhere"]}
    );
    assert_eq!(subvolumes(&stream)[&data_id].1, elsewhere);
    // Each pair's only possible destination is @home's copy.
    assert_eq!(
        pairs(&stream),
        BTreeSet::from([
            ("fs:/@home/copy".to_owned(), "fs:/@data/big".to_owned()),
            ("fs:/@home/other".to_owned(), "fs:/@data/other".to_owned()),
        ])
    );
    assert_eq!(physical(&fs, "@data/big"), before);

    let human = clarified(&[OsStr::new("--filesystem"), home.0.as_os_str()]);
    assert!(
        human
            .text()
            .contains("fs:/@data  under a read-only mount elsewhere: source only"),
        "{}",
        human.text()
    );

    // Opted in: @data's files may be destinations again.
    let stream = json(&[OsStr::new("--modify-readonly"), home.0.as_os_str()], 0);
    assert_eq!(subvolumes(&stream)[&data_id].1, read_write());
}

/// In path scope too: a directory that is the root of a read-only bind
/// mount elsewhere makes its files source only.
#[test]
fn path_scope_honors_readonly_bind_mounts_elsewhere() {
    let fs = Btrfs::new();
    fs.mkdir("kept");
    let data = random_bytes(991, 16 * BLOCK_USIZE);
    fs.write("kept/a", &data);
    fs.write("b", &data);
    fs.sync();
    let ro = Mount::at(
        &Mount::point(),
        &["--bind", "-o", "ro", to_str(&fs.path("kept"))],
    );
    assert!(fs::write(ro.path("probe"), b"").is_err(), "not read-only");

    let out = clarified(&[OsStr::new("--json"), fs.root().as_os_str()]);
    assert_eq!(out.code(), 0, "{}", out.stderr);
    let stream = Stream::parse(&out);
    let kept = crate::cli::bytes_of(&fs.path("kept/a"));
    let b = crate::cli::bytes_of(&fs.path("b"));
    assert_eq!(stream.pairs(), BTreeSet::from([(b, kept)]));
}

/// A read-only mount of the filesystem whose root can't be identified
/// (another mount hides it) makes every file source only.
#[test]
fn hidden_readonly_mount_makes_everything_source_only() {
    let fs = Btrfs::new();
    fs.subvolume("ro");
    let data = random_bytes(995, 16 * BLOCK_USIZE);
    fs.write("a", &data);
    fs.write("b", &data);
    fs.sync();
    let ro = Mount::subvol_with(&fs, "ro", ",ro");
    let hiding = Mount::at(&ro.0, &["-t", "tmpfs", "tmpfs"]);

    let stream = json(&[fs.root().as_os_str()], 0);
    assert!(stream.candidates().is_empty(), "{:?}", pairs(&stream));
    let warnings = stream.started()["warnings"].as_array().unwrap();
    assert!(
        warnings
            .iter()
            .any(|w| w["reason"] == "readonly_mount_elsewhere"
                && w["message"].as_str().unwrap().contains("every file")),
        "{warnings:?}"
    );
    let stream = json(&[OsStr::new("--modify-readonly"), fs.root().as_os_str()], 0);
    assert_eq!(pairs(&stream).len(), 1);
    drop(hiding);
}

/// With statmount or listmount refused (as some seccomp profiles do), a
/// PATH not on btrfs is still a usage error, and otherwise the missing
/// syscall is named.
#[test]
fn missing_mount_syscalls_are_named() {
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
    let listmount = 458;
    let out = refusing(listmount, &[fs.root().as_os_str()]);
    assert_eq!(out.code(), 1, "{}", out.stderr);
    assert!(
        out.stderr.contains("listmount(2) is unavailable"),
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

/// PATHs on a writable and a read-only mount: each subvolume's access is
/// that of the mount it was entered through.
#[test]
fn subvolumes_report_the_mount_they_were_entered_through() {
    let fs = Btrfs::new();
    fs.subvolume("rw");
    fs.subvolume("ro");
    fs.write("rw/f", b"f");
    fs.write("ro/f", b"f");
    fs.sync();
    let ro = Mount::subvol_with(&fs, "ro", ",ro");
    let rw = fs.path("rw");
    let out = clarified(&[OsStr::new("--json"), rw.as_os_str(), ro.0.as_os_str()]);
    assert_eq!(out.code(), 0, "{}", out.stderr);
    let found = subvolumes(&Stream::parse(&out));
    assert_eq!(
        found[&subvol_id(&rw)].1,
        serde_json::json!({"role": "source_and_destination"})
    );
    assert_eq!(
        found[&subvol_id(&ro.0)].1,
        serde_json::json!({"role": "source_only", "reasons": ["readonly_mount"]})
    );
}
