//! `--filesystem` scope end to end (docs/design.md "Scope"): every
//! subvolume, mounted or not, walked once through a private copy of the
//! PATH's mount, with paths shown from the top level as `fs:/…`.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::Value;

use crate::cli::{Stream, clarified, output, physical, u64_of, user_command};
use crate::fixture::{BLOCK_USIZE, Btrfs, random_bytes, run};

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
        let dir = Mount::point();
        let options = format!("subvol={subvol}");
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
        let unmounted = std::process::Command::new("umount")
            .arg(&self.0)
            .status()
            .is_ok_and(|s| s.success());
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
    let out = clarified(&all);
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
