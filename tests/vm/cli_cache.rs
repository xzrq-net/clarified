//! The binary across runs, with its cache (docs/design.md "Cache", P5): what
//! a second run doesn't read again, what it doesn't retry, and that no
//! cached hint, however wrong, makes a wrong dedupe.

use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::os::unix::fs::{FileExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use clarified::cache::{LoadStatus, MAX_AGE};
use clarified::sys;
use serde_json::Value;

use crate::cli::{Stream, clarified, command, output, physical, u64_of, user_command};
use crate::fixture::{BLOCK_USIZE, Btrfs, Cache, USER, random_bytes};
use crate::scan::forge_crc32c;

const MIB: usize = 1 << 20;

/// A root run with `args` and the filesystem's root as PATH; exits `code`.
fn json(fs: &Btrfs, args: &[&str], code: i32) -> Stream {
    let mut all: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
    all.extend([OsStr::new("--json"), fs.root().as_os_str()]);
    let out = clarified(&all);
    assert_eq!(out.code(), code, "{}", out.stderr);
    Stream::parse(&out)
}

/// The scan's last progress: (bytes read, cache hits).
fn reads(stream: &Stream) -> (u64, u64) {
    let progress = stream.of_type("progress");
    let last = progress.last().expect("a scan progress record");
    (u64_of(&last["bytes_read"]), u64_of(&last["cache_hits"]))
}

/// Root's cache of `fs`, opened (and locked) by the test itself.
fn cache(fs: &Btrfs) -> Cache {
    let cache = Cache::open(&sys::fs_info(fs.root_fd()).unwrap()).unwrap();
    assert_eq!(cache.load_status(), &LoadStatus::Loaded);
    cache
}

fn ino(fs: &Btrfs, rel: &str) -> u64 {
    fs::metadata(fs.path(rel)).unwrap().ino()
}

/// The cache entry of `rel` (of the top-level subvolume), if any.
fn entry(cache: &Cache, fs: &Btrfs, rel: &str) -> Option<usize> {
    let ino = ino(fs, rel);
    (cache.data.fingerprints.iter()).position(|f| f.value.identity.ino == ino)
}

/// Rewrites one byte of `rel` with its own value: content unchanged, new
/// mtime and ctime.
fn touch(fs: &Btrfs, rel: &str) {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(fs.path(rel))
        .unwrap();
    let mut byte = [0];
    file.read_exact_at(&mut byte, 0).unwrap();
    file.write_all_at(&byte, 0).unwrap();
}

/// Report-only twice, then apply, then once more: the second run takes the
/// fingerprints from the cache and plans the same; after apply, a run plans
/// nothing.
#[test]
fn a_second_run_uses_the_cache_and_converges_after_apply() {
    let fs = Btrfs::new();
    let data = random_bytes(200, 8 * MIB);
    fs.write("a", &data);
    fs.write("b", &data);
    fs.sync();

    let first = json(&fs, &[], 0);
    assert_eq!(first.started()["cache"]["status"], "ready");
    assert_eq!(first.started()["cache"]["entries"], 0);
    let location = first.started()["cache"]["location"]["path"].clone();
    assert_eq!(reads(&first), (0, 0), "stored checksums only");
    assert_eq!(first.candidates().len(), 1);
    let saved = &first.finished()["cache"];
    assert_eq!(saved["status"], "saved", "{saved}");
    assert_eq!(saved["entries"], 2);

    let second = json(&fs, &[], 0);
    assert_eq!(second.started()["cache"]["entries"], 2);
    assert_eq!(second.started()["cache"]["location"]["path"], location);
    assert_eq!(reads(&second), (0, 2));
    assert_eq!(second.pairs(), first.pairs());

    let applied = json(&fs, &["--apply"], 0);
    assert_eq!(reads(&applied), (0, 2));
    assert_eq!(applied.operations()[0]["actions"][0]["outcome"], "ok");
    assert_eq!(physical(&fs, "a"), physical(&fs, "b"));

    let after = json(&fs, &["--apply"], 0);
    assert!(after.candidates().is_empty());
    assert_eq!(reads(&after).0, 0);
    let unretired = after.of_type("unretired");
    assert_eq!(unretired.len(), 1);
    assert_eq!(unretired[0]["reason"], "already_shared");
    assert_eq!(unretired[0]["equality"], "extents");
    assert_eq!(fs::read(fs.path("a")).unwrap(), data);
    assert_eq!(fs::read(fs.path("b")).unwrap(), data);
}

/// Copies pinned by a read-only snapshot can't be retired. A second run
/// reuses the three files' cached fingerprints, and the snapshot's copies
/// (laid out exactly like them) derive theirs from those, with no cache
/// records of their own.
#[test]
fn snapshot_copies_need_no_cache_records() {
    let fs = Btrfs::new();
    fs.subvolume("vol");
    let data = random_bytes(201, 64 * MIB);
    for name in ["vol/one", "vol/two", "vol/three"] {
        fs.write(name, &data);
    }
    fs.snapshot("vol", "snap", true);
    fs.sync();
    for (run, hits) in [(1, 0), (2, 3)] {
        let stream = json(&fs, &[], 0);
        assert_eq!(reads(&stream), (0, hits), "run {run}");
        assert!(stream.candidates().is_empty());
        let unretired = stream.of_type("unretired");
        assert_eq!(unretired.len(), 3, "{unretired:?}");
        for u in unretired {
            assert_eq!(u["reason"], "source_only");
            assert_eq!(u["equality"], "csum");
        }
    }
}

/// `--no-cache` neither reads nor writes the cache.
#[test]
fn no_cache_leaves_the_cache_alone() {
    let fs = Btrfs::new();
    let data = random_bytes(202, 64 * BLOCK_USIZE);
    fs.write("a", &data);
    fs.write("b", &data);
    fs.sync();
    let first = json(&fs, &[], 0);
    let path = PathBuf::from(
        first.started()["cache"]["location"]["path"]
            .as_str()
            .unwrap(),
    );
    let before = fs::read(&path).unwrap();
    let inode = fs::metadata(&path).unwrap().ino();

    let disabled = json(&fs, &["--no-cache"], 0);
    assert_eq!(disabled.started()["cache"]["status"], "disabled");
    assert_eq!(disabled.finished()["cache"]["status"], "unused");
    assert_eq!(reads(&disabled).1, 0);
    assert_eq!(disabled.pairs(), first.pairs());
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(fs::metadata(&path).unwrap().ino(), inode);

    let out = clarified(&[OsStr::new("--no-cache"), fs.root().as_os_str()]);
    assert!(
        out.text().contains("cache       disabled (--no-cache)\n"),
        "{}",
        out.text()
    );
}

/// A wrong cached fingerprint pairs two different files; the kernel's compare refuses, nothing changes, the
/// wrong hints are dropped, and the next run, fingerprinting afresh, plans
/// nothing.
#[test]
fn a_poisoned_fingerprint_cannot_cause_a_wrong_dedupe_and_is_corrected() {
    let fs = Btrfs::new();
    let x = random_bytes(203, 256 * BLOCK_USIZE);
    let y = random_bytes(204, 256 * BLOCK_USIZE);
    fs.write("x", &x);
    fs.write("y", &y);
    fs.sync();
    let first = json(&fs, &[], 0);
    assert!(first.candidates().is_empty());

    let mut poisoned = cache(&fs);
    let (ix, iy) = (entry(&poisoned, &fs, "x"), entry(&poisoned, &fs, "y"));
    let digest = poisoned.data.fingerprints[ix.unwrap()]
        .value
        .fingerprint
        .digest;
    poisoned.data.fingerprints[iy.unwrap()]
        .value
        .fingerprint
        .digest = digest;
    let _ = poisoned.save().unwrap();
    drop(poisoned);
    let layouts = (physical(&fs, "x"), physical(&fs, "y"));

    let refused = json(&fs, &["--apply"], 3);
    assert_eq!(refused.candidates().len(), 1);
    let action = &refused.operations()[0]["actions"][0];
    assert_eq!(action["outcome"], "different", "{action}");
    assert_eq!(fs::read(fs.path("x")).unwrap(), x);
    assert_eq!(fs::read(fs.path("y")).unwrap(), y);
    assert_eq!((physical(&fs, "x"), physical(&fs, "y")), layouts);
    let corrected = cache(&fs);
    assert_eq!(entry(&corrected, &fs, "x"), None);
    assert_eq!(entry(&corrected, &fs, "y"), None);
    assert_eq!(corrected.data.rejections.len(), 1);
    drop(corrected);

    let again = json(&fs, &["--apply"], 0);
    assert!(again.candidates().is_empty());
    let honest = cache(&fs);
    let digest = |rel| {
        let i = entry(&honest, &fs, rel).unwrap();
        honest.data.fingerprints[i].value.fingerprint.digest
    };
    assert_ne!(digest("x"), digest("y"));
}

/// `data` with every block replaced by another of the same crc32c.
fn forge(data: &[u8]) -> Vec<u8> {
    (data.chunks(BLOCK_USIZE))
        .flat_map(|block| forge_crc32c(block, 100, 200))
        .collect()
}

/// A crc32c collision (equal block csums, different bytes): the kernel refuses
/// the dedupe, and while both files are unchanged its verdict keeps the pair
/// from being tried again. Once a file changes, the pair is tried again, and
/// once really equal, deduped.
#[test]
fn a_rejected_pair_is_not_retried_until_a_file_changes() {
    let fs = Btrfs::new();
    let a = random_bytes(205, 256 * BLOCK_USIZE);
    let forged = forge(&a);
    assert_ne!(forged, a);
    fs.write("a", &a);
    fs.write("f", &forged);
    fs.sync();
    // One verdict per allocation of f.
    let refuse = |allocations| {
        let refused = json(&fs, &["--apply"], 3);
        let action = &refused.operations()[0]["actions"][0];
        assert_eq!(action["outcome"], "different", "{action}");
        assert_eq!(fs::read(fs.path("a")).unwrap(), a);
        assert_eq!(fs::read(fs.path("f")).unwrap(), forged);
        assert_eq!(cache(&fs).data.rejections.len(), allocations);
    };
    refuse(1);
    for _ in 0..2 {
        let not_retried = json(&fs, &["--apply"], 0);
        assert!(not_retried.candidates().is_empty());
        assert!(not_retried.of_type("unretired").is_empty());
        assert_eq!(cache(&fs).data.rejections.len(), 1);
    }

    // Its first block rewritten (same bytes, new marker): the verdict lapses.
    touch(&fs, "f");
    refuse(2);

    // Really equal now: deduped.
    fs.write("f", &a);
    fs.sync();
    let deduped = json(&fs, &["--apply"], 0);
    assert_eq!(deduped.operations()[0]["actions"][0]["outcome"], "ok");
    assert_eq!(physical(&fs, "a"), physical(&fs, "f"));
}

/// A forged collision among real copies costs failed groups and another
/// run, not their dedupe: whichever file the plan pairs with it, the next run
/// knows better. The worst case for the plan is a forgery that may only be a
/// source.
#[test]
fn a_forged_file_only_delays_the_dedupe_of_real_copies() {
    let fs = Btrfs::new();
    let data = random_bytes(206, 64 * BLOCK_USIZE);
    let forged = forge(&data);
    let copies = ["b", "c", "d"];
    fs.write("a", &forged);
    fs.chattr("a", "+i");
    for name in copies {
        fs.write(name, &data);
    }
    fs.sync();
    let runs = (1..=4).find(|_| {
        let all = [OsStr::new("--apply"), fs.root().as_os_str()];
        let done = clarified(&all).code() == 0;
        assert_eq!(fs::read(fs.path("a")).unwrap(), forged);
        for name in copies {
            assert_eq!(fs::read(fs.path(name)).unwrap(), data);
        }
        done
    });
    assert_eq!(runs, Some(2));
    assert_eq!(physical(&fs, "b"), physical(&fs, "c"));
    assert_eq!(physical(&fs, "b"), physical(&fs, "d"));
    fs.chattr("a", "-i");
}

/// Moves everything in the cache of `fs` into the past.
fn age(fs: &Btrfs, seconds: u64) {
    let mut cache = cache(fs);
    for f in &mut cache.data.fingerprints {
        f.last_seen -= seconds;
    }
    let _ = cache.save().unwrap();
}

/// A run that learns nothing leaves the cache file alone, until its entries
/// are past half their life; then it renews them.
#[test]
fn the_cache_is_saved_only_with_something_new() {
    let fs = Btrfs::new();
    let data = random_bytes(207, 256 * BLOCK_USIZE);
    fs.write("a", &data);
    fs.write("b", &data);
    fs.sync();
    let first = json(&fs, &[], 0);
    assert_eq!(first.finished()["cache"]["status"], "saved");
    let path = PathBuf::from(
        first.started()["cache"]["location"]["path"]
            .as_str()
            .unwrap(),
    );
    let inode = || fs::metadata(&path).unwrap().ino();
    let before = inode();
    let second = json(&fs, &[], 0);
    assert_eq!(
        second.finished()["cache"],
        serde_json::json!({"status": "unchanged", "entries": 2})
    );
    assert_eq!(inode(), before);

    age(&fs, MAX_AGE / 2 + 1);
    let renewing = json(&fs, &[], 0);
    assert_eq!(reads(&renewing).1, 2, "still used");
    assert_eq!(renewing.finished()["cache"]["status"], "saved");
    assert_eq!(json(&fs, &[], 0).finished()["cache"]["status"], "unchanged");

    // Not seen for 30 days.
    let mut old = cache(&fs);
    for f in &mut old.data.fingerprints {
        f.last_seen -= MAX_AGE;
    }
    assert_eq!(old.save().unwrap().expired, 2);
}

/// A cache file that can't be used is reported and started over, whatever is
/// in it, and what a killed run left next to it doesn't matter.
#[test]
fn an_unusable_cache_is_started_over() {
    let fs = Btrfs::new();
    fs.write("a", &random_bytes(208, 64 * BLOCK_USIZE));
    fs.write("b", &random_bytes(209, 64 * BLOCK_USIZE));
    fs.sync();
    let path = cache_after_a_run(&fs);
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode(path.parent().unwrap()), 0o700);
    assert_eq!(mode(&path), 0o600);
    let good = fs::read(&path).unwrap();
    let mut older = good.clone();
    older[16] = 3;
    for (bytes, reason) in [
        (&b""[..], "cache_corrupt"),
        (b"something else entirely", "cache_corrupt"),
        (&good[..good.len() - 1], "cache_corrupt"),
        (&older, "cache_version"),
    ] {
        fs::write(&path, bytes).unwrap();
        // Left by a run that was killed, and since linked elsewhere.
        let (temp, link) = (
            path.with_extension("cache.tmp"),
            path.with_extension("link"),
        );
        fs::write(&link, &good[..100]).unwrap();
        fs::hard_link(&link, &temp).unwrap();
        let stream = json(&fs, &[], 0);
        let started = stream.started();
        assert_eq!(started["cache"]["status"], "ready", "{started}");
        assert_eq!(started["cache"]["entries"], 0);
        assert_eq!(started["warnings"][0]["reason"], reason, "{started}");
        assert_eq!(json(&fs, &[], 0).started()["cache"]["entries"], 2);
        assert!(!temp.exists());
        assert_eq!(fs::read(&link).unwrap(), &good[..100]);
    }
}

/// The cache file of `fs`, after a run that made it.
fn cache_after_a_run(fs: &Btrfs) -> PathBuf {
    let stream = json(fs, &[], 0);
    let path = &stream.started()["cache"]["location"]["path"];
    PathBuf::from(path.as_str().unwrap())
}

/// While one run holds the cache, another goes without.
#[test]
fn a_cache_in_use_is_done_without() {
    let fs = Btrfs::new();
    fs.write("a", &random_bytes(210, 64 * BLOCK_USIZE));
    fs.write("b", &random_bytes(212, 64 * BLOCK_USIZE));
    fs.sync();
    cache_after_a_run(&fs);
    let held = cache(&fs);
    let stream = json(&fs, &[], 0);
    let status = &stream.started()["cache"];
    assert_eq!(
        *status,
        serde_json::json!({"status": "unavailable", "reason": "cache_locked"})
    );
    assert_eq!(stream.finished()["cache"]["status"], "unused");
    drop(held);
    assert_eq!(json(&fs, &[], 0).started()["cache"]["status"], "ready");
}

/// Without root, everything is under XDG_CACHE_HOME or HOME, wherever that is
/// and whoever else may write there: here a directory in /tmp, through a
/// symlink, on the filesystem being deduplicated. A cron job has no more than
/// HOME, and can apply.
#[test]
fn a_home_directory_is_all_a_user_needs() {
    let fs = Btrfs::new();
    fs.mkdir("u");
    fs.chown("u", USER, USER);
    let data = random_bytes(211, 256 * BLOCK_USIZE);
    for name in ["u/a", "u/b"] {
        fs.write(name, &data);
        fs.chown(name, USER, USER);
    }
    fs.sync();
    std::os::unix::fs::symlink("u", fs.path("home")).unwrap();
    let scope = fs.path("u");
    let run = |env: &[(&str, &Path)]| {
        let mut command = user_command(&[
            OsStr::new("--apply"),
            OsStr::new("--json"),
            scope.as_os_str(),
        ]);
        command.env_remove("XDG_CACHE_HOME");
        command.envs(env.iter().copied());
        output(command)
    };

    let neither = run(&[]);
    assert_eq!(neither.code(), 1);
    assert!(
        neither.stderr.contains("HOME is not set"),
        "{}",
        neither.stderr
    );
    let home = fs.path("home");
    let first = run(&[("HOME", &home)]);
    assert_eq!(first.code(), 0, "{}", first.stderr);
    let first = Stream::parse(&first);
    assert_eq!(first.operations()[0]["actions"][0]["outcome"], "ok");
    let location = first.started()["cache"]["location"]["path"]
        .as_str()
        .unwrap();
    assert!(
        Path::new(location).starts_with(home.join(".cache/clarified")),
        "{location}"
    );
    assert!(fs.path("u/.cache/clarified").is_dir());
    let elsewhere = fs.path("u/elsewhere");
    let second = run(&[("HOME", &home), ("XDG_CACHE_HOME", &elsewhere)]);
    assert_eq!(second.code(), 0, "{}", second.stderr);
    assert!(elsewhere.join("clarified").is_dir());
}

/// Unprivileged, equal files that a snapshot also holds show FIEMAP
/// `SHARED`, so none can be a destination: they aren't read, and the run
/// says so rather than only "nothing to dedupe".
#[test]
fn unprivileged_copies_held_by_a_snapshot_are_reported_as_not_compared() {
    let fs = Btrfs::new();
    fs.subvolume("vol");
    fs.chown("vol", USER, USER);
    let data = random_bytes(206, 64 * BLOCK_USIZE);
    for name in ["vol/a", "vol/b"] {
        fs.write(name, &data);
        fs.chown(name, USER, USER);
    }
    fs.snapshot("vol", "snap", true);
    fs.sync();
    let scope = fs.path("vol");
    let out = output(user_command(&[OsStr::new("--json"), scope.as_os_str()]));
    assert_eq!(out.code(), 0, "{}", out.stderr);
    let stream = Stream::parse(&out);
    assert_eq!(stream.started()["mode"], "unprivileged");
    assert_eq!(reads(&stream).0, 0);
    let unretired: Vec<&Value> = stream.of_type("unretired");
    assert_eq!(unretired.len(), 1, "{unretired:?}");
    assert_eq!(unretired[0]["reason"], "shared");
    assert_eq!(unretired[0]["equality"], "size_only");

    let out = output(user_command(&[scope.as_os_str()]));
    assert!(
        out.text().contains(
            "plan: nothing to dedupe\n\
             not compared: 1 set of same-size files (2 files): every one that may be a \
             destination shares data with other files, so unprivileged mode can't tell \
             what deduping would free\n"
        ),
        "{}",
        out.text()
    );
}

/// A hard `RLIMIT_FSIZE` the cache doesn't fit in: the save fails and says
/// so; the apply before it stands and is reported.
#[test]
fn a_file_size_limit_only_costs_the_cache() {
    let fs = Btrfs::new();
    let limit = 2 * BLOCK_USIZE;
    // Enough fingerprints to outgrow the limit.
    for i in 0..60 {
        let data = random_bytes(1200 + i, limit);
        fs.write(&format!("a{i}"), &data);
        fs.write(&format!("b{i}"), &data);
    }
    fs.sync();
    let run = command(&[
        OsStr::new("--apply"),
        OsStr::new("--json"),
        fs.root().as_os_str(),
    ]);
    let mut limited = Command::new("prlimit");
    limited
        .arg(format!("--fsize={limit}:{limit}"))
        .arg(run.get_program())
        .args(run.get_args())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let out = output(limited);
    assert_eq!(out.code(), 0, "{}", out.stderr);
    let stream = Stream::parse(&out);
    let finished = stream.finished();
    assert_eq!(finished["totals"]["groups_failed"], 0, "{finished}");
    assert_eq!(
        u64_of(&finished["totals"]["deduped_bytes"]),
        60 * limit as u64
    );
    assert_eq!(finished["cache"]["status"], "failed", "{finished}");
    assert_eq!(finished["cache"]["reason"], "io_error", "{finished}");
}
