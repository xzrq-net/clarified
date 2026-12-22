//! The binary across runs, with its cache (docs/design.md "Cache", P5): what
//! a second run doesn't read again, what it doesn't retry, and that no
//! cached hint, however wrong, makes a wrong dedupe.

use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::os::unix::fs::{FileExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use clarified::cache::{LoadStatus, MAX_AGE};
use clarified::scan::Digest;
use clarified::sys;
use serde_json::Value;

use crate::cli::{Stream, bytes_of, clarified, command, output, physical, u64_of, user_command};
use crate::fixture::{BLOCK_USIZE, Btrfs, Cache, Config, USER, random_bytes, run};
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

/// Report-only twice, then apply, then once more: the second run reads
/// nothing (fingerprints and confirmation digests come from the cache) and
/// plans the same; after apply, a run reads and plans nothing.
#[test]
fn a_second_run_reads_nothing_again_and_converges_after_apply() {
    let fs = Btrfs::new();
    let data = random_bytes(200, 8 * MIB);
    fs.write("a", &data);
    fs.write("b", &data);
    fs.sync();

    let first = json(&fs, &[], 0);
    assert_eq!(first.started()["cache"]["status"], "ready");
    assert_eq!(first.started()["cache"]["entries"], 0);
    let location = first.started()["cache"]["location"]["path"].clone();
    // crc32c: both were read to confirm them.
    assert_eq!(reads(&first), (16 * MIB as u64, 0));
    assert_eq!(first.candidates().len(), 1);
    let saved = &first.finished()["cache"];
    assert_eq!(saved["status"], "saved", "{saved}");
    assert_eq!(saved["entries"], 2);

    let second = json(&fs, &[], 0);
    assert_eq!(second.started()["cache"]["entries"], 2);
    assert_eq!(second.started()["cache"]["location"]["path"], location);
    // Two fingerprints and two confirmation digests reused.
    assert_eq!(reads(&second), (0, 4));
    assert_eq!(second.pairs(), first.pairs());
    for candidate in second.candidates() {
        assert_eq!(candidate["actions"][0]["evidence"], "confirmed");
    }

    let applied = json(&fs, &["--apply"], 0);
    assert_eq!(reads(&applied), (0, 4));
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

/// Copies pinned by a read-only snapshot can't be retired: the census says
/// so before confirmation, so not even the first run reads them, and a
/// second run reads nothing either: it reuses the three files' cached
/// fingerprints, and the snapshot's copies (laid out exactly like them)
/// derive theirs from those, with no cache records of their own.
#[test]
fn snapshot_pinned_copies_are_never_read() {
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
            assert_eq!(u["equality"], "unconfirmed");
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

/// A wrong cached fingerprint (a sha256 filesystem: no confirmation) pairs
/// two different files; the kernel's compare refuses, nothing changes, the
/// wrong hints are dropped, and the next run, fingerprinting afresh, plans
/// nothing.
#[test]
fn a_poisoned_fingerprint_cannot_cause_a_wrong_dedupe_and_is_corrected() {
    let fs = Btrfs::with(Config {
        csum: "sha256",
        ..Config::default()
    });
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

/// A crc32c collision (equal block csums, different bytes) whose cached
/// confirmation digest is made to match: the kernel refuses the dedupe, and
/// the hints that paired the files are dropped. Rederived, they split the
/// pair. Should hints claim equality again while both files are unchanged,
/// the kernel's verdict keeps the pair from being tried again; once a file
/// changes, the pair is compared again, and once really equal, deduped.
#[test]
fn a_rejected_pair_is_not_retried_until_a_file_changes() {
    let fs = Btrfs::new();
    let a = random_bytes(205, 256 * BLOCK_USIZE);
    let forged: Vec<u8> = (a.chunks(BLOCK_USIZE))
        .flat_map(|block| forge_crc32c(block, 100, 200))
        .collect();
    fs.write("a", &a);
    fs.write("f", &forged);
    fs.sync();
    let size = a.len() as u64;
    let first = json(&fs, &[], 0);
    assert!(first.candidates().is_empty());
    assert_eq!(reads(&first).0, 2 * size, "confirmation split them");

    // Gives f's cached confirmation digest a's value.
    let poison = || {
        let mut poisoned = cache(&fs);
        let (ia, i_f) = (entry(&poisoned, &fs, "a"), entry(&poisoned, &fs, "f"));
        let confirmed: Option<Digest> = poisoned.data.fingerprints[ia.unwrap()].value.confirmed;
        assert!(confirmed.is_some());
        poisoned.data.fingerprints[i_f.unwrap()].value.confirmed = confirmed;
        let _ = poisoned.save().unwrap();
    };
    poison();
    let refused = json(&fs, &["--apply"], 3);
    assert_eq!(reads(&refused), (0, 4));
    let action = &refused.operations()[0]["actions"][0];
    assert_eq!(action["outcome"], "different", "{action}");
    assert_eq!(fs::read(fs.path("a")).unwrap(), a);
    assert_eq!(fs::read(fs.path("f")).unwrap(), forged);

    // The hints were dropped: compared afresh, and split.
    let corrected = json(&fs, &["--apply"], 0);
    assert!(corrected.candidates().is_empty());
    assert_eq!(reads(&corrected).0, 2 * size);
    assert_eq!(cache(&fs).data.rejections.len(), 1);

    // Hints claiming equality again, both files unchanged: not tried.
    poison();
    let not_retried = json(&fs, &["--apply"], 0);
    assert_eq!(reads(&not_retried), (0, 4));
    assert!(not_retried.candidates().is_empty());
    assert!(not_retried.of_type("unretired").is_empty());
    assert_eq!(cache(&fs).data.rejections.len(), 1);

    // Changed (same bytes, new marker): the verdict lapses; f is compared
    // again (a's digest still holds), and split.
    touch(&fs, "f");
    let retried = json(&fs, &["--apply"], 0);
    assert!(retried.candidates().is_empty());
    assert_eq!(reads(&retried).0, size);
    assert!(cache(&fs).data.rejections.is_empty());

    // Really equal now: deduped.
    fs.write("f", &a);
    fs.sync();
    let deduped = json(&fs, &["--apply"], 0);
    assert_eq!(deduped.operations()[0]["actions"][0]["outcome"], "ok");
    assert_eq!(physical(&fs, "a"), physical(&fs, "f"));
}

/// A wrong hint that keeps equal files apart draws no kernel verdict to
/// contradict it, so it must not last: using a hint never renews it, and 30
/// days after a run last derived it, it is gone. (Whole files only: partial
/// matching streams the files' block hashes anyway, so it finds them equal
/// whatever their whole-file hints say.)
#[test]
fn a_hint_keeping_equal_files_apart_expires_unrenewed() {
    let fs = Btrfs::new();
    let data = random_bytes(207, 256 * BLOCK_USIZE);
    fs.write("a", &data);
    fs.write("b", &data);
    fs.sync();
    assert_eq!(json(&fs, &["--whole-files"], 0).candidates().len(), 1);

    let mut wrong = cache(&fs);
    let ib = entry(&wrong, &fs, "b").unwrap();
    wrong.data.fingerprints[ib].value.fingerprint.digest = Digest([0x55; 32]);
    let derived_at = wrong.data.fingerprints[ib].last_seen;
    let _ = wrong.save().unwrap();
    drop(wrong);
    for _ in 0..2 {
        let kept_apart = json(&fs, &["--apply", "--whole-files"], 0);
        assert!(kept_apart.candidates().is_empty());
        assert_eq!(reads(&kept_apart).0, 0);
        let used = cache(&fs);
        let b = used.data.fingerprints[entry(&used, &fs, "b").unwrap()];
        assert_eq!(b.value.fingerprint.digest, Digest([0x55; 32]));
        assert_eq!(b.last_seen, derived_at, "using a hint renews it");
    }

    // 30 days on (the records made older instead).
    let mut aged = cache(&fs);
    for f in &mut aged.data.fingerprints {
        f.last_seen -= MAX_AGE;
    }
    let report = aged.save().unwrap();
    assert_eq!(report.expired, 2);
    drop(aged);
    let rederived = json(&fs, &["--apply", "--whole-files"], 0);
    assert_eq!(rederived.operations()[0]["actions"][0]["outcome"], "ok");
    assert_eq!(physical(&fs, "a"), physical(&fs, "b"));
}

/// Removes a bind mount and its directories when dropped.
struct Bind {
    base: PathBuf,
    target: PathBuf,
}

impl Bind {
    /// `source` bind-mounted at a fresh trusted directory under /run.
    fn new(source: &Path) -> Bind {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let base = PathBuf::from(format!("/run/clarified-bind-{}-{n}", std::process::id()));
        let target = base.join("home");
        fs::create_dir_all(&target).unwrap();
        for dir in [&base, &target] {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let (source, at) = (source.to_str().unwrap(), target.to_str().unwrap());
        run("mount", &["--bind", source, at]);
        Bind { base, target }
    }
}

impl Drop for Bind {
    fn drop(&mut self) {
        run("umount", &[self.target.to_str().unwrap()]);
        fs::remove_dir_all(&self.base).unwrap();
    }
}

/// A user's cache can live on the filesystem being deduplicated, reached by
/// another mount: the walk still recognizes its files (by superblock and
/// inode, not path) and leaves them alone, even next to an equal copy.
#[test]
fn the_cache_and_its_lock_take_no_part_even_through_a_bind_mount() {
    let fs = Btrfs::new();
    fs.mkdir("u");
    fs.chown("u", USER, USER);
    fs::set_permissions(fs.path("u"), fs::Permissions::from_mode(0o700)).unwrap();
    let bind = Bind::new(&fs.path("u"));
    let cache_home = bind.target.join("cache");
    let user = |args: &[&OsStr]| {
        let mut command = user_command(args);
        command.env("XDG_CACHE_HOME", &cache_home);
        let out = output(command);
        assert_eq!(out.code(), 0, "{}", out.stderr);
        Stream::parse(&out)
    };
    let scope = fs.path("u");
    let args = [
        OsStr::new("--json"),
        OsStr::new("-v"),
        OsStr::new("--apply"),
        scope.as_os_str(),
    ];

    let first = user(&args);
    let location = first.started()["cache"]["location"]["path"]
        .as_str()
        .unwrap();
    let name = Path::new(location).file_name().unwrap().to_owned();
    let cache_file = fs.path("u/cache/clarified").join(&name);
    let lock = fs
        .path("u/cache/clarified")
        .join(format!("{}.lock", name.to_str().unwrap()));
    // An equal copy of the cache file, which the next run reads as it is.
    fs.write("u/twin", &fs::read(&cache_file).unwrap());
    fs.chown("u/twin", USER, USER);

    let second = user(&args);
    assert!(second.candidates().is_empty(), "{:?}", second.pairs());
    let own: Vec<Vec<u8>> = (second.diagnostics().iter())
        .filter(|d| d["reason"] == "cache_file")
        .map(|d| crate::cli::path_bytes(&d["file"]))
        .collect();
    assert_eq!(own.len(), 2, "{own:?}");
    for path in [&cache_file, &lock] {
        assert!(
            own.contains(&bytes_of(path)),
            "{} not in {own:?}",
            path.display()
        );
    }
    drop(bind);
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
