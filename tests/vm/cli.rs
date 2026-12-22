//! The `clarified` binary end to end (docs/design.md "Output", "Testing"): the real executable against real btrfs, as root and
//! as an unprivileged user.
//!
//! Oracles are independent of the tool where it matters: contents are
//! hashed, sharing is read from FIEMAP physical addresses, retirement from
//! the free-space delta after a commit, and the JSONL stream is checked
//! line by line by a separate parser here.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::os::fd::AsFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use base64::{Engine, engine::general_purpose::STANDARD};
use clarified::sys::{FiemapFlags, fiemap};
use serde_json::Value;

use crate::fixture::{self, BLOCK, BLOCK_USIZE, Btrfs, RunLock, USER, random_bytes, run};

const BIN: &str = env!("CARGO_BIN_EXE_clarified");
/// A second unprivileged user, for cross-owner pairs.
const OTHER: u32 = USER + 1;

pub(crate) struct Output {
    pub(crate) status: std::process::ExitStatus,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: String,
}

impl Output {
    pub(crate) fn code(&self) -> i32 {
        self.status
            .code()
            .unwrap_or_else(|| panic!("killed by a signal: {:?}\n{}", self.status, self.stderr))
    }

    pub(crate) fn text(&self) -> &str {
        std::str::from_utf8(&self.stdout).expect("human output is UTF-8")
    }
}

/// The binary with `args`, its environment reduced to PATH, as root. Root's
/// cache lives in /var/cache/clarified, one file per filesystem uuid, and
/// every test makes a filesystem of its own.
pub(crate) fn command<S: AsRef<OsStr>>(args: &[S]) -> Command {
    static VAR_CACHE: std::sync::Once = std::sync::Once::new();
    VAR_CACHE.call_once(|| {
        fs::create_dir_all("/var/cache").unwrap();
        for dir in ["/var", "/var/cache"] {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).unwrap();
        }
    });
    let mut command = Command::new(BIN);
    command
        .args(args)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

/// The same as [`USER`] (no supplementary groups: std drops them when
/// root sets a uid), with its runtime directory for the run lock, and its
/// cache under it (the tool creates it).
pub(crate) fn user_command<S: AsRef<OsStr>>(args: &[S]) -> Command {
    let dir = PathBuf::from(format!("/run/user/{USER}"));
    fs::create_dir_all(&dir).unwrap();
    std::os::unix::fs::chown(&dir, Some(USER), Some(USER)).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let mut command = command(args);
    command
        .uid(USER)
        .gid(USER)
        .env("XDG_CACHE_HOME", dir.join("cache"))
        .env("XDG_RUNTIME_DIR", dir);
    command
}

pub(crate) fn output(mut command: Command) -> Output {
    let out = fixture::output(&mut command).unwrap();
    Output {
        status: out.status,
        stdout: out.stdout,
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

pub(crate) fn clarified<S: AsRef<OsStr>>(args: &[S]) -> Output {
    output(command(args))
}

/// A parsed and checked JSONL stream.
pub(crate) struct Stream {
    events: Vec<Value>,
}

impl Stream {
    /// Checks the stream contract independently of the renderer: complete
    /// LF-terminated lines, one JSON object each, `run_started` first and
    /// `run_finished` last, and totals that add up.
    pub(crate) fn parse(out: &Output) -> Stream {
        let stdout = &out.stdout;
        assert!(stdout.ends_with(b"\n"), "unterminated stream: {stdout:?}");
        let events: Vec<Value> = (stdout[..stdout.len() - 1].split(|&b| b == b'\n'))
            .map(|line| {
                let value: Value = serde_json::from_slice(line).unwrap_or_else(|e| {
                    panic!("{e}: {}", String::from_utf8_lossy(line));
                });
                assert!(value["type"].is_string(), "{value}");
                value
            })
            .collect();
        let types: Vec<&str> = events.iter().map(|e| e["type"].as_str().unwrap()).collect();
        assert_eq!(types.first(), Some(&"run_started"));
        assert_eq!(types.last(), Some(&"run_finished"));
        assert_eq!(types.iter().filter(|t| **t == "run_started").count(), 1);
        assert_eq!(types.iter().filter(|t| **t == "run_finished").count(), 1);
        let stream = Stream { events };

        let totals = &stream.finished()["totals"];
        let sum = |values: Vec<u64>| values.into_iter().sum::<u64>();
        let candidate_bytes = sum(stream
            .candidates()
            .iter()
            .flat_map(|c| c["actions"].as_array().unwrap())
            .map(|a| u64_of(&a["destination"]["length"]))
            .collect());
        assert_eq!(u64_of(&totals["candidate_bytes"]), candidate_bytes);
        let actions: Vec<&Value> = (stream.operations().iter())
            .flat_map(|o| o["actions"].as_array().unwrap())
            .collect();
        let field = |name: &str| sum(actions.iter().map(|a| u64_of(&a[name])).collect());
        assert_eq!(u64_of(&totals["deduped_bytes"]), field("deduped_bytes"));
        assert_eq!(u64_of(&totals["unknown_bytes"]), field("unknown_bytes"));
        // A group with a non-ok action failed, unless every such action is
        // one the run's stop left unfinished: then it was stopped.
        let (mut failed, mut stopped) = (0, 0);
        for op in stream.operations() {
            let not_ok: Vec<&Value> = (op["actions"].as_array().unwrap().iter())
                .filter(|a| a["outcome"] != "ok")
                .collect();
            let by_stop = |a: &&Value| a["reason"] == "interrupted" || a["reason"] == "run_stopped";
            match not_ok.is_empty() {
                true => {}
                false if not_ok.iter().all(by_stop) => stopped += 1,
                false => failed += 1,
            }
        }
        assert_eq!(u64_of(&totals["groups_failed"]), failed);
        assert_eq!(u64_of(&totals["groups_stopped"]), stopped);
        let predicted = sum(stream
            .candidates()
            .iter()
            .map(|c| u64_of(&c["predicted_retired_bytes"]["bytes"]))
            .collect());
        assert_eq!(
            u64_of(&totals["predicted_retired_bytes"]["bytes"]),
            predicted
        );
        if stream.started()["intent"] == "apply" {
            // Every candidate gets exactly one operation (the CLI reports
            // unreached groups too, even when interrupted).
            let ids = |events: Vec<&Value>| -> Vec<u64> {
                events.iter().map(|e| u64_of(&e["group_id"])).collect()
            };
            assert_eq!(ids(stream.candidates()), ids(stream.operations()));
        } else {
            assert!(stream.operations().is_empty());
        }
        stream
    }

    pub(crate) fn of_type(&self, kind: &str) -> Vec<&Value> {
        self.events.iter().filter(|e| e["type"] == kind).collect()
    }

    pub(crate) fn started(&self) -> &Value {
        &self.events[0]
    }

    pub(crate) fn finished(&self) -> &Value {
        self.events.last().unwrap()
    }

    pub(crate) fn candidates(&self) -> Vec<&Value> {
        self.of_type("candidate")
    }

    pub(crate) fn operations(&self) -> Vec<&Value> {
        self.of_type("operation")
    }

    pub(crate) fn diagnostics(&self) -> Vec<&Value> {
        self.of_type("diagnostic")
    }

    /// `(destination, source)` path bytes of every candidate action.
    pub(crate) fn pairs(&self) -> BTreeSet<(Vec<u8>, Vec<u8>)> {
        (self.candidates().iter())
            .flat_map(|c| c["actions"].as_array().unwrap())
            .map(|a| {
                let path = |side: &str| path_bytes(&a[side]["file"]);
                (path("destination"), path("source"))
            })
            .collect()
    }

    /// Diagnostics' `(reason, path)`.
    pub(crate) fn reasons(&self) -> BTreeSet<(String, Vec<u8>)> {
        (self.diagnostics().iter())
            .map(|d| {
                let reason = d["reason"].as_str().unwrap().to_owned();
                let path = if d["file"].is_null() {
                    Vec::new()
                } else {
                    path_bytes(&d["file"])
                };
                (reason, path)
            })
            .collect()
    }
}

pub(crate) fn u64_of(value: &Value) -> u64 {
    value
        .as_u64()
        .unwrap_or_else(|| panic!("not an exact u64: {value}"))
}

/// A path object: exactly one of `path` and `path_b64`.
pub(crate) fn path_bytes(file: &Value) -> Vec<u8> {
    match (file.get("path"), file.get("path_b64")) {
        (Some(path), None) => path.as_str().unwrap().as_bytes().to_vec(),
        (None, Some(b64)) => {
            let bytes = STANDARD.decode(b64.as_str().unwrap()).unwrap();
            assert!(std::str::from_utf8(&bytes).is_err(), "UTF-8 sent as base64");
            bytes
        }
        _ => panic!("not a path object: {file}"),
    }
}

pub(crate) fn bytes_of(path: &Path) -> Vec<u8> {
    path.as_os_str().as_bytes().to_vec()
}

fn pair(fs: &Btrfs, dst: &str, src: &str) -> (Vec<u8>, Vec<u8>) {
    (bytes_of(&fs.path(dst)), bytes_of(&fs.path(src)))
}

/// Everything about a file that must not change unless it is deduped:
/// content, layout, and all three timestamps (atime is read before the
/// content, which is read with `O_NOATIME`).
#[derive(Debug, PartialEq, Eq)]
struct FileState {
    times: [(i64, i64); 3],
    content: blake3::Hash,
    layout: Vec<(u64, u64, u64, bool)>,
}

fn times(path: &Path) -> [(i64, i64); 3] {
    let m = fs::symlink_metadata(path).unwrap();
    [
        (m.atime(), m.atime_nsec()),
        (m.mtime(), m.mtime_nsec()),
        (m.ctime(), m.ctime_nsec()),
    ]
}

fn state(path: &Path) -> FileState {
    let times = times(path);
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOATIME)
        .open(path)
        .unwrap();
    let content = blake3::Hasher::new()
        .update_reader(&file)
        .unwrap()
        .finalize();
    FileState {
        times,
        content,
        layout: layout(&file),
    }
}

fn layout(file: &fs::File) -> Vec<(u64, u64, u64, bool)> {
    (fiemap(file.as_fd(), 0, u64::MAX).unwrap().iter())
        .map(|e| {
            let shared = e.flags.contains(FiemapFlags::SHARED);
            (e.logical, e.length, e.physical, shared)
        })
        .collect()
}

/// Physical addresses of `rel`'s extents.
pub(crate) fn physical(fs: &Btrfs, rel: &str) -> Vec<u64> {
    layout(&fs.open(rel)).iter().map(|e| e.2).collect()
}

fn free_bytes(fs: &Btrfs) -> u64 {
    fs.sync();
    let st = rustix::fs::statvfs(fs.root()).unwrap();
    st.f_bfree * st.f_frsize
}

/// `btrfs inspect-internal logical-resolve`: whether it succeeded, its
/// stdout and stderr.
fn logical_resolve(fs: &Btrfs, address: u64) -> (bool, String, String) {
    let out = fixture::output(
        Command::new("btrfs")
            .args(["inspect-internal", "logical-resolve", &address.to_string()])
            .arg(fs.root()),
    )
    .unwrap();
    let text = |b: Vec<u8>| String::from_utf8_lossy(&b).into_owned();
    (out.status.success(), text(out.stdout), text(out.stderr))
}

/// Writes `data` to a file with a raw byte name, with write(2).
fn write_raw(fs: &Btrfs, name: &[u8], data: &[u8]) -> PathBuf {
    let path = fs.root().join(OsStr::from_bytes(name));
    fs::write(&path, data).unwrap();
    path
}

/// Report-only changes nothing: no file's content, layout or timestamps
/// (atime included, for files and directories), and it lists the groups a
/// dedupe would make.
#[test]
fn report_only_changes_nothing_and_lists_the_groups() {
    let fs = Btrfs::new();
    fs.mkdir("d");
    let data = random_bytes(100, 64 * BLOCK_USIZE);
    for name in ["d/a", "d/b", "c"] {
        fs.write(name, &data);
    }
    fs.write("d/unique", &random_bytes(101, 64 * BLOCK_USIZE));
    fs.sync();
    // Make relatime want to update atime on the next read: atime before
    // mtime.
    for name in ["d/a", "d/b", "c", "d/unique", "d", "."] {
        let path = std::ffi::CString::new(fs.path(name).into_os_string().into_vec()).unwrap();
        let times = [
            libc::timespec {
                tv_sec: 1_000_000,
                tv_nsec: 0,
            },
            libc::timespec {
                tv_sec: 0,
                tv_nsec: libc::UTIME_OMIT,
            },
        ];
        // SAFETY: a valid C path and two timespecs, as utimensat takes.
        let ret = unsafe { libc::utimensat(libc::AT_FDCWD, path.as_ptr(), times.as_ptr(), 0) };
        assert_eq!(ret, 0);
    }
    let files = ["d/a", "d/b", "c", "d/unique"];
    let before: Vec<FileState> = files.iter().map(|f| state(&fs.path(f))).collect();
    let dirs_before: Vec<_> = ["d", "."].iter().map(|d| times(&fs.path(d))).collect();

    let human = clarified(&[fs.root()]);
    assert_eq!(human.code(), 0, "{}", human.stderr);
    let text = human.text();
    assert!(text.contains("REPORT ONLY"), "{text}");
    assert!(
        text.contains("plan: 2 groups would retire an estimated 512 KiB"),
        "{text}"
    );
    let json = clarified(&[OsStr::new("--json"), fs.root().as_os_str()]);
    assert_eq!(json.code(), 0, "{}", json.stderr);
    let stream = Stream::parse(&json);
    assert_eq!(stream.started()["intent"], "report_only");
    assert_eq!(stream.started()["mode"], "root");
    // The largest data wins the hub; equal sizes go to the first in walk
    // order, which is not fixed here. Two of the three are destinations.
    let pairs = stream.pairs();
    assert_eq!(pairs.len(), 2, "{pairs:?}");
    let all: BTreeSet<Vec<u8>> = ["d/a", "d/b", "c"]
        .iter()
        .map(|f| bytes_of(&fs.path(f)))
        .collect();
    let sources: BTreeSet<_> = pairs.iter().map(|p| p.1.clone()).collect();
    let destinations: BTreeSet<_> = pairs.iter().map(|p| p.0.clone()).collect();
    assert_eq!(sources.len(), 1);
    assert_eq!(
        sources
            .union(&destinations)
            .cloned()
            .collect::<BTreeSet<_>>(),
        all
    );
    for line in text.lines().filter(|l| l.contains(" ← ")) {
        assert!(line.contains("256 KiB"), "{line}");
    }
    let finished = stream.finished();
    assert_eq!(finished["completion"], "completed");
    assert_eq!(finished["knowledge"]["status"], "complete");
    assert_eq!(finished["totals"]["retired_bytes"]["reason"], "report_only");

    let after: Vec<FileState> = files.iter().map(|f| state(&fs.path(f))).collect();
    assert_eq!(after, before);
    let dirs_after: Vec<_> = ["d", "."].iter().map(|d| times(&fs.path(d))).collect();
    assert_eq!(dirs_after, dirs_before);
    // Positive control: plain reads do update these atimes.
    fs::read(fs.path("c")).unwrap();
    fs::read_dir(fs.path("d")).unwrap().for_each(drop);
    assert_ne!(times(&fs.path("c"))[0], before[2].times[0]);
    assert_ne!(times(&fs.path("d"))[0], dirs_before[0][0]);
}

/// --apply retires the copies (sharing seen by FIEMAP, space freed after a
/// commit), keeps contents and mtime/ctime, and a second run plans nothing.
#[test]
fn apply_retires_copies_and_a_second_run_plans_nothing() {
    let fs = Btrfs::new();
    let len = 256 * BLOCK_USIZE + 100;
    let data = random_bytes(102, len);
    for name in ["a", "b", "c"] {
        fs.write(name, &data);
    }
    fs.write("other", &random_bytes(103, len));
    fs.sync();
    let before: Vec<FileState> = ["a", "b", "c", "other"]
        .iter()
        .map(|f| state(&fs.path(f)))
        .collect();
    let free_before = free_bytes(&fs);
    // Positive control for the oracle below: a live allocation resolves.
    let (ok, stdout, stderr) = logical_resolve(&fs, before[1].layout[0].2);
    assert!(ok && stdout.contains("/b"), "{stdout}{stderr}");

    let out = clarified(&[
        OsStr::new("--apply"),
        OsStr::new("--json"),
        fs.root().as_os_str(),
    ]);
    assert_eq!(out.code(), 0, "{}", out.stderr);
    let stream = Stream::parse(&out);
    assert_eq!(stream.started()["intent"], "apply");
    let allocation = 257 * BLOCK;
    assert_eq!(stream.operations().len(), 2);
    for op in stream.operations() {
        let action = &op["actions"][0];
        assert_eq!(action["outcome"], "ok", "{op}");
        assert_eq!(u64_of(&action["deduped_bytes"]), len as u64);
        assert_eq!(
            op["retirement"]["retired_bytes"],
            serde_json::json!({"status": "known", "bytes": allocation})
        );
    }
    let finished = stream.finished();
    assert_eq!(finished["knowledge"]["status"], "complete", "{finished}");
    assert_eq!(u64_of(&finished["totals"]["deduped_bytes"]), 2 * len as u64);
    assert_eq!(
        u64_of(&finished["totals"]["retired_bytes"]["bytes"]),
        2 * allocation
    );

    // FIEMAP: all three map the same blocks; the planned source kept them.
    let shared = physical(&fs, "a");
    assert_eq!(physical(&fs, "b"), shared);
    assert_eq!(physical(&fs, "c"), shared);
    let after: Vec<FileState> = ["a", "b", "c", "other"]
        .iter()
        .map(|f| state(&fs.path(f)))
        .collect();
    for (b, a) in before.iter().zip(&after) {
        assert_eq!(a.content, b.content);
        assert_eq!(a.times[1..], b.times[1..], "mtime and ctime preserved");
    }
    assert_eq!(after[3], before[3], "the unique file is untouched");
    let freed = free_bytes(&fs) - free_before;
    assert!(freed >= 2 * allocation, "freed {freed}");
    // btrfs's own view: the two copies whose blocks moved left their old
    // allocations referenced by nothing (the source kept its own).
    let moved: Vec<u64> = (before[..3].iter().zip(&after[..3]))
        .map(|(old, now)| (old.layout[0].2, now.layout[0].2))
        .filter(|(old, now)| old != now)
        .map(|(old, _)| old)
        .collect();
    assert_eq!(moved.len(), 2);
    for address in moved {
        let (ok, stdout, stderr) = logical_resolve(&fs, address);
        assert!(
            !ok && stderr.contains("No such file or directory"),
            "{stdout}{stderr}"
        );
    }

    for args in [&["--json"][..], &["--json", "--apply"]] {
        let mut args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
        args.push(fs.root().as_os_str());
        let again = clarified(&args);
        assert_eq!(again.code(), 0, "{}", again.stderr);
        let stream = Stream::parse(&again);
        assert!(stream.candidates().is_empty(), "{:?}", stream.pairs());
    }
    let human = clarified(&[OsStr::new("--apply"), fs.root().as_os_str()]);
    assert_eq!(human.code(), 0);
    assert!(
        human.text().contains("plan: nothing to dedupe"),
        "{}",
        human.text()
    );
    assert!(
        human.text().contains("done: nothing to dedupe"),
        "{}",
        human.text()
    );
}

/// Names with invalid UTF-8, terminal escapes, newlines and bidi controls
/// travel losslessly in JSONL and never reach the terminal raw.
#[test]
fn odd_filenames_round_trip_and_are_escaped() {
    let fs = Btrfs::new();
    let data = random_bytes(104, 16 * BLOCK_USIZE);
    let names: [&[u8]; 4] = [
        b"plain",
        b"bad-\xff\xfe-utf8",
        b"esc-\x1b[31m-red\nnext",
        "bidi-\u{202e}txt.exe".as_bytes(),
    ];
    for name in names {
        write_raw(&fs, name, &data);
    }
    fs.sync();

    let out = clarified(&[OsStr::new("--json"), fs.root().as_os_str()]);
    assert_eq!(out.code(), 0, "{}", out.stderr);
    let stream = Stream::parse(&out);
    let seen: BTreeSet<Vec<u8>> = (stream.pairs().into_iter())
        .flat_map(|(dst, src)| [dst, src])
        .collect();
    let expected: BTreeSet<Vec<u8>> = names
        .iter()
        .map(|n| bytes_of(&fs.root().join(OsStr::from_bytes(n))))
        .collect();
    assert_eq!(seen, expected);
    // Valid UTF-8, controls included, stays a JSON string.
    let raw = String::from_utf8_lossy(&out.stdout);
    assert!(raw.contains(r#"esc-\u001b[31m-red\nnext"#), "{raw}");
    assert!(raw.contains("\"path_b64\""));

    let human = clarified(&[OsStr::new("-v"), fs.root().as_os_str()]);
    assert_eq!(human.code(), 0);
    let text = human.text();
    assert!(
        !text.contains('\x1b') && !text.contains('\u{202e}'),
        "{text:?}"
    );
    assert!(text.contains(r"bad-\xff\xfe-utf8"), "{text}");
    assert!(text.contains(r"esc-\x1b[31m-red\x0anext'"), "{text}");
    assert!(text.contains(r"bidi-\xe2\x80\xaetxt.exe'"), "{text}");
    // One line per group: no name broke a line.
    assert_eq!(text.lines().filter(|l| l.contains(" ← ")).count(), 3);
}

/// An unprivileged user dedupes only files they own: other owners' copies
/// are untouched (readable, but neither theirs nor writable), and
/// retirement is reported as unknown. Another user's closed directory is
/// expected without root: coverage is `limited` (exit 0). The user's own
/// closed directory is not: `incomplete` (exit 3).
#[test]
fn unprivileged_dedupes_only_own_files() {
    let fs = Btrfs::new();
    fs.mkdir("u");
    fs.chown("u", USER, USER);
    let data = random_bytes(105, 32 * BLOCK_USIZE);
    for name in ["u/mine1", "u/mine2", "u/theirs1", "u/theirs2"] {
        fs.write(name, &data);
    }
    fs.chown("u/mine1", USER, USER);
    fs.chown("u/mine2", USER, USER);
    let private = fs.mkdir("u/private");
    fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).unwrap();
    fs.write("u/private/hidden", &data);
    fs.sync();
    let theirs: Vec<FileState> = ["u/theirs1", "u/theirs2", "u/private/hidden"]
        .iter()
        .map(|f| state(&fs.path(f)))
        .collect();

    let out = output(user_command(&[
        OsStr::new("--apply"),
        OsStr::new("--json"),
        fs.path("u").as_os_str(),
    ]));
    assert_eq!(out.code(), 0, "{}", out.stderr);
    let stream = Stream::parse(&out);
    assert_eq!(stream.started()["mode"], "unprivileged");
    let caps = &stream.started()["capabilities"];
    assert_eq!(caps["tree_search"], false);
    assert_eq!(caps["get_csums"], true);
    let pairs = stream.pairs();
    assert!(
        pairs == BTreeSet::from([pair(&fs, "u/mine2", "u/mine1")])
            || pairs == BTreeSet::from([pair(&fs, "u/mine1", "u/mine2")]),
        "{pairs:?}"
    );
    let candidate = stream.candidates()[0];
    assert_eq!(candidate["allocations"]["status"], "unknown");
    assert_eq!(candidate["predicted_retired_bytes"]["basis"], "logical");
    let op = stream.operations()[0];
    assert_eq!(op["actions"][0]["outcome"], "ok");
    assert_eq!(
        op["retirement"]["retired_bytes"],
        serde_json::json!({"status": "unknown", "known_bytes": 0, "reason": "unprivileged"})
    );
    let finished = stream.finished();
    assert_eq!(finished["completion"], "completed");
    assert_eq!(
        finished["coverage"],
        serde_json::json!({"status": "limited", "reasons": ["other_owner_denied"]})
    );
    assert!(
        stream
            .reasons()
            .contains(&("other_owner_denied".into(), bytes_of(&private)))
    );

    assert_eq!(physical(&fs, "u/mine1"), physical(&fs, "u/mine2"));
    let after: Vec<FileState> = ["u/theirs1", "u/theirs2", "u/private/hidden"]
        .iter()
        .map(|f| state(&fs.path(f)))
        .collect();
    assert_eq!(after, theirs);

    let human = output(user_command(&[fs.path("u")]));
    assert_eq!(human.code(), 0);
    let text = human.text();
    assert!(text.contains("mode        unprivileged"), "{text}");
    assert!(text.contains("plan: nothing to dedupe"), "{text}");
    assert!(text.contains("coverage limited"), "{text}");

    // The user's own directory, closed to them: something to fix.
    let own = fs.mkdir("u/own-closed");
    fs.chown("u/own-closed", USER, USER);
    fs::set_permissions(&own, fs::Permissions::from_mode(0o000)).unwrap();
    let out = output(user_command(&[
        OsStr::new("--json"),
        fs.path("u").as_os_str(),
    ]));
    assert_eq!(out.code(), 3, "{}", out.stderr);
    let stream = Stream::parse(&out);
    assert_eq!(
        stream.finished()["coverage"],
        serde_json::json!({"status": "incomplete",
            "reasons": ["permission_denied", "other_owner_denied"]})
    );
}

/// A file in a read-only snapshot is only a source, even when it is the
/// only possible destination; `--modify-readonly` lets it be one.
#[test]
fn readonly_snapshot_is_source_only_unless_opted_in() {
    let fs = Btrfs::new();
    fs.subvolume("vol");
    let data = random_bytes(106, 64 * BLOCK_USIZE);
    fs.write("vol/x", &data);
    fs.snapshot("vol", "snap", true);
    fs::remove_file(fs.path("vol/x")).unwrap();
    // The snapshot's copy is now its allocation's only reference; this one
    // can't be a destination (immutable), so only the snapshot's could.
    fs.write("vol/y", &data);
    fs.chattr("vol/y", "+i");
    fs.sync();
    let snap_before = state(&fs.path("snap/x"));

    let out = clarified(&[
        OsStr::new("--apply"),
        OsStr::new("--json"),
        fs.root().as_os_str(),
    ]);
    assert_eq!(out.code(), 0, "{}", out.stderr);
    let stream = Stream::parse(&out);
    assert!(stream.candidates().is_empty(), "{:?}", stream.pairs());
    let subvolumes = stream.of_type("subvolume");
    let snap = (subvolumes.iter())
        .find(|s| s["location"]["path"] == fs.path("snap").to_str().unwrap())
        .unwrap();
    assert_eq!(
        snap["access"],
        serde_json::json!({"role": "source_only", "reasons": ["readonly_subvolume"]})
    );
    // Neither file could be a destination, so they were never read, only
    // reported as same-size files not compared.
    let unretired = stream.of_type("unretired");
    assert_eq!(unretired.len(), 1, "{unretired:?}");
    assert_eq!(unretired[0]["reason"], "no_destination");
    assert_eq!(unretired[0]["equality"], "size_only");
    assert_eq!(unretired[0]["files"].as_array().unwrap().len(), 2);
    for progress in stream.of_type("progress") {
        assert_eq!(progress["bytes_read"], 0, "{progress}");
    }
    assert_eq!(u64_of(&stream.finished()["totals"]["candidate_bytes"]), 0);
    assert_eq!(state(&fs.path("snap/x")), snap_before);
    let human = clarified(&[fs.root()]);
    assert!(
        human.text().contains("read-only: source only"),
        "{}",
        human.text()
    );
    assert!(
        human.text().contains(
            "not compared: 1 set of same-size files (2 files): \
             none may be a destination (source-only, preallocated or shared)\n"
        ),
        "{}",
        human.text()
    );

    let out = clarified(&[
        OsStr::new("--apply"),
        OsStr::new("--json"),
        OsStr::new("--modify-readonly"),
        fs.root().as_os_str(),
    ]);
    assert_eq!(out.code(), 0, "{}", out.stderr);
    let stream = Stream::parse(&out);
    assert_eq!(
        stream.pairs(),
        BTreeSet::from([pair(&fs, "snap/x", "vol/y")])
    );
    assert_eq!(stream.started()["policies"]["modify_readonly"], true);
    assert_eq!(stream.operations()[0]["actions"][0]["outcome"], "ok");
    assert_eq!(physical(&fs, "snap/x"), physical(&fs, "vol/y"));
    assert_eq!(state(&fs.path("snap/x")).content, snap_before.content);
    fs.chattr("vol/y", "-i");
}

/// Files of different owners are never paired unless `--cross-owner`.
#[test]
fn cross_owner_pairs_are_untouched_unless_opted_in() {
    let fs = Btrfs::new();
    let data = random_bytes(107, 32 * BLOCK_USIZE);
    fs.write("a", &data);
    fs.write("b", &data);
    fs.chown("a", USER, USER);
    fs.chown("b", OTHER, OTHER);
    fs.sync();
    let before = [state(&fs.path("a")), state(&fs.path("b"))];

    let out = clarified(&[
        OsStr::new("--apply"),
        OsStr::new("--json"),
        OsStr::new("-v"),
        fs.root().as_os_str(),
    ]);
    assert_eq!(out.code(), 0, "{}", out.stderr);
    assert!(Stream::parse(&out).candidates().is_empty());
    assert_eq!([state(&fs.path("a")), state(&fs.path("b"))], before);

    let human = clarified(&[OsStr::new("--cross-owner"), fs.root().as_os_str()]);
    assert!(
        human.text().contains("exceptions  cross-owner"),
        "{}",
        human.text()
    );
    let out = clarified(&[
        OsStr::new("--apply"),
        OsStr::new("--json"),
        OsStr::new("--cross-owner"),
        fs.root().as_os_str(),
    ]);
    assert_eq!(out.code(), 0, "{}", out.stderr);
    let stream = Stream::parse(&out);
    assert_eq!(stream.candidates().len(), 1);
    assert_eq!(stream.operations()[0]["actions"][0]["outcome"], "ok");
    assert_eq!(physical(&fs, "a"), physical(&fs, "b"));
}

/// NOCOW files take no part unless `--include-nocow`; each one skipped is
/// listed with its reason.
#[test]
fn nocow_files_are_skipped_unless_included() {
    let fs = Btrfs::new();
    let data = random_bytes(108, 32 * BLOCK_USIZE);
    for name in ["a", "b"] {
        fs.write(name, b"");
        fs.chattr(name, "+C");
        fs.write_at(name, 0, &data);
    }
    fs.sync();
    let before = [state(&fs.path("a")), state(&fs.path("b"))];

    let out = clarified(&[
        OsStr::new("--apply"),
        OsStr::new("--json"),
        OsStr::new("-v"),
        fs.root().as_os_str(),
    ]);
    assert_eq!(out.code(), 0, "{}", out.stderr);
    let stream = Stream::parse(&out);
    assert!(stream.candidates().is_empty());
    let nocow: BTreeSet<_> = ["a", "b"]
        .iter()
        .map(|f| ("nocow".to_owned(), bytes_of(&fs.path(f))))
        .collect();
    assert_eq!(stream.reasons(), nocow);
    assert_eq!([state(&fs.path("a")), state(&fs.path("b"))], before);
    let human = clarified(&[OsStr::new("-v"), fs.root().as_os_str()]);
    assert!(
        human
            .stderr
            .contains(&format!("skipped: {}: NOCOW file", fs.path("a").display())),
        "{}",
        human.stderr
    );
    assert!(
        human.text().contains("skipped: 2 entries (NOCOW)"),
        "{}",
        human.text()
    );

    let out = clarified(&[
        OsStr::new("--apply"),
        OsStr::new("--json"),
        OsStr::new("--include-nocow"),
        fs.root().as_os_str(),
    ]);
    assert_eq!(out.code(), 0, "{}", out.stderr);
    let stream = Stream::parse(&out);
    assert_eq!(stream.candidates().len(), 1);
    assert_eq!(stream.operations()[0]["actions"][0]["outcome"], "ok");
    assert_eq!(physical(&fs, "a"), physical(&fs, "b"));
    for (name, before) in ["a", "b"].iter().zip(&before) {
        assert_eq!(state(&fs.path(name)).content, before.content);
    }
}

/// Excluded subtrees and files take neither role and keep their layout; a
/// PATH under an exclude is a usage error.
#[test]
fn exclude_is_honored() {
    let fs = Btrfs::new();
    fs.mkdir("keep");
    fs.mkdir("ex");
    let data = random_bytes(109, 32 * BLOCK_USIZE);
    for name in ["keep/a", "keep/b", "keep/e", "ex/c", "ex/d"] {
        fs.write(name, &data);
    }
    fs.sync();
    let untouched = ["keep/e", "ex/c", "ex/d"];
    let before: Vec<_> = untouched.iter().map(|f| state(&fs.path(f))).collect();

    let ex = fs.path("ex");
    let e = fs.path("keep/e");
    let out = clarified(&[
        OsStr::new("--apply"),
        OsStr::new("--json"),
        OsStr::new("-v"),
        OsStr::new("--exclude"),
        ex.as_os_str(),
        OsStr::new("--exclude"),
        e.as_os_str(),
        fs.root().as_os_str(),
    ]);
    assert_eq!(out.code(), 0, "{}", out.stderr);
    let stream = Stream::parse(&out);
    let pairs = stream.pairs();
    assert!(
        pairs == BTreeSet::from([pair(&fs, "keep/b", "keep/a")])
            || pairs == BTreeSet::from([pair(&fs, "keep/a", "keep/b")]),
        "{pairs:?}"
    );
    assert_eq!(
        stream.reasons(),
        BTreeSet::from([
            ("excluded".to_owned(), bytes_of(&ex)),
            ("excluded".to_owned(), bytes_of(&e)),
        ])
    );
    let exclusions: Vec<_> = (stream.started()["scope"]["exclusions"].as_array())
        .unwrap()
        .iter()
        .map(path_bytes)
        .collect();
    assert_eq!(exclusions, [bytes_of(&ex), bytes_of(&e)]);
    let after: Vec<_> = untouched.iter().map(|f| state(&fs.path(f))).collect();
    assert_eq!(after, before);
    assert_eq!(physical(&fs, "keep/a"), physical(&fs, "keep/b"));

    let under = clarified(&[
        OsStr::new("--exclude"),
        ex.as_os_str(),
        fs.path("ex/c").as_os_str(),
    ]);
    assert_eq!(under.code(), 2);
    assert!(
        under.stderr.contains("is excluded by --exclude"),
        "{}",
        under.stderr
    );
    assert!(under.stdout.is_empty());
}

/// Usage errors exit 2 before any output; a held run lock is fatal (1);
/// report-only doesn't need the lock.
#[test]
fn usage_errors_and_a_held_lock() {
    let fs = Btrfs::new();
    fs.write("a", &random_bytes(110, 8 * BLOCK_USIZE));
    let usage: [&[&str]; 4] = [
        &[],
        &["--no-such-flag", "."],
        &["/nonexistent/clarified"],
        &["/proc/self"],
    ];
    for args in usage {
        let out = clarified(args);
        assert_eq!(out.code(), 2, "{args:?}: {}", out.stderr);
        assert!(out.stdout.is_empty(), "{args:?}");
    }
    // A missing exclusion is refused, not dropped, and the message says why.
    let missing = fs.path("no-such-dir");
    let out = clarified(&[
        OsStr::new("--exclude"),
        missing.as_os_str(),
        fs.root().as_os_str(),
    ]);
    assert_eq!(out.code(), 2, "{}", out.stderr);
    assert!(out.stdout.is_empty());
    assert!(
        out.stderr.contains("--exclude ") && out.stderr.contains("drop the flag"),
        "{}",
        out.stderr
    );
    // More PATHs than the open file limit leaves room to walk: a clear
    // error, not a panic.
    let dirs: Vec<PathBuf> = (0..30).map(|i| fs.mkdir(&format!("d{i}"))).collect();
    let mut limited = Command::new("prlimit");
    limited.arg("--nofile=64:64").arg(BIN).args(&dirs);
    let limited = output(limited);
    assert_eq!(limited.code(), 1, "{}", limited.stderr);
    assert!(
        limited
            .stderr
            .contains("too many PATH and --exclude arguments"),
        "{}",
        limited.stderr
    );

    let other = Btrfs::new();
    let two = clarified(&[fs.root(), other.root()]);
    assert_eq!(two.code(), 2);
    assert!(
        two.stderr.contains("not on the same btrfs filesystem"),
        "{}",
        two.stderr
    );

    let info = clarified::sys::fs_info(fs.root_fd()).unwrap();
    let held = RunLock::acquire(&info).unwrap();
    let out = clarified(&[
        OsStr::new("--apply"),
        OsStr::new("--json"),
        fs.root().as_os_str(),
    ]);
    assert_eq!(out.code(), 1);
    assert!(out.stdout.is_empty());
    assert!(
        out.stderr.contains("another clarified run is applying"),
        "{}",
        out.stderr
    );
    let report = clarified(&[OsStr::new("--json"), fs.root().as_os_str()]);
    assert_eq!(report.code(), 0, "{}", report.stderr);
    drop(held);
}

/// A qgroup limit makes every dedupe fail with `EDQUOT`: the groups fail,
/// the run completes, and the exit status is 3. The status block warns that
/// qgroups are on.
#[test]
fn failed_groups_exit_3() {
    let fs = Btrfs::new();
    fs.subvolume("q");
    let data = random_bytes(111, 16 * BLOCK_USIZE);
    for name in ["q/a", "q/b", "q/c"] {
        fs.write(name, &data);
    }
    let mnt = fs.root().to_str().unwrap();
    run("btrfs", &["quota", "enable", mnt]);
    run("btrfs", &["quota", "rescan", "-w", mnt]);
    run(
        "btrfs",
        &["qgroup", "limit", "4096", fs.path("q").to_str().unwrap()],
    );
    fs.sync();

    let out = clarified(&[
        OsStr::new("--apply"),
        OsStr::new("--json"),
        fs.path("q").as_os_str(),
    ]);
    assert_eq!(out.code(), 3, "{}", out.stderr);
    let stream = Stream::parse(&out);
    let warnings = &stream.started()["warnings"];
    assert_eq!(warnings[0]["reason"], "qgroups_enabled", "{warnings}");
    assert_eq!(stream.operations().len(), 2);
    for op in stream.operations() {
        let action = &op["actions"][0];
        assert_eq!(action["outcome"], "error", "{op}");
        assert_eq!(action["reason"], "quota");
        assert_eq!(action["errno"], libc::EDQUOT);
    }
    let finished = stream.finished();
    assert_eq!(finished["completion"], "completed");
    assert_eq!(u64_of(&finished["totals"]["groups_failed"]), 2);
    assert_eq!(finished["reason_counts"]["quota"], 2);
    for name in ["q/a", "q/b", "q/c"] {
        assert_eq!(fs::read(fs.path(name)).unwrap(), data);
    }

    let human = clarified(&[OsStr::new("--apply"), fs.path("q").as_os_str()]);
    assert_eq!(human.code(), 3);
    let text = human.text();
    assert!(text.contains("warning     qgroups enabled"), "{text}");
    assert!(text.contains("failed: 2 groups (quota)"), "{text}");
}

/// The commit after apply fails: the errno is reported, what was freed is
/// unknown, and the run fails, though every dedupe succeeded.
#[test]
fn a_failed_commit_after_apply_is_fatal() {
    let fs = Btrfs::new();
    let data = random_bytes(112, 16 * BLOCK_USIZE);
    fs.write("a", &data);
    fs.write("b", &data);
    fs.sync();
    let mut command = command(&[
        OsStr::new("--apply"),
        OsStr::new("--json"),
        fs.root().as_os_str(),
    ]);
    command.env("CLARIFIED_TEST_SHUTDOWN_AT_VERIFY", fs.root());
    let out = output(command);
    assert_eq!(out.code(), 1, "{}", out.stderr);
    let stream = Stream::parse(&out);
    let diagnostics = stream.of_type("diagnostic");
    let failed = (diagnostics.iter())
        .find(|d| d["reason"] == "verification_incomplete")
        .unwrap_or_else(|| panic!("{diagnostics:?}"));
    assert_eq!(failed["severity"], "error", "{failed}");
    assert!(u64_of(&failed["errno"]) != 0, "{failed}");
    let finished = stream.finished();
    assert_eq!(finished["completion"], "fatal_error");
    assert_eq!(finished["totals"]["groups_failed"], 0, "{finished}");
    assert_eq!(finished["totals"]["retired_bytes"]["status"], "unknown");
}

/// `--apply --json` on `fs`, with the test-only hook pausing at `at`
/// (`call:N` of group 0, or `observe:N`) until a signal arrives.
fn paused_apply(fs: &Btrfs, dir: &Path, at: &str) -> std::process::Child {
    let mut command = command(&[
        OsStr::new("--apply"),
        OsStr::new("--json"),
        fs.root().as_os_str(),
    ]);
    command
        .env("CLARIFIED_TEST_PAUSE_DIR", dir)
        .env("CLARIFIED_TEST_PAUSE_AT", at);
    fixture::spawn(&mut command).unwrap()
}

/// Three 20 MiB copies: two groups, two calls each (16 MiB, then 4 MiB).
fn twenty_mib_copies(fs: &Btrfs, seed: u64) -> Vec<u8> {
    let data = random_bytes(seed, 20 << 20);
    for name in ["a", "b", "c"] {
        fs.write(name, &data);
    }
    fs.sync();
    data
}

fn finish(child: std::process::Child) -> Output {
    let out = child.wait_with_output().unwrap();
    Output {
        status: out.status,
        stdout: out.stdout,
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn wait_for(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !path.exists() {
        assert!(
            Instant::now() < deadline,
            "{} never appeared",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn signal(child: &std::process::Child, signal: rustix::process::Signal) {
    let pid = rustix::process::Pid::from_child(child);
    rustix::process::kill_process(pid, signal).unwrap();
}

fn pause_dir(fs: &Btrfs) -> PathBuf {
    // Beside the mount, on the guest's tmpfs.
    let dir = fs.root().with_file_name("pause");
    fs::create_dir(&dir).unwrap();
    dir
}

/// SIGINT or SIGTERM between two dedupe calls: no further call is issued,
/// the run verifies what was done, reports every group, and exits 1. The
/// signal comes from outside, at a point fixed by the test-only hook. (A
/// signal landing during a call relies on `SA_RESTART` and the kernel's
/// uninterruptible remap to let that call finish; not tested here, since no
/// hook can hold a call in flight.)
#[test]
fn a_signal_during_apply_stops_verifies_and_exits_1() {
    use rustix::process::Signal;
    for (signal_sent, number) in [(Signal::INT, libc::SIGINT), (Signal::TERM, libc::SIGTERM)] {
        let fs = Btrfs::new();
        let data = twenty_mib_copies(&fs, 112);
        let dir = pause_dir(&fs);
        let child = paused_apply(&fs, &dir, "call:1");
        wait_for(&dir.join("paused"));
        signal(&child, signal_sent);
        let out = finish(child);
        assert_eq!(out.code(), 1, "{}", out.stderr);
        let stream = Stream::parse(&out);
        let finished = stream.finished();
        assert_eq!(finished["completion"], "interrupted");
        assert_eq!(finished["interruption"]["signal"], number);
        // Stopped by the signal, not failed: one partly applied, one not
        // started.
        assert_eq!(u64_of(&finished["totals"]["groups_failed"]), 0);
        assert_eq!(u64_of(&finished["totals"]["groups_stopped"]), 2);
        let ops = stream.operations();
        assert_eq!(ops.len(), 2);
        // The first call (16 MiB) was done; the rest was not issued.
        let first = &ops[0]["actions"][0];
        assert_eq!(first["outcome"], "partial", "{first}");
        assert_eq!(first["reason"], "interrupted");
        assert_eq!(u64_of(&first["deduped_bytes"]), 16 << 20);
        // Verified: the allocation is still referenced by the last 4 MiB.
        assert_eq!(
            ops[0]["retirement"]["retired_bytes"],
            serde_json::json!({"status": "known", "bytes": 0})
        );
        let second = &ops[1]["actions"][0];
        assert_eq!(second["outcome"], "skipped");
        assert_eq!(second["reason"], "interrupted");
        assert_eq!(
            ops[1]["retirement"]["retired_bytes"]["status"],
            "not_applicable"
        );
        for name in ["a", "b", "c"] {
            assert_eq!(fs::read(fs.path(name)).unwrap(), data, "{name}");
        }
    }
}

/// A signal after the last call, during verification, still makes the run
/// interrupted (exit 1): the dedupes stand, but what verify didn't get to
/// observe is unknown.
#[test]
fn a_signal_during_verify_is_an_interruption() {
    use rustix::process::Signal;
    let fs = Btrfs::new();
    let data = twenty_mib_copies(&fs, 114);
    let dir = pause_dir(&fs);
    let child = paused_apply(&fs, &dir, "observe:0");
    wait_for(&dir.join("paused"));
    signal(&child, Signal::TERM);
    let out = finish(child);
    assert_eq!(out.code(), 1, "{}", out.stderr);
    let stream = Stream::parse(&out);
    let finished = stream.finished();
    assert_eq!(finished["completion"], "interrupted");
    assert_eq!(finished["interruption"]["signal"], libc::SIGTERM);
    assert_eq!(u64_of(&finished["totals"]["deduped_bytes"]), 2 * (20 << 20));
    for op in stream.operations() {
        assert_eq!(op["actions"][0]["outcome"], "ok", "{op}");
        assert_eq!(
            op["retirement"]["retired_bytes"],
            serde_json::json!({"status": "unknown", "known_bytes": 0,
                "reason": "verification_incomplete"})
        );
    }
    assert_eq!(physical(&fs, "b"), physical(&fs, "a"));
    for name in ["a", "b", "c"] {
        assert_eq!(fs::read(fs.path(name)).unwrap(), data, "{name}");
    }
}

/// A second signal, of either kind, while the first is being handled kills
/// the process at once (content-safe; the stream then has no
/// `run_finished`).
#[test]
fn a_second_signal_kills() {
    use rustix::process::Signal;
    for second in [Signal::INT, Signal::TERM] {
        let fs = Btrfs::new();
        let data = twenty_mib_copies(&fs, 113);
        let dir = pause_dir(&fs);
        fs::write(dir.join("hold"), "").unwrap();
        let child = paused_apply(&fs, &dir, "call:1");
        wait_for(&dir.join("paused"));
        signal(&child, Signal::INT);
        wait_for(&dir.join("cancelled"));
        signal(&child, second);
        let out = child.wait_with_output().unwrap();
        assert_eq!(
            out.status.signal(),
            Some(second.as_raw()),
            "{:?}",
            out.status
        );
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(!stdout.contains("run_finished"), "{stdout}");
        for name in ["a", "b", "c"] {
            assert_eq!(fs::read(fs.path(name)).unwrap(), data, "{name}");
        }
    }
}

/// Copies that a read-only snapshot taken afterwards also holds: nothing is
/// retirable, so nothing is read to confirm them, and the run says why, per
/// allocation and in a summary, as equal by checksum only.
#[test]
fn copies_held_by_a_snapshot_explain_why_nothing_is_planned() {
    let fs = Btrfs::new();
    fs.subvolume("vol");
    let data = random_bytes(115, 64 * BLOCK_USIZE);
    for name in ["vol/one", "vol/two", "vol/three"] {
        fs.write(name, &data);
    }
    fs.snapshot("vol", "snap", true);
    fs.sync();

    let out = clarified(&[OsStr::new("--json"), fs.root().as_os_str()]);
    assert_eq!(out.code(), 0, "{}", out.stderr);
    let stream = Stream::parse(&out);
    assert!(stream.candidates().is_empty());
    let unretired = stream.of_type("unretired");
    assert_eq!(unretired.len(), 3, "{unretired:?}");
    let mut blockers = BTreeSet::new();
    for u in &unretired {
        assert_eq!(u["reason"], "source_only", "{u}");
        assert_eq!(u["detail"], "readonly_subvolume");
        assert_eq!(u["equality"], "unconfirmed");
        assert_eq!(u["bytes"]["basis"], "allocation");
        assert_eq!(u64_of(&u["bytes"]["bytes"]), 64 * BLOCK);
        assert_eq!(u64_of(&u["allocation"]["disk_num_bytes"]), 64 * BLOCK);
        blockers.insert(path_bytes(&u["blocker"]));
    }
    let snapshot_copies: BTreeSet<_> = ["snap/one", "snap/two", "snap/three"]
        .iter()
        .map(|f| bytes_of(&fs.path(f)))
        .collect();
    assert_eq!(blockers, snapshot_copies);
    assert_eq!(stream.finished()["reason_counts"]["source_only"], 3);
    for progress in stream.of_type("progress") {
        assert_eq!(progress["bytes_read"], 0, "{progress}");
    }

    let human = clarified(&[fs.root()]);
    let text = human.text();
    assert!(
        text.contains(concat!(
            "plan: nothing to dedupe\n",
            "not retired; checksums match, but no space could be freed, so contents were not compared:\n",
            "  768 KiB in 3 allocations: also referenced by source-only files (read-only subvolume)\n",
        )),
        "{text}"
    );
    let verbose = clarified(&[OsStr::new("-v"), fs.root().as_os_str()]);
    let because = format!("held by {}", fs.path("snap/two").display());
    assert!(verbose.text().contains(&because), "{}", verbose.text());
}

/// Reflinked copies are reported as already shared, not as candidates.
#[test]
fn reflinked_copies_are_already_shared() {
    let fs = Btrfs::new();
    fs.write("a", &random_bytes(116, 16 * BLOCK_USIZE));
    fs.reflink("a", "b");
    fs.sync();
    let out = clarified(&[OsStr::new("--json"), fs.root().as_os_str()]);
    let stream = Stream::parse(&out);
    assert!(stream.candidates().is_empty());
    let unretired = stream.of_type("unretired");
    assert_eq!(unretired.len(), 1);
    assert_eq!(unretired[0]["reason"], "already_shared");
    assert_eq!(u64_of(&unretired[0]["bytes"]["bytes"]), 16 * BLOCK);
    let human = clarified(&[fs.root()]);
    assert!(
        human.text().contains(
            "plan: nothing to dedupe\n\
             already shared: 1 set of equal files (64 KiB of copies that take no extra space)\n"
        ),
        "{}",
        human.text()
    );
}

/// Unprivileged, reflinked copies show the same FIEMAP extents: already
/// shared too.
#[test]
fn unprivileged_reflinked_copies_are_already_shared() {
    let fs = Btrfs::new();
    fs.mkdir("u");
    fs.chown("u", USER, USER);
    fs.write("u/a", &random_bytes(118, 16 * BLOCK_USIZE));
    fs.reflink("u/a", "u/b");
    fs.chown("u/a", USER, USER);
    fs.chown("u/b", USER, USER);
    fs.sync();
    let out = output(user_command(&[
        OsStr::new("--json"),
        fs.path("u").as_os_str(),
    ]));
    assert_eq!(out.code(), 0, "{}", out.stderr);
    let stream = Stream::parse(&out);
    assert!(stream.candidates().is_empty());
    let unretired = stream.of_type("unretired");
    assert_eq!(unretired.len(), 1, "{unretired:?}");
    assert_eq!(unretired[0]["reason"], "already_shared");
    assert_eq!(unretired[0]["allocation"], Value::Null);
}

/// The status comes out before the scan starts (here: held at its first
/// file); a signal during the scan ends the run cleanly with what was found
/// so far, exit 1, and nothing planned. Coverage keeps what the run had
/// already lost besides the interruption: here partial matching, for which
/// the memory budget holds no index.
#[test]
fn status_comes_first_and_a_signal_during_the_scan_stops_cleanly() {
    use rustix::process::Signal;
    // With partial matching on, and with no index fitting the memory budget
    // (partial matching off, its loss already a coverage reason).
    for (json, no_index) in [(true, false), (false, false), (true, true), (false, true)] {
        let fs = Btrfs::new();
        fs.subvolume("vol");
        let data = random_bytes(117, 16 * BLOCK_USIZE);
        for name in ["vol/a", "vol/b"] {
            fs.write(name, &data);
        }
        fs.sync();
        let dir = pause_dir(&fs);
        let stdout = dir.join("stdout");
        let mut args = vec![OsStr::new("--apply"), fs.root().as_os_str()];
        if json {
            args.push(OsStr::new("--json"));
        }
        let mut command = command(&args);
        command
            .env("CLARIFIED_TEST_SCAN_PAUSE_DIR", &dir)
            .stdout(fs::File::create(&stdout).unwrap());
        if no_index {
            command.env("CLARIFIED_TEST_INDEX_BYTES", "0");
        }
        let child = fixture::spawn(&mut command).unwrap();
        wait_for(&dir.join("paused"));
        let so_far = fs::read_to_string(&stdout).unwrap();
        if json {
            let first = so_far.lines().next().unwrap();
            assert!(first.starts_with(r#"{"type":"run_started""#), "{so_far}");
            assert!(
                so_far.contains(r#"{"type":"subvolume","id":256"#),
                "{so_far}"
            );
        } else {
            assert!(so_far.starts_with("clarified "), "{so_far}");
            assert!(so_far.contains("APPLYING"), "{so_far}");
        }
        assert!(!so_far.contains("run_finished") && !so_far.contains("plan:"));

        signal(&child, Signal::INT);
        let out = finish(child);
        let out = Output {
            stdout: fs::read(&stdout).unwrap(),
            ..out
        };
        assert_eq!(out.code(), 1, "{}", out.stderr);
        if json {
            let stream = Stream::parse(&out);
            assert!(stream.candidates().is_empty());
            let finished = stream.finished();
            assert_eq!(finished["completion"], "interrupted");
            // What the scan established before the signal is kept.
            assert_eq!(finished["cache"]["status"], "saved", "{finished}");
            assert_eq!(finished["interruption"]["signal"], libc::SIGINT);
            let (reasons, sampling) = if no_index {
                (
                    serde_json::json!(["memory_limit", "interrupted"]),
                    "disabled",
                )
            } else {
                (serde_json::json!(["interrupted"]), "stopped")
            };
            assert_eq!(
                finished["coverage"],
                serde_json::json!({"status": "incomplete", "reasons": reasons})
            );
            assert_eq!(finished["sampling"]["status"], sampling, "{finished}");
        } else {
            let text = out.text();
            assert!(text.contains("interrupted by signal 2"), "{text}");
            // No conclusion drawn from a plan never made.
            assert!(
                text.contains("plan: none: the scan was interrupted before planning")
                    && text.contains("stopped: nothing applied: the scan was interrupted")
                    && !text.contains("nothing to dedupe"),
                "{text}"
            );
        }
        for name in ["vol/a", "vol/b"] {
            assert_eq!(fs::read(fs.path(name)).unwrap(), data);
        }
        assert_ne!(physical(&fs, "vol/a"), physical(&fs, "vol/b"));
    }
}

/// Every subvolume entered is reported, including empty ones the walk
/// enters last.
#[test]
fn every_subvolume_entered_is_reported() {
    let fs = Btrfs::new();
    fs.subvolume("empty");
    let out = clarified(&[OsStr::new("--json"), fs.root().as_os_str()]);
    assert_eq!(out.code(), 0, "{}", out.stderr);
    let stream = Stream::parse(&out);
    let ids: Vec<u64> = (stream.of_type("subvolume").iter())
        .map(|s| u64_of(&s["id"]))
        .collect();
    assert_eq!(ids, [5, 256]);
}

/// A file written when the scan surveys it and again when the scan looks
/// at it at its end is being written: left out as `busy`, and since
/// rerunning wouldn't help, coverage is `limited` (exit 0). Written only
/// once, it settled: `changed`, coverage `incomplete` (exit 3), since a
/// rerun would include it. The test hook does the writing, at those stages.
#[test]
fn a_file_being_written_is_busy_not_incomplete() {
    let fs = Btrfs::new();
    let data = random_bytes(119, 64 * BLOCK_USIZE);
    fs.write("a", &data);
    fs.write("b", &data);
    // Same size as `twin`, so the whole-file pass surveys it.
    fs.write("live.log", &random_bytes(120, 8 * BLOCK_USIZE));
    fs.write("twin", &random_bytes(121, 8 * BLOCK_USIZE));
    fs.sync();
    let live = fs.path("live.log");
    let run = |once: bool| {
        let mut command = command(&[OsStr::new("--json"), fs.root().as_os_str()]);
        command.env("CLARIFIED_TEST_WRITE_DURING_SCAN", &live);
        if once {
            command.env("CLARIFIED_TEST_WRITE_ONCE", "1");
        }
        output(command)
    };
    let out = run(false);
    assert_eq!(out.code(), 0, "{}", out.stderr);
    let stream = Stream::parse(&out);
    assert_eq!(
        stream.finished()["coverage"],
        serde_json::json!({"status": "limited", "reasons": ["busy"]})
    );
    assert!(stream.reasons().contains(&("busy".into(), bytes_of(&live))));
    assert_eq!(stream.candidates().len(), 1, "a and b still planned");

    // Sizes equal again (the writes grew it), so it is surveyed again.
    fs.write("live.log", &random_bytes(122, 8 * BLOCK_USIZE));
    let out = run(true);
    assert_eq!(out.code(), 3, "{}", out.stderr);
    let stream = Stream::parse(&out);
    assert_eq!(
        stream.finished()["coverage"],
        serde_json::json!({"status": "incomplete", "reasons": ["changed"]})
    );
    assert!(
        stream
            .reasons()
            .contains(&("changed".into(), bytes_of(&live)))
    );
}

/// Copies left unconfirmed, since a snapshot holds them all, are explained as
/// they are. A file that would have been deduped onto one of them, had it not
/// changed before it was confirmed, isn't listed as if it had been.
#[test]
fn unconfirmed_copies_do_not_list_a_file_that_only_might_have_joined() {
    let fs = Btrfs::new();
    let half = 128 * BLOCK_USIZE;
    let both = random_bytes(123, 2 * half);
    fs.subvolume("vol");
    fs.write("vol/whole", &both);
    fs.write("vol/start", &both[..half]);
    fs.snapshot("vol", "snap", true);
    let live = fs.write("live", &both[half..]);
    fs.sync();

    let mut command = command(&[OsStr::new("--json"), fs.root().as_os_str()]);
    command.env("CLARIFIED_TEST_WRITE_DURING_SCAN", &live);
    command.env("CLARIFIED_TEST_WRITE_ONCE", "confirm");
    let out = output(command);
    assert_eq!(out.code(), 3, "{}", out.stderr);
    let stream = Stream::parse(&out);
    assert!(stream.candidates().is_empty());
    let names = |u: &Value| -> BTreeSet<String> {
        let root = fs.root().join("");
        (u["files"].as_array().unwrap().iter())
            .map(|f| String::from_utf8(path_bytes(f)).unwrap())
            .map(|f| f.strip_prefix(root.to_str().unwrap()).unwrap().into())
            .collect()
    };
    // Not the records of what the snapshot shares already.
    let mut unretired = stream.of_type("unretired");
    unretired.retain(|u| u["reason"] != "already_shared");
    for u in &unretired {
        assert_eq!(u["equality"], "unconfirmed", "{u}");
        assert_eq!(u64_of(&u["duplicated_bytes"]), half as u64, "{u}");
    }
    let files: BTreeSet<_> = unretired.iter().map(|u| names(u)).collect();
    let copies = |name| BTreeSet::from(["vol", "snap"].map(|v| format!("{v}/{name}")));
    assert_eq!(files, BTreeSet::from([copies("start"), copies("whole")]));
}

/// A damaged block costs only what it is part of, and the rest is deduped.
/// Where contents are compared before planning (crc32c), the damaged copy is
/// left out by the scan; with a strong checksum (sha256) nothing is read until
/// the kernel compares, so that group fails and the next ones go on.
#[test]
fn a_damaged_block_does_not_stop_the_run() {
    for csum in ["crc32c", "sha256"] {
        let fs = Btrfs::with(fixture::Config {
            csum,
            ..Default::default()
        });
        // The larger pair is planned first.
        let (damaged, good) = (
            random_bytes(124, 64 * BLOCK_USIZE),
            random_bytes(125, 32 * BLOCK_USIZE),
        );
        for (name, data) in [
            ("a1", &damaged),
            ("a2", &damaged),
            ("b1", &good),
            ("b2", &good),
        ] {
            fs.write(name, data);
        }
        fs.corrupt(&damaged[5 * BLOCK_USIZE..6 * BLOCK_USIZE]);

        let out = clarified(&["--json".as_ref(), "--apply".as_ref(), fs.root().as_os_str()]);
        assert_eq!(out.code(), 3, "{csum}: {}", out.stderr);
        let stream = Stream::parse(&out);
        let finished = stream.finished();
        assert_eq!(finished["completion"], "completed", "{csum}");
        assert_eq!(
            finished["totals"]["retired_bytes"]["bytes"],
            32 * BLOCK,
            "{csum}"
        );
        assert_eq!(
            finished["reason_counts"]["io_error"], 1,
            "{csum}: {finished}"
        );
        let planned = if csum == "crc32c" { 1 } else { 2 };
        assert_eq!(stream.candidates().len(), planned, "{csum}");
        assert_eq!(finished["totals"]["groups_failed"], planned - 1, "{csum}");
        for name in ["b1", "b2"] {
            assert_eq!(fs::read(fs.path(name)).unwrap(), good);
        }
    }
}

/// Routine per-file skips (symlinks here) come as one count per reason in
/// JSONL, per file with `-v`; the authoritative count is the same.
#[test]
fn routine_skips_are_aggregated_unless_verbose() {
    let fs = Btrfs::new();
    fs.write("a", b"x");
    for i in 0..3 {
        std::os::unix::fs::symlink("a", fs.path(&format!("link{i}"))).unwrap();
    }
    let quiet = Stream::parse(&clarified(&[OsStr::new("--json"), fs.root().as_os_str()]));
    let symlinks: Vec<&Value> = (quiet.diagnostics().into_iter())
        .filter(|d| d["reason"] == "symlink")
        .collect();
    assert_eq!(symlinks.len(), 1, "{symlinks:?}");
    assert_eq!(symlinks[0]["count"], 3);
    assert_eq!(symlinks[0]["file"], Value::Null);
    assert_eq!(quiet.finished()["reason_counts"]["symlink"], 3);
    let verbose = Stream::parse(&clarified(&[
        OsStr::new("--json"),
        OsStr::new("-v"),
        fs.root().as_os_str(),
    ]));
    let each = (verbose.diagnostics().into_iter())
        .filter(|d| d["reason"] == "symlink" && !d["file"].is_null())
        .count();
    assert_eq!(each, 3);
    assert_eq!(verbose.finished()["reason_counts"]["symlink"], 3);
}

/// A trust failure names the directory it found untrusted, not
/// `DIR/..`.
#[test]
fn trust_failures_name_the_resolved_directory() {
    let fs = Btrfs::new();
    fs.mkdir("u");
    fs.chown("u", USER, USER);
    // Its parent, /tmp, is world-writable.
    let runtime = PathBuf::from(format!("/tmp/clarified-run-{}", std::process::id()));
    fs::create_dir(&runtime).unwrap();
    std::os::unix::fs::chown(&runtime, Some(USER), Some(USER)).unwrap();
    fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).unwrap();
    let mut command = user_command(&[OsStr::new("--apply"), fs.path("u").as_os_str()]);
    command.env("XDG_RUNTIME_DIR", &runtime);
    let out = output(command);
    fs::remove_dir(&runtime).unwrap();
    assert_eq!(out.code(), 1, "{}", out.stderr);
    assert!(
        out.stderr.contains("run lock /tmp: untrusted"),
        "{}",
        out.stderr
    );
}
