//! Copying what has no source, on real btrfs (docs/design.md "Apply").
//! Contents are compared byte for byte, and space by what statfs says is free.

use std::fs;
use std::sync::atomic::AtomicBool;

use clarified::apply::{self, Applied, Cause, Copying, GroupState, NotCopied, Options, Stage};
use clarified::plan::{self, Plan, Source};
use clarified::scan::{self, Scan};
use clarified::walk::{Scope, default_fd_budget};

use crate::cli::{Stream, clarified, command, output, u64_of, user_command};
use crate::fixture::{BLOCK, BLOCK_USIZE, Btrfs, Config, RunLock, USER, random_bytes, run};

const MIB: usize = 1 << 20;

struct Planned {
    scan: Scan,
    plan: Plan<Source>,
}

fn plan(fs: &Btrfs) -> Planned {
    let scope = Scope::resolve(&[fs.root()], &[] as &[&std::path::Path]).unwrap();
    let options = scan::Options {
        index_entries: Some(1 << 20),
        ..scan::Options::default()
    };
    let scan = scan::scan(scope, default_fd_budget(), options).unwrap();
    let plan = plan::plan_with_copies(&scan.model).unwrap();
    Planned { scan, plan }
}

impl Planned {
    fn apply(&self, fs: &Btrfs, unconfirmed: u64, hook: Option<&dyn Fn(Stage)>) -> Applied {
        self.apply_leaving(fs, 0, unconfirmed, hook)
    }

    fn apply_leaving(
        &self,
        fs: &Btrfs,
        reserve: u64,
        unconfirmed: u64,
        hook: Option<&dyn Fn(Stage)>,
    ) -> Applied {
        let lock = RunLock::acquire(self.scan.inventory.scope().fs_info()).unwrap();
        let cancel = AtomicBool::new(false);
        let mut options = Options::new(&cancel);
        options.hook = hook;
        options.copying = Some(Copying {
            reserve,
            unconfirmed,
            ..Copying::new(fs.root_fd())
        });
        apply::apply(&self.scan, &self.plan, &lock, &options)
    }

    fn copying(&self) -> usize {
        (self.plan.groups.iter())
            .filter(|g| g.written_bytes != 0)
            .count()
    }
}

fn free(fs: &Btrfs) -> u64 {
    fs.sync();
    let st = rustix::fs::statvfs(fs.root()).unwrap();
    st.f_bfree * st.f_frsize
}

fn read(fs: &Btrfs, rel: &str) -> Vec<u8> {
    fs::read(fs.path(rel)).unwrap()
}

/// `name`.src, which can't be a destination, and `name`, which is that and then
/// `rest`.
fn near_copy(fs: &Btrfs, name: &str, seed: u64, rest: &[u8]) {
    let mut data = random_bytes(seed, 2 * MIB);
    let src = format!("{name}.src");
    fs.write(&src, &data);
    data.extend_from_slice(rest);
    fs.write(name, &data);
    fs.sync();
    fs.chattr(&src, "+i");
}

fn states(applied: &Applied) -> Vec<GroupState> {
    applied.groups.iter().map(|g| g.state).collect()
}

/// The unique end, which ends within a block, is written once for a file and its
/// read-only snapshot. That frees the rest, and the next run finds nothing.
#[test]
fn a_file_and_its_snapshot_share_one_copy() {
    let fs = Btrfs::new();
    fs.subvolume("v");
    let rest = random_bytes(2, 3 * BLOCK_USIZE - 7);
    near_copy(&fs, "v/f", 1, &rest);
    fs.snapshot("v", "snap", true);
    let content = read(&fs, "v/f");
    let before = free(&fs);
    let planned = plan(&fs);
    assert_eq!(planned.copying(), 1);
    assert_eq!(planned.plan.groups[0].written_bytes, 3 * BLOCK);
    let applied = planned.apply(&fs, 1 << 20, None);
    assert_eq!(states(&applied), [GroupState::Completed]);
    let size = (2 * MIB) as u64 + 3 * BLOCK;
    assert_eq!(
        applied.groups[0].retirement,
        apply::Retirement::Retired { bytes: size }
    );
    for name in ["v/f", "snap/f"] {
        assert!(read(&fs, name) == content, "{name}");
    }
    let freed = free(&fs) - before;
    // Metadata takes a little.
    assert!((1800 * 1024..=2 * MIB as u64).contains(&freed), "{freed}");
    assert_eq!(plan(&fs).plan.groups, []);
}

/// With forced compression, the copy is in more pieces than were weighed: it is
/// given up before any file is touched.
#[test]
fn a_copy_stored_otherwise_is_given_up() {
    let fs = Btrfs::with(Config {
        mount_options: vec!["compress=no"],
        ..Config::default()
    });
    // Compressible, but no two blocks alike.
    let block = |i: usize| format!("block {i:09} ").repeat(BLOCK_USIZE / 16);
    let rest: String = (0..MIB / BLOCK_USIZE).map(block).collect();
    near_copy(&fs, "f", 1, rest.as_bytes());
    let content = read(&fs, "f");
    let planned = plan(&fs);
    assert_eq!(planned.copying(), 1);
    fs.remount("compress-force=zstd");
    let before = free(&fs);
    let applied = planned.apply(&fs, 8 << 20, None);
    assert_eq!(states(&applied), [GroupState::NotCopied(NotCopied::Stored)]);
    // All of it comes back, though btrfs may leave an inode's last reference, and so
    // its extents, to a thread of its own (`btrfs_add_delayed_iput`).
    let all_back = (0..50).any(|_| {
        std::thread::sleep(std::time::Duration::from_millis(20));
        free(&fs) == before
    });
    assert!(all_back, "{} of {before}", free(&fs));
    assert!(read(&fs, "f") == content);
}

/// Copying stops short of the reserve, for good; what needs no copy is deduped.
#[test]
fn without_room_only_copying_ends() {
    let fs = Btrfs::new();
    near_copy(&fs, "f", 1, &random_bytes(2, BLOCK_USIZE));
    near_copy(&fs, "g", 3, &random_bytes(4, BLOCK_USIZE));
    let twin = random_bytes(5, MIB);
    fs.write("a", &twin);
    fs.write("b", &twin);
    fs.sync();
    let planned = plan(&fs);
    assert_eq!((planned.plan.groups.len(), planned.copying()), (3, 2));
    let applied = planned.apply_leaving(&fs, 1 << 40, 1 << 20, None);
    let refused = GroupState::NotCopied(NotCopied::NoRoom);
    assert_eq!(states(&applied), [GroupState::Completed, refused, refused]);
    assert_eq!(applied.stopped, None);
}

/// A budget for one copy at a time does for any number of them, as long as each
/// frees something. One that didn't isn't forgotten.
#[test]
fn unconfirmed_writes_are_bounded() {
    let make = || {
        let fs = Btrfs::new();
        for (name, seed) in [("f", 1), ("g", 3), ("h", 5)] {
            near_copy(&fs, name, seed, &random_bytes(seed + 1, 4 * BLOCK_USIZE));
        }
        fs
    };
    let fs = make();
    let planned = plan(&fs);
    assert_eq!(planned.copying(), 3);
    let applied = planned.apply(&fs, 5 * BLOCK, None);
    assert_eq!(states(&applied), [GroupState::Completed; 3]);

    // Someone else takes hold of what the first group is to free.
    let fs = make();
    let planned = plan(&fs);
    let first = planned.plan.groups[0].actions[0].dst;
    let path = planned.scan.inventory.path(planned.scan.files[first.0]);
    let name = String::from_utf8(path).unwrap();
    let name = name.rsplit('/').next().unwrap().to_owned();
    let hook = |stage| {
        if stage == (Stage::Call { group: 0, call: 0 }) {
            fs.reflink(&name, "held");
        }
    };
    let applied = planned.apply(&fs, 5 * BLOCK, Some(&hook));
    let refused = GroupState::NotCopied(NotCopied::Unconfirmed);
    assert_eq!(states(&applied), [GroupState::Completed, refused, refused]);
    assert_eq!(applied.groups[0].retirement, apply::Retirement::Remains);

    // The first group ends early, and what it was to free goes by another's hand.
    let fs = make();
    let planned = plan(&fs);
    let first = planned.plan.groups[0].actions[0].dst;
    let path = planned.scan.inventory.path(planned.scan.files[first.0]);
    let name = String::from_utf8(path).unwrap();
    let name = name.rsplit('/').next().unwrap().to_owned();
    let hook = |stage| {
        if stage == (Stage::Call { group: 0, call: 1 }) {
            fs.write_at(&name, 0, &random_bytes(9, 2 * MIB));
        }
    };
    let applied = planned.apply(&fs, 5 * BLOCK, Some(&hook));
    let stopped = GroupState::Stopped(Cause::Different);
    assert_eq!(states(&applied), [stopped, refused, refused]);
    let gone = applied.groups[0].retirement;
    assert!(matches!(gone, apply::Retirement::Gone { .. }), "{gone:?}");
}

/// Once a balance has run, nothing more is copied, however much could be written still.
/// (One of metadata only: the other groups' data stays where it was scanned.)
#[test]
fn a_balance_ends_copying() {
    for unconfirmed in [5 * BLOCK, 1 << 20] {
        let fs = Btrfs::new();
        for (name, seed) in [("f", 1), ("g", 3), ("h", 5)] {
            near_copy(&fs, name, seed, &random_bytes(seed + 1, 4 * BLOCK_USIZE));
        }
        let planned = plan(&fs);
        let hook = |stage| {
            if stage == (Stage::Preflight { group: 1 }) {
                let root = fs.root().to_str().unwrap();
                run("btrfs", &["balance", "start", "-m", root]);
            }
        };
        let applied = planned.apply(&fs, unconfirmed, Some(&hook));
        let refused = GroupState::NotCopied(NotCopied::Unsettled);
        assert_eq!(states(&applied), [GroupState::Completed, refused, refused]);
        let moved = apply::Retirement::MayHaveMoved;
        assert_eq!(applied.groups[0].retirement, moved);
    }
}

/// A file written to after its rest was read: the kernel finds the copy
/// different, and the new data stays.
#[test]
fn a_write_after_the_copy_wins() {
    use std::os::unix::fs::FileExt;
    let fs = Btrfs::new();
    near_copy(&fs, "f", 1, &random_bytes(2, BLOCK_USIZE));
    let mut content = read(&fs, "f");
    let planned = plan(&fs);
    let hook = |stage| {
        if stage == (Stage::Call { group: 0, call: 0 }) {
            let file = fs::OpenOptions::new().write(true).open(fs.path("f"));
            file.unwrap().write_all_at(b"new", 2 * MIB as u64).unwrap();
        }
    };
    let applied = planned.apply(&fs, 1 << 20, Some(&hook));
    assert_eq!(states(&applied), [GroupState::Stopped(Cause::Different)]);
    content[2 * MIB..][..3].copy_from_slice(b"new");
    assert!(read(&fs, "f") == content);
}

/// Files without checksums can't share data with those that have them.
#[test]
fn nothing_is_copied_without_checksums() {
    let fs = Btrfs::new();
    near_copy(&fs, "f", 1, &random_bytes(2, BLOCK_USIZE));
    let planned = plan(&fs);
    assert_eq!(planned.copying(), 1);
    fs.remount("nodatasum");
    let applied = planned.apply(&fs, 1 << 20, None);
    assert_eq!(
        states(&applied),
        [GroupState::NotCopied(NotCopied::NoChecksums)]
    );
}

/// The power goes at any step, with what was done so far on disk or not: every
/// file reads as before, the filesystem is consistent, and another run gets it
/// done.
#[test]
fn a_power_cut_loses_nothing() {
    let cut = |at: usize, commit: bool| -> bool {
        let mut fs = Btrfs::new();
        fs.subvolume("v");
        near_copy(&fs, "v/f", 1, &random_bytes(2, 3 * BLOCK_USIZE - 7));
        fs.snapshot("v", "snap", true);
        let content = read(&fs, "v/f");
        let before = free(&fs);
        let planned = plan(&fs);
        assert_eq!(planned.copying(), 1);
        let calls = planned.plan.groups[0].actions.len();
        let stage = if at < calls {
            Stage::Call { group: 0, call: at }
        } else {
            Stage::Verify
        };
        let hook = |now| {
            if now == stage {
                if commit {
                    fs.sync();
                }
                fs.shutdown();
            }
        };
        planned.apply(&fs, 1 << 20, Some(&hook));
        drop(planned);
        fs.restart();
        let intact = |fs: &Btrfs| {
            for name in ["v/f", "snap/f"] {
                assert!(read(fs, name) == content, "{name}, {at} {commit}");
            }
        };
        intact(&fs);
        let again = plan(&fs);
        // It is done only once the last call is on disk.
        let done = at >= calls && commit;
        assert_eq!(again.plan.groups.is_empty(), done, "{at} {commit}");
        let applied = again.apply(&fs, 1 << 20, None);
        for state in states(&applied) {
            assert_eq!(state, GroupState::Completed, "{at} {commit}");
        }
        intact(&fs);
        assert!(free(&fs) - before >= 1800 * 1024, "{at} {commit}");
        assert_eq!(plan(&fs).plan.groups, []);
        at < calls
    };
    let mut at = 0;
    while cut(at, false) & cut(at, true) {
        at += 1;
    }
    assert!(at >= 4, "{at}");
}

fn roomy() -> Btrfs {
    Btrfs::with(Config {
        image_bytes: 4 << 30,
        ..Config::default()
    })
}

/// The binary, from the option to what it reports.
#[test]
fn the_option_copies_and_accounts_for_it() {
    let fs = roomy();
    fs.mkdir("spare");
    let rest = random_bytes(2, 3 * BLOCK_USIZE);
    near_copy(&fs, "f", 1, &rest);
    // Twice 3 MiB is more than 5; twice 1.9375 and a piece more than 3.9375.
    near_copy(&fs, "much", 3, &random_bytes(4, 3 * MIB));
    near_copy(&fs, "just", 5, &random_bytes(6, 31 * MIB / 16));
    let content = ["f", "much", "just"].map(|name| read(&fs, name));
    let root = fs.root().to_str().unwrap();
    let spare = fs.path("spare");
    let spare = spare.to_str().unwrap();
    let into_spare = format!("--copy-rest={spare}");

    // Without the option, it is named.
    let out = clarified(&["--no-cache", root]);
    assert_eq!(out.code(), 0, "{}", out.stderr);
    assert!(out.text().contains("--copy-rest"), "{}", out.text());

    let before = free(&fs);
    let size = (2 * MIB) as u64 + 3 * BLOCK;
    for apply in [false, true] {
        let mut args = vec!["--no-cache", "--json", &into_spare, root];
        args.extend(apply.then_some("--apply"));
        let out = clarified(&args);
        assert_eq!(out.code(), 0, "{}", out.stderr);
        let stream = Stream::parse(&out);
        assert_eq!(stream.started()["policies"]["copy_rest"]["path"], spare);
        let [group] = stream.candidates()[..] else {
            panic!("{:?}", stream.candidates());
        };
        assert_eq!(u64_of(&group["predicted_written_bytes"]), 3 * BLOCK);
        let actions = group["actions"].as_array().unwrap();
        assert!(actions[0]["source"].is_null(), "{group}");
        let costs: Vec<_> = (stream.of_type("unretired").iter())
            .filter(|u| u["reason"] == "copy_cost")
            .map(|u| {
                let cost = &u["copy_cost"];
                let part = |name: &str| cost[name].as_u64();
                (part("total_bytes"), part("written_bytes"), part("pieces"))
            })
            .collect();
        let mib = |sixteenths: u64| Some(sixteenths << 16);
        assert_eq!(costs.len(), 2, "{costs:?}");
        assert!(costs.contains(&(mib(96), mib(48), None)), "{costs:?}");
        assert!(costs.contains(&(mib(64), mib(31), Some(1))), "{costs:?}");
        let totals = &stream.finished()["totals"];
        let written = if apply { 3 * BLOCK } else { 0 };
        assert_eq!(u64_of(&totals["written_bytes"]), written);
        assert_eq!(u64_of(&totals["predicted_written_bytes"]), 3 * BLOCK);
        if apply {
            assert_eq!(u64_of(&totals["retired_bytes"]["bytes"]), size);
        } else {
            assert_eq!(free(&fs), before);
        }
    }
    assert!((1800 * 1024..=2 * MIB as u64).contains(&(free(&fs) - before)));
    for (name, content) in ["f", "much", "just"].iter().zip(&content) {
        assert!(read(&fs, name) == *content, "{name}");
    }
    assert_eq!(fs::read_dir(fs.path("spare")).unwrap().count(), 0);
    let out = clarified(&["--no-cache", "--apply", &into_spare, root]);
    assert_eq!(out.code(), 0, "{}", out.stderr);
    assert!(out.text().contains("nothing to dedupe"), "{}", out.text());
}

/// Without DIR, copies go to the first PATH where that is possible, and a report
/// names the same one.
#[test]
fn copies_go_to_the_first_path_that_will_do() {
    let fs = roomy();
    fs.mkdir("nocow");
    fs.chattr("nocow", "+C");
    fs.mkdir("immutable");
    fs.chattr("immutable", "+i");
    fs.mkdir("mounted");
    let mounted = fs.path("mounted");
    let mounted = mounted.to_str().unwrap();
    run("mount", &["--bind", mounted, mounted]);
    run("mount", &["-o", "remount,bind,ro", mounted]);
    fs.write("file", &random_bytes(7, BLOCK_USIZE));
    fs.subvolume("v");
    near_copy(&fs, "v/f", 1, &random_bytes(2, BLOCK_USIZE));
    let snapshot = fs.path("v");
    run(
        "btrfs",
        &["property", "set", snapshot.to_str().unwrap(), "ro", "true"],
    );
    fs.mkdir("first");
    fs.mkdir("second");
    let path = |name: &str| fs.path(name).to_str().unwrap().to_owned();
    let unfit = ["nocow", "immutable", "mounted", "file", "v"].map(path);
    let with = |option: &str, more: &[&str], apply: bool| {
        let mut args = vec!["--no-cache".to_owned(), "--json".into(), option.into()];
        args.extend(apply.then(|| "--apply".into()));
        args.extend(unfit.iter().cloned());
        args.extend(more.iter().map(|name| path(name)));
        clarified(&args)
    };
    let chosen = |out: &crate::cli::Output| {
        assert_eq!(out.code(), 0, "{}", out.stderr);
        let stream = Stream::parse(out);
        assert_eq!(stream.candidates().len(), 1);
        let started = stream.started();
        started["policies"]["copy_rest"]["path"]
            .as_str()
            .unwrap()
            .to_owned()
    };

    for apply in [false, true] {
        let out = with("--copy-rest", &[], apply);
        assert_eq!(out.code(), 2, "{}", out.stderr);
        assert!(out.stdout.is_empty(), "{}", out.text());
        assert!(out.stderr.contains("--copy-rest=DIR"), "{}", out.stderr);
    }
    let out = with("--copy-rest", &["first", "second"], false);
    assert_eq!(chosen(&out), path("first"));
    // Files in a read-only snapshot can share a copy made elsewhere.
    let named = format!("--copy-rest={}", path("second"));
    assert_eq!(chosen(&with(&named, &[], false)), path("second"));
    let content = read(&fs, "v/f");
    let out = with("--copy-rest", &["first", "second"], true);
    assert_eq!(chosen(&out), path("first"));
    let stream = Stream::parse(&out);
    let totals = &stream.finished()["totals"];
    assert_eq!(u64_of(&totals["written_bytes"]), BLOCK);
    let retired = u64_of(&totals["retired_bytes"]["bytes"]);
    assert_eq!(retired, (2 * MIB) as u64 + BLOCK);
    assert!(read(&fs, "v/f") == content);
}

/// Quotas are left to the trial file.
#[test]
fn a_used_up_quota_asks_for_another_directory() {
    let fs = roomy();
    run("btrfs", &["quota", "enable", fs.root().to_str().unwrap()]);
    let q = fs.subvolume("q");
    let q = q.to_str().unwrap();
    near_copy(&fs, "q/f", 1, &random_bytes(2, BLOCK_USIZE));
    run("btrfs", &["qgroup", "limit", "4096", q]);
    let out = clarified(&["--no-cache", "--apply", "--copy-rest", q]);
    assert_eq!(out.code(), 1, "{}", out.stderr);
    assert!(out.stdout.is_empty(), "{}", out.text());
    assert!(out.stderr.contains("quota"), "{}", out.stderr);
    assert!(out.stderr.contains("--copy-rest=DIR"), "{}", out.stderr);
}

/// What can't work is refused before anything is read or changed.
#[test]
fn copying_is_refused_up_front_where_it_cannot_work() {
    let refused = |out: crate::cli::Output, code: i32, why: &str| {
        assert_eq!(out.code(), code, "{}", out.stderr);
        assert!(out.stdout.is_empty(), "{}", out.text());
        assert!(out.stderr.contains(why), "{}", out.stderr);
    };
    let fs = roomy();
    near_copy(&fs, "f", 1, &random_bytes(2, BLOCK_USIZE));
    let nocow = fs.mkdir("nocow");
    fs.chattr("nocow", "+C");
    fs.subvolume("v");
    let snap = fs.snapshot("v", "snap", true);
    let root = fs.root().to_str().unwrap();
    let with = |dir: &str, apply: bool| {
        let into = format!("--copy-rest={dir}");
        let mut args = vec!["--no-cache", &into, root];
        args.extend(apply.then_some("--apply"));
        clarified(&args)
    };
    for apply in [false, true] {
        refused(with("/tmp", apply), 2, "not on the same filesystem");
        refused(with("/nonexistent", apply), 2, "No such file");
        let file = fs.path("f");
        refused(with(file.to_str().unwrap(), apply), 2, "Not a directory");
        // Files made there have no checksums.
        refused(with(nocow.to_str().unwrap(), apply), 2, "no checksums");
        // Nothing can be made there.
        refused(with(snap.to_str().unwrap(), apply), 2, "Read-only");
    }
    fs.write("own", &random_bytes(7, BLOCK_USIZE));
    fs.chown("own", USER, USER);
    let own = fs.path("own");
    let own = own.to_str().unwrap();
    let out = output(user_command(&["--no-cache", "--copy-rest", own]));
    refused(out, 2, "needs root");

    fs.remount("nodatasum");
    refused(with(root, true), 1, "nodatasum");
    let out = clarified(&["--no-cache", "--json", "--copy-rest", root]);
    assert_eq!(out.code(), 0, "{}", out.stderr);
    let stream = Stream::parse(&out);
    let warnings = &stream.started()["warnings"];
    assert_eq!(warnings[0]["reason"], "copy_no_checksums", "{warnings}");

    // The default filesystem has 1 GiB in all.
    let small = Btrfs::new();
    near_copy(&small, "f", 1, &random_bytes(2, BLOCK_USIZE));
    let root = small.root().to_str().unwrap();
    let args = ["--no-cache", "--copy-rest", root];
    let mut applying = command(&args);
    applying.arg("--apply");
    refused(output(applying), 1, "nearly full");
    let out = clarified(&args);
    assert_eq!(out.code(), 0, "{}", out.stderr);
    assert!(out.text().contains("nearly full"), "{}", out.text());
    assert!(out.text().contains("writes 4 KiB"), "{}", out.text());

    let quotas = roomy();
    let root = quotas.root().to_str().unwrap();
    run("btrfs", &["quota", "enable", "--simple", root]);
    let args = ["--no-cache", "--copy-rest", root];
    let mut applying = command(&args);
    applying.arg("--apply");
    refused(output(applying), 1, "simple quotas");
}

/// What is to be written goes in parts of what one call takes, so a run that ends
/// between two leaves nothing in use that isn't needed.
#[test]
fn an_interruption_wastes_no_long_copy() {
    let mut fs = roomy();
    let data = random_bytes(1, 64 * MIB);
    fs.write("f.src", &data[..40 * MIB]);
    fs.write("f", &data);
    fs.sync();
    fs.chattr("f.src", "+i");
    let before = free(&fs);
    let planned = plan(&fs);
    let written = |p: &Planned| p.plan.groups.iter().map(|g| g.written_bytes).sum::<u64>();
    assert_eq!(written(&planned), 24 * MIB as u64);
    let hook = |stage| {
        if stage == (Stage::Call { group: 0, call: 1 }) {
            fs.sync();
            fs.shutdown();
        }
    };
    planned.apply(&fs, 64 << 20, Some(&hook));
    drop(planned);
    fs.restart();
    let again = plan(&fs);
    assert_eq!(written(&again), 8 * MIB as u64);
    for state in states(&again.apply(&fs, 64 << 20, None)) {
        assert_eq!(state, GroupState::Completed);
    }
    assert!(read(&fs, "f") == data);
    let freed = free(&fs) - before;
    assert!(freed >= 39 * MIB as u64, "{freed}");
    assert_eq!(plan(&fs).plan.groups, []);
}

/// States of the filesystem in which copying may take more than it frees, or in
/// which that can't be told.
#[test]
fn copying_is_refused_in_an_unsettled_filesystem() {
    let refused = |fs: &Btrfs, why: &str| {
        let root = fs.root().to_str().unwrap();
        let args = ["--no-cache", "--copy-rest", root];
        let mut applying = command(&args);
        applying.arg("--apply");
        let out = output(applying);
        let usage = || run("btrfs", &["filesystem", "usage", "--raw", root]);
        assert_eq!(out.code(), 1, "{why}: {}{}", out.stderr, usage());
        assert!(out.stderr.contains(why), "{}", out.stderr);
        // Without --apply it is a warning.
        let out = clarified(&args);
        assert_eq!(out.code(), 0, "{}", out.stderr);
        assert!(out.text().contains(why), "{}", out.text());
    };

    // A conversion that has got to one of two block groups.
    let fs = roomy();
    near_copy(&fs, "f", 1, &random_bytes(2, BLOCK_USIZE));
    fs.write("more", &random_bytes(3, 32 * MIB));
    fs.sync();
    let root = fs.root().to_str().unwrap();
    let planned = plan(&fs);
    run(
        "btrfs",
        &["balance", "start", "-dconvert=dup,limit=1", root],
    );
    refused(&fs, "several profiles");
    let applied = planned.apply(&fs, 1 << 20, None);
    let unsettled = GroupState::NotCopied(NotCopied::Unsettled);
    assert_eq!(states(&applied), [unsettled]);
    drop(planned);

    // Data has much room, metadata none beyond the second device.
    let fs = Btrfs::with(Config {
        image_bytes: 4 << 30,
        mirror_bytes: Some(128 << 20),
        ..Config::default()
    });
    near_copy(&fs, "f", 1, &random_bytes(2, BLOCK_USIZE));
    refused(&fs, "little room for metadata");

    // What sysfs tells, with another directory mounted over the filesystem's.
    // (Not in a mount namespace, which would hold on to the other tests' mounts.)
    let fs = roomy();
    near_copy(&fs, "f", 1, &random_bytes(2, BLOCK_USIZE));
    let uuid = clarified::sys::fs_info(fs.root_fd()).unwrap().uuid();
    let state = format!("/sys/fs/btrfs/{uuid}");
    run("mount", &["-t", "tmpfs", "none", &state]);
    refused(&fs, "doesn't tell about");
    let operation = format!("{state}/exclusive_operation");
    fs::write(&operation, "balance\n").unwrap();
    refused(&fs, "can move data (balance)");
    fs::write(&operation, "none\n").unwrap();
    // Not a file that can be read.
    fs::create_dir_all(format!("{state}/qgroups/mode")).unwrap();
    refused(&fs, "doesn't tell about");
    run("umount", &[&state]);
}
