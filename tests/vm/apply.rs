//! Apply and verify on real btrfs (docs/design.md "Apply", "Verify"), with
//! the run lock. Races are made deterministic with the stage hook: the test
//! mutates the filesystem at a chosen stage boundary.
//!
//! Oracles are independent of the code under test where it matters:
//! contents are compared byte for byte, sharing through FIEMAP physical
//! addresses, retirement through the free-space delta after a commit, and
//! convergence by scanning and planning again.

use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use clarified::apply::{
    self, ActionOutcome, Applied, Cause, Failure, GroupState, Mismatch, Options, Retirement, Stage,
    Stop,
};
use clarified::lock::LockError;
use clarified::plan::{self, Plan};
use clarified::scan::{self, AllocIdentity, Scan};
use clarified::sys::{DedupeDest, Errno, FiemapFlags, dedupe_range, fiemap};
use clarified::walk::{Reason, Scope, default_fd_budget};

use crate::fixture::{self, BLOCK, BLOCK_USIZE, Btrfs, RunLock, USER, as_user, random_bytes, run};

/// A scan of some paths of `fs`, and its plan.
struct Planned {
    scan: Scan,
    plan: Plan,
    mnt: PathBuf,
}

impl Planned {
    fn new(fs: &Btrfs, paths: &[&str]) -> Planned {
        let paths: Vec<PathBuf> = paths.iter().map(|p| fs.path(p)).collect();
        let scope = Scope::resolve(&paths, &[] as &[PathBuf]).unwrap();
        let scan = scan::scan(scope, default_fd_budget(), scan::Options::default()).unwrap();
        assert_eq!(scan.walk_diagnostics, []);
        assert_eq!(scan.diagnostics, []);
        let plan = plan::plan(&scan.model).unwrap();
        assert_eq!(plan.diagnostics, []);
        Planned {
            scan,
            plan,
            mnt: fs.root().to_owned(),
        }
    }

    /// Model file `file`'s path relative to the mount.
    fn rel(&self, file: plan::FileId) -> String {
        let path = self.scan.inventory.path(self.scan.files[file.0]);
        let path = Path::new(OsStr::from_bytes(&path));
        path.strip_prefix(&self.mnt)
            .unwrap()
            .to_str()
            .unwrap()
            .into()
    }

    /// The (destination, source) of each group's first action.
    fn pairs(&self) -> Vec<(String, String)> {
        (self.plan.groups.iter())
            .map(|g| (self.rel(g.actions[0].dst), self.rel(g.actions[0].src)))
            .collect()
    }

    fn lock(&self) -> RunLock {
        let fs_info = self.scan.inventory.scope().fs_info();
        if rustix::process::geteuid().is_root() {
            RunLock::acquire(fs_info).unwrap()
        } else {
            RunLock::acquire_in(&user_runtime_dir(), fs_info).unwrap()
        }
    }

    fn apply(&self) -> Applied {
        self.apply_with(&AtomicBool::new(false), None)
    }

    fn apply_with(&self, cancel: &AtomicBool, hook: Option<&dyn Fn(Stage)>) -> Applied {
        let lock = self.lock();
        let mut options = Options::new(cancel);
        options.hook = hook;
        apply::apply(&self.scan, &self.plan, &lock, &options)
    }
}

/// `$XDG_RUNTIME_DIR` for [`USER`], as a login manager would make it.
/// Create it as root with [`make_user_runtime_dir`] first.
fn user_runtime_dir() -> PathBuf {
    PathBuf::from(format!("/run/user/{USER}"))
}

fn make_user_runtime_dir() {
    let dir = user_runtime_dir();
    fs::create_dir_all(&dir).unwrap();
    std::os::unix::fs::chown(&dir, Some(USER), Some(USER)).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
}

fn read(fs: &Btrfs, rel: &str) -> Vec<u8> {
    fs::read(fs.path(rel)).unwrap()
}

/// (logical, length, physical, shared) of each FIEMAP extent.
fn extents(fs: &Btrfs, rel: &str) -> Vec<(u64, u64, u64, bool)> {
    let file = fs.open(rel);
    (fiemap(file.as_fd(), 0, u64::MAX).unwrap().iter())
        .map(|e| {
            let shared = e.flags.contains(FiemapFlags::SHARED);
            (e.logical, e.length, e.physical, shared)
        })
        .collect()
}

/// Physical addresses of `rel`'s extents.
fn physical(fs: &Btrfs, rel: &str) -> Vec<u64> {
    extents(fs, rel).iter().map(|e| e.2).collect()
}

/// Free bytes after a commit, as statfs reports them.
fn free_bytes(fs: &Btrfs) -> u64 {
    fs.sync();
    let st = rustix::fs::statvfs(fs.root()).unwrap();
    st.f_bfree * st.f_frsize
}

fn append(fs: &Btrfs, rel: &str, data: &[u8]) {
    let mut file = OpenOptions::new().append(true).open(fs.path(rel)).unwrap();
    file.write_all(data).unwrap();
}

/// Overwrites one byte of `rel` with a different value.
fn flip_byte(fs: &Btrfs, rel: &str, at: u64) {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(fs.path(rel))
        .unwrap();
    let mut byte = [0];
    file.read_exact_at(&mut byte, at).unwrap();
    file.write_all_at(&[!byte[0]], at).unwrap();
}

/// Whether the extent tree holds an item for allocation `alloc`, as
/// `btrfs inspect-internal dump-tree` reads it from the device after a
/// commit: independent of the code under test.
fn extent_item_present(fs: &Btrfs, alloc: AllocIdentity) -> bool {
    let AllocIdentity::Extent {
        disk_bytenr,
        disk_num_bytes,
        ..
    } = alloc
    else {
        panic!("{alloc:?}")
    };
    fs.sync();
    let mnt = fs.root().to_str().unwrap();
    let device = run("findmnt", &["-n", "-o", "SOURCE", mnt]);
    let dump = run(
        "btrfs",
        &[
            "inspect-internal",
            "dump-tree",
            "-t",
            "extent",
            device.trim(),
        ],
    );
    dump.contains(&format!("key ({disk_bytenr} EXTENT_ITEM {disk_num_bytes})"))
}

/// The planned allocation of group `g`.
fn planned_alloc(p: &Planned, g: usize) -> AllocIdentity {
    p.scan.allocations[p.plan.groups[g].retires.0]
}

/// The message `f` panics with.
fn panic_message(f: impl FnOnce()) -> String {
    let payload = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_err();
    (payload.downcast_ref::<String>().cloned())
        .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
        .unwrap()
}

fn assert_completed(applied: &Applied) {
    assert_eq!(applied.stopped, None);
    for g in &applied.groups {
        assert_eq!(g.state, GroupState::Completed, "{applied:#?}");
        assert!(g.actions.iter().all(|a| a.outcome == ActionOutcome::Ok));
    }
    assert_eq!(applied.rejections, []);
}

/// Three copies (and a different file) with a partial EOF block: two
/// copies are retired onto the third, contents and timestamps stay, the
/// tails are observed shared, the freed space shows up, and a second run
/// plans nothing.
#[test]
fn root_retires_copies_and_converges() {
    let fs = Btrfs::new();
    let len = 64 * BLOCK_USIZE + 100;
    let data = random_bytes(1, len);
    for name in ["a", "b", "c"] {
        fs.write(name, &data);
    }
    fs.write("d", &random_bytes(2, len));
    fs.sync();
    let before: Vec<_> = ["a", "b", "c", "d"]
        .iter()
        .map(|n| fs::metadata(fs.path(n)).unwrap())
        .collect();

    let p = Planned::new(&fs, &["."]);
    assert_eq!(p.plan.groups.len(), 2);
    let free_before = free_bytes(&fs);
    let applied = p.apply();
    assert_completed(&applied);
    let allocation = 65 * BLOCK;
    for g in &applied.groups {
        let action = &g.actions[0];
        assert_eq!(action.deduped, 64 * BLOCK);
        let tail = action.tail.unwrap();
        assert_eq!((tail.len, tail.observed_shared), (100, true));
        assert_eq!(g.retirement, Retirement::Retired { bytes: allocation });
    }
    for g in 0..2 {
        assert!(!extent_item_present(&fs, planned_alloc(&p, g)));
    }

    for name in ["a", "b", "c"] {
        assert_eq!(read(&fs, name), data, "{name}");
    }
    let shared = physical(&fs, "a");
    assert_eq!(physical(&fs, "b"), shared);
    assert_eq!(physical(&fs, "c"), shared);
    assert!(extents(&fs, "a").iter().all(|e| e.3));
    for (name, before) in ["a", "b", "c", "d"].iter().zip(&before) {
        let after = fs::metadata(fs.path(name)).unwrap();
        let times = |m: &fs::Metadata| (m.mtime(), m.mtime_nsec(), m.ctime(), m.ctime_nsec());
        assert_eq!(times(&after), times(before), "{name}");
    }
    let freed = free_bytes(&fs) - free_before;
    assert!(freed >= 2 * allocation, "freed {freed}");

    let again = Planned::new(&fs, &["."]);
    assert_eq!(again.plan.groups, []);
}

/// The same as an unprivileged user: retirement is unobservable, but the
/// tails, the sharing and the freed space are.
#[test]
fn unprivileged_retires_copies_and_converges() {
    let fs = Btrfs::new();
    fs.mkdir("u");
    fs.chown("u", USER, USER);
    let data = random_bytes(3, 32 * BLOCK_USIZE + 7);
    for name in ["u/a", "u/b", "u/c"] {
        fs.write(name, &data);
        fs.chown(name, USER, USER);
    }
    fs.sync();
    make_user_runtime_dir();
    let free_before = free_bytes(&fs);

    let (applied, again) = as_user(USER, USER, || {
        let p = Planned::new(&fs, &["u"]);
        assert_eq!(p.plan.groups.len(), 2);
        let applied = p.apply();
        (applied, Planned::new(&fs, &["u"]).plan.groups)
    });
    assert_completed(&applied);
    for g in &applied.groups {
        assert_eq!(g.actions[0].deduped, 32 * BLOCK);
        assert!(g.actions[0].tail.unwrap().observed_shared);
        assert_eq!(g.retirement, Retirement::Unobservable);
    }
    for name in ["u/a", "u/b", "u/c"] {
        assert_eq!(read(&fs, name), data, "{name}");
    }
    assert_eq!(physical(&fs, "u/b"), physical(&fs, "u/a"));
    assert_eq!(physical(&fs, "u/c"), physical(&fs, "u/a"));
    let freed = free_bytes(&fs) - free_before;
    assert!(freed >= 2 * 33 * BLOCK, "freed {freed}");
    assert_eq!(again, []);
}

/// A destination changed after preflight: the kernel finds the ranges
/// different, nothing is remapped, and the verdict becomes rejection
/// evidence.
#[test]
fn modified_after_preflight_is_different() {
    let fs = Btrfs::new();
    let data = random_bytes(4, 8 * BLOCK_USIZE);
    fs.write("a", &data);
    fs.write("b", &data);
    fs.sync();
    let p = Planned::new(&fs, &["."]);
    let [(dst, src)] = &p.pairs()[..] else {
        panic!("{:?}", p.pairs())
    };
    let hook = |stage| {
        if stage == (Stage::Call { group: 0, call: 0 }) {
            flip_byte(&fs, dst, 5 * BLOCK + 3);
        }
    };
    let applied = p.apply_with(&AtomicBool::new(false), Some(&hook));
    assert_eq!(applied.stopped, None);
    let g = &applied.groups[0];
    assert_eq!(g.state, GroupState::Stopped(Cause::Different));
    assert_eq!(g.actions[0].outcome, ActionOutcome::Different);
    assert_eq!((g.actions[0].deduped, g.actions[0].tail), (0, None));
    assert_eq!(g.retirement, Retirement::NotAttempted);

    let [rejection] = &applied.rejections[..] else {
        panic!("{:?}", applied.rejections)
    };
    let action = p.plan.groups[0].actions[0];
    let identity = |f: plan::FileId| p.scan.inventory.file(p.scan.files[f.0]).identity;
    assert_eq!(rejection.src, identity(action.src));
    assert_eq!(rejection.dst, identity(action.dst));
    assert_eq!(
        (rejection.src_offset, rejection.dst_offset, rejection.len),
        (0, 0, 8 * BLOCK)
    );

    let mut written = data.clone();
    written[5 * BLOCK_USIZE + 3] ^= 0xff;
    assert_eq!(read(&fs, dst), written);
    assert_eq!(read(&fs, src), data);
    // The writer's block was rewritten; nothing was shared.
    let src_blocks = physical(&fs, src);
    assert!(physical(&fs, dst).iter().all(|b| !src_blocks.contains(b)));
}

/// What the hook does before preflight, and the mismatch that cancels the
/// group with nothing remapped.
fn assert_cancelled(
    p: &Planned,
    race: impl Fn(&str, &str),
    expected: impl Fn(&Planned, plan::FileId, plan::FileId) -> Mismatch,
) {
    let [(dst, src)] = &p.pairs()[..] else {
        panic!("{:?}", p.pairs())
    };
    let hook = |stage| {
        if stage == (Stage::Preflight { group: 0 }) {
            race(dst, src);
        }
    };
    let applied = p.apply_with(&AtomicBool::new(false), Some(&hook));
    let action = p.plan.groups[0].actions[0];
    let g = &applied.groups[0];
    assert_eq!(
        g.state,
        GroupState::Cancelled(expected(p, action.src, action.dst)),
        "{applied:#?}"
    );
    assert_eq!(g.actions[0].outcome, ActionOutcome::Unfinished);
    assert_eq!(g.actions[0].deduped, 0);
    assert_eq!(g.retirement, Retirement::NotAttempted);
    assert_eq!(applied.stopped, None);
}

fn copies(fs: &Btrfs, dir: &str, seed: u64, blocks: usize) -> Vec<u8> {
    let data = random_bytes(seed, blocks * BLOCK_USIZE);
    for name in ["a", "b"] {
        fs.write(&format!("{dir}{name}"), &data);
    }
    data
}

#[test]
fn reflink_before_preflight_changes_the_census() {
    let fs = Btrfs::new();
    fs.mkdir("in");
    copies(&fs, "in/", 5, 8);
    fs.sync();
    let p = Planned::new(&fs, &["in"]);
    let dst = p.pairs()[0].0.clone();
    let dst_before = physical(&fs, &dst);
    assert_cancelled(
        &p,
        |dst, _| drop(fs.reflink(dst, "outside")),
        |_, _, _| Mismatch::Census,
    );
    // Nothing was remapped: the destination keeps its own data.
    assert_eq!(physical(&fs, &dst), dst_before);
}

#[test]
fn snapshot_before_preflight_changes_the_census() {
    let fs = Btrfs::new();
    fs.subvolume("sv");
    copies(&fs, "sv/", 6, 8);
    fs.sync();
    let p = Planned::new(&fs, &["sv"]);
    assert_cancelled(
        &p,
        |_, _| drop(fs.snapshot("sv", "snap", true)),
        |_, _, _| Mismatch::Census,
    );
}

#[test]
fn unprivileged_reflink_before_preflight_shows_shared() {
    let fs = Btrfs::new();
    fs.mkdir("u");
    fs.chown("u", USER, USER);
    copies(&fs, "u/", 7, 8);
    for name in ["u/a", "u/b"] {
        fs.chown(name, USER, USER);
    }
    fs.sync();
    make_user_runtime_dir();
    as_user(USER, USER, || {
        let p = Planned::new(&fs, &["u"]);
        assert_cancelled(
            &p,
            |dst, _| drop(fs.reflink(dst, "u/r")),
            |_, _, dst| Mismatch::Shared(dst),
        );
    });
}

/// The source deduped onto a third copy outside the scope: same content,
/// same timestamps, another allocation.
#[test]
fn source_remapped_before_preflight_is_a_mapping_mismatch() {
    let fs = Btrfs::new();
    fs.mkdir("in");
    let data = copies(&fs, "in/", 8, 8);
    fs.write("third", &data);
    fs.sync();
    let p = Planned::new(&fs, &["in"]);
    let remap = |_: &str, src: &str| {
        let (third, src) = (fs.open("third"), fs.open(src));
        let dest = DedupeDest {
            fd: src.as_fd(),
            offset: 0,
        };
        let statuses = dedupe_range(third.as_fd(), 0, 8 * BLOCK, &[dest]).unwrap();
        assert_eq!(statuses, [clarified::sys::DedupeStatus::Same]);
    };
    assert_cancelled(&p, remap, |_, src, _| Mismatch::Mapping(src));
}

/// A destination grown after preflight: the kernel drops the tail
/// silently and still reports `Same`. Only the aligned part counts; the
/// tail stays uncertain.
#[test]
fn destination_grown_after_preflight_leaves_the_tail_uncertain() {
    let fs = Btrfs::new();
    let data = random_bytes(9, 4 * BLOCK_USIZE + 100);
    fs.write("a", &data);
    fs.write("b", &data);
    fs.sync();
    let p = Planned::new(&fs, &["."]);
    let [(dst, src)] = &p.pairs()[..] else {
        panic!()
    };
    let more = random_bytes(10, BLOCK_USIZE);
    let hook = |stage| {
        if stage == (Stage::Call { group: 0, call: 0 }) {
            append(&fs, dst, &more);
        }
    };
    let applied = p.apply_with(&AtomicBool::new(false), Some(&hook));
    assert_completed(&applied);
    let action = applied.groups[0].actions[0];
    assert_eq!(action.deduped, 4 * BLOCK);
    let tail = action.tail.unwrap();
    assert_eq!((tail.len, tail.observed_shared), (100, false));

    let mut grown = data.clone();
    grown.extend(&more);
    assert_eq!(read(&fs, dst), grown);
    assert_eq!(read(&fs, src), data);
    // The aligned blocks are shared, the old tail block isn't.
    let (dst_extents, src_extents) = (extents(&fs, dst), extents(&fs, src));
    assert_eq!(dst_extents[0].2, src_extents[0].2);
    assert_eq!(dst_extents[0].1, 4 * BLOCK, "{dst_extents:?}");
}

#[test]
fn readonly_subvolume_flipped_before_preflight() {
    let fs = Btrfs::new();
    fs.subvolume("sv");
    copies(&fs, "sv/", 11, 8);
    fs.sync();
    let p = Planned::new(&fs, &["sv"]);
    let sv = fs.path("sv");
    assert_cancelled(
        &p,
        |_, _| {
            drop(run(
                "btrfs",
                &["property", "set", "-ts", sv.to_str().unwrap(), "ro", "true"],
            ))
        },
        |_, _, dst| Mismatch::Role {
            file: dst,
            reasons: [Reason::ReadonlySubvolume].into_iter().collect(),
        },
    );
}

/// Attribute changes bump ctime, so preflight sees them as a change of
/// content first.
#[test]
fn immutable_destination_before_preflight() {
    let fs = Btrfs::new();
    copies(&fs, "", 12, 8);
    fs.sync();
    let p = Planned::new(&fs, &["."]);
    let dst = p.pairs()[0].0.clone();
    assert_cancelled(
        &p,
        |dst, _| fs.chattr(dst, "+i"),
        |_, _, dst| Mismatch::Changed(dst),
    );
    fs.chattr(&dst, "-i"); // lets the fixture clean up
}

/// A remount doesn't touch the files: the reclassification catches it.
#[test]
fn readonly_remount_before_preflight() {
    let fs = Btrfs::new();
    copies(&fs, "", 17, 8);
    fs.sync();
    let p = Planned::new(&fs, &["."]);
    assert_cancelled(
        &p,
        |_, _| fs.remount("ro"),
        |_, _, dst| Mismatch::Role {
            file: dst,
            reasons: [Reason::ReadonlyMount].into_iter().collect(),
        },
    );
}

/// Unprivileged mode reopens by path: a different file at the path is
/// refused, and so is a file renamed out of the scope.
#[test]
fn unprivileged_replaced_or_renamed_out_of_scope() {
    let fs = Btrfs::new();
    fs.mkdir("u");
    fs.mkdir("u/in");
    for dir in ["u", "u/in"] {
        fs.chown(dir, USER, USER);
    }
    make_user_runtime_dir();
    for replace in [true, false] {
        let data = copies(&fs, "u/in/", 13, 8);
        for name in ["u/in/a", "u/in/b"] {
            fs.chown(name, USER, USER);
        }
        fs.sync();
        as_user(USER, USER, || {
            let p = Planned::new(&fs, &["u/in"]);
            let race = |dst: &str, _: &str| {
                fs::rename(fs.path(dst), fs.path("u/moved")).unwrap();
                if replace {
                    fs.write(dst, &data);
                }
            };
            let expected = |_: &Planned, _, dst| {
                if replace {
                    Mismatch::Replaced(dst)
                } else {
                    Mismatch::Vanished(dst)
                }
            };
            assert_cancelled(&p, race, expected);
        });
        fs::remove_file(fs.path("u/moved")).unwrap();
    }
}

/// A directory renamed out of the scope: root mode reopens by handle, and
/// admission authorized the inode, so it applies; unprivileged mode reopens
/// by the admission path, so the file has vanished. (Renaming the file
/// itself would change its ctime, which preflight takes as changed content.)
#[test]
fn directory_renamed_out_of_scope() {
    let fs = Btrfs::new();
    for dir in ["u", "u/in"] {
        fs.mkdir(dir);
        fs.chown(dir, USER, USER);
    }
    make_user_runtime_dir();
    for unprivileged in [false, true] {
        fs.mkdir("u/in/sub");
        fs.chown("u/in/sub", USER, USER);
        let data = copies(&fs, "u/in/sub/", 14, 8);
        for name in ["u/in/sub/a", "u/in/sub/b"] {
            fs.chown(name, USER, USER);
        }
        fs.sync();
        let hook = |stage| {
            if stage == (Stage::Preflight { group: 0 }) {
                fs::rename(fs.path("u/in/sub"), fs.path("u/moved")).unwrap();
            }
        };
        let run = || {
            let p = Planned::new(&fs, &["u/in"]);
            p.apply_with(&AtomicBool::new(false), Some(&hook))
        };
        let applied = if unprivileged {
            as_user(USER, USER, run)
        } else {
            run()
        };
        if unprivileged {
            // Both files moved; the first one reopened is reported.
            let state = applied.groups[0].state;
            assert!(
                matches!(state, GroupState::Cancelled(Mismatch::Vanished(_))),
                "{state:?}"
            );
        } else {
            assert_completed(&applied);
            assert_eq!(physical(&fs, "u/moved/a"), physical(&fs, "u/moved/b"));
        }
        for name in ["u/moved/a", "u/moved/b"] {
            assert_eq!(read(&fs, name), data);
        }
        fs::remove_dir_all(fs.path("u/moved")).unwrap();
    }
}

/// A cancel seen between two calls of a group issues no further call, and
/// the run still verifies. (The flag is only read between calls, so a
/// cancel arriving during a call is seen at the same point; the CLI's tests
/// deliver real signals.)
#[test]
fn cancel_between_calls_stops_before_the_next_call() {
    let fs = Btrfs::new();
    let len = 20 << 20; // two calls: 16 MiB, then 4 MiB
    let data = random_bytes(15, len);
    for name in ["a", "b", "c"] {
        fs.write(name, &data);
    }
    fs.sync();
    let p = Planned::new(&fs, &["."]);
    assert_eq!(p.plan.groups.len(), 2);
    let cancel = AtomicBool::new(false);
    let hook = |stage| {
        if stage == (Stage::Call { group: 0, call: 1 }) {
            cancel.store(true, Ordering::SeqCst);
        }
    };
    let applied = p.apply_with(&cancel, Some(&hook));
    assert_eq!(applied.stopped, Some(Stop::Cancelled { group: 0 }));
    let first = &applied.groups[0];
    assert_eq!(first.state, GroupState::Stopped(Cause::Cancelled));
    assert_eq!(first.actions[0].outcome, ActionOutcome::Unfinished);
    assert_eq!(first.actions[0].deduped, 16 << 20);
    // The last 4 MiB still reference the allocation.
    assert_eq!(first.retirement, Retirement::Remains);
    assert!(extent_item_present(&fs, planned_alloc(&p, 0)));
    assert_eq!(applied.groups[1].state, GroupState::NotReached);
    assert_eq!(applied.groups[1].retirement, Retirement::NotAttempted);
    for name in ["a", "b", "c"] {
        assert_eq!(read(&fs, name), data, "{name}");
    }
}

/// A qgroup limit already exceeded: every dedupe needs a metadata
/// reservation, which fails with `EDQUOT`. Each group is skipped; the run
/// goes on. A per-destination failure may come after btrfs remapped some
/// items of the range, so the range is uncertain and verify looks.
#[test]
fn qgroup_limit_skips_groups() {
    let fs = Btrfs::new();
    fs.subvolume("q");
    let data = random_bytes(16, 16 * BLOCK_USIZE);
    for name in ["q/a", "q/b", "q/c"] {
        fs.write(name, &data);
    }
    let q = fs.path("q");
    let mnt = fs.root().to_str().unwrap();
    run("btrfs", &["quota", "enable", mnt]);
    run("btrfs", &["quota", "rescan", "-w", mnt]);
    run("btrfs", &["qgroup", "limit", "4096", q.to_str().unwrap()]);
    fs.sync();
    let p = Planned::new(&fs, &["q"]);
    assert_eq!(p.plan.groups.len(), 2);
    let applied = p.apply();
    assert_eq!(applied.stopped, None, "{applied:#?}");
    let failed = Failure {
        errno: Errno::DQUOT,
        top_level: false,
    };
    for g in &applied.groups {
        assert_eq!(g.state, GroupState::Stopped(Cause::Failed(failed)));
        let action = g.actions[0];
        assert_eq!(action.outcome, ActionOutcome::Failed(failed));
        assert_eq!((action.deduped, action.uncertain), (0, 16 * BLOCK));
        assert_eq!(g.retirement, Retirement::Remains);
    }
    for g in 0..2 {
        assert!(extent_item_present(&fs, planned_alloc(&p, g)));
    }
    for name in ["q/a", "q/b", "q/c"] {
        assert_eq!(read(&fs, name), data);
    }
}

#[test]
fn lock_is_exclusive_per_filesystem() {
    let fs = Btrfs::new();
    let other = Btrfs::new();
    let info = clarified::sys::fs_info(fs.root_fd()).unwrap();
    let other_info = clarified::sys::fs_info(other.root_fd()).unwrap();
    let held = RunLock::acquire(&info).unwrap();
    assert_eq!(
        held.path(),
        Path::new(&format!("/run/clarified/{}.lock", info.uuid()))
    );
    assert_eq!(
        RunLock::acquire(&info).unwrap_err(),
        LockError::Held {
            path: held.path().to_owned()
        }
    );
    // Another filesystem's lock is independent.
    drop(RunLock::acquire(&other_info).unwrap());
    drop(held);
    drop(RunLock::acquire(&info).unwrap());

    let meta = fs::metadata("/run/clarified").unwrap();
    assert_eq!(meta.mode() & 0o7777, 0o700);
    let meta = fs::symlink_metadata(format!("/run/clarified/{}.lock", info.uuid())).unwrap();
    assert!(meta.is_file());
    assert_eq!(meta.mode() & 0o7777, 0o600);
}

#[test]
fn lock_refuses_untrusted_places() {
    let fs = Btrfs::new();
    let info = clarified::sys::fs_info(fs.root_fd()).unwrap();
    let base = PathBuf::from(format!("/run/clarified-test-{}", std::process::id()));
    let untrusted = |dir: &Path| match RunLock::acquire_in(dir, &info) {
        Err(LockError::Untrusted { problem, .. }) => problem,
        other => panic!("{other:?}"),
    };

    // A group-writable runtime directory, or one under /tmp (sticky,
    // world-writable).
    let writable = base.join("writable");
    fs::create_dir_all(&writable).unwrap();
    fs::set_permissions(&writable, fs::Permissions::from_mode(0o775)).unwrap();
    assert_eq!(untrusted(&writable), "writable by group or others");
    let in_tmp = PathBuf::from(format!("/tmp/clarified-lock-{}", std::process::id()));
    fs::create_dir_all(&in_tmp).unwrap();
    assert_eq!(untrusted(&in_tmp), "writable by group or others");

    // A symlink or `..` on the runtime directory's path.
    let link = base.join("link");
    symlink(&writable, &link).unwrap();
    assert_eq!(untrusted(&link), "a symlink on the path");
    assert_eq!(
        untrusted(&link.join("..")),
        "not an absolute path without .."
    );
    fs::set_permissions(&writable, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(untrusted(&link), "a symlink on the path");
    assert!(RunLock::acquire_in(&writable, &info).is_ok());

    // The lock directory as a symlink, or with a wider mode.
    let linked = base.join("linked");
    fs::create_dir_all(&linked).unwrap();
    symlink(&in_tmp, linked.join("clarified")).unwrap();
    assert_eq!(untrusted(&linked), "not a directory");
    let wide = base.join("wide");
    fs::create_dir_all(wide.join("clarified")).unwrap();
    fs::set_permissions(wide.join("clarified"), fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(untrusted(&wide), "mode is not 0700");

    // The lock file as a symlink, a FIFO, or owned by someone else.
    let lock_name = format!("{}.lock", info.uuid());
    let file_cases = [
        ("symlink", "a symlink"),
        ("fifo", "not a regular file"),
        ("owner", "owned by another user"),
    ];
    for (case, problem) in file_cases {
        let runtime = base.join(case);
        let dir = runtime.join("clarified");
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let lock = dir.join(&lock_name);
        match case {
            "symlink" => symlink("/etc/passwd", &lock).unwrap(),
            "fifo" => rustix::fs::mknodat(
                rustix::fs::CWD,
                &lock,
                rustix::fs::FileType::Fifo,
                rustix::fs::Mode::from_raw_mode(0o600),
                0,
            )
            .unwrap(),
            _ => {
                fs::File::create(&lock).unwrap();
                fs::set_permissions(&lock, fs::Permissions::from_mode(0o600)).unwrap();
                std::os::unix::fs::chown(&lock, Some(USER), Some(USER)).unwrap();
            }
        }
        assert_eq!(untrusted(&runtime), problem, "{case}");
    }
    fs::remove_dir_all(&base).unwrap();
    fs::remove_dir_all(&in_tmp).unwrap();
}

/// An unprivileged user's lock lives in their runtime directory.
#[test]
fn unprivileged_lock_in_runtime_dir() {
    let fs = Btrfs::new();
    let info = clarified::sys::fs_info(fs.root_fd()).unwrap();
    make_user_runtime_dir();
    let path = as_user(USER, USER, || {
        let lock = RunLock::acquire_in(&user_runtime_dir(), &info).unwrap();
        // Root's directory is not the user's to use.
        let refused = RunLock::acquire_in(Path::new("/run"), &info);
        assert!(refused.is_err(), "{refused:?}");
        lock.path().to_owned()
    });
    let meta = fs::metadata(&path).unwrap();
    assert_eq!((meta.uid(), meta.mode() & 0o7777), (USER, 0o600));
}

/// The kernel shortens a remap to `RLIMIT_FSIZE` silently (and signals
/// `SIGXFSZ` for one starting past it), so apply doesn't issue such a call.
/// The limit is per process: the test runs itself in a child process.
#[test]
fn file_size_limit_stops_the_group_before_the_call() {
    let exe = std::env::current_exe().unwrap();
    let test = "apply::file_size_limit_child";
    let output = fixture::output(std::process::Command::new(exe).args([
        test,
        "--exact",
        "--ignored",
        "--test-threads=1",
    ]))
    .unwrap();
    assert!(
        output.status.success(),
        "{:?}\n{}{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
#[ignore = "run by file_size_limit_stops_the_group_before_the_call"]
fn file_size_limit_child() {
    let fs = Btrfs::new();
    let data = random_bytes(19, 16 * BLOCK_USIZE);
    fs.write("a", &data);
    fs.write("b", &data);
    fs.sync();
    let p = Planned::new(&fs, &["."]);
    let set_limit = |bytes| {
        let limit = libc::rlimit {
            rlim_cur: bytes,
            rlim_max: libc::RLIM_INFINITY,
        };
        // SAFETY: limit is a valid rlimit.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &limit) }, 0);
    };
    set_limit(16 * BLOCK - 1);
    let applied = p.apply();
    let g = &applied.groups[0];
    assert_eq!(g.state, GroupState::Stopped(Cause::FileSizeLimit));
    assert_eq!(g.actions[0].deduped, 0);
    assert_eq!(g.retirement, Retirement::NotAttempted);
    // A call ending exactly at the limit is whole.
    set_limit(16 * BLOCK);
    let applied = p.apply();
    set_limit(libc::RLIM_INFINITY);
    assert_completed(&applied);
    assert_eq!(applied.groups[0].actions[0].deduped, 16 * BLOCK);
    assert_eq!(physical(&fs, "a"), physical(&fs, "b"));
    assert_eq!(read(&fs, "a"), data);
    assert_eq!(read(&fs, "b"), data);
}

/// Plans that break the planner's rules are refused before anything runs:
/// a group reading from the allocation it retires (so it can't retire it),
/// and overlapping destination ranges.
#[test]
fn crafted_plans_are_refused() {
    let fs = Btrfs::new();
    copies(&fs, "", 20, 8);
    fs.sync();
    let mut p = Planned::new(&fs, &["."]);
    let original = p.plan.clone();
    let group = &mut p.plan.groups[0];
    group.actions[0].src_alloc = group.retires;
    let message = panic_message(|| drop(p.apply()));
    assert!(
        message.contains("reads from the allocation it retires"),
        "{message}"
    );

    p.plan = original;
    let group = &mut p.plan.groups[0];
    let mut overlapping = group.actions[0];
    overlapping.len = BLOCK;
    group.actions.push(overlapping);
    let message = panic_message(|| drop(p.apply()));
    assert!(message.contains("overlapping destinations"), "{message}");
    // Nothing was touched.
    assert_ne!(physical(&fs, "a"), physical(&fs, "b"));

    // Unprivileged allocations are a file's data: an action must read the
    // file its source allocation stands for.
    fs.mkdir("u");
    fs.chown("u", USER, USER);
    copies(&fs, "u/", 21, 8);
    for name in ["u/a", "u/b"] {
        fs.chown(name, USER, USER);
    }
    fs.sync();
    make_user_runtime_dir();
    as_user(USER, USER, || {
        let mut p = Planned::new(&fs, &["u"]);
        let action = &mut p.plan.groups[0].actions[0];
        action.src = action.dst;
        let message = panic_message(|| drop(p.apply()));
        assert!(message.contains("allocation of another file"), "{message}");
    });
    assert_ne!(physical(&fs, "u/a"), physical(&fs, "u/b"));
}

/// Two destinations in one call, one of which changed after preflight: the
/// other is remapped, the changed one is different, and the group stops
/// with its allocation still referenced.
#[test]
fn one_call_two_destinations_one_different() {
    let fs = Btrfs::new();
    let data = random_bytes(22, 8 * BLOCK_USIZE);
    fs.write("a", &data);
    fs.reflink("a", "a2");
    fs.reflink("a", "a3");
    fs.write("b", &data);
    fs.reflink("b", "b2");
    fs.sync();
    let p = Planned::new(&fs, &["."]);
    // b's allocation serves fewer blocks per byte, so it goes, from a.
    assert_eq!(p.plan.groups.len(), 1);
    let actions = &p.plan.groups[0].actions;
    let dsts: Vec<String> = actions.iter().map(|a| p.rel(a.dst)).collect();
    assert_eq!(dsts, ["b", "b2"]);
    assert_eq!(
        (actions[0].src, actions[0].src_offset),
        (actions[1].src, actions[1].src_offset)
    );
    let hook = |stage| {
        if stage == (Stage::Call { group: 0, call: 0 }) {
            flip_byte(&fs, "b2", 3 * BLOCK);
        }
    };
    let applied = p.apply_with(&AtomicBool::new(false), Some(&hook));
    assert_eq!(applied.stopped, None);
    let g = &applied.groups[0];
    assert_eq!(g.state, GroupState::Stopped(Cause::Different));
    assert_eq!(
        (g.actions[0].outcome, g.actions[0].deduped),
        (ActionOutcome::Ok, 8 * BLOCK)
    );
    assert_eq!(
        (g.actions[1].outcome, g.actions[1].deduped),
        (ActionOutcome::Different, 0)
    );
    assert_eq!(g.retirement, Retirement::Remains);
    assert!(extent_item_present(&fs, planned_alloc(&p, 0)));
    let identity = |f: plan::FileId| p.scan.inventory.file(p.scan.files[f.0]).identity;
    let [rejection] = &applied.rejections[..] else {
        panic!("{:?}", applied.rejections)
    };
    assert_eq!(
        (rejection.src, rejection.dst),
        (identity(actions[1].src), identity(actions[1].dst))
    );
    assert_eq!(physical(&fs, "b")[0], physical(&fs, "a")[0]);
    assert_eq!(read(&fs, "b"), data);
}

/// The kernel finds the second chunk different after the first was
/// remapped: the first chunk's bytes stand, the rejection names the chunk.
#[test]
fn different_in_a_later_chunk() {
    let fs = Btrfs::new();
    let len = 20 << 20;
    let data = random_bytes(23, len);
    fs.write("a", &data);
    fs.write("b", &data);
    fs.sync();
    let p = Planned::new(&fs, &["."]);
    let (dst, _) = p.pairs()[0].clone();
    let hook = |stage| {
        if stage == (Stage::Call { group: 0, call: 1 }) {
            flip_byte(&fs, &dst, 17 << 20);
        }
    };
    let applied = p.apply_with(&AtomicBool::new(false), Some(&hook));
    let g = &applied.groups[0];
    assert_eq!(g.state, GroupState::Stopped(Cause::Different));
    assert_eq!(
        (g.actions[0].outcome, g.actions[0].deduped),
        (ActionOutcome::Different, 16 << 20)
    );
    let [rejection] = &applied.rejections[..] else {
        panic!("{:?}", applied.rejections)
    };
    assert_eq!(
        (rejection.src_offset, rejection.dst_offset, rejection.len),
        (16 << 20, 16 << 20, 4 << 20)
    );
    assert_eq!(g.retirement, Retirement::Remains);
    assert!(extent_item_present(&fs, planned_alloc(&p, 0)));
}

/// The destination deduped onto a third copy outside the scope.
#[test]
fn destination_remapped_before_preflight_is_a_mapping_mismatch() {
    let fs = Btrfs::new();
    fs.mkdir("in");
    let data = copies(&fs, "in/", 24, 8);
    fs.write("third", &data);
    fs.sync();
    let p = Planned::new(&fs, &["in"]);
    let remap = |dst: &str, _: &str| {
        let (third, dst) = (fs.open("third"), fs.open(dst));
        let dest = DedupeDest {
            fd: dst.as_fd(),
            offset: 0,
        };
        let statuses = dedupe_range(third.as_fd(), 0, 8 * BLOCK, &[dest]).unwrap();
        assert_eq!(statuses, [clarified::sys::DedupeStatus::Same]);
    };
    assert_cancelled(&p, remap, |_, _, dst| Mismatch::Mapping(dst));
}

/// The scan's identity of the allocation no longer matches the extent
/// tree (here by editing the scan, standing in for an address freed and
/// reused), or was never established.
#[test]
fn allocation_identity_mismatches() {
    let fs = Btrfs::new();
    copies(&fs, "", 25, 8);
    fs.sync();
    let mut p = Planned::new(&fs, &["."]);
    let retires = p.plan.groups[0].retires;
    let AllocIdentity::Extent {
        disk_bytenr,
        disk_num_bytes,
        generation: Some(generation),
    } = p.scan.allocations[retires.0]
    else {
        panic!()
    };
    let with = |generation| AllocIdentity::Extent {
        disk_bytenr,
        disk_num_bytes,
        generation,
    };
    p.scan.allocations[retires.0] = with(Some(generation + 1));
    let state = p.apply().groups[0].state;
    assert_eq!(state, GroupState::Cancelled(Mismatch::Allocation(retires)));
    p.scan.allocations[retires.0] = with(None);
    let state = p.apply().groups[0].state;
    assert_eq!(state, GroupState::Cancelled(Mismatch::CensusUnknown));
}

/// A remount read-only after preflight: each destination fails with
/// `EROFS`, which stops the run.
#[test]
fn readonly_after_preflight_stops_the_run() {
    let fs = Btrfs::new();
    let data = random_bytes(26, 8 * BLOCK_USIZE);
    for name in ["a", "b", "c"] {
        fs.write(name, &data);
    }
    fs.sync();
    let p = Planned::new(&fs, &["."]);
    assert_eq!(p.plan.groups.len(), 2);
    let hook = |stage| {
        if stage == (Stage::Call { group: 0, call: 0 }) {
            fs.remount("ro");
        }
    };
    let applied = p.apply_with(&AtomicBool::new(false), Some(&hook));
    let failed = Failure {
        errno: Errno::ROFS,
        top_level: false,
    };
    assert_eq!(
        applied.stopped,
        Some(Stop::Fatal {
            group: 0,
            errno: Errno::ROFS
        })
    );
    let g = &applied.groups[0];
    assert_eq!(g.state, GroupState::Stopped(Cause::Failed(failed)));
    assert_eq!(g.actions[0].outcome, ActionOutcome::Failed(failed));
    assert_eq!(applied.groups[1].state, GroupState::NotReached);
    for name in ["a", "b", "c"] {
        assert_eq!(read(&fs, name), data);
    }
}

/// A cancel during preflight leaves the group unstarted; one during
/// verification leaves the rest unobserved. Groups done before still count.
#[test]
fn cancel_during_preflight_or_verify() {
    let fs = Btrfs::new();
    let data = random_bytes(27, 8 * BLOCK_USIZE + 10);
    for name in ["a", "b", "c"] {
        fs.write(name, &data);
    }
    fs.sync();
    let p = Planned::new(&fs, &["."]);
    assert_eq!(p.plan.groups.len(), 2);

    let cancel = AtomicBool::new(false);
    let hook = |stage| {
        if stage == (Stage::Preflight { group: 1 }) {
            cancel.store(true, Ordering::SeqCst);
        }
    };
    let applied = p.apply_with(&cancel, Some(&hook));
    assert_eq!(applied.stopped, Some(Stop::Cancelled { group: 1 }));
    assert_eq!(applied.groups[0].state, GroupState::Completed);
    let retired = Retirement::Retired { bytes: 9 * BLOCK };
    assert_eq!(applied.groups[0].retirement, retired);
    assert_eq!(applied.groups[1].state, GroupState::NotReached);

    // The second group, cancelled while verifying: remapped, unobserved.
    let p = Planned::new(&fs, &["."]);
    assert_eq!(p.plan.groups.len(), 1);
    let cancel = AtomicBool::new(false);
    let hook = |stage| {
        if stage == (Stage::Observe { group: 0 }) {
            cancel.store(true, Ordering::SeqCst);
        }
    };
    let applied = p.apply_with(&cancel, Some(&hook));
    assert_eq!(applied.stopped, None);
    let g = &applied.groups[0];
    assert_eq!(g.state, GroupState::Completed);
    assert_eq!(g.retirement, Retirement::Unknown(Errno::INTR));
    assert!(!g.actions[0].tail.unwrap().observed_shared);
}

/// Whole-file dedupe of a file made of thousands of allocations: one group
/// per allocation, each preflighted from the action's range and the
/// census, not from the whole file, so the run stays linear.
#[test]
fn thousands_of_allocations_in_one_file() {
    let fs = Btrfs::new();
    let blocks = 8000;
    let data = random_bytes(28, blocks * BLOCK_USIZE);
    // One allocation per block: each written and synced on its own.
    let fragmented = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(fs.path("fragmented"))
        .unwrap();
    for (i, block) in data.chunks(BLOCK_USIZE).enumerate() {
        fragmented
            .write_all_at(block, (i * BLOCK_USIZE) as u64)
            .unwrap();
        fragmented.sync_data().unwrap();
    }
    drop(fragmented);
    fs.write("whole", &data);
    fs.sync();
    let p = Planned::new(&fs, &["."]);
    assert_eq!(p.plan.groups.len(), blocks, "one group per block");

    let started = std::time::Instant::now();
    let applied = p.apply();
    let took = started.elapsed();
    assert_completed(&applied);
    assert!((applied.groups.iter()).all(|g| g.retirement == Retirement::Retired { bytes: BLOCK }));
    assert_eq!(read(&fs, "fragmented"), data);
    // Linear: ~0.4 s here. Reading each file's whole item list per group
    // took ~8 s, so the bound catches a quadratic regression with room for
    // a slow machine.
    assert!(took < std::time::Duration::from_secs(4), "took {took:?}");
    eprintln!("{blocks} groups applied in {took:?}");
}
