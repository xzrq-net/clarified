//! Copying what has no source, on real btrfs (docs/design.md "Apply").
//! Contents are compared byte for byte, and space by what statfs says is free.

use std::fs;
use std::sync::atomic::AtomicBool;

use clarified::apply::{self, Applied, Cause, Copying, GroupState, NotCopied, Options, Stage};
use clarified::plan::{self, Plan, Source};
use clarified::scan::{self, Scan};
use clarified::walk::{Scope, default_fd_budget};

use crate::fixture::{BLOCK, BLOCK_USIZE, Btrfs, Config, RunLock, random_bytes};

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
    assert_eq!(free(&fs), before);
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
    let calls = planned.plan.groups[0].actions.len();
    let hook = |stage| {
        if stage
            == (Stage::Call {
                group: 0,
                call: calls - 1,
            })
        {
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
