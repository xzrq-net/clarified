//! What the scan takes from a walk's names (docs/design.md "Admission"):
//! names that lead elsewhere, files replaced meanwhile, and inode items that
//! are behind their inodes.

use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use clarified::plan;
use clarified::scan::{self, Code, Options, Phase, Stage, Stats, admitted};
use clarified::sys::{self, statx};
use clarified::walk::{
    self, Event, Place, Policy, Reason, Reasons, Role, Scope, Tree, Walk, default_fd_budget,
};
use rustix::io::Errno;

use crate::cli::{Stream, clarified, physical};
use crate::fixture::{
    BLOCK_USIZE, Btrfs, Config, USER, as_user, compressible_bytes, next_tick, random_bytes, run,
    take_write_lease,
};
use crate::scan::{Scanned, path_ends, scan_with, strings, with_extents, with_hook};
use crate::tree_search::inode_item;
use crate::walk::mkfifo;

const NOTHING: [(String, Code); 0] = [];

fn p(fs: &Btrfs, rel: &str) -> String {
    fs.path(rel).to_str().unwrap().to_owned()
}

fn bind(fs: &Btrfs, from: &str, to: &str) {
    run("mount", &["--bind", &p(fs, from), &p(fs, to)]);
}

/// `scan` in root mode, or as user `uid`.
fn scan_as(uid: u32, scan: impl FnOnce() -> Scanned + Send) -> Scanned {
    match uid {
        0 => scan(),
        uid => as_user(uid, uid, scan),
    }
}

/// The walk's diagnostics, by path.
fn walk_diagnostics(s: &Scanned) -> Vec<(String, walk::Code)> {
    let mut found: Vec<_> = (s.scan.walk_diagnostics.iter())
        .map(|d| (s.rel_path(&d.path), d.code))
        .collect();
    found.sort_by(|a, b| a.0.cmp(&b.0));
    found
}

fn covered(names: &[&str]) -> Vec<(String, walk::Code)> {
    let code = walk::Code::MountPoint;
    names.iter().map(|n| (n.to_string(), code)).collect()
}

/// Equal files, some of them mounted over in ways that listing doesn't show: by
/// themselves, read-only, or by another file; at one of their names but not
/// at another; and below a directory renamed since.
fn with_covered_files() -> Btrfs {
    let fs = Btrfs::new();
    let data = random_bytes(1, 4 * BLOCK_USIZE);
    fs.mkdir("t");
    fs.mkdir("t/dir");
    for name in ["t/self", "t/over", "t/dir/deep", "t/linked"] {
        fs.write(name, &data);
    }
    fs.write("other", &random_bytes(2, 4 * BLOCK_USIZE));
    fs.mkdir("t/z");
    fs::hard_link(fs.path("t/linked"), fs.path("t/z/visible")).unwrap();
    // Not covered, but called as if.
    fs.write("t/z/self", &data);
    bind(&fs, "t/self", "t/self");
    run("mount", &["-o", "remount,bind,ro", &p(&fs, "t/self")]);
    bind(&fs, "other", "t/over");
    bind(&fs, "other", "t/linked");
    bind(&fs, "other", "t/dir/deep");
    fs::rename(fs.path("t/dir"), fs.path("t/moved")).unwrap();
    fs.sync();
    next_tick();
    fs
}

#[test]
fn covered_files_take_no_part() {
    let fs = with_covered_files();
    let hidden = ["t/linked", "t/moved/deep", "t/over", "t/self"];
    for uid in [0, USER] {
        let s = scan_as(uid, || scan_with(&fs, &["t"], Options::default()));
        assert_eq!(walk_diagnostics(&s), covered(&hidden));
        assert_eq!(s.file_diagnostics(), NOTHING);
        // Under the name that leads to it.
        let mut names: Vec<_> = (s.scan.inventory.files())
            .map(|(id, _)| s.rel_path(&s.scan.inventory.path(id)))
            .collect();
        names.sort();
        assert_eq!(names, ["t/z/self", "t/z/visible"]);
    }
    let s = scan_with(&fs, &["t"], Options::default());
    assert_eq!(s.classes(), strings(&[&["t/z/self", "t/z/visible"]]));

    // An exclude that only a covered name leads to is never reached.
    let scope = Scope::resolve(&[fs.path("t")], &[fs.path("t/self")]).unwrap();
    let walk = Walk::new(scope, Policy::default(), default_fd_budget());
    let (inventory, diagnostics, _) = admitted(walk).unwrap();
    assert_eq!(inventory.len(), 2);
    let unreached = |d: &&walk::Diagnostic| d.code == walk::Code::ExcludeUnreached;
    assert_eq!(diagnostics.iter().filter(unreached).count(), 1);
}

#[test]
fn covered_files_are_not_changed() {
    let fs = with_covered_files();
    // What the mounts hide shows through a mount of its own.
    let below = fs.root().with_file_name("below");
    fs::create_dir(&below).unwrap();
    let below_path = below.to_str().unwrap();
    run("mount", &["--bind", &p(&fs, "."), below_path]);
    let extents = |rel: &str| {
        let file = File::open(below.join(rel)).unwrap();
        let extents = sys::fiemap(file.as_fd(), 0, u64::MAX).unwrap();
        extents.iter().map(|e| e.physical).collect::<Vec<_>>()
    };
    let hidden = ["t/self", "t/over", "t/moved/deep"];
    let before = hidden.map(extents);
    let args = ["--apply", "--json", "--no-cache", &p(&fs, "t")];
    let out = clarified(&args);
    let after = hidden.map(extents);
    let shared = extents("t/z/self") == extents("t/z/visible");
    run("umount", &[below_path]);
    assert_eq!(out.code(), 0, "{}", out.stderr);
    assert_eq!(Stream::parse(&out).operations().len(), 1);
    assert!(shared);
    assert_eq!(after, before);
}

/// In a chroot, mount points outside of it have no name, so that all files are
/// checked.
#[test]
fn covered_files_are_found_from_a_chroot() {
    let fs = Btrfs::new();
    let data = random_bytes(3, 4 * BLOCK_USIZE);
    fs.mkdir("outside");
    fs.mkdir("jail");
    fs.mkdir("jail/proc");
    fs.mkdir("jail/t");
    for name in ["a", "b", "covered"] {
        fs.write(&format!("jail/t/{name}"), &data);
    }
    fs.write("jail/other", b"other");
    run("mount", &["-t", "tmpfs", "none", &p(&fs, "outside")]);
    run("mount", &["-t", "proc", "proc", &p(&fs, "jail/proc")]);
    bind(&fs, "jail/other", "jail/t/covered");
    let mnt_id = statx(fs.root_fd()).unwrap().mnt_id;
    let names = sys::mounted_on(mnt_id).unwrap().unwrap();
    for name in ["outside", "proc", "covered"] {
        assert!(names.contains(name.as_bytes()), "{name}");
    }
    let (inventory, diagnostics, left) = std::thread::scope(|scope| {
        let thread = scope.spawn(|| {
            // SAFETY: gives this thread a root and working directory of its
            // own; it ends right after.
            assert_eq!(unsafe { libc::unshare(libc::CLONE_FS) }, 0);
            std::os::unix::fs::chroot(fs.path("jail")).unwrap();
            std::env::set_current_dir("/").unwrap();
            assert_eq!(sys::mounted_on(mnt_id), Ok(None));
            let scope = Scope::resolve(&["/t"], &[] as &[&str]).unwrap();
            assert!(scope.mode().is_root());
            admitted(Walk::new(scope, Policy::default(), default_fd_budget())).unwrap()
        });
        thread.join().unwrap()
    });
    assert_eq!(left, []);
    let paths: Vec<_> = inventory.files().map(|f| inventory.path(f.0)).collect();
    assert_eq!(paths, [b"/t/a", b"/t/b"]);
    let diagnostics: Vec<_> = diagnostics.into_iter().map(|d| (d.code, d.path)).collect();
    assert_eq!(
        diagnostics,
        [(walk::Code::MountPoint, b"/t/covered".to_vec())]
    );
}

/// More mounts than one listmount call returns, and mounts on those.
#[test]
fn every_mount_point_is_known() {
    let fs = Btrfs::new();
    let attach = |from: PathBuf, to: PathBuf| {
        let c = |p: &Path| std::ffi::CString::new(p.as_os_str().as_bytes()).unwrap();
        let (from, to) = (c(&from), c(&to));
        let none = std::ptr::null();
        // SAFETY: valid NUL-terminated strings; a bind mount takes no type or
        // data.
        let ret =
            unsafe { libc::mount(from.as_ptr(), to.as_ptr(), none, libc::MS_BIND, none.cast()) };
        assert_eq!(ret, 0, "{}", std::io::Error::last_os_error());
    };
    fs.mkdir("from");
    fs.mkdir("from/inner");
    let mut expected = Vec::new();
    for i in 0..600 {
        let name = format!("on{i}");
        fs.mkdir(&name);
        attach(fs.path("from"), fs.path(&name));
        expected.push(name.into_bytes());
    }
    // On another mount of the same filesystem.
    attach(fs.path("from"), fs.path("on7/inner"));
    let strange = OsStr::from_bytes(b"a\\ \n\xff");
    fs::create_dir(fs.root().join(strange)).unwrap();
    attach(fs.path("from"), fs.root().join(strange));
    expected.push(strange.as_bytes().to_vec());

    let mnt_id = |rel| statx(fs.open(rel).as_fd()).unwrap().mnt_id;
    let names = sys::mounted_on(mnt_id(".")).unwrap().unwrap();
    assert_eq!(names, expected.into_iter().collect());
    let names = sys::mounted_on(mnt_id("on7")).unwrap().unwrap();
    assert_eq!(names, [b"inner".to_vec()].into());
}

/// inotify on a directory: sees opens of the entries in it, by name, but not
/// `O_PATH` ones.
struct OpensIn(OwnedFd);

impl OpensIn {
    fn watch(dir: &Path) -> OpensIn {
        use rustix::fs::inotify;
        let flags = inotify::CreateFlags::NONBLOCK | inotify::CreateFlags::CLOEXEC;
        let fd = inotify::init(flags).unwrap();
        inotify::add_watch(&fd, dir, inotify::WatchFlags::OPEN).unwrap();
        OpensIn(fd)
    }

    fn of(&self, name: &str) -> usize {
        let mut buf = [std::mem::MaybeUninit::uninit(); 4096];
        let mut reader = rustix::fs::inotify::Reader::new(self.0.as_fd(), &mut buf);
        let mut count = 0;
        loop {
            match reader.next() {
                Ok(event) => {
                    let opened = event.file_name().map(|n| n.to_bytes());
                    count += usize::from(opened == Some(name.as_bytes()));
                }
                Err(Errno::AGAIN) => return count,
                Err(e) => panic!("inotify read: {e}"),
            }
        }
    }
}

type Replace = fn(&Path);

/// What may take the place of a regular file: opening the first two runs a
/// driver's code, or waits.
const REPLACEMENTS: [Replace; 3] = [
    |path| mkfifo(path),
    |path| {
        run("mknod", &[path.to_str().unwrap(), "c", "1", "3"]);
    },
    |path| symlink("twin", path).unwrap(),
];

/// A file listed as a regular one, and something else by the time it is looked
/// at: never opened.
#[test]
fn a_file_replaced_after_it_is_listed_is_not_opened() {
    for (i, replace) in REPLACEMENTS.iter().enumerate() {
        // Mounted over at a name of its own, so that the name is checked.
        for named_like_a_mount in [false, true] {
            let fs = Btrfs::new();
            fs.mkdir("t");
            let data = random_bytes(4, 4 * BLOCK_USIZE);
            for name in ["t/victim", "t/twin"] {
                fs.write(name, &data);
            }
            if named_like_a_mount {
                fs.mkdir("m");
                fs.write("m/victim", b"");
                bind(&fs, "t/twin", "m/victim");
            }
            fs.sync();
            next_tick();
            let opens = OpensIn::watch(&fs.path("t"));
            let scope = Scope::resolve(&[fs.path("t")], &[] as &[PathBuf]).unwrap();
            let mut walk = Walk::new(scope, Policy::default(), default_fd_budget());
            let victim = fs.path("t/victim");
            let mut listed = 0;
            while let Some(event) = walk.next() {
                if let Event::File(file) = event
                    && file.path() == victim.as_os_str().as_bytes()
                {
                    listed += 1;
                    fs::remove_file(&victim).unwrap();
                    replace(&victim);
                }
            }
            assert_eq!(listed, 1);
            let (inventory, diagnostics, left) = admitted(walk).unwrap();
            assert_eq!(inventory.len(), 1, "{i}");
            let vanished = |path: &[u8]| assert_eq!(path, victim.as_os_str().as_bytes());
            if named_like_a_mount {
                let [d] = &diagnostics[..] else {
                    panic!("{diagnostics:?}")
                };
                assert_eq!(d.code, walk::Code::Vanished);
                vanished(&d.path);
            } else {
                let [scan::Diagnostic::File(d)] = &left[..] else {
                    panic!("{left:?}")
                };
                assert_eq!(d.code, Code::Vanished);
                vanished(&inventory.tree().path(d.place));
            }
            assert_eq!(opens.of("victim"), 0, "{i}");
            if i == 1 {
                // Positive control.
                drop(File::open(&victim).unwrap());
                assert_eq!(opens.of("victim"), 1);
            }
        }
    }
}

/// The same once it is admitted, or its inode item about to be read.
#[test]
fn a_file_replaced_before_it_is_surveyed_is_not_opened() {
    fn hook<const I: usize>(stage: Stage, tree: &Tree, place: Place) {
        if stage == Stage::Survey && path_ends(tree, place, b"/victim") {
            let path = PathBuf::from(OsStr::from_bytes(&tree.path(place)));
            fs::remove_file(&path).unwrap();
            REPLACEMENTS[I](&path);
        }
    }
    for (i, hook) in [hook::<0>, hook::<1>, hook::<2>].into_iter().enumerate() {
        for uid in [0, USER] {
            let fs = Btrfs::new();
            fs.mkdir("t");
            fs.chown("t", uid, uid);
            let data = random_bytes(5, 4 * BLOCK_USIZE);
            for name in ["t/victim", "t/twin", "t/third"] {
                fs.write(name, &data);
                fs.chown(name, uid, uid);
            }
            fs.sync();
            next_tick();
            let opens = OpensIn::watch(&fs.path("t"));
            let scan = || scan_with(&fs, &["t"], with_hook(hook));
            if uid == USER && i == 1 {
                continue; // The hook runs as whoever scans, and mknod takes root.
            }
            let s = scan_as(uid, scan);
            let vanished = [("t/victim".to_string(), Code::Vanished)];
            assert_eq!(s.file_diagnostics(), vanished, "{i} {uid}");
            assert_eq!(s.classes(), strings(&[&["t/third", "t/twin"]]));
            assert_eq!(opens.of("victim"), 0, "{i} {uid}");
        }
    }
}

/// How many files each survey pass had: a second pass means that files had to
/// be opened for it.
#[derive(Default)]
struct Surveys(Vec<u64>);

impl scan::Observer for Surveys {
    fn progress(&mut self, phase: Phase, stats: &Stats) {
        if phase == Phase::Survey
            && let Some(pass) = stats.pass
            && pass.files == pass.files_total
        {
            self.0.push(pass.files_total);
        }
    }
}

/// An inode item is taken at its word only if the inode last changed before the
/// clock showed what it did before the sync. In the same tick, a later change
/// could have the same ctime.
#[test]
fn only_items_older_than_the_sync_are_trusted() {
    let fs = Btrfs::new();
    let data = random_bytes(6, 4 * BLOCK_USIZE);
    for name in ["a", "b", "c"] {
        fs.write(name, &data);
    }
    let surveys = |options: Options| {
        let scope = Scope::resolve(&[fs.root()], &[] as &[PathBuf]).unwrap();
        let mut surveys = Surveys::default();
        let budget = default_fd_budget();
        let scan = scan::scan_with(scope, budget, options, None, &mut surveys).unwrap();
        assert_eq!(scan.diagnostics, []);
        assert_eq!(scan.model.equal.len(), 1);
        assert_eq!(scan.model.equal[0].members.len(), 3);
        surveys.0.dedup();
        surveys.0
    };
    next_tick();
    assert_eq!(surveys(Options::default()), [3]);
    // In its item, but changed after the clock was read.
    let hook = |stage, tree: &Tree, place| {
        if stage == Stage::Survey && path_ends(tree, place, b"/b") {
            let path = PathBuf::from(OsStr::from_bytes(&tree.path(place)));
            fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
            rustix::fs::syncfs(tree.fs_fd()).unwrap();
        }
    };
    assert_eq!(surveys(with_hook(hook)), [3, 1]);
}

/// Files written to within the clock tick of the sync, with content of the same
/// length: whatever the timestamps say, they don't pass for equal.
#[test]
fn writes_in_the_tick_of_the_scan_are_seen() {
    let hook = |stage, tree: &Tree, place| {
        if stage == Stage::Survey && path_ends(tree, place, b"/victim") {
            let path = PathBuf::from(OsStr::from_bytes(&tree.path(place)));
            let file = OpenOptions::new().write(true).open(path).unwrap();
            file.write_all_at(&random_bytes(8, BLOCK_USIZE), 0).unwrap();
        }
    };
    for nodatasum in [false, true] {
        let mount_options = if nodatasum { vec!["nodatasum"] } else { vec![] };
        let fs = Btrfs::with(Config {
            mount_options,
            ..Config::default()
        });
        let data = random_bytes(7, 4 * BLOCK_USIZE);
        fs.write("third", &data);
        for _ in 0..30 {
            fs.write("victim", &data);
            fs.write("twin", &data);
            fs.reflink("victim", "clone");
            let s = scan_with(&fs, &["."], with_hook(hook));
            let classes = s.classes().concat();
            assert!(!classes.contains(&"victim".to_owned()), "{classes:?}");
            assert!(classes.contains(&"twin".to_owned()), "{classes:?}");
        }
    }
}

/// A write(2) of a page from memory that can't be read: it stamps the inode,
/// then fails, and leaves nothing to write back.
pub fn fail_to_write(file: &File) {
    // SAFETY: the kernel checks the address, which nothing is mapped at.
    let ret = unsafe { libc::pwrite(file.as_raw_fd(), std::ptr::null(), BLOCK_USIZE, 0) };
    let error = std::io::Error::last_os_error();
    assert_eq!((ret, error.raw_os_error()), (-1, Some(libc::EFAULT)));
}

/// An inode can be ahead of its item for as long as it is in memory. The file
/// is as good as any, once looked at again, also for apply.
#[test]
fn a_failed_write_leaves_no_file_out() {
    for nodatasum in [false, true] {
        let mount_options = if nodatasum { vec!["nodatasum"] } else { vec![] };
        let fs = Btrfs::with(Config {
            mount_options,
            ..Config::default()
        });
        let data = random_bytes(9, 4 * BLOCK_USIZE);
        for name in ["victim", "twin"] {
            fs.write(name, &data);
        }
        fs.sync();
        next_tick();
        let file = (OpenOptions::new().write(true).read(true))
            .open(fs.path("victim"))
            .unwrap();
        fail_to_write(&file);
        next_tick();
        fs.sync();
        let now = statx(file.as_fd()).unwrap().ctime;
        assert!(inode_item(&file).ctime < now, "the item caught up");

        let s = scan_with(&fs, &["."], Options::default());
        assert_eq!(s.file_diagnostics(), NOTHING);
        assert_eq!(s.classes(), strings(&[&["twin", "victim"]]));
        let (_, victim) = (s.scan.inventory.files())
            .find(|(id, _)| s.scan.inventory.path(*id).ends_with(b"/victim"))
            .unwrap();
        assert_eq!(victim.marker().ctime, now);
        let plan = plan::plan(&s.scan.model).unwrap();
        assert_eq!(plan.groups.len(), 1);
        drop(s);
        let out = clarified(&["--apply", "--json", fs.root().to_str().unwrap()]);
        assert_eq!(out.code(), 0, "{}", out.stderr);
        assert_eq!(physical(&fs, "victim"), physical(&fs, "twin"));
        assert_eq!(fs::read(fs.path("victim")).unwrap(), data);
    }
}

fn scan_cached(fs: &Btrfs, options: Options, cached: &scan::Cached<'_>) -> Scanned {
    let scope = Scope::resolve(&[fs.root()], &[] as &[PathBuf]).unwrap();
    let (budget, mut observer) = (default_fd_budget(), Surveys::default());
    let scan = scan::scan_with(scope, budget, options, Some(cached), &mut observer);
    Scanned {
        scan: scan.unwrap(),
        mnt: fs.root().to_owned(),
    }
}

fn cached(learned: &scan::Learned) -> scan::Cached<'_> {
    scan::Cached {
        files: (learned.fingerprints.iter().map(|f| (f.identity, f))).collect(),
        hashes: (learned.hashes.iter().map(|h| (h.identity, h))).collect(),
        rejections: Vec::new(),
    }
}

fn overwrite_victim(tree: &Tree, place: Place) {
    if path_ends(tree, place, b"/victim") {
        let path = PathBuf::from(OsStr::from_bytes(&tree.path(place)));
        let file = OpenOptions::new().write(true).open(path).unwrap();
        file.write_all_at(&random_bytes(13, BLOCK_USIZE), 0)
            .unwrap();
    }
}

/// Data without csums can change in place: that the extents are the same
/// doesn't make what is known of the data hold.
#[test]
fn nocow_files_overwritten_in_place_are_not_taken_for_what_they_were() {
    let fs = Btrfs::new();
    fs.mkdir("d");
    fs.chattr("d", "+C");
    let data = random_bytes(12, 4 * BLOCK_USIZE);
    for name in ["d/victim", "d/twin", "d/third"] {
        fs.write(name, &data);
    }
    fs.sync();
    next_tick();
    let options = |hook| Options {
        policy: Policy {
            include_nocow: true,
            ..Policy::default()
        },
        hook,
        ..Options::default()
    };
    let first = scan_cached(&fs, options(None), &scan::Cached::default());
    assert_eq!(first.scan.learned.fingerprints.len(), 3);
    let cached = cached(&first.scan.learned);
    let again = scan_cached(&fs, options(None), &cached);
    assert_eq!(again.scan.learned.fingerprints, [], "all cached");

    let others = strings(&[&["d/third", "d/twin"]]);
    // Once its data was taken to be what is cached.
    let hook = |stage, tree: &Tree, place| {
        if stage == Stage::Layout {
            overwrite_victim(tree, place);
        }
    };
    let s = scan_cached(&fs, options(Some(hook)), &cached);
    let left_out = [("d/victim".to_string(), Code::Changed)];
    assert_eq!(s.file_diagnostics(), left_out);
    assert_eq!(s.classes(), others);

    // Before that, but after the sync.
    fs.write("d/victim", &data);
    fs.sync();
    let blocks = physical(&fs, "d/victim");
    next_tick();
    let first = scan_cached(&fs, options(None), &scan::Cached::default());
    let cached = self::cached(&first.scan.learned);
    let hook = |stage, tree: &Tree, place| {
        if stage == Stage::Survey {
            overwrite_victim(tree, place);
        }
    };
    let s = scan_cached(&fs, options(Some(hook)), &cached);
    assert_eq!(s.file_diagnostics(), NOTHING);
    assert_eq!(s.classes(), others);
    assert_eq!(s.scan.learned.fingerprints.len(), 1, "read again");
    fs.sync();
    assert_eq!(physical(&fs, "d/victim"), blocks, "overwritten in place");
}

/// Of a file that changes after the sync, the extent items can be current
/// before its inode item is. What the cache has under the old marker isn't
/// taken for the data that the new extents hold, nor cached under the new one.
#[test]
fn cached_data_does_not_go_with_newer_extents() {
    for partial in [false, true] {
        let fs = Btrfs::with(Config {
            mount_options: vec!["compress-force=zstd"],
            ..Config::default()
        });
        const HALF: usize = 128 << 10;
        let [mut old, new] = [14, 15].map(|seed| {
            let mut text = compressible_bytes(2 * HALF);
            text[..8].copy_from_slice(&random_bytes(seed, 8));
            text[HALF..][..8].copy_from_slice(&random_bytes(seed + 2, 8));
            text
        });
        // Not compressed, so with csums that needn't be cached.
        old[HALF..].copy_from_slice(&random_bytes(18, HALF));
        for (name, data) in [("victim", &old), ("twin", &old), ("other", &new)] {
            fs.write(name, data);
        }
        fs.sync();
        next_tick();
        let options = |hook| {
            if partial {
                with_extents(hook)
            } else {
                Options {
                    hook,
                    ..Options::default()
                }
            }
        };
        let first = scan_cached(&fs, options(None), &scan::Cached::default());
        let learned = &first.scan.learned;
        assert_eq!(learned.fingerprints.len() + learned.hashes.len(), 3);
        let hook = |stage, tree: &Tree, place| {
            if stage == Stage::Survey && path_ends(tree, place, b"/victim") {
                let path = PathBuf::from(OsStr::from_bytes(&tree.path(place)));
                let victim = OpenOptions::new().write(true).open(&path).unwrap();
                let other = File::open(path.with_file_name("other")).unwrap();
                rustix::fs::ioctl_ficlone(&victim, &other).unwrap();
            }
        };
        let s = scan_cached(&fs, options(Some(hook)), &cached(learned));
        assert_eq!(s.file_diagnostics(), NOTHING);
        fs.sync();
        next_tick();
        assert_eq!(fs::read(fs.path("victim")).unwrap(), new);
        // What it learned is what a scan without a cache finds.
        let fresh = scan_cached(&fs, options(None), &scan::Cached::default());
        let (known, found) = (cached(&s.scan.learned), cached(&fresh.scan.learned));
        for (id, f) in known.files {
            assert!(found.files.get(&id).is_none_or(|g| *g == f), "{f:?}");
        }
        for (id, h) in known.hashes {
            assert!(found.hashes.get(&id).is_none_or(|g| *g == h), "{h:?}");
        }
        assert_eq!(s.classes(), fresh.classes());
        let twin = |class: &Vec<String>| class.contains(&"twin".to_owned());
        assert!(!s.classes().iter().any(twin), "{:?}", s.classes());
    }
}

/// A file whose inode is ahead of its item isn't left out for what the cache
/// has under the item's marker.
#[test]
fn a_failed_write_of_a_cached_file_leaves_no_file_out() {
    let fs = Btrfs::with(Config {
        mount_options: vec!["nodatasum"],
        ..Config::default()
    });
    let data = random_bytes(19, 4 * BLOCK_USIZE);
    for name in ["victim", "twin"] {
        fs.write(name, &data);
    }
    fs.sync();
    next_tick();
    let first = scan_cached(&fs, Options::default(), &scan::Cached::default());
    let file = (OpenOptions::new().write(true).read(true))
        .open(fs.path("victim"))
        .unwrap();
    fail_to_write(&file);
    next_tick();
    fs.sync();
    assert!(inode_item(&file).ctime < statx(file.as_fd()).unwrap().ctime);
    let s = scan_cached(&fs, Options::default(), &cached(&first.scan.learned));
    assert_eq!(s.file_diagnostics(), NOTHING);
    assert_eq!(s.classes(), strings(&[&["twin", "victim"]]));
}

/// A file with a lease on it isn't waited for, and is reported if it matters.
#[test]
fn a_leased_file_is_left_out_if_it_is_compared() {
    for uid in [0, USER] {
        let fs = Btrfs::new();
        let data = random_bytes(10, 4 * BLOCK_USIZE);
        fs.mkdir("t");
        fs.chown("t", uid, uid);
        for name in ["t/leased", "t/one", "t/two"] {
            fs.write(name, &data);
            fs.chown(name, uid, uid);
        }
        fs.write("t/alone", &data[BLOCK_USIZE..]);
        fs.chown("t/alone", uid, uid);
        fs.sync();
        next_tick();
        let [leased, alone] = ["t/leased", "t/alone"].map(|name| fs.open(name));
        take_write_lease(&leased);
        take_write_lease(&alone);
        let s = scan_as(uid, || scan_with(&fs, &["t"], Options::default()));
        assert_eq!(
            s.file_diagnostics(),
            [("t/leased".to_string(), Code::Error)]
        );
        let [scan::Diagnostic::File(left)] = &s.scan.diagnostics[..] else {
            panic!("{:?}", s.scan.diagnostics)
        };
        assert_eq!(left.errno, Some(Errno::AGAIN));
        assert_eq!(s.classes(), strings(&[&["t/one", "t/two"]]));
        // SAFETY: fcntl on an fd we own.
        let lease = unsafe { libc::fcntl(alone.as_raw_fd(), libc::F_GETLEASE) };
        assert_eq!(lease, libc::F_WRLCK, "opened for nothing");
    }
}

/// Unprivileged, it takes an open file to know that it is NOCOW, and to be
/// refused one that was readable when the walk asked.
#[test]
fn what_opening_a_file_tells_leaves_it_out() {
    static CLOSED: AtomicBool = AtomicBool::new(false);
    let fs = Btrfs::new();
    fs.mkdir("u");
    let data = random_bytes(11, 4 * BLOCK_USIZE);
    let names = ["u/closed", "u/nocow", "u/one", "u/two"];
    for name in names {
        fs.write(name, b"");
    }
    fs.chattr("u/nocow", "+C");
    for name in names {
        fs.write(name, &data);
        fs.chown(name, USER, USER);
    }
    fs.sync();
    let hook = |stage, tree: &Tree, place| {
        if stage == Stage::Survey && path_ends(tree, place, b"/closed") {
            let path = PathBuf::from(OsStr::from_bytes(&tree.path(place)));
            fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o000)).unwrap();
            CLOSED.store(true, Ordering::SeqCst);
        }
    };
    let ineligible = |reason| Code::Ineligible(Reasons::from_iter([reason]));
    let s = as_user(USER, USER, || scan_with(&fs, &["u"], with_hook(hook)));
    assert!(CLOSED.load(Ordering::SeqCst));
    let codes = s.file_diagnostics();
    let (closed, nocow) = (&codes[0], &codes[1]);
    // Its marker has changed, too, but that isn't even seen.
    assert_eq!(*closed, ("u/closed".into(), ineligible(Reason::Unreadable)));
    assert_eq!(*nocow, ("u/nocow".into(), ineligible(Reason::Nocow)));
    assert_eq!(s.classes(), strings(&[&["u/one", "u/two"]]));

    let include = Options {
        policy: Policy {
            include_nocow: true,
            ..Policy::default()
        },
        ..Options::default()
    };
    // NODATASUM, as NOCOW implies: never paired with the others.
    let s = as_user(USER, USER, || scan_with(&fs, &["u"], include));
    assert_eq!(s.classes(), strings(&[&["u/one", "u/two"]]));
    let nocow = (s.scan.inventory.files())
        .find(|(id, _)| s.scan.inventory.path(*id).ends_with(b"/nocow"))
        .unwrap();
    assert_eq!(nocow.1.role, Role::SourceAndDestination);
}

/// Only files that something could equal are kept, in the walk's order.
#[test]
fn files_without_a_counterpart_are_dropped() {
    let fs = Btrfs::new();
    let data = random_bytes(12, 64 * BLOCK_USIZE);
    let sizes = [
        ("z", 2),
        ("alone", 3),
        ("m", 5),
        ("a", 2),
        ("long", 40),
        ("k", 5),
    ];
    for (name, blocks) in sizes {
        fs.write(name, &data[..blocks * BLOCK_USIZE]);
    }
    fs.chown("k", USER, USER);
    fs.write("empty1", b"");
    fs.write("empty2", b"");
    fs.write("tiny1", b"x");
    fs.write("tiny2", b"y");
    fs.sync();
    next_tick();
    let kept = |cross_owner, extent| {
        let options = Options {
            cross_owner,
            extent,
            ..Options::default()
        };
        let s = scan_with(&fs, &["."], options);
        let inline = ["tiny1", "tiny2"].map(|name| (name.to_owned(), Code::Inline));
        assert_eq!(s.file_diagnostics(), inline);
        assert_eq!(s.scan.stats.considered, 10);
        let files = s.scan.inventory.files();
        let names: Vec<_> = files
            .map(|(id, _)| s.rel_path(&s.scan.inventory.path(id)))
            .collect();
        names
    };
    assert_eq!(kept(false, None), ["z", "a"]);
    assert_eq!(kept(true, None), ["z", "m", "a", "k"]);
    let extent = scan::ExtentOptions {
        min_size: 40 * BLOCK_USIZE as u64,
        max_entries: 1 << 16,
    };
    assert_eq!(kept(false, Some(extent)), ["z", "a", "long"]);
}
