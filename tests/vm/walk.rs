//! The safe walker on real btrfs trees: admission, classification, identity
//! and reopening (docs/design.md "Walk", "Scope", "Testing").

use std::collections::BTreeMap;
use std::ffi::{CString, OsStr};
use std::fs;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use clarified::sys::statx;
use clarified::walk::{
    Code, Event, FileId, Inventory, Policy, Reason, Reasons, Reopen, Role, Scope, ScopeError,
    TRANSIENT_FDS, Walk, default_fd_budget,
};
use rustix::fs::OFlags;
use rustix::io::Errno;

use crate::fixture::{Btrfs, Config, USER, as_user, run};

use Role::{Neither, SourceAndDestination as Both, SourceOnly};

/// A finished walk, with paths relative to the mount point.
struct Walked {
    mnt: Vec<u8>,
    inventory: Inventory,
    files: BTreeMap<Vec<u8>, (Role, Reasons)>,
    diagnostics: Vec<(Code, Vec<u8>, Option<Errno>)>,
}

impl Walked {
    fn is_root(&self) -> bool {
        self.inventory.scope().mode().is_root()
    }

    fn role(&self, rel: &str) -> (Role, Reasons) {
        *self
            .files
            .get(rel.as_bytes())
            .unwrap_or_else(|| panic!("{rel} not admitted"))
    }

    fn id(&self, rel: &str) -> FileId {
        let (id, _) = self
            .inventory
            .files()
            .find(|(id, _)| self.rel(&self.inventory.path(*id)) == rel.as_bytes())
            .unwrap_or_else(|| panic!("{rel} not admitted"));
        id
    }

    fn reopen(&self, rel: &str) -> Reopen {
        self.inventory.reopen(self.id(rel)).unwrap()
    }

    fn rel(&self, path: &[u8]) -> Vec<u8> {
        rel(&self.mnt, path)
    }

    fn paths(&self) -> Vec<&[u8]> {
        self.files.keys().map(|p| p.as_slice()).collect()
    }

    /// Codes and paths, sorted by path.
    fn diagnostics(&self) -> Vec<(Code, &[u8])> {
        let mut diags: Vec<_> = self
            .diagnostics
            .iter()
            .map(|(code, path, _)| (*code, path.as_slice()))
            .collect();
        diags.sort_by_key(|(_, path)| *path);
        diags
    }
}

/// `path` relative to the mount point `mnt`.
fn rel(mnt: &[u8], path: &[u8]) -> Vec<u8> {
    match path.strip_prefix(mnt) {
        Some(b"") => b".".to_vec(),
        Some(rest) => rest.strip_prefix(b"/").expect("under the mount").to_vec(),
        None => path.to_vec(),
    }
}

fn reasons(list: &[Reason]) -> Reasons {
    list.iter().copied().collect()
}

/// Walks to the end. `dir_levels` limits the directory fds; `None` takes
/// the default budget.
fn walk_with(
    fs: &Btrfs,
    paths: &[&str],
    excludes: &[&str],
    policy: Policy,
    dir_levels: Option<usize>,
) -> Walked {
    let scope = resolve(fs, paths, excludes).unwrap();
    let budget = match dir_levels {
        Some(levels) => scope.held_fds() + TRANSIENT_FDS + levels,
        None => default_fd_budget(),
    };
    collect(fs, Walk::new(scope, policy, budget))
}

fn collect(fs: &Btrfs, mut walk: Walk) -> Walked {
    let mut files = BTreeMap::new();
    let mut diagnostics = Vec::new();
    while let Some(event) = walk.next() {
        match event {
            Event::File(file) => {
                let record = file.record;
                let path = file.path();
                let previous = files.insert(path, (record.role, record.reasons));
                assert!(previous.is_none(), "admitted twice");
            }
            Event::Skipped(skipped) => {
                let d = skipped.diagnostic();
                assert_eq!((d.code, d.errno), (skipped.code, None));
                diagnostics.push((d.code, d.path, d.errno));
            }
            Event::Diagnostic(d) => diagnostics.push((d.code, d.path, d.errno)),
        }
    }
    let inventory = walk.into_inventory();
    let mnt = fs.root().as_os_str().as_bytes().to_vec();
    let files = files
        .into_iter()
        .map(|(path, role)| (rel(&mnt, &path), role))
        .collect();
    let diagnostics = diagnostics
        .into_iter()
        .map(|(code, path, errno)| (code, rel(&mnt, &path), errno))
        .collect();
    Walked {
        mnt,
        inventory,
        files,
        diagnostics,
    }
}

fn walk(fs: &Btrfs, paths: &[&str]) -> Walked {
    walk_with(fs, paths, &[], Policy::default(), None)
}

fn resolve(fs: &Btrfs, paths: &[&str], excludes: &[&str]) -> Result<Scope, ScopeError> {
    let paths: Vec<PathBuf> = paths.iter().map(|p| fs.path(p)).collect();
    let excludes: Vec<PathBuf> = excludes.iter().map(|p| fs.path(p)).collect();
    Scope::resolve(&paths, &excludes)
}

fn opened(reopen: Reopen) -> (OwnedFd, u64) {
    match reopen {
        Reopen::Opened { fd, stat } => (fd, stat.ino),
        other => panic!("expected Opened, got {other:?}"),
    }
}

fn content(fd: OwnedFd) -> Vec<u8> {
    use std::io::Read;
    let mut out = Vec::new();
    fs::File::from(fd).read_to_end(&mut out).unwrap();
    out
}

fn mkfifo(path: &Path) {
    let path = CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: path is a valid NUL-terminated string.
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o644) }, 0);
}

/// inotify `IN_OPEN` on chosen inodes: sees every successful open, of any
/// file type and with any flags; `O_PATH` opens generate none
/// (`do_dentry_open` marks them `FMODE_NONOTIFY`). Attempts the driver
/// refuses go unseen. fanotify `FAN_OPEN_PERM` would see attempts, but it
/// reports path events only for regular files and directories
/// (fs/notify/fanotify/fanotify.c:322-324), and the FID mode that lifts this
/// is refused for permission classes (fanotify_user.c:1639).
struct Opens(OwnedFd);

impl Opens {
    fn watch(paths: &[PathBuf]) -> Opens {
        use rustix::fs::inotify;
        let flags = inotify::CreateFlags::NONBLOCK | inotify::CreateFlags::CLOEXEC;
        let fd = inotify::init(flags).unwrap();
        for path in paths {
            inotify::add_watch(&fd, path, inotify::WatchFlags::OPEN).unwrap();
        }
        Opens(fd)
    }

    /// Opens since the last call.
    fn count(&self) -> usize {
        let mut buf = [std::mem::MaybeUninit::uninit(); 4096];
        let mut reader = rustix::fs::inotify::Reader::new(self.0.as_fd(), &mut buf);
        let mut count = 0;
        loop {
            match reader.next() {
                Ok(_) => count += 1,
                Err(Errno::AGAIN) => return count,
                Err(e) => panic!("inotify read: {e}"),
            }
        }
    }
}

#[test]
fn special_files_are_never_opened() {
    let fs = Btrfs::new();
    fs.mkdir("t");
    fs.write("t/regular", b"data");
    // No writer: an open without O_NONBLOCK would hang the walk.
    mkfifo(&fs.path("t/fifo"));
    run(
        "mknod",
        &[fs.path("t/null").to_str().unwrap(), "c", "1", "3"],
    );
    run(
        "mknod",
        &[fs.path("t/block").to_str().unwrap(), "b", "7", "250"],
    );
    let _socket = std::os::unix::net::UnixListener::bind(fs.path("t/socket")).unwrap();
    let specials = ["t/fifo", "t/null", "t/block", "t/socket"].map(|p| fs.path(p));
    let opens = Opens::watch(&specials);

    let walked = walk(&fs, &["t"]);
    assert_eq!(walked.paths(), [b"t/regular"]);
    assert_eq!(
        walked.diagnostics(),
        [
            (Code::BlockDevice, &b"t/block"[..]),
            (Code::Fifo, b"t/fifo"),
            (Code::CharDevice, b"t/null"),
            (Code::Socket, b"t/socket"),
        ]
    );
    assert_eq!(opens.count(), 0, "the walk opened a special file");

    // Positive control: the observer sees opens, even nonblocking ones of a
    // FIFO.
    let flags = OFlags::RDONLY | OFlags::NONBLOCK;
    for path in &specials[..2] {
        drop(rustix::fs::open(path, flags, rustix::fs::Mode::empty()).unwrap());
    }
    assert_eq!(opens.count(), 2);

    // The structural guard: reopening a pin opens only regular files and
    // directories, so no caller can open a special file through it.
    for path in &specials {
        let pin = rustix::fs::open(path, OFlags::PATH, rustix::fs::Mode::empty()).unwrap();
        let reopened = std::panic::catch_unwind(|| clarified::sys::reopen(pin.as_fd(), flags));
        assert!(reopened.is_err(), "{path:?} reopened");
    }
    assert_eq!(opens.count(), 0);
}

#[test]
fn symlinks_are_not_followed() {
    let fs = Btrfs::new();
    fs.mkdir("outside");
    fs.write("outside/secret", b"secret");
    fs.mkdir("t");
    fs.mkdir("t/real");
    fs.write("t/real/f", b"data");
    symlink("../outside/secret", fs.path("t/filelink")).unwrap();
    symlink("../outside", fs.path("t/dirlink")).unwrap();
    symlink("nowhere", fs.path("t/dangling")).unwrap();

    let walked = walk(&fs, &["t"]);
    assert_eq!(walked.paths(), [b"t/real/f"]);
    assert_eq!(
        walked.diagnostics(),
        [
            (Code::Symlink, &b"t/dangling"[..]),
            (Code::Symlink, b"t/dirlink"),
            (Code::Symlink, b"t/filelink"),
        ]
    );

    // A symlink in a user-typed PATH is the user's choice: followed, and the
    // resolved path is what the walk reports.
    symlink("t", fs.path("tlink")).unwrap();
    let walked = walk(&fs, &["tlink/real"]);
    let root = walked.inventory.scope().roots()[0].path();
    assert_eq!(root, fs.path("t/real").as_os_str().as_bytes());
    assert_eq!(walked.paths(), [b"t/real/f"]);
}

#[test]
fn mounts_are_not_crossed() {
    let fs = Btrfs::new();
    fs.write("outside", b"outside");
    fs.mkdir("outdir");
    fs.write("outdir/g", b"g");
    fs.mkdir("t");
    fs.write("t/plain", b"plain");
    fs.write("t/bound-file", b"");
    fs.mkdir("t/bound-dir");
    fs.mkdir("t/tmpfs");
    let p = |rel| fs.path(rel).to_str().unwrap().to_owned();
    run("mount", &["--bind", &p("outside"), &p("t/bound-file")]);
    run("mount", &["--bind", &p("outdir"), &p("t/bound-dir")]);
    run("mount", &["-t", "tmpfs", "none", &p("t/tmpfs")]);
    fs::write(fs.path("t/tmpfs/h"), b"h").unwrap();

    let walked = walk(&fs, &["t"]);
    assert_eq!(walked.paths(), [b"t/plain"]);
    assert_eq!(
        walked.diagnostics(),
        [
            (Code::MountPoint, &b"t/bound-dir"[..]),
            (Code::MountPoint, b"t/bound-file"),
            (Code::MountPoint, b"t/tmpfs"),
        ]
    );
}

#[test]
fn subvolumes_are_crossed_and_readonly_snapshots_are_source_only() {
    let fs = Btrfs::new();
    fs.subvolume("sv");
    fs.write("sv/f", b"f");
    fs.subvolume("sv/inner");
    fs.write("sv/inner/g", b"g");
    fs.snapshot("sv", "ro", true);
    fs.snapshot("sv", "rw", false);

    let walked = walk(&fs, &["."]);
    let none = Reasons::default();
    let ro = reasons(&[Reason::ReadonlySubvolume]);
    // A snapshot holds an empty placeholder where a nested subvolume was.
    assert_eq!(
        walked.paths(),
        [&b"ro/f"[..], b"rw/f", b"sv/f", b"sv/inner/g"]
    );
    assert_eq!(walked.role("sv/f"), (Both, none));
    assert_eq!(walked.role("sv/inner/g"), (Both, none));
    assert_eq!(walked.role("rw/f"), (Both, none));
    assert_eq!(walked.role("ro/f"), (SourceOnly, ro));
    assert!(walked.diagnostics().is_empty());
    // The placeholder: inode 2, and no subvolume id from statx (its inode
    // ops have no getattr), which is how the walk recognizes it.
    let placeholder = statx(fs.open("ro/inner").as_fd()).unwrap();
    assert_eq!((placeholder.ino, placeholder.subvol), (2, None));

    // Snapshots share inode numbers; the subvolume tells them apart.
    let identity = |rel| walked.inventory.file(walked.id(rel)).identity;
    let (f, ro_f) = (identity("sv/f"), identity("ro/f"));
    assert_eq!(f.ino, ro_f.ino);
    assert_ne!(f.subvol, ro_f.subvol);
    assert_eq!(
        walked.inventory.find(ro_f.subvol, ro_f.ino),
        Some(walked.id("ro/f"))
    );
    // A file given as a PATH gets its subvolume checked too.
    assert_eq!(walk(&fs, &["ro/f"]).role("ro/f"), (SourceOnly, ro));

    let policy = Policy {
        modify_readonly: true,
        ..Policy::default()
    };
    let walked = walk_with(&fs, &["."], &[], policy, None);
    assert_eq!(walked.role("ro/f"), (Both, ro));
}

#[test]
fn hardlinks_collapse_to_the_first_path() {
    let fs = Btrfs::new();
    fs.write("a", b"linked");
    fs.mkdir("d");
    fs::hard_link(fs.path("a"), fs.path("d/b")).unwrap();
    fs.write("c", b"other");

    let walked = walk(&fs, &["."]);
    // btrfs lists a directory in creation order, so "a" comes first.
    assert_eq!(walked.paths(), [b"a", b"c"]);
    let a = walked.inventory.file(walked.id("a")).identity;
    let st = statx(fs.open("d/b").as_fd()).unwrap();
    assert_eq!((a.subvol, a.ino), (st.subvol.unwrap(), st.ino));
}

#[test]
fn directories_beyond_the_fd_budget_are_skipped_with_a_diagnostic() {
    let fs = Btrfs::new();
    let mut dir = String::from("t");
    fs.mkdir(&dir);
    for depth in 1..=5 {
        fs.write(&format!("{dir}/f{depth}"), b"x");
        dir.push_str(&format!("/d{depth}"));
        fs.mkdir(&dir);
    }
    // Budget 3: t, t/d1, t/d1/d2 are open at once; t/d1/d2/d3 is too deep.
    let walked = walk_with(&fs, &["t"], &[], Policy::default(), Some(3));
    assert_eq!(walked.paths(), [&b"t/d1/d2/f3"[..], b"t/d1/f2", b"t/f1"]);
    assert_eq!(walked.diagnostics(), [(Code::TooDeep, &b"t/d1/d2/d3"[..])]);

    // Many levels, one more than allowed.
    let levels = 256;
    let deep: String = (0..levels).map(|_| "d/").collect();
    fs::create_dir_all(fs.path(&format!("deep/{deep}"))).unwrap();
    fs.write(&format!("deep/{deep}f"), b"too deep");
    let walked = walk_with(&fs, &["deep"], &[], Policy::default(), Some(levels));
    assert!(walked.paths().is_empty());
    let too_deep: String = (0..levels).map(|_| "/d").collect();
    assert_eq!(
        walked.diagnostics(),
        [(Code::TooDeep, format!("deep{too_deep}").as_bytes())]
    );
}

#[test]
fn names_are_bytes() {
    let fs = Btrfs::new();
    fs.mkdir("t");
    let names: [&[u8]; 6] = [
        b"new\nline",
        b"esc\x1b[31mred",
        b"\xff\xfe-not-utf8",
        b"tab\there",
        b"back\\slash",
        b" lead space",
    ];
    for name in names {
        let path = fs.path("t").join(OsStr::from_bytes(name));
        fs::write(path, name).unwrap();
    }
    let dir = fs.path("t").join(OsStr::from_bytes(b"dir\x80"));
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("f"), b"nested").unwrap();

    let walked = walk(&fs, &["t"]);
    let mut expected: Vec<Vec<u8>> = names.iter().map(|n| [b"t/", *n].concat()).collect();
    expected.push(b"t/dir\x80/f".to_vec());
    expected.sort();
    assert_eq!(walked.paths(), expected);
}

#[test]
fn swapfiles_are_neither() {
    let fs = Btrfs::new();
    let private = fs.mkdir("private");
    fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).unwrap();
    let swap = fs.path("private/swap");
    run(
        "btrfs",
        &[
            "filesystem",
            "mkswapfile",
            "--size",
            "1m",
            swap.to_str().unwrap(),
        ],
    );
    run("swapon", &[swap.to_str().unwrap()]);
    struct Swapoff(PathBuf);
    impl Drop for Swapoff {
        fn drop(&mut self) {
            run("swapoff", &[self.0.to_str().unwrap()]);
        }
    }
    let _swapoff = Swapoff(swap);
    fs.write("nocow", b"");
    fs.chattr("nocow", "+C");
    fs.write("nocow", b"data");

    // Swapfiles are NOCOW, but --include-nocow doesn't bring them in.
    let policy = Policy {
        include_nocow: true,
        ..Policy::default()
    };
    let walked = walk_with(&fs, &["."], &[], policy, None);
    let (role, why) = walked.role("private/swap");
    assert_eq!(role, Neither);
    assert!(why.contains(Reason::Swapfile), "{why:?}");
    assert_eq!(walked.role("nocow"), (Both, reasons(&[Reason::Nocow])));

    // One listed in a directory closed to the user costs their walk nothing.
    fs.mkdir("u");
    fs.chown("u", USER, USER);
    let walked = as_user(USER, USER, || walk(&fs, &["u"]));
    assert_eq!(walked.diagnostics(), []);
}

/// `FS_IOC_ENABLE_VERITY` with SHA-256 and 4 KiB blocks.
fn enable_verity(fs: &Btrfs, rel: &str) {
    #[repr(C)]
    struct FsverityEnableArg {
        version: u32,
        hash_algorithm: u32,
        block_size: u32,
        salt_size: u32,
        salt_ptr: u64,
        sig_size: u32,
        reserved1: u32,
        sig_ptr: u64,
        reserved2: [u64; 11],
    }
    const _: () = assert!(size_of::<FsverityEnableArg>() == 128);
    // _IOW('f', 133, struct fsverity_enable_arg)
    const FS_IOC_ENABLE_VERITY: libc::Ioctl = 0x4080_6685;
    let arg = FsverityEnableArg {
        version: 1,
        hash_algorithm: 1,
        block_size: 4096,
        salt_size: 0,
        salt_ptr: 0,
        sig_size: 0,
        reserved1: 0,
        sig_ptr: 0,
        reserved2: [0; 11],
    };
    let file = fs.open(rel);
    // SAFETY: arg is the struct this ioctl reads.
    let ret = unsafe {
        use std::os::fd::AsRawFd;
        libc::ioctl(file.as_raw_fd(), FS_IOC_ENABLE_VERITY, &arg)
    };
    assert_eq!(ret, 0, "enable verity: {}", std::io::Error::last_os_error());
}

#[test]
fn inode_attributes_limit_roles() {
    let fs = Btrfs::new();
    for name in ["immutable", "append", "verity", "plain"] {
        fs.write(name, b"data");
    }
    fs.write("nocow", b"");
    fs.chattr("nocow", "+C");
    fs.write("nocow", b"data");
    fs.chattr("immutable", "+i");
    fs.chattr("append", "+a");
    enable_verity(&fs, "verity");

    let walked = walk(&fs, &["."]);
    assert_eq!(
        walked.role("immutable"),
        (SourceOnly, reasons(&[Reason::Immutable]))
    );
    assert_eq!(
        walked.role("append"),
        (SourceOnly, reasons(&[Reason::AppendOnly]))
    );
    assert_eq!(
        walked.role("verity"),
        (SourceOnly, reasons(&[Reason::Verity]))
    );
    assert_eq!(walked.role("nocow"), (Neither, reasons(&[Reason::Nocow])));
    assert_eq!(walked.role("plain"), (Both, Reasons::default()));
}

#[test]
fn readonly_mounts_are_source_only() {
    let fs = Btrfs::new();
    fs.mkdir("data");
    fs.write("data/f", b"f");
    fs.mkdir("view");
    let p = |rel| fs.path(rel).to_str().unwrap().to_owned();
    run("mount", &["--bind", &p("data"), &p("view")]);
    run("mount", &["-o", "remount,bind,ro", &p("view")]);

    let walked = walk(&fs, &["view"]);
    assert!(walked.inventory.scope().roots()[0].readonly_mount());
    assert_eq!(
        walked.role("view/f"),
        (SourceOnly, reasons(&[Reason::ReadonlyMount]))
    );
    // Through the writable mount they are ordinary files.
    assert_eq!(
        walk(&fs, &["data"]).role("data/f"),
        (Both, Reasons::default())
    );
}

#[test]
fn unprivileged_user_vs_other_owners() {
    let fs = Btrfs::new();
    fs.mkdir("u");
    let file = |rel: &str, uid: u32, mode: u32| {
        fs.write(rel, rel.as_bytes());
        fs.chown(rel, uid, uid);
        fs::set_permissions(fs.path(rel), fs::Permissions::from_mode(mode)).unwrap();
    };
    file("u/mine", USER, 0o644);
    file("u/theirs", 0, 0o644);
    file("u/shared", 0, 0o666);
    file("u/secret", 0, 0o600);
    fs.mkdir("u/closed");
    file("u/closed/x", 0, 0o644);
    fs::set_permissions(fs.path("u/closed"), fs::Permissions::from_mode(0o700)).unwrap();
    // Listable but not searchable: it can't be entered (nor its entries
    // pinned), so it is reported once, like an unreadable directory.
    fs.mkdir("u/listable");
    file("u/listable/y", 0, 0o644);
    fs::set_permissions(fs.path("u/listable"), fs::Permissions::from_mode(0o744)).unwrap();

    let walked = as_user(USER, USER, || walk(&fs, &["u"]));
    assert!(!walked.is_root());
    assert!(walk(&fs, &["u"]).is_root());
    assert_eq!(walked.role("u/mine"), (Both, Reasons::default()));
    assert_eq!(walked.role("u/shared"), (Both, Reasons::default()));
    assert_eq!(
        walked.role("u/theirs"),
        (SourceOnly, reasons(&[Reason::NotWritable]))
    );
    assert_eq!(
        walked.role("u/secret"),
        (Neither, reasons(&[Reason::Unreadable]))
    );
    assert_eq!(walked.files.len(), 4);
    assert_eq!(
        walked.diagnostics(),
        [
            (Code::PermissionDenied, &b"u/closed"[..]),
            (Code::PermissionDenied, b"u/listable"),
        ]
    );
}

#[test]
fn excludes_remove_subtrees_and_files() {
    let fs = Btrfs::new();
    fs.mkdir("t");
    fs.write("t/keep", b"keep");
    fs.mkdir("t/skipdir");
    fs.write("t/skipdir/f", b"f");
    fs.write("t/skipfile", b"skip");
    fs::hard_link(fs.path("t/skipfile"), fs.path("t/alias")).unwrap();
    fs.mkdir("elsewhere");

    let excludes = ["t/skipdir", "t/skipfile", "elsewhere"];
    let walked = walk_with(&fs, &["t"], &excludes, Policy::default(), None);
    assert_eq!(walked.paths(), [&b"t/keep"[..], b"t/skipfile"]);
    // The exclusion follows the inode: every link of it is out.
    assert_eq!(
        walked.role("t/skipfile"),
        (Neither, reasons(&[Reason::Excluded]))
    );
    assert_eq!(
        walked.diagnostics(),
        [
            (Code::ExcludeUnreached, &b"elsewhere"[..]),
            (Code::Excluded, b"t/skipdir"),
        ]
    );

    // A PATH that is, or is under, an excluded path is a contradiction.
    symlink("skipdir/f", fs.path("t/linkf")).unwrap();
    for (paths, excludes) in [
        (["t/skipdir"], ["t/skipdir"]),
        (["t/skipdir"], ["t"]),
        (["t/skipdir/f"], ["t"]),
        (["t/skipfile"], ["t/alias"]),
        // Through a symlink: checked where the file actually is.
        (["t/linkf"], ["t/skipdir"]),
    ] {
        let err = resolve(&fs, &paths, &excludes).unwrap_err();
        assert!(
            matches!(err, ScopeError::RootExcluded { .. }),
            "{paths:?} {excludes:?}: {err:?}"
        );
    }
}

#[test]
fn nested_and_repeated_roots_are_walked_once() {
    let fs = Btrfs::new();
    fs.mkdir("t");
    fs.write("t/a", b"a");
    fs.mkdir("t/sub");
    fs.write("t/sub/b", b"b");

    let walked = walk(&fs, &["t", "t/sub", "t", "t/a"]);
    assert_eq!(walked.inventory.scope().roots().len(), 3);
    assert_eq!(walked.paths(), [&b"t/a"[..], b"t/sub/b"]);
    assert_eq!(walked.diagnostics(), [(Code::NestedRoot, &b"t/sub"[..])]);
}

#[test]
fn scope_errors() {
    let fs = Btrfs::new();
    let other = Btrfs::new();
    fs.write("f", b"f");
    mkfifo(&fs.path("fifo"));
    let opens = Opens::watch(&[fs.path("fifo")]);
    let no_excludes: [&str; 0] = [];

    let err = |paths: &[PathBuf]| Scope::resolve(paths, &no_excludes).unwrap_err();
    assert_eq!(err(&[]), ScopeError::NoPaths);
    assert!(matches!(
        err(&[fs.path("."), other.path(".")]),
        ScopeError::OtherFilesystem { .. }
    ));
    assert!(matches!(
        err(&[PathBuf::from("/tmp")]),
        ScopeError::NotBtrfs { .. }
    ));
    // Pinned and statted, never opened.
    assert!(matches!(
        err(&[fs.path("fifo")]),
        ScopeError::NotDirectoryOrFile { .. }
    ));
    assert_eq!(opens.count(), 0);
    assert!(matches!(
        err(&[fs.path("missing")]),
        ScopeError::Path {
            errno: Errno::NOENT,
            ..
        }
    ));
    assert!(matches!(
        resolve(&fs, &["."], &["missing"]),
        Err(ScopeError::Path { .. })
    ));
    // An exclude on another filesystem excludes nothing, and says so.
    other.mkdir("x");
    let scope = Scope::resolve(&[fs.path(".")], &[other.path("x")]).unwrap();
    let mut walk = Walk::new(scope, Policy::default(), default_fd_budget());
    let mut unreached = Vec::new();
    while let Some(event) = walk.next() {
        if let Event::Diagnostic(d) = event
            && d.code == Code::ExcludeUnreached
        {
            unreached.push(d.path);
        }
    }
    let x = other.path("x").as_os_str().as_bytes().to_vec();
    assert_eq!(unreached, [x]);
}

/// A magic link names its inode, not whatever its printed path leads to
/// now: another directory was mounted over that one.
#[test]
fn magic_links_name_what_they_link_to() {
    let fs = Btrfs::new();
    for dir in ["d", "over"] {
        fs.mkdir(dir);
        fs.write(&format!("{dir}/f"), b"f");
    }
    let (dir, file) = (fs.open("d"), fs.open("d/f"));
    let ino = fs::metadata(fs.path("d/f")).unwrap().ino();
    let link = |f: &fs::File| PathBuf::from(format!("/proc/self/fd/{}", f.as_raw_fd()));
    let resolve = |f| Scope::resolve(&[link(f)], &[] as &[PathBuf]);
    assert!(resolve(&file).is_ok());
    let (over, d) = (fs.path("over"), fs.path("d"));
    run(
        "mount",
        &["--bind", over.to_str().unwrap(), d.to_str().unwrap()],
    );

    let mut walk = Walk::new(
        resolve(&dir).unwrap(),
        Policy::default(),
        default_fd_budget(),
    );
    let mut files = Vec::new();
    while let Some(event) = walk.next() {
        if let Event::File(file) = event {
            files.push(file.record.identity.ino);
        }
    }
    assert_eq!(files, [ino]);
    assert!(matches!(
        resolve(&file),
        Err(ScopeError::DirectoryUnknown { .. })
    ));
}

/// Root mode needs `CAP_DAC_READ_SEARCH` as well as `CAP_SYS_ADMIN`:
/// without it, reopening by handle fails, so the probe says unprivileged.
#[test]
fn root_mode_needs_both_capabilities() {
    use rustix::thread::{CapabilitySet, capabilities, set_capabilities};
    let fs = Btrfs::new();
    assert!(resolve(&fs, &["."], &[]).unwrap().mode().is_root());
    // Capabilities are per thread; this one drops one and then ends.
    let mode = std::thread::scope(|scope| {
        let thread = scope.spawn(|| {
            let mut caps = capabilities(None).unwrap();
            caps.effective.remove(CapabilitySet::DAC_READ_SEARCH);
            set_capabilities(None, caps).unwrap();
            resolve(&fs, &["."], &[]).unwrap().mode()
        });
        thread.join().unwrap()
    });
    assert!(!mode.is_root());
}

/// Filesystem identity is the mounted superblock: two filesystems cloned
/// with one uuid, with the same subvolume and inode numbers, stay apart.
#[test]
fn cloned_filesystems_stay_apart() {
    let uuid = "c1a71f1e-d000-4000-8000-000000000001";
    let config = || Config {
        uuid: Some(uuid),
        ..Config::default()
    };
    let (a, b) = (Btrfs::with(config()), Btrfs::with(config()));
    for fs in [&a, &b] {
        fs.mkdir("x"); // the same (subvol, ino) on both
        fs.write("x/f", b"f");
    }
    let err = Scope::resolve(&[a.path("."), b.path(".")], &[] as &[PathBuf]);
    assert!(matches!(err, Err(ScopeError::OtherFilesystem { .. })));

    let scope = Scope::resolve(&[a.path(".")], &[b.path("x")]).unwrap();
    let mut walk = Walk::new(scope, Policy::default(), default_fd_budget());
    let (mut files, mut diagnostics) = (0, Vec::new());
    while let Some(event) = walk.next() {
        match event {
            Event::File(file) => {
                assert!(file.record.reasons.is_empty());
                files += 1;
            }
            Event::Skipped(skipped) => panic!("skipped: {:?}", skipped.code),
            Event::Diagnostic(d) => diagnostics.push((d.code, d.path)),
        }
    }
    assert_eq!(files, 1);
    let bx = b.path("x").as_os_str().as_bytes().to_vec();
    assert_eq!(diagnostics, [(Code::ExcludeUnreached, bx)]);
}

/// A file PATH bind-mounted from another btrfs: the directory it sits in
/// belongs to another filesystem, so its ancestors can't be compared with
/// excludes on the file's own.
#[test]
fn bind_mounted_file_root_is_not_matched_against_foreign_ancestors() {
    let (a, b) = (Btrfs::new(), Btrfs::new());
    a.mkdir("e"); // the same (subvol, ino) as b's "x"
    a.write("data", b"data");
    b.mkdir("x");
    b.write("x/file", b"");
    let (data, file) = (a.path("data"), b.path("x/file"));
    run(
        "mount",
        &["--bind", data.to_str().unwrap(), file.to_str().unwrap()],
    );
    let scope = Scope::resolve(&[file], &[a.path("e")]).unwrap();
    let root = &scope.roots()[0];
    assert_eq!(root.path(), b.path("x/file").as_os_str().as_bytes());
    drop(scope);
}

/// The library observes the fd limit; raising it is the CLI's business.
#[test]
fn the_fd_limit_is_left_alone() {
    let fs = Btrfs::new();
    let limit = || {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: limit is the struct getrlimit fills.
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) },
            0
        );
        (limit.rlim_cur, limit.rlim_max)
    };
    let before = limit();
    let walked = walk(&fs, &["."]);
    drop(walked);
    assert_eq!(limit(), before);
    assert_eq!(default_fd_budget() as u64, before.0 / 2);
}

/// `O_NOATIME` is attempted whatever the mode: a process with `CAP_FOWNER`
/// but not `CAP_SYS_ADMIN` (unprivileged mode) may use it on others' files.
#[test]
fn noatime_is_used_whenever_allowed() {
    use rustix::thread::{CapabilitySet, capabilities, set_capabilities};
    let fs = Btrfs::new();
    fs.mkdir("t");
    fs.write("t/f", b"f");
    fs.chown("t", USER, USER);
    let epoch = rustix::fs::Timestamps {
        last_access: rustix::fs::Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        },
        last_modification: rustix::fs::Timespec {
            tv_sec: 1,
            tv_nsec: 0,
        },
    };
    let t = fs.path("t");
    rustix::fs::utimensat(rustix::fs::CWD, &t, &epoch, rustix::fs::AtFlags::empty()).unwrap();
    let is_root = std::thread::scope(|scope| {
        let thread = scope.spawn(|| {
            let mut caps = capabilities(None).unwrap();
            caps.effective.remove(CapabilitySet::SYS_ADMIN);
            set_capabilities(None, caps).unwrap();
            let walked = walk(&fs, &["t"]);
            assert_eq!(walked.paths(), [b"t/f"]);
            walked.is_root()
        });
        thread.join().unwrap()
    });
    assert!(!is_root);
    // Listing the directory would have set its atime (relatime: atime was
    // older than mtime).
    let atime = || fs::metadata(&t).unwrap().accessed().unwrap();
    assert_eq!(atime(), std::time::UNIX_EPOCH);
    // Positive control: a listing without O_NOATIME does set it.
    assert_eq!(fs::read_dir(&t).unwrap().count(), 1);
    assert_ne!(atime(), std::time::UNIX_EPOCH);
}

#[test]
fn a_file_path_is_its_own_root() {
    let fs = Btrfs::new();
    fs.mkdir("t");
    fs.write("t/f", b"f");
    let walked = walk(&fs, &["t/f"]);
    assert_eq!(walked.paths(), [b"t/f"]);
    let id = walked.id("t/f");
    assert_eq!(
        walked.inventory.path(id),
        fs.path("t/f").as_os_str().as_bytes()
    );
    let (fd, _) = opened(walked.inventory.reopen(id).unwrap());
    assert_eq!(content(fd), b"f");
}

/// A directory moved ahead of the walk is not walked again: an adversary
/// could otherwise keep the walk busy forever.
#[test]
fn directories_are_walked_once() {
    let fs = Btrfs::new();
    fs.mkdir("t");
    fs.mkdir("t/a");
    fs.write("t/a/f", b"f");
    fs.mkdir("t/z"); // listed after t/a (btrfs lists in creation order)

    let scope = resolve(&fs, &["t"], &[]).unwrap();
    let mut walk = Walk::new(scope, Policy::default(), default_fd_budget());
    let mut files = 0;
    let mut diagnostics = Vec::new();
    while let Some(event) = walk.next() {
        match event {
            Event::File(_) => {
                files += 1;
                // Inside t/a: move it under t/z, which is still ahead.
                fs::rename(fs.path("t/a"), fs.path("t/z/a")).unwrap();
            }
            Event::Skipped(skipped) => panic!("skipped: {:?}", skipped.code),
            Event::Diagnostic(d) => {
                diagnostics.push((d.code, rel(fs.root().as_os_str().as_bytes(), &d.path)))
            }
        }
    }
    assert_eq!(files, 1);
    assert_eq!(diagnostics, [(Code::Revisited, b"t/z/a".to_vec())]);
}

/// A write lease held elsewhere: the walk's `O_NONBLOCK` open fails at once
/// instead of waiting up to `lease_break_time` (45 s), but still starts
/// breaking the lease (`__break_lease` notifies the holder).
#[test]
fn write_leases_do_not_stall_the_walk() {
    let fs = Btrfs::new();
    fs.mkdir("t");
    fs.write("t/leased", b"leased");
    fs.write("t/plain", b"plain");
    let holder = fs.open("t/leased");
    let fd = holder.as_raw_fd();
    // SAFETY: fcntl on an fd we own. The break notification goes to
    // SIGWINCH, which is ignored by default (SIGIO would kill the process).
    unsafe {
        // F_SETSIG (include/uapi/asm-generic/fcntl.h); not in the libc crate.
        const F_SETSIG: libc::c_int = 10;
        assert_eq!(libc::fcntl(fd, F_SETSIG, libc::SIGWINCH), 0);
        assert_eq!(libc::fcntl(fd, libc::F_SETLEASE, libc::F_WRLCK), 0);
    }

    let started = Instant::now();
    let walked = walk(&fs, &["t"]);
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "the walk waited"
    );
    assert_eq!(
        walked.role("t/leased"),
        (Neither, reasons(&[Reason::Unreadable]))
    );
    assert_eq!(walked.role("t/plain"), (Both, Reasons::default()));
    let leased = walked
        .diagnostics
        .iter()
        .find(|(_, path, _)| path == b"t/leased");
    assert_eq!(
        leased,
        Some(&(Code::Error, b"t/leased".to_vec(), Some(Errno::AGAIN)))
    );
    // The holder is now asked to downgrade to a read lease.
    // SAFETY: fcntl on an fd we own.
    assert_eq!(unsafe { libc::fcntl(fd, libc::F_GETLEASE) }, libc::F_RDLCK);
}

/// Root mode reopens by handle: renames don't matter, a new inode at the
/// path does not count.
#[test]
fn reopen_by_handle() {
    let fs = Btrfs::new();
    fs.mkdir("t");
    fs.mkdir("away");
    for name in ["kept", "renamed", "replaced", "deleted"] {
        fs.write(&format!("t/{name}"), name.as_bytes());
    }
    let walked = walk(&fs, &["t"]);
    assert!(walked.is_root());

    fs::rename(fs.path("t/renamed"), fs.path("away/renamed")).unwrap();
    fs.write("t/new", b"new");
    fs::rename(fs.path("t/new"), fs.path("t/replaced")).unwrap();
    fs::remove_file(fs.path("t/deleted")).unwrap();

    let (fd, _) = opened(walked.reopen("t/kept"));
    assert_eq!(content(fd), b"kept");
    let (fd, ino) = opened(walked.reopen("t/renamed"));
    assert_eq!(ino, statx(fs.open("away/renamed").as_fd()).unwrap().ino);
    assert_eq!(content(fd), b"renamed");
    assert!(matches!(walked.reopen("t/replaced"), Reopen::Gone));
    assert!(matches!(walked.reopen("t/deleted"), Reopen::Gone));
}

/// Unprivileged mode re-walks the admission path one component at a time
/// under the walk's rules and checks the identity.
#[test]
fn reopen_by_admission_path() {
    let fs = Btrfs::new();
    fs.mkdir("u");
    for dir in ["u/d", "u/e", "u/m"] {
        fs.mkdir(dir);
    }
    let weird = "u/we\x1bird\nname";
    let files = [
        "u/kept",
        "u/renamed",
        "u/replaced",
        "u/d/f",
        "u/e/g",
        "u/m/h",
        "u/root",
        weird,
    ];
    for rel in files {
        fs.write(rel, rel.as_bytes());
    }
    let u = fs.path("u");
    run(
        "chown",
        &["-R", &format!("{USER}:{USER}"), u.to_str().unwrap()],
    );

    let walked = as_user(USER, USER, || walk(&fs, &["u"]));
    let file_root = as_user(USER, USER, || walk(&fs, &["u/root"]));
    assert!(!walked.is_root());

    let path = |rel| fs.path(rel);
    fs::rename(path("u/renamed"), path("u/renamed2")).unwrap();
    fs.write("u/new", b"new");
    fs::rename(path("u/new"), path("u/replaced")).unwrap();
    // A symlink in the middle of the admission path, to where the directory
    // went: the same inode, but not by the walk's rules.
    fs::rename(path("u/d"), path("u/d2")).unwrap();
    symlink("d2", path("u/d")).unwrap();
    // A FIFO in the middle: it must not be opened, even as a directory.
    fs::rename(path("u/e"), path("u/e2")).unwrap();
    mkfifo(&path("u/e"));
    let opens = Opens::watch(&[path("u/e")]);
    // A mount over a directory on the way.
    run(
        "mount",
        &["-t", "tmpfs", "none", path("u/m").to_str().unwrap()],
    );
    // A deleted file root: still pinned by the scope, but gone.
    fs::remove_file(path("u/root")).unwrap();

    as_user(USER, USER, || {
        let (fd, _) = opened(walked.reopen("u/kept"));
        assert_eq!(content(fd), b"u/kept");
        let (fd, _) = opened(walked.reopen(weird));
        assert_eq!(content(fd), weird.as_bytes());
        assert!(matches!(walked.reopen("u/renamed"), Reopen::Gone));
        assert!(matches!(walked.reopen("u/replaced"), Reopen::Replaced));
        assert!(matches!(walked.reopen("u/d/f"), Reopen::Gone));
        assert!(matches!(walked.reopen("u/e/g"), Reopen::Gone));
        assert!(matches!(walked.reopen("u/m/h"), Reopen::Gone));
        assert!(matches!(file_root.reopen("u/root"), Reopen::Gone));
    });
    assert_eq!(opens.count(), 0);
}

/// `Walk::poll` yields between directories, so a tree without files can't
/// hold a caller (say, one checking for cancellation) for long, and it
/// produces the same events as `next`.
#[test]
fn poll_yields_between_directories() {
    let fs = Btrfs::new();
    let mut path = String::new();
    for i in 0..50 {
        path.push_str(&format!("d{i}/"));
        fs.mkdir(&path);
    }
    fs.write(&format!("{path}f"), b"x");
    let scope = Scope::resolve(&[fs.root()], &[] as &[PathBuf]).unwrap();
    let mut walk = Walk::new(scope, Policy::default(), default_fd_budget());
    let (mut pending, mut files) = (0, 0);
    loop {
        match walk.poll() {
            clarified::walk::Poll::Pending => pending += 1,
            clarified::walk::Poll::Ready(Event::File(_)) => files += 1,
            clarified::walk::Poll::Ready(Event::Diagnostic(d)) => panic!("{d:?}"),
            clarified::walk::Poll::Ready(Event::Skipped(s)) => panic!("{:?}", s.code),
            clarified::walk::Poll::Done => break,
        }
    }
    assert_eq!(files, 1);
    // At least one empty step per directory entered and left.
    assert!(pending >= 100, "{pending}");
}

/// Only files that may take part are opened, once; the others are told apart
/// without.
#[test]
fn files_that_take_no_part_are_not_opened() {
    let fs = Btrfs::new();
    fs.mkdir("t");
    for name in ["t/plain", "t/out", "t/readonly"] {
        fs.write(name, b"data");
    }
    run("chattr", &["+i", fs.path("t/readonly").to_str().unwrap()]);
    let opens = |name| Opens::watch(&[fs.path(name)]);
    let [plain, out, readonly] = ["t/plain", "t/out", "t/readonly"].map(opens);
    let walked = walk_with(&fs, &["t"], &["t/out"], Policy::default(), None);
    assert_eq!(walked.role("t/plain").0, Both);
    assert_eq!(walked.role("t/out").0, Neither);
    assert_eq!(walked.role("t/readonly").0, SourceOnly);
    let counts = [plain.count(), out.count(), readonly.count()];
    run("chattr", &["-i", fs.path("t/readonly").to_str().unwrap()]);
    assert_eq!(counts, [1, 0, 1]);
}

/// Everything the walk tells of a tree, in its order.
fn told(fs: &Btrfs, mut walk: Walk) -> (Vec<String>, Inventory) {
    let mut told = Vec::new();
    while let Some(event) = walk.next() {
        told.push(match event {
            Event::File(file) => {
                let path = rel(fs.root().as_os_str().as_bytes(), &file.path());
                let path = path.escape_ascii().to_string();
                format!("{path} {:?} {:?}", file.record.role, file.record.identity)
            }
            Event::Skipped(skipped) => format!("{:?}", skipped.diagnostic()),
            Event::Diagnostic(d) => format!("{d:?}"),
        });
    }
    (told, walk.into_inventory())
}

/// With threads looking ahead, the walk tells the same in the same order:
/// more entries than one listing holds, more directories than are entered
/// ahead, hardlinks, subvolumes, excludes, and special files.
#[test]
fn reading_ahead_changes_nothing() {
    let fs = Btrfs::new();
    for i in 0..60 {
        fs.mkdir(&format!("d{i}"));
        for j in 0..5 {
            fs.mkdir(&format!("d{i}/e{j}"));
            fs.write(&format!("d{i}/e{j}/f"), b"x");
        }
        fs::hard_link(fs.path("d0/e0/f"), fs.path(&format!("d{i}/link"))).unwrap();
        symlink("f", fs.path(&format!("d{i}/symlink"))).unwrap();
    }
    fs.mkdir("many");
    for i in 0..5000 {
        fs.write(&format!("many/a-file-with-a-longish-name-{i}"), b"");
    }
    fs.write("many/last", b"x");
    mkfifo(&fs.path("many/fifo"));
    let deep: String = (0..200).map(|i| format!("deep{i}/")).collect();
    fs::create_dir_all(fs.path(&deep)).unwrap();
    fs.write(&format!("{deep}f"), b"x");
    fs.subvolume("sv");
    fs.write("sv/f", b"x");
    fs.snapshot("sv", "snap", true);

    let new = || {
        let scope = resolve(&fs, &[".", "d7"], &["d3", "d4/e1/f", "many/last"]).unwrap();
        Walk::new(scope, Policy::default(), default_fd_budget())
    };
    let (told_plainly, plain) = told(&fs, new());
    assert!(told_plainly.len() > 5300);
    for _ in 0..5 {
        let (told, inventory) = told(&fs, new().reading_ahead());
        assert_eq!(told, told_plainly);
        assert_eq!(inventory.subvolumes(), plain.subvolumes());
        for ((_, a), (_, b)) in inventory.files().zip(plain.files()) {
            assert_eq!((a.marker(), a.uid), (b.marker(), b.uid));
        }
    }
    // Abandoned halfway, the threads end with the walk.
    let mut walk = new().reading_ahead();
    for _ in 0..50 {
        walk.next().unwrap();
    }
}

/// Reading ahead takes its fds from the budget, or does without.
#[test]
fn reading_ahead_stays_within_the_fd_budget() {
    let fs = Btrfs::new();
    let deep: String = (0..100).map(|_| "d/").collect();
    fs::create_dir_all(fs.path(&deep)).unwrap();
    fs.write(&format!("{deep}f"), b"x");
    for (levels, found) in [(101, false), (150, false), (250, true)] {
        let scope = resolve(&fs, &["."], &[]).unwrap();
        let budget = scope.held_fds() + TRANSIENT_FDS + levels;
        let walk = Walk::new(scope, Policy::default(), budget).reading_ahead();
        let walked = collect(&fs, walk);
        assert_eq!(!walked.paths().is_empty(), found, "{levels}");
        assert_eq!(walked.diagnostics().is_empty(), found, "{levels}");
    }
    let scope = resolve(&fs, &["."], &[]).unwrap();
    let budget = scope.held_fds() + TRANSIENT_FDS + 30;
    let walk = Walk::new(scope, Policy::default(), budget).reading_ahead();
    // Too few to look ahead: all 30 bound the depth.
    let walked = collect(&fs, walk);
    let path: String = (0..30).map(|_| "/d").collect();
    assert_eq!(
        walked.diagnostics(),
        [(Code::TooDeep, &path.as_bytes()[1..])]
    );
}

/// Out of ids, the walk says so, and what it has stands.
#[test]
fn a_full_inventory_ends_the_walk() {
    let fs = Btrfs::new();
    fs.mkdir("t");
    for i in 0..10 {
        fs.write(&format!("t/f{i}"), b"x");
    }
    let limited = |files| {
        let scope = resolve(&fs, &["t"], &[]).unwrap();
        let walk = Walk::new(scope, Policy::default(), default_fd_budget());
        collect(&fs, walk.limited(files))
    };
    let walked = limited(4);
    assert_eq!(walked.paths(), [b"t/f0", b"t/f1", b"t/f2", b"t/f3"]);
    assert_eq!(
        walked.diagnostics,
        [(Code::Error, b"t".to_vec(), Some(Errno::OVERFLOW))]
    );
    assert_eq!(limited(11).paths().len(), 10);
}
