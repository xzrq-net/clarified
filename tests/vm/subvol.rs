use std::os::fd::AsFd;

use clarified::sys::{Errno, Tree, ino_lookup, statx, subvol_info};

use crate::fixture::{Btrfs, USER, as_user};

#[test]
fn read_only_flag_and_lineage() {
    let fs = Btrfs::new();
    fs.subvolume("sv");
    fs.snapshot("sv", "rw-snap", false);
    fs.snapshot("sv", "ro-snap", true);
    let [top, sv, rw, ro] =
        [".", "sv", "rw-snap", "ro-snap"].map(|p| subvol_info(fs.open(p).as_fd()).unwrap());

    assert_eq!(
        (top.tree_id, top.parent_id, top.name.as_slice()),
        (5, 0, &b""[..])
    );
    assert_eq!(
        (sv.parent_id, sv.dirid, sv.name.as_slice()),
        (5, 256, &b"sv"[..])
    );
    assert_eq!(
        sv.tree_id,
        statx(fs.open("sv").as_fd()).unwrap().subvol.unwrap()
    );
    assert!(!top.readonly() && !sv.readonly() && !rw.readonly());
    assert!(ro.readonly());
    assert_eq!(ro.parent_uuid, sv.uuid);
    assert_eq!(sv.parent_uuid, [0; 16]);
}

#[test]
fn unprivileged_subvol_info() {
    let fs = Btrfs::new();
    fs.subvolume("sv");
    fs.snapshot("sv", "ro", true);
    let dir = fs.open("ro");
    let info = as_user(USER, USER, || subvol_info(dir.as_fd()));
    assert!(info.unwrap().readonly());
}

#[test]
fn ino_lookup_paths() {
    let fs = Btrfs::new();
    fs.subvolume("sv");
    for dir in ["sv/a", "sv/a/b", "sv/a/b/c"] {
        fs.mkdir(dir);
    }
    let sv = fs.open("sv");
    let sv_id = statx(sv.as_fd()).unwrap().subvol.unwrap();
    let c_ino = statx(fs.open("sv/a/b/c").as_fd()).unwrap().ino;

    let found = ino_lookup(sv.as_fd(), Tree::OfFd, c_ino).unwrap();
    assert_eq!(
        (found.tree_id, found.path.as_slice()),
        (sv_id, &b"a/b/c/"[..])
    );
    let by_id = ino_lookup(fs.root_fd(), Tree::Id(sv_id), c_ino).unwrap();
    assert_eq!(by_id, found);
    let subvol_root = ino_lookup(fs.root_fd(), Tree::Id(sv_id), 256).unwrap();
    assert_eq!(subvol_root.path, b"");
}

/// Unprivileged callers may only ask for the root directory, which tells them
/// which subvolume an fd is in.
#[test]
fn unprivileged_ino_lookup() {
    let fs = Btrfs::new();
    fs.subvolume("sv");
    fs.mkdir("sv/a");
    let sv = fs.open("sv");
    let sv_id = statx(sv.as_fd()).unwrap().subvol.unwrap();
    let a_ino = statx(fs.open("sv/a").as_fd()).unwrap().ino;
    let (own, other) = as_user(USER, USER, || {
        (
            ino_lookup(sv.as_fd(), Tree::OfFd, 256),
            ino_lookup(sv.as_fd(), Tree::OfFd, a_ino),
        )
    });
    assert_eq!(own.unwrap().tree_id, sv_id);
    assert_eq!(other, Err(Errno::PERM));
}
