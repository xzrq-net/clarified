use std::os::fd::AsFd;

use clarified::sys::{statx, subvol_info};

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
