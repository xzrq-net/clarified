use std::io::Read;
use std::os::fd::AsFd;

use clarified::sys::{Errno, inode_flags, name_to_handle, open_by_handle, openat2, statx};
use rustix::fs::{FileType, IFlags, OFlags, ResolveFlags, StatxAttributes};

use crate::fixture::{BLOCK_USIZE, Btrfs, USER, as_user, random_bytes, run, without_spawning};

#[test]
fn statx_identity_and_mount_ids() {
    let fs = Btrfs::new();
    fs.subvolume("sv");
    fs.write("f", b"data");
    fs.write("sv/g", b"data");
    fs.write("bind-target", b"");
    // Bind-mount f over bind-target: same inode, different mount.
    run(
        "mount",
        &[
            "--bind",
            fs.path("f").to_str().unwrap(),
            fs.path("bind-target").to_str().unwrap(),
        ],
    );

    let [f, g, bound] = ["f", "sv/g", "bind-target"].map(|p| statx(fs.open(p).as_fd()).unwrap());
    let root = statx(fs.root_fd()).unwrap();
    let tmp = statx(std::fs::File::open("/tmp").unwrap().as_fd()).unwrap();

    assert_eq!(
        (f.file_type, f.size, f.subvol),
        (FileType::RegularFile, 4, Some(5))
    );
    assert_eq!(g.subvol, statx(fs.open("sv").as_fd()).unwrap().subvol);
    assert_ne!(g.subvol, Some(5));
    // Subvolumes don't change the mount; bind mounts do.
    assert_eq!((f.mnt_id, g.mnt_id), (root.mnt_id, root.mnt_id));
    assert_eq!(bound.ino, f.ino);
    assert_ne!(bound.mnt_id, f.mnt_id);
    assert_ne!(tmp.mnt_id, root.mnt_id);
    assert_eq!(tmp.subvol, None);
    // The handle syscall reports the same unique mount id.
    assert_eq!(
        name_to_handle(fs.open("f").as_fd()).unwrap().mnt_id(),
        f.mnt_id
    );
}

#[test]
fn statx_attributes() {
    let fs = Btrfs::new();
    fs.write("f", b"data");
    fs.chattr("f", "+i");
    let st = statx(fs.open("f").as_fd()).unwrap();
    fs.chattr("f", "-i");
    assert!(st.attributes_mask.contains(StatxAttributes::IMMUTABLE));
    assert!(st.attributes.contains(StatxAttributes::IMMUTABLE));
}

#[test]
fn statx_on_o_path_fd() {
    let fs = Btrfs::new();
    std::os::unix::fs::symlink("nowhere", fs.path("link")).unwrap();
    let fd = openat2(
        fs.root_fd(),
        "link",
        OFlags::PATH | OFlags::NOFOLLOW,
        ResolveFlags::empty(),
    )
    .unwrap();
    assert_eq!(statx(fd.as_fd()).unwrap().file_type, FileType::Symlink);
}

#[test]
fn openat2_resolve_flags() {
    let fs = Btrfs::new();
    fs.mkdir("dir");
    fs.write("dir/f", b"data");
    std::os::unix::fs::symlink("dir", fs.path("dirlink")).unwrap();
    std::os::unix::fs::symlink("dir/f", fs.path("filelink")).unwrap();
    fs.mkdir("mnt");
    run(
        "mount",
        &[
            "--bind",
            fs.path("dir").to_str().unwrap(),
            fs.path("mnt").to_str().unwrap(),
        ],
    );
    let root = fs.root_fd();
    let pin = OFlags::PATH | OFlags::NOFOLLOW;
    let strict = ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS | ResolveFlags::NO_XDEV;

    // A symlink on the way is refused.
    assert_eq!(
        openat2(root, "dirlink/f", pin, strict).err(),
        Some(Errno::LOOP)
    );
    // A trailing symlink is refused for a real open...
    assert_eq!(
        openat2(root, "filelink", OFlags::RDONLY, strict).err(),
        Some(Errno::LOOP)
    );
    // ...but with O_PATH | O_NOFOLLOW the link itself is pinned, not followed.
    let pinned = openat2(root, "filelink", pin, strict).unwrap();
    assert_eq!(statx(pinned.as_fd()).unwrap().file_type, FileType::Symlink);
    // Crossing into the bind mount is refused.
    assert_eq!(openat2(root, "mnt/f", pin, strict).err(), Some(Errno::XDEV));
    assert_eq!(openat2(root, "mnt", pin, strict).err(), Some(Errno::XDEV));
    // Plain names resolve.
    let dir = openat2(root, "dir", pin, strict).unwrap();
    let f = openat2(dir.as_fd(), "f", pin, strict).unwrap();
    assert_eq!(statx(f.as_fd()).unwrap().size, 4);
}

#[test]
fn openat2_directory() {
    let fs = Btrfs::new();
    fs.mkdir("dir");
    fs.write("f", b"data");
    let root = fs.root_fd();
    let dir = openat2(
        root,
        "dir",
        OFlags::RDONLY | OFlags::DIRECTORY,
        ResolveFlags::empty(),
    );
    assert_eq!(
        statx(dir.unwrap().as_fd()).unwrap().file_type,
        FileType::Directory
    );
    // O_DIRECTORY fails on a non-directory before any open handler runs.
    let f = openat2(
        root,
        "f",
        OFlags::RDONLY | OFlags::DIRECTORY,
        ResolveFlags::empty(),
    );
    assert_eq!(f.err(), Some(Errno::NOTDIR));
}

/// Opens never write: O_TRUNC would truncate even a read-only open, and is
/// refused before the syscall.
#[test]
fn opens_refuse_writing_flags() {
    let fs = Btrfs::new();
    fs.write("f", b"data");
    let handle = name_to_handle(fs.open("f").as_fd()).unwrap();
    let root = fs.root_fd();
    let writing = [
        OFlags::WRONLY,
        OFlags::RDWR,
        OFlags::RDONLY | OFlags::TRUNC,
        OFlags::RDONLY | OFlags::CREATE,
        OFlags::TMPFILE,
    ];
    for flags in writing {
        let via_openat2 =
            std::panic::catch_unwind(|| openat2(root, "f", flags, ResolveFlags::empty()));
        assert!(via_openat2.is_err(), "openat2 {flags:?}");
        let via_handle = std::panic::catch_unwind(|| open_by_handle(root, &handle, flags));
        assert!(via_handle.is_err(), "open_by_handle {flags:?}");
    }
    assert_eq!(statx(fs.open("f").as_fd()).unwrap().size, 4);
}

#[test]
fn handle_round_trip() {
    let fs = Btrfs::new();
    fs.subvolume("sv");
    let data = random_bytes(1, BLOCK_USIZE);
    fs.write("sv/f", &data);
    let st = statx(fs.open("sv/f").as_fd()).unwrap();
    // Pinned with O_PATH, as the walk will.
    let pinned = openat2(fs.root_fd(), "sv/f", OFlags::PATH, ResolveFlags::empty()).unwrap();
    let handle = name_to_handle(pinned.as_fd()).unwrap();

    let fid = handle.btrfs_fid().unwrap();
    assert_eq!((fid.root, fid.ino), (st.subvol.unwrap(), st.ino));

    // The mount fd is the top-level subvolume; the handle names sv itself.
    let reopened = open_by_handle(fs.root_fd(), &handle, OFlags::RDONLY).unwrap();
    assert_eq!(statx(reopened.as_fd()).unwrap().ino, st.ino);
    let mut content = Vec::new();
    std::fs::File::from(reopened)
        .read_to_end(&mut content)
        .unwrap();
    assert_eq!(content, data);
}

#[test]
fn handle_of_deleted_file_is_stale() {
    let fs = Btrfs::new();
    // A child that inherits an fd of the file would keep it alive.
    let handle = without_spawning(|| {
        fs.write("f", b"data");
        name_to_handle(fs.open("f").as_fd()).unwrap()
    });
    std::fs::remove_file(fs.path("f")).unwrap();
    fs.sync();
    assert_eq!(
        open_by_handle(fs.root_fd(), &handle, OFlags::RDONLY).err(),
        Some(Errno::STALE)
    );
}

#[test]
fn unprivileged_handles() {
    let fs = Btrfs::new();
    fs.write("f", b"data");
    let f = fs.open("f");
    let root = fs.root_fd();
    let (encoded, opened) = as_user(USER, USER, || {
        let handle = name_to_handle(f.as_fd());
        let opened = handle.map(|h| open_by_handle(root, &h, OFlags::RDONLY).err());
        (handle.is_ok(), opened)
    });
    assert!(encoded, "encoding a handle is unprivileged");
    assert_eq!(opened.unwrap(), Some(Errno::PERM));
}

#[test]
#[should_panic(expected = "not on the handle's mount")]
fn handle_from_another_mount_panics() {
    let fs = Btrfs::new();
    let other = Btrfs::new();
    fs.write("f", b"data");
    let handle = name_to_handle(fs.open("f").as_fd()).unwrap();
    let _ = open_by_handle(other.root_fd(), &handle, OFlags::RDONLY);
}

#[test]
fn inode_flags_nocow_immutable_append() {
    let fs = Btrfs::new();
    for name in ["nocow", "immutable", "append", "plain"] {
        fs.write(name, b"");
    }
    fs.chattr("nocow", "+C");
    fs.chattr("immutable", "+i");
    fs.chattr("append", "+a");
    let flags = |name| inode_flags(fs.open(name).as_fd()).unwrap();
    let (nocow, immutable, append, plain) = (
        flags("nocow"),
        flags("immutable"),
        flags("append"),
        flags("plain"),
    );
    fs.chattr("immutable", "-i");
    fs.chattr("append", "-a");
    assert!(nocow.contains(IFlags::NOCOW));
    assert!(immutable.contains(IFlags::IMMUTABLE));
    assert!(append.contains(IFlags::APPEND));
    assert_eq!(plain, IFlags::empty());
}

#[test]
fn ioctls_refuse_o_path_fds() {
    let fs = Btrfs::new();
    fs.write("f", b"data");
    let pinned = openat2(fs.root_fd(), "f", OFlags::PATH, ResolveFlags::empty()).unwrap();
    assert_eq!(inode_flags(pinned.as_fd()).err(), Some(Errno::BADF));
    assert_eq!(
        clarified::sys::fs_info(pinned.as_fd()).err(),
        Some(Errno::BADF)
    );
}
