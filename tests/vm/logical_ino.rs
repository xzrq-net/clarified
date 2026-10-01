use std::io::Write;
use std::os::fd::{AsFd, BorrowedFd};

use clarified::sys::{Errno, ExtentRef, FileExtentKind, LogicalIno, fiemap, logical_ino_v2, statx};

use crate::fixture::{BLOCK, BLOCK_USIZE, Btrfs, Config, USER, as_user, random_bytes};
use crate::tree_search::file_extents;

/// disk_bytenr of the regular extent mapped at file offset 0.
fn first_bytenr(fd: BorrowedFd<'_>) -> u64 {
    let (offset, item) = file_extents(fd)[0];
    assert_eq!(offset, 0);
    let FileExtentKind::Regular(ptr) = item.kind else {
        panic!("{item:?}")
    };
    ptr.disk_bytenr
}

fn complete(result: LogicalIno) -> Vec<ExtentRef> {
    let LogicalIno::Complete(mut refs) = result else {
        panic!("{result:?}")
    };
    refs.sort();
    refs
}

#[test]
fn ignore_offset_lists_snapshot_refs() {
    let fs = Btrfs::new();
    fs.subvolume("sv");
    fs.write("sv/f", &random_bytes(1, 4 * BLOCK_USIZE));
    fs.snapshot("sv", "snap", true);
    fs.sync();
    let (f, snap_f) = (fs.open("sv/f"), fs.open("snap/f"));
    let st = statx(f.as_fd()).unwrap();
    let snap_root = statx(snap_f.as_fd()).unwrap().subvol.unwrap();

    let refs = complete(logical_ino_v2(fs.root_fd(), first_bytenr(f.as_fd()), true).unwrap());
    let expected = [
        ExtentRef {
            root: st.subvol.unwrap(),
            inode: st.ino,
            offset: 0,
        },
        ExtentRef {
            root: snap_root,
            inode: st.ino,
            offset: 0,
        },
    ];
    assert_eq!(refs, expected);
}

/// More references than the first 4 KiB buffer holds: the wrapper asks
/// again with room for all of them.
#[test]
fn grows_the_buffer_for_many_refs() {
    let fs = Btrfs::new();
    fs.write("a", &random_bytes(1, BLOCK_USIZE));
    let copies = 300;
    for i in 0..copies {
        fs.reflink("a", &format!("copy{i}"));
    }
    fs.sync();
    let bytenr = first_bytenr(fs.open("a").as_fd());
    let refs = complete(logical_ino_v2(fs.root_fd(), bytenr, true).unwrap());
    assert_eq!(refs.len(), copies + 1);
}

/// Overwriting the middle of an extent leaves two references to it at
/// different offsets; without IGNORE_OFFSET only the one covering the
/// queried byte is listed, keyed by that byte's file offset.
#[test]
fn offsets_with_and_without_ignore_offset() {
    let fs = Btrfs::new();
    fs.write("f", &random_bytes(1, 4 * BLOCK_USIZE));
    fs.sync();
    let f = fs.open("f");
    let ino = statx(f.as_fd()).unwrap().ino;
    let bytenr = first_bytenr(f.as_fd());
    fs.write_at("f", 2 * BLOCK, &random_bytes(2, BLOCK_USIZE));
    fs.sync();

    let at = |offset| ExtentRef {
        root: 5,
        inode: ino,
        offset,
    };
    let all = complete(logical_ino_v2(fs.root_fd(), bytenr, true).unwrap());
    assert_eq!(all, [at(0), at(3 * BLOCK)]);
    let covering = complete(logical_ino_v2(fs.root_fd(), bytenr + 3 * BLOCK + 10, false).unwrap());
    assert_eq!(covering, [at(3 * BLOCK + 10)]);
    // The overwritten block is still allocated but unreferenced: an empty
    // census, not ENOENT.
    let none = complete(logical_ino_v2(fs.root_fd(), bytenr + 2 * BLOCK, false).unwrap());
    assert_eq!(none, []);
}

#[test]
fn unallocated_address_is_enoent() {
    let fs = Btrfs::new();
    assert_eq!(
        logical_ino_v2(fs.root_fd(), 1 << 40, true),
        Err(Errno::NOENT)
    );
}

/// Before the transaction commits, a fresh extent's item is still a delayed
/// ref: LOGICAL_INO can't see it yet.
#[test]
fn uncommitted_extent_is_enoent() {
    // The commit interval (default 30 s) is the only thing that would commit
    // during this test; push it out of reach.
    let fs = Btrfs::with(Config {
        mount_options: vec!["commit=300"],
        ..Config::default()
    });
    let mut file = std::fs::File::create(fs.path("f")).unwrap();
    file.write_all(&random_bytes(1, 4 * BLOCK_USIZE)).unwrap();
    file.sync_all().unwrap(); // log tree only, no commit
    let bytenr = fiemap(file.as_fd(), 0, u64::MAX).unwrap()[0].physical;
    assert_eq!(
        logical_ino_v2(fs.root_fd(), bytenr, true),
        Err(Errno::NOENT)
    );
    fs.sync();
    assert_eq!(
        complete(logical_ino_v2(fs.root_fd(), bytenr, true).unwrap()).len(),
        1
    );
}

#[test]
fn unprivileged_is_eperm() {
    let fs = Btrfs::new();
    fs.write("f", &random_bytes(1, BLOCK_USIZE));
    fs.sync();
    let bytenr = first_bytenr(fs.open("f").as_fd());
    let root = fs.root_fd();
    let result = as_user(USER, USER, || logical_ino_v2(root, bytenr, true));
    assert_eq!(result, Err(Errno::PERM));
}
