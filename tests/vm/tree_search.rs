use std::fs::{self, File};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::PermissionsExt;

use clarified::sys::uapi::BTRFS_EXTENT_DATA_KEY;
use clarified::sys::{
    CsumRangeKind, Errno, FileExtentItem, FileExtentKind, InodeItem, Key, Tree, fiemap, get_csums,
    inode_flags, name_to_handle, statx, tree_search,
};
use clarified::walk::Attributes;

use crate::fixture::{BLOCK, BLOCK_USIZE, Btrfs, Config, USER, as_user, random_bytes, run};
use crate::walk::enable_verity;

/// The file extent items of `fd`'s inode, keyed by file offset.
pub fn file_extents(fd: BorrowedFd<'_>) -> Vec<(u64, FileExtentItem)> {
    let ino = statx(fd).unwrap().ino;
    let min = Key {
        objectid: ino,
        item_type: BTRFS_EXTENT_DATA_KEY,
        offset: 0,
    };
    let max = Key {
        offset: u64::MAX,
        ..min
    };
    let mut search = tree_search(fd, Tree::OfFd, min, max);
    let mut out = Vec::new();
    while let Some(item) = search.next().unwrap() {
        out.push((item.key.offset, FileExtentItem::parse(item.data).unwrap()));
    }
    out
}

fn kind_name(kind: &FileExtentKind) -> &'static str {
    match kind {
        FileExtentKind::Inline { .. } => "inline",
        FileExtentKind::Hole { .. } => "hole",
        FileExtentKind::Regular(_) => "regular",
        FileExtentKind::Prealloc(_) => "prealloc",
    }
}

#[test]
fn reads_file_extent_items() {
    let fs = Btrfs::new();
    fs.write_at("f", 0, &random_bytes(1, 2 * BLOCK_USIZE));
    fs.fallocate("f", 4 * BLOCK, BLOCK, false);
    fs.write("inline", b"tiny");
    fs.sync();

    let f = fs.open("f");
    let items = file_extents(f.as_fd());
    let kinds: Vec<_> = items
        .iter()
        .map(|(offset, item)| (*offset, kind_name(&item.kind)))
        .collect();
    // NO_HOLES (the mkfs default) leaves the gap at [2, 4) blocks implicit.
    assert_eq!(kinds, [(0, "regular"), (4 * BLOCK, "prealloc")]);

    let FileExtentKind::Regular(data) = items[0].1.kind else {
        unreachable!()
    };
    assert_eq!(
        (data.offset, data.num_bytes, data.disk_num_bytes),
        (0, 2 * BLOCK, 2 * BLOCK)
    );
    // FIEMAP's physical address of an uncompressed extent is its disk_bytenr.
    assert_eq!(
        fiemap(f.as_fd(), 0, BLOCK).unwrap()[0].physical,
        data.disk_bytenr
    );
    assert_eq!(items[0].1.compression, 0);

    let inline = file_extents(fs.open("inline").as_fd());
    assert_eq!(inline.len(), 1);
    assert_eq!(inline[0].1.kind, FileExtentKind::Inline { len: 4 });
}

#[test]
fn resumes_when_the_buffer_fills() {
    let fs = Btrfs::new();
    // ~85 bytes per item: 4000 items need several calls.
    let count = 4000;
    for i in 0..count {
        fs.write_at("f", 2 * i * BLOCK, &i.to_le_bytes());
    }
    fs.sync();
    let items = file_extents(fs.open("f").as_fd());
    let offsets: Vec<u64> = items.iter().map(|(offset, _)| *offset).collect();
    assert_eq!(
        offsets,
        (0..count).map(|i| 2 * i * BLOCK).collect::<Vec<_>>()
    );
}

/// An item as large as they get (an xattr that fills a 64 KiB leaf) is read
/// whole, whatever the search's steps, and the items after it as before.
#[test]
fn reads_items_of_any_size() {
    let fs = Btrfs::with(Config {
        nodesize: Some(64 << 10),
        ..Config::default()
    });
    let file = fs.write("f", b"x");
    // What a leaf has room for, less a dir item (30 bytes) and the name.
    let value = random_bytes(5, (64 << 10) - 101 - 25 - 30 - "user.big".len());
    rustix::fs::setxattr(&file, "user.big", &value, rustix::fs::XattrFlags::empty()).unwrap();
    fs.sync();
    let fd = fs.open("f");
    let ino = statx(fd.as_fd()).unwrap().ino;
    let min = Key {
        objectid: ino,
        item_type: 24, // XATTR_ITEM
        offset: 0,
    };
    let max = Key {
        item_type: 108, // EXTENT_DATA
        offset: u64::MAX,
        ..min
    };
    for step in [4 << 10, 64 << 10, usize::MAX] {
        let mut search = tree_search(fd.as_fd(), Tree::OfFd, min, max).in_steps_of(step);
        let item = search.next().unwrap().expect("the xattr item");
        assert_eq!(item.data.len(), 30 + "user.big".len() + value.len());
        assert!(item.data.ends_with(&value));
        let next = search.next().unwrap().expect("the file's extent item");
        assert_eq!(next.key.item_type, max.item_type);
        assert!(search.next().unwrap().is_none());
    }
}

#[test]
fn range_is_a_key_interval_not_a_per_field_filter() {
    let fs = Btrfs::new();
    fs.write("f", &random_bytes(1, BLOCK_USIZE));
    fs.sync();
    let root = fs.root_fd();
    let ino = statx(fs.open("f").as_fd()).unwrap().ino;
    // From (ino, 0, 0) to (ino + 1, 0, 0): every item of ino, of any type
    // and offset, even though min/max offset are both 0.
    let min = Key {
        objectid: ino,
        item_type: 0,
        offset: 0,
    };
    let max = Key {
        objectid: ino + 1,
        item_type: 0,
        offset: 0,
    };
    let mut search = tree_search(root, Tree::OfFd, min, max);
    let mut types = Vec::new();
    while let Some(item) = search.next().unwrap() {
        if item.key.objectid == ino {
            types.push(item.key.item_type);
        }
    }
    // INODE_ITEM (1), INODE_REF (12), EXTENT_DATA (108).
    assert_eq!(types, [1, 12, BTRFS_EXTENT_DATA_KEY]);
}

#[test]
fn whole_tree_by_id() {
    let fs = Btrfs::new();
    fs.subvolume("sv");
    fs.write("sv/f", &random_bytes(1, BLOCK_USIZE));
    fs.sync();
    let sv_id = statx(fs.open("sv").as_fd()).unwrap().subvol.unwrap();
    // Searched through an fd in another subvolume.
    let mut search = tree_search(fs.root_fd(), Tree::Id(sv_id), Key::MIN, Key::MAX);
    let mut keys = Vec::new();
    while let Some(item) = search.next().unwrap() {
        keys.push(item.key);
    }
    assert!(keys.windows(2).all(|w| w[0] < w[1]));
    assert!(
        keys.iter()
            .any(|k| k.objectid == 257 && k.item_type == BTRFS_EXTENT_DATA_KEY)
    );
}

/// Skipping ahead leaves out exactly the items below the key, wherever the
/// calls' buffers end.
#[test]
fn skips_to_a_key() {
    let fs = Btrfs::new();
    for i in 0..400 {
        fs.write(&format!("f{i}"), &random_bytes(i, BLOCK_USIZE));
    }
    fs.sync();
    let root = fs.root_fd();
    let mut keys = Vec::new();
    let mut search = tree_search(root, Tree::OfFd, Key::MIN, Key::MAX);
    while let Some(item) = search.next().unwrap() {
        keys.push(item.key);
    }
    assert!(keys.len() > 1200);
    let steps = [1, 2, 7, 300, keys.len() - 1];
    for (step, bytes) in steps
        .into_iter()
        .flat_map(|s| [(s, 4 << 10), (s, 64 << 10)])
    {
        let mut search = tree_search(root, Tree::OfFd, Key::MIN, Key::MAX).in_steps_of(bytes);
        let mut found = Vec::new();
        while let Some(item) = search.next().unwrap() {
            let next = found.len() * step + step;
            found.push(item.key);
            // To an item, or to where there is none; then back, which is no
            // skip at all.
            let to = keys.get(next).copied().unwrap_or(Key::MAX);
            let before = Key {
                offset: to.offset.saturating_sub(1),
                ..to
            };
            search.skip_to(if keys.contains(&before) { to } else { before });
            search.skip_to(Key::MIN);
        }
        let expected: Vec<Key> = keys.iter().copied().step_by(step).collect();
        assert_eq!(found, expected, "every {step}, {bytes} at a time");
    }
    // Past the end of the range.
    let max = keys[10];
    let mut search = tree_search(root, Tree::OfFd, Key::MIN, max);
    search.next().unwrap();
    search.skip_to(keys[11]);
    assert!(search.next().unwrap().is_none());
}

/// The inode item of `file`.
pub fn inode_item(file: &File) -> InodeItem {
    let key = Key {
        objectid: statx(file.as_fd()).unwrap().ino,
        item_type: 1, // INODE_ITEM
        offset: 0,
    };
    let mut search = tree_search(file.as_fd(), Tree::OfFd, key, key);
    let item = search.next().unwrap().expect("the inode item");
    assert!(InodeItem::parse(&item.data[..159]).is_none());
    InodeItem::parse(item.data).unwrap()
}

/// After a sync, a file's inode item says what statx and the flags ioctl do,
/// and is classified the same.
#[test]
fn inode_items_match_the_inodes() {
    let fs = Btrfs::new();
    let names = [
        "plain",
        "linked",
        "empty",
        "nocow",
        "nodatasum",
        "immutable",
        "append",
        "verity",
    ];
    for name in names {
        fs.write(name, b"");
    }
    fs.chattr("nocow", "+C");
    let datasum = |on: &str| {
        run(
            "mount",
            &["-o", &format!("remount,{on}"), fs.root().to_str().unwrap()],
        )
    };
    // Taken over from the mount when the file is created.
    datasum("nodatasum");
    fs::remove_file(fs.path("nodatasum")).unwrap();
    fs.write("nodatasum", b"");
    datasum("datasum");
    for (i, name) in (1..).zip(names).filter(|(_, name)| *name != "empty") {
        fs.write_at(name, 0, &random_bytes(i, i as usize * BLOCK_USIZE + 5));
    }
    fs.chown("plain", USER, USER + 1);
    fs::set_permissions(fs.path("plain"), fs::Permissions::from_mode(0o4751)).unwrap();
    fs::hard_link(fs.path("linked"), fs.path("link")).unwrap();
    enable_verity(&fs, "verity");
    fs.chattr("immutable", "+i");
    fs.chattr("append", "+a");
    fs.sync();
    let mut limited = Vec::new();
    for name in names {
        let file = fs.open(name);
        let stat = statx(file.as_fd()).unwrap();
        let inode = inode_item(&file);
        assert_eq!(
            (inode.size, inode.uid, inode.mtime, inode.ctime, inode.nlink),
            (stat.size, stat.uid, stat.mtime, stat.ctime, stat.nlink)
        );
        assert_eq!(inode.file_type(), stat.file_type);
        assert_eq!(inode.mode & 0o7777, u32::from(stat.mode));
        let fid = name_to_handle(file.as_fd()).unwrap().btrfs_fid().unwrap();
        assert_eq!(inode.generation as u32, fid.generation);
        let mut ranges = get_csums(file.as_fd(), 0, BLOCK).unwrap();
        let first = ranges.next().unwrap().unwrap();
        let nodatasum = first.kind == CsumRangeKind::NoDataSum;
        assert_eq!(inode.is_nodatasum(), nodatasum, "{name}");
        assert_eq!(nodatasum, matches!(name, "nocow" | "nodatasum"), "{name}");

        let by_item = Attributes::of_item(&inode);
        let flags = inode_flags(file.as_fd()).unwrap();
        assert_eq!(by_item, Attributes::of_stat(&stat, Some(flags)), "{name}");
        if by_item != Attributes::default() {
            limited.push(name);
        }
    }
    assert_eq!(limited, ["nocow", "immutable", "append", "verity"]);
    fs.chattr("immutable", "-i");
    fs.chattr("append", "-a");
}

/// The design's mode probe: a trivial search succeeds only for root.
#[test]
fn unprivileged_is_eperm() {
    let fs = Btrfs::new();
    let root = fs.root_fd();
    let result = as_user(USER, USER, || {
        tree_search(root, Tree::OfFd, Key::MIN, Key::MIN)
            .next()
            .err()
    });
    assert_eq!(result, Some(Errno::PERM));
}

#[test]
fn explicit_hole_without_no_holes() {
    let fs = Btrfs::with(Config {
        features: vec!["^no-holes"],
        ..Config::default()
    });
    fs.write_at("f", 0, &random_bytes(1, BLOCK_USIZE));
    fs.write_at("f", 3 * BLOCK, &random_bytes(2, BLOCK_USIZE));
    fs.sync();
    let items = file_extents(fs.open("f").as_fd());
    let kinds: Vec<_> = items
        .iter()
        .map(|(offset, item)| (*offset, item.kind))
        .collect();
    assert!(matches!(kinds[0], (0, FileExtentKind::Regular(_))));
    assert_eq!(
        kinds[1],
        (
            BLOCK,
            FileExtentKind::Hole {
                num_bytes: 2 * BLOCK
            }
        )
    );
    assert!(matches!(kinds[2], (off, FileExtentKind::Regular(_)) if off == 3 * BLOCK));
}
