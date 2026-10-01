use std::io::Write;
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::FileExt;

use clarified::sys::uapi::{FIEMAP_FLAG_SYNC, FS_IOC_FIEMAP, Fiemap};
use clarified::sys::{DedupeDest, DedupeStatus, FiemapFlags, dedupe_range, fiemap};

use crate::fixture::{
    BLOCK, BLOCK_USIZE, Btrfs, Config, USER, as_user, compressible_bytes, random_bytes,
};

#[test]
fn shared_after_reflink() {
    let fs = Btrfs::new();
    fs.write("a", &random_bytes(1, 16 * BLOCK_USIZE));
    let before = fiemap(fs.open("a").as_fd(), 0, u64::MAX).unwrap();
    assert_eq!(before.len(), 1);
    assert!(!before[0].flags.contains(FiemapFlags::SHARED));
    assert!(before[0].flags.contains(FiemapFlags::LAST));

    fs.reflink("a", "b");
    for name in ["a", "b"] {
        let after = fiemap(fs.open(name).as_fd(), 0, u64::MAX).unwrap();
        assert_eq!(after.len(), 1, "{name}");
        assert!(after[0].flags.contains(FiemapFlags::SHARED), "{name}");
        assert_eq!(after[0].physical, before[0].physical, "{name}");
    }
}

#[test]
fn many_extents_one_snapshot() {
    let fs = Btrfs::new();
    let count = 300;
    for i in 0..count {
        fs.write_at("f", 2 * i * BLOCK, &random_bytes(i, BLOCK_USIZE));
    }
    let extents = fiemap(fs.open("f").as_fd(), 0, u64::MAX).unwrap();
    let logical: Vec<u64> = extents.iter().map(|e| e.logical).collect();
    assert_eq!(
        logical,
        (0..count).map(|i| 2 * i * BLOCK).collect::<Vec<_>>()
    );
    assert!(extents.iter().all(|e| e.length == BLOCK));
    assert!(extents.last().unwrap().flags.contains(FiemapFlags::LAST));
}

#[test]
fn range_starting_mid_extent_is_not_clipped() {
    let fs = Btrfs::new();
    fs.write("f", &random_bytes(1, 8 * BLOCK_USIZE));
    let extents = fiemap(fs.open("f").as_fd(), 3 * BLOCK, BLOCK).unwrap();
    assert_eq!(extents.len(), 1);
    assert_eq!((extents[0].logical, extents[0].length), (0, 8 * BLOCK));
}

#[test]
fn sync_flag_resolves_delalloc() {
    let fs = Btrfs::new();
    let mut file = std::fs::File::create(fs.path("f")).unwrap();
    file.write_all(&random_bytes(1, 4 * BLOCK_USIZE)).unwrap();
    let extents = fiemap(file.as_fd(), 0, u64::MAX).unwrap();
    assert_eq!(extents.len(), 1);
    assert!(!extents[0].flags.contains(FiemapFlags::DELALLOC));
}

#[test]
fn unwritten_inline_and_encoded() {
    let fs = Btrfs::with(Config {
        mount_options: vec!["compress-force=zstd"],
        ..Config::default()
    });
    fs.fallocate("prealloc", 0, 4 * BLOCK, true);
    fs.write("inline", b"tiny");
    fs.write("compressed", &compressible_bytes(64 * BLOCK_USIZE));
    let all_have = |name: &str, flag| {
        let extents = fiemap(fs.open(name).as_fd(), 0, u64::MAX).unwrap();
        !extents.is_empty() && extents.iter().all(|e| e.flags.contains(flag))
    };
    // Prealloc past EOF (`fallocate -k`) is reported too.
    assert!(all_have("prealloc", FiemapFlags::UNWRITTEN));
    assert!(all_have("inline", FiemapFlags::DATA_INLINE));
    assert!(all_have("compressed", FiemapFlags::ENCODED));
    // Compressed extents hold at most 128 KiB of data, so 256 KiB is two
    // extents. FIEMAP doesn't merge them: the merge test adds the *logical*
    // length to the physical address, which overshoots the compressed size.
    let compressed = fiemap(fs.open("compressed").as_fd(), 0, u64::MAX).unwrap();
    assert_eq!(compressed.len(), 2, "{compressed:?}");
    assert_eq!(compressed[0].length, 32 * BLOCK);
    assert_ne!(
        compressed[0].physical + compressed[0].length,
        compressed[1].physical
    );
}

/// FIEMAP's counting mode (fm_extent_count == 0) skips the SHARED check, so
/// it merges extents that the real call reports apart. The wrapper must then
/// retry with more room rather than return a truncated list.
#[test]
fn retries_when_counting_undercounts() {
    let fs = Btrfs::new();
    let count = 200;
    // One allocation per block, laid out back to back on disk.
    let file = std::fs::File::create(fs.path("f")).unwrap();
    let mut data = Vec::new();
    for i in 0..count {
        let block = random_bytes(i, BLOCK_USIZE);
        file.write_all_at(&block, i * BLOCK).unwrap();
        file.sync_data().unwrap();
        data.extend(block);
    }
    // Share every other allocation with another file.
    fs.write("other", &data);
    let (f, other) = (fs.open("f"), fs.open("other"));
    for i in (0..count).step_by(2) {
        let dest = DedupeDest {
            fd: other.as_fd(),
            offset: i * BLOCK,
        };
        let statuses = dedupe_range(f.as_fd(), i * BLOCK, BLOCK, &[dest]).unwrap();
        assert_eq!(statuses, [DedupeStatus::Same]);
    }

    let counted = counting_mode(&f);
    let first_capacity = counted + counted / 4 + 16;
    assert!(
        first_capacity < count as u32,
        "counted {counted}: no retry needed"
    );

    let extents = fiemap(f.as_fd(), 0, u64::MAX).unwrap();
    assert_eq!(extents.len(), count as usize);
    for (i, extent) in extents.iter().enumerate() {
        let shared = extent.flags.contains(FiemapFlags::SHARED);
        assert_eq!((extent.logical, shared), (i as u64 * BLOCK, i % 2 == 0));
    }
}

/// The raw FIEMAP extent count, as the wrapper's first call sees it.
fn counting_mode(file: &std::fs::File) -> u32 {
    let mut header = Fiemap {
        fm_length: u64::MAX,
        fm_flags: FIEMAP_FLAG_SYNC,
        ..Fiemap::default()
    };
    // SAFETY: a struct fiemap with fm_extent_count == 0 needs no extent array.
    let ret = unsafe {
        libc::ioctl(
            file.as_raw_fd(),
            FS_IOC_FIEMAP as libc::Ioctl,
            &raw mut header,
        )
    };
    assert_eq!(ret, 0);
    header.fm_mapped_extents
}

#[test]
fn unprivileged() {
    let fs = Btrfs::new();
    fs.write("a", &random_bytes(1, BLOCK_USIZE));
    fs.reflink("a", "b");
    let file = fs.open("b");
    let extents = as_user(USER, USER, || fiemap(file.as_fd(), 0, u64::MAX).unwrap());
    assert!(extents[0].flags.contains(FiemapFlags::SHARED));
}
