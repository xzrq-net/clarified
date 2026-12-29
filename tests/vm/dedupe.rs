use std::fs::File;
use std::os::fd::{AsFd, AsRawFd};

use clarified::sys::uapi::{FIDEDUPERANGE, FileDedupeRange, FileDedupeRangeInfo};
use clarified::sys::{DedupeStatus, Errno, FiemapFlags, dedupe_range, fiemap};

use crate::fixture::{BLOCK, BLOCK_USIZE, Btrfs, USER, as_user, random_bytes};

/// (logical, length, physical, shared) per FIEMAP extent.
fn extents(file: &File) -> Vec<(u64, u64, u64, bool)> {
    let extents = fiemap(file.as_fd(), 0, u64::MAX).unwrap();
    extents
        .iter()
        .map(|e| {
            (
                e.logical,
                e.length,
                e.physical,
                e.flags.contains(FiemapFlags::SHARED),
            )
        })
        .collect()
}

#[test]
fn same_differs_and_errors_of_the_destination() {
    let fs = Btrfs::new();
    let len = 32 * BLOCK;
    let data = random_bytes(1, len as usize);
    let mut other = data.clone();
    *other.last_mut().unwrap() ^= 1;
    fs.write("src", &data);
    fs.write("same", &data);
    fs.write("differs", &other);
    fs.write("short", &data[..BLOCK_USIZE]);
    let [src, same, differs, short] = ["src", "same", "differs", "short"].map(|f| fs.open(f));

    let onto = |dst: &File| dedupe_range(src.as_fd(), 0, len, dst.as_fd(), 0);
    assert_eq!(onto(&same), Ok(DedupeStatus::Same));
    assert_eq!(onto(&differs), Ok(DedupeStatus::Differs));
    // A destination range past its EOF (generic_remap_checks).
    assert_eq!(onto(&short), Ok(DedupeStatus::Failed(Errno::INVAL)));

    let src_physical = extents(&src)[0].2;
    assert_eq!(extents(&src), [(0, len, src_physical, true)]);
    assert_eq!(extents(&same), [(0, len, src_physical, true)]);
    assert!(!extents(&differs)[0].3);
}

#[test]
fn source_past_eof_fails_the_whole_call() {
    let fs = Btrfs::new();
    let data = random_bytes(1, BLOCK_USIZE);
    fs.write("src", &data);
    fs.write("dst", &data);
    let (src, dst) = (fs.open("src"), fs.open("dst"));
    let result = dedupe_range(src.as_fd(), 0, 2 * BLOCK, dst.as_fd(), 0);
    assert_eq!(result, Err(Errno::INVAL));
}

/// An unaligned length that doesn't end at the destination's EOF is rounded
/// down silently, and the kernel still reports success.
#[test]
fn unaligned_length_is_silently_shortened() {
    let fs = Btrfs::new();
    let head = random_bytes(1, 2 * BLOCK_USIZE + 100);
    let mut longer = head.clone();
    longer.extend(random_bytes(2, 2 * BLOCK_USIZE));
    fs.write("src", &head); // EOF at 2 blocks + 100 bytes
    fs.write("dst", &longer); // same first 2 blocks + 100 bytes, then more
    let (src, dst) = (fs.open("src"), fs.open("dst"));

    let len = head.len() as u64; // ends at src EOF, not at dst EOF
    let status = dedupe_range(src.as_fd(), 0, len, dst.as_fd(), 0).unwrap();
    assert_eq!(status, DedupeStatus::Same);
    // Only the two whole blocks were remapped.
    let dst_extents = extents(&dst);
    assert_eq!(dst_extents[0].0..dst_extents[0].1, 0..2 * BLOCK);
    assert!(dst_extents[0].3);
    assert!(dst_extents[1..].iter().all(|e| !e.3), "{dst_extents:?}");
}

/// The raw ABI below the wrapper: `bytes_deduped` echoes the requested
/// length even when the remap was shortened (fs/remap_range.c:559).
#[test]
fn raw_bytes_deduped_reports_requested_length() {
    #[repr(C)]
    struct Arg {
        range: FileDedupeRange,
        info: [FileDedupeRangeInfo; 1],
    }
    let fs = Btrfs::new();
    let head = random_bytes(1, 2 * BLOCK_USIZE + 100);
    let mut longer = head.clone();
    longer.extend(random_bytes(2, 2 * BLOCK_USIZE));
    fs.write("src", &head);
    fs.write("dst", &longer);
    let (src, dst) = (fs.open("src"), fs.open("dst"));

    let requested = head.len() as u64;
    let mut arg = Arg {
        range: FileDedupeRange {
            src_offset: 0,
            src_length: requested,
            dest_count: 1,
            ..Default::default()
        },
        info: [FileDedupeRangeInfo {
            dest_fd: dst.as_raw_fd().into(),
            ..Default::default()
        }],
    };
    // SAFETY: arg is a file_dedupe_range with one info, as FIDEDUPERANGE expects.
    let ret = unsafe { libc::ioctl(src.as_raw_fd(), FIDEDUPERANGE as libc::Ioctl, &raw mut arg) };
    assert_eq!(ret, 0);
    assert_eq!(arg.info[0].status, 0);
    assert_eq!(arg.info[0].bytes_deduped, requested);
    // ...while only 2 * BLOCK bytes are shared.
    let shared: u64 = extents(&dst).iter().filter(|e| e.3).map(|e| e.1).sum();
    assert_eq!(shared, 2 * BLOCK);
}

#[test]
#[should_panic(expected = "zero-length")]
fn zero_length_panics() {
    let fs = Btrfs::new();
    fs.write("src", b"x");
    fs.write("dst", b"y");
    let (src, dst) = (fs.open("src"), fs.open("dst"));
    let _ = dedupe_range(src.as_fd(), 0, 0, dst.as_fd(), 0);
}

#[test]
#[should_panic(expected = "exceeds 1 GiB")]
fn over_one_gib_panics() {
    let fs = Btrfs::new();
    fs.write("src", b"x");
    let src = fs.open("src");
    let _ = dedupe_range(src.as_fd(), 0, (1 << 30) + BLOCK, src.as_fd(), 0);
}

/// Owners may dedupe into their files through read-only fds; others get
/// EPERM (`may_dedupe_file`, fs/remap_range.c:416).
#[test]
fn unprivileged_owner_with_read_only_fd() {
    let fs = Btrfs::new();
    let data = random_bytes(1, 4 * BLOCK_USIZE);
    for name in ["src", "mine", "theirs"] {
        fs.write(name, &data);
    }
    fs.chown("src", USER, USER);
    fs.chown("mine", USER, USER);
    let [src, mine, theirs] = ["src", "mine", "theirs"].map(|f| fs.open(f));
    let statuses = as_user(USER, USER, || {
        [&mine, &theirs].map(|dst| dedupe_range(src.as_fd(), 0, 4 * BLOCK, dst.as_fd(), 0).unwrap())
    });
    assert_eq!(
        statuses,
        [DedupeStatus::Same, DedupeStatus::Failed(Errno::PERM)]
    );
}

/// Read-only subvolumes don't protect their files from dedupe
/// (fs/btrfs/reflink.c:848 skips the EROFS check for dedupe).
#[test]
fn read_only_snapshot_is_a_valid_destination() {
    let fs = Btrfs::new();
    let data = random_bytes(1, 4 * BLOCK_USIZE);
    fs.subvolume("sv");
    fs.write("sv/f", &data);
    fs.snapshot("sv", "snap", true);
    fs.write("src", &data);
    let (src, in_snapshot) = (fs.open("src"), fs.open("snap/f"));
    let status = dedupe_range(src.as_fd(), 0, 4 * BLOCK, in_snapshot.as_fd(), 0).unwrap();
    assert_eq!(status, DedupeStatus::Same);
    assert_eq!(extents(&in_snapshot)[0].2, extents(&src)[0].2);
}
