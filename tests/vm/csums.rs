use std::io::Write;
use std::os::fd::{AsFd, BorrowedFd};
use std::process::{Command, Stdio};

use clarified::sys::{CsumRangeKind, Errno, fs_info, get_csums, get_csums_with_buffer};

use crate::fixture::{
    self, BLOCK, BLOCK_USIZE, Btrfs, Config, USER, as_user, compressible_bytes, random_bytes,
};

/// A GET_CSUMS range with its csums copied out.
#[derive(Debug, PartialEq, Eq)]
struct Range {
    offset: u64,
    length: u64,
    kind: CsumRangeKind,
    csums: Vec<Vec<u8>>,
}

fn ranges_with_buffer(fd: BorrowedFd<'_>, offset: u64, length: u64, buffer: usize) -> Vec<Range> {
    let mut iter =
        get_csums_with_buffer(fd, &fs_info(fd).unwrap(), offset, length, buffer).unwrap();
    let mut out = Vec::new();
    while let Some(r) = iter.next().unwrap() {
        let csums = r.csums().map(<[u8]>::to_vec).collect();
        out.push(Range {
            offset: r.offset,
            length: r.length,
            kind: r.kind,
            csums,
        });
    }
    out
}

fn ranges(fd: BorrowedFd<'_>, offset: u64, length: u64) -> Vec<Range> {
    ranges_with_buffer(fd, offset, length, 256 << 10)
}

/// (offset, length, kind) of each range, ignoring csum values.
fn layout(ranges: &[Range]) -> Vec<(u64, u64, CsumRangeKind)> {
    ranges
        .iter()
        .map(|r| (r.offset, r.length, r.kind))
        .collect()
}

/// CRC-32C (Castagnoli). btrfs stores `~crc32c(~0, data)` little endian
/// (fs/btrfs/fs.c:48), which is the standard CRC-32C.
fn crc32c(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0x82F6_3B78
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// A hash computed by a coreutils command reading `data` on stdin.
fn coreutils_hash(program: &str, args: &[&str], data: &[u8]) -> Vec<u8> {
    let mut child = fixture::spawn(
        Command::new(program)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped()),
    )
    .unwrap();
    child.stdin.take().unwrap().write_all(data).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let hex = String::from_utf8(output.stdout).unwrap();
    let hex = hex.split_whitespace().next().unwrap();
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn crc32c_reference() {
    assert_eq!(crc32c(b"123456789"), 0xE306_9283);
}

#[test]
fn csum_values_match_independent_implementations() {
    let data = random_bytes(1, 3 * BLOCK_USIZE);
    let blocks: Vec<&[u8]> = data.chunks(BLOCK_USIZE).collect();
    type Reference = fn(&[u8]) -> Vec<u8>;
    let cases: [(&str, Reference); 3] = [
        ("crc32c", |b| crc32c(b).to_le_bytes().to_vec()),
        ("sha256", |b| coreutils_hash("sha256sum", &[], b)),
        ("blake2", |b| coreutils_hash("b2sum", &["-l", "256"], b)),
    ];
    for (csum, reference) in cases {
        let fs = Btrfs::with(Config {
            csum,
            ..Config::default()
        });
        fs.write("f", &data);
        let got = ranges(fs.open("f").as_fd(), 0, 3 * BLOCK);
        let expected: Vec<Vec<u8>> = blocks.iter().map(|b| reference(b)).collect();
        assert_eq!(
            layout(&got),
            [(0, 3 * BLOCK, CsumRangeKind::Csums)],
            "{csum}"
        );
        assert_eq!(got[0].csums, expected, "{csum}");
    }
}

#[test]
fn holes_and_eof() {
    let fs = Btrfs::new();
    fs.write_at("f", 0, &random_bytes(1, BLOCK_USIZE));
    fs.write_at("f", 2 * BLOCK, &random_bytes(2, BLOCK_USIZE));
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(fs.path("f"))
        .unwrap();
    file.set_len(5 * BLOCK).unwrap();
    use CsumRangeKind::*;
    let expected = [
        (0, BLOCK, Csums),
        (BLOCK, BLOCK, Zeroed),
        (2 * BLOCK, BLOCK, Csums),
        // Implicit hole up to EOF, then the request past EOF: one range.
        (3 * BLOCK, 5 * BLOCK, Zeroed),
    ];
    assert_eq!(
        layout(&ranges(fs.open("f").as_fd(), 0, 8 * BLOCK)),
        expected
    );
}

#[test]
fn eof_block_csum_covers_zero_padding() {
    let fs = Btrfs::new();
    let data = random_bytes(3, BLOCK_USIZE + 100);
    fs.write("f", &data);
    let got = ranges(fs.open("f").as_fd(), 0, 2 * BLOCK);
    assert_eq!(layout(&got), [(0, 2 * BLOCK, CsumRangeKind::Csums)]);
    let mut padded = data[BLOCK_USIZE..].to_vec();
    padded.resize(BLOCK_USIZE, 0);
    assert_eq!(got[0].csums[1], crc32c(&padded).to_le_bytes());
}

#[test]
fn prealloc_is_zeroed() {
    let fs = Btrfs::new();
    fs.fallocate("f", 0, 4 * BLOCK, false);
    fs.write_at("f", BLOCK, &random_bytes(1, BLOCK_USIZE));
    use CsumRangeKind::*;
    let expected = [
        (0, BLOCK, Zeroed),
        (BLOCK, BLOCK, Csums),
        (2 * BLOCK, 2 * BLOCK, Zeroed),
    ];
    assert_eq!(
        layout(&ranges(fs.open("f").as_fd(), 0, 4 * BLOCK)),
        expected
    );
}

#[test]
fn inline() {
    let fs = Btrfs::new();
    fs.write("f", &random_bytes(1, 100));
    let expected = [(
        0,
        BLOCK,
        CsumRangeKind::Inline {
            compressed: false,
            encrypted: false,
        },
    )];
    assert_eq!(layout(&ranges(fs.open("f").as_fd(), 0, BLOCK)), expected);
}

#[test]
fn nodatasum() {
    let fs = Btrfs::new();
    fs.write("f", b"");
    fs.chattr("f", "+C");
    fs.write_at("f", 0, &random_bytes(1, 4 * BLOCK_USIZE));
    // One range for the whole request, regardless of layout (ioctl.c:5275).
    let expected = [(0, 8 * BLOCK, CsumRangeKind::NoDataSum)];
    assert_eq!(
        layout(&ranges(fs.open("f").as_fd(), 0, 8 * BLOCK)),
        expected
    );
}

#[test]
fn nodatasum_mount_option_without_nocow() {
    let fs = Btrfs::with(Config {
        mount_options: vec!["nodatasum"],
        ..Config::default()
    });
    fs.write("f", &random_bytes(1, 2 * BLOCK_USIZE));
    let flags = clarified::sys::inode_flags(fs.open("f").as_fd()).unwrap();
    assert!(!flags.contains(rustix::fs::IFlags::NOCOW));
    let expected = [(0, 2 * BLOCK, CsumRangeKind::NoDataSum)];
    assert_eq!(
        layout(&ranges(fs.open("f").as_fd(), 0, 2 * BLOCK)),
        expected
    );
}

#[test]
fn compressed() {
    let fs = Btrfs::with(Config {
        mount_options: vec!["compress-force=zstd"],
        ..Config::default()
    });
    fs.write("big", &compressible_bytes(32 * BLOCK_USIZE));
    fs.write("small", &compressible_bytes(1000));
    use CsumRangeKind::*;
    let big = [(
        0,
        32 * BLOCK,
        Encoded {
            compressed: true,
            encrypted: false,
        },
    )];
    assert_eq!(layout(&ranges(fs.open("big").as_fd(), 0, 32 * BLOCK)), big);
    let small = [(
        0,
        BLOCK,
        Inline {
            compressed: true,
            encrypted: false,
        },
    )];
    assert_eq!(layout(&ranges(fs.open("small").as_fd(), 0, BLOCK)), small);
}

#[test]
fn resumes_across_partial_buffers() {
    let fs = Btrfs::new();
    for i in (0..64).step_by(2) {
        fs.write_at("f", i * BLOCK, &random_bytes(i, BLOCK_USIZE));
    }
    let file = fs.open("f");
    let whole = ranges(file.as_fd(), 0, 64 * BLOCK);
    assert_eq!(whole.len(), 64);
    // Buffer sizes from below the minimum (one entry, one csum) up: every
    // call returns a partial result, and the iterator resumes.
    for buffer in [0, 28, 29, 52, 100, 1000] {
        assert_eq!(
            ranges_with_buffer(file.as_fd(), 0, 64 * BLOCK, buffer),
            whole,
            "{buffer}"
        );
    }
}

#[test]
fn starts_mid_extent() {
    let fs = Btrfs::new();
    let data = random_bytes(1, 8 * BLOCK_USIZE);
    fs.write("f", &data);
    let whole = ranges(fs.open("f").as_fd(), 0, 8 * BLOCK);
    let part = ranges(fs.open("f").as_fd(), 3 * BLOCK, 2 * BLOCK);
    assert_eq!(
        layout(&part),
        [(3 * BLOCK, 2 * BLOCK, CsumRangeKind::Csums)]
    );
    assert_eq!(part[0].csums, whole[0].csums[3..5]);
}

#[test]
fn sees_unflushed_writes() {
    let fs = Btrfs::new();
    let mut file = std::fs::File::create(fs.path("f")).unwrap();
    file.write_all(&random_bytes(1, 2 * BLOCK_USIZE)).unwrap();
    // No fsync: GET_CSUMS waits for writeback of the range itself.
    let expected = [(0, 2 * BLOCK, CsumRangeKind::Csums)];
    assert_eq!(
        layout(&ranges(fs.open("f").as_fd(), 0, 2 * BLOCK)),
        expected
    );
}

#[test]
fn unprivileged() {
    let fs = Btrfs::new();
    fs.write("f", &random_bytes(1, BLOCK_USIZE));
    let file = fs.open("f");
    let got = as_user(USER, USER, || ranges(file.as_fd(), 0, BLOCK));
    assert_eq!(layout(&got), [(0, BLOCK, CsumRangeKind::Csums)]);
}

#[test]
fn errors() {
    let fs = Btrfs::new();
    let dir = fs.open(".");
    assert_eq!(
        get_csums(dir.as_fd(), 0, BLOCK).unwrap().next().err(),
        Some(Errno::INVAL)
    );
    fs.write("f", b"x");
    let write_only = std::fs::OpenOptions::new()
        .write(true)
        .open(fs.path("f"))
        .unwrap();
    assert_eq!(
        get_csums(write_only.as_fd(), 0, BLOCK)
            .unwrap()
            .next()
            .err(),
        Some(Errno::BADF)
    );
}

#[test]
#[should_panic(expected = "not aligned")]
fn unaligned_panics() {
    let fs = Btrfs::new();
    fs.write("f", b"x");
    let _ = get_csums(fs.open("f").as_fd(), 0, 100);
}
