//! Userspace native checksums compared byte for byte with GET_CSUMS.

use std::fs::{self, File, OpenOptions};
use std::os::fd::AsFd;

use clarified::csum::compute;
use clarified::sys::{CsumRangeKind, CsumType, fs_info, get_csums};

use crate::fixture::{Btrfs, Config, random_bytes};

/// `sectors` includes the entire on-disk EOF sector, even past the file size.
fn assert_csums(file: &File, sectors: &[u8]) -> Vec<Vec<u8>> {
    let info = fs_info(file.as_fd()).unwrap();
    let sector_size = info.sectorsize as usize;
    assert!(sectors.len().is_multiple_of(sector_size));
    let mut ranges = get_csums(file.as_fd(), 0, sectors.len() as u64).unwrap();
    let mut offset = 0;
    let mut stored = Vec::new();
    while let Some(range) = ranges.next().unwrap() {
        assert_eq!(range.kind, CsumRangeKind::Csums);
        assert_eq!(range.offset, offset as u64);
        for csum in range.csums() {
            let data = &sectors[offset..offset + sector_size];
            let computed = compute(info.csum_type, data).unwrap();
            assert_eq!(computed.as_bytes().len(), usize::from(info.csum_size));
            assert_eq!(computed.as_bytes(), csum, "{info:?}, offset {offset}");
            stored.push(csum.to_vec());
            offset += sector_size;
        }
        assert_eq!(offset as u64, range.offset + range.length);
    }
    assert_eq!(offset, sectors.len());
    stored
}

fn cross_check(csum: &'static str, expected_type: CsumType) {
    let fs = Btrfs::with(Config {
        csum,
        ..Config::default()
    });
    let info = fs_info(fs.root_fd()).unwrap();
    assert_eq!(info.csum_type, expected_type);
    let sector_size = info.sectorsize as usize;

    // Actual written zeros, not holes or preallocation. Several independent
    // random sectors catch accidental reuse of state between computations.
    let mut sectors = random_bytes(71, 19 * sector_size);
    for index in [0, 7, 18] {
        sectors[index * sector_size..(index + 1) * sector_size].fill(0);
    }
    fs.write("blocks", &sectors);
    assert_csums(&fs.open("blocks"), &sectors);

    // More than one sector prevents an inline extent. Freshly written EOF
    // sectors cover file bytes followed by zero padding to the sector end.
    for tail_len in [1, 100, sector_size - 1] {
        for zero_tail in [false, true] {
            let mut data = random_bytes(72, sector_size + tail_len);
            if zero_tail {
                data[sector_size..].fill(0);
            }
            fs.write("partial", &data);
            let short = compute(info.csum_type, &data[sector_size..]).unwrap();
            data.resize(2 * sector_size, 0);
            let stored = assert_csums(&fs.open("partial"), &data);
            assert_ne!(stored[1], short.as_bytes(), "{csum}, tail {tail_len}");
        }
    }

    // Shrinking a persisted regular extent keeps its final sector intact on
    // disk. Its checksum can therefore cover nonzero bytes beyond current EOF.
    let original = random_bytes(73, 2 * sector_size);
    fs.write("truncated", &original);
    fs.sync();
    let before = assert_csums(&fs.open("truncated"), &original);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(fs.path("truncated"))
        .unwrap();
    let short_len = sector_size + 100;
    file.set_len(short_len as u64).unwrap();
    fs.sync();
    assert_eq!(
        fs::read(fs.path("truncated")).unwrap(),
        original[..short_len]
    );
    assert_eq!(assert_csums(&file, &original), before);

    // Same readable bytes, different stored EOF checksum: the fingerprint
    // must read the partial block instead of trusting GET_CSUMS for it.
    fs.write("fresh", &original[..short_len]);
    let mut padded = original.clone();
    padded[short_len..].fill(0);
    let fresh = assert_csums(&fs.open("fresh"), &padded);
    assert_eq!(before[0], fresh[0]);
    assert_ne!(before[1], fresh[1]);

    // Writing even the same byte dirties that sector; writeback zeros its
    // tail and replaces the checksum with the zero-padded one.
    fs.write_at(
        "truncated",
        (short_len - 1) as u64,
        &original[short_len - 1..short_len],
    );
    assert_eq!(assert_csums(&file, &padded), fresh);
}

#[test]
fn crc32c() {
    cross_check("crc32c", CsumType::Crc32c);
}

#[test]
fn xxhash() {
    cross_check("xxhash", CsumType::XxHash64);
}

#[test]
fn sha256() {
    cross_check("sha256", CsumType::Sha256);
}

#[test]
fn blake2() {
    cross_check("blake2", CsumType::Blake2b);
}
