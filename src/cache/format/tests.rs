use super::*;
use crate::csum::Checksum;

const OWNER: Owner = Owner {
    fsid: [0x35; 16],
    csum_type: 0,
    sector_size: 4096,
};
const NOW: u64 = MAX_AGE * 2;

/// Two of each kind of record, the second of each `age` older than the first.
fn example(age: u64) -> Data {
    let identity = |ino| Identity {
        subvol: 256,
        ino,
        generation: 13,
    };
    let marker = ContentMarker {
        size: 8193,
        mtime: Timestamp {
            sec: -123,
            nsec: 999_999_999,
        },
        ctime: Timestamp {
            sec: 1_800_000_000,
            nsec: 3,
        },
    };
    let hashes = |blocks: &[u64]| {
        let mut hashes = BlockHashes::default();
        for &block in blocks {
            hashes.push(block, Checksum::from_stored(&[block as u8 + 1; 4]));
        }
        hashes
    };
    let mut data = Data::default();
    for (ino, last_seen, blocks) in [(42, NOW, &[5, 6][..]), (43, NOW - age, &[0, 2, 3][..])] {
        data.fingerprints.push(Seen {
            last_seen,
            value: FileFingerprint {
                identity: identity(ino),
                fingerprint: Fingerprint {
                    marker,
                    nodatasum: ino == 42,
                    digest: Digest([ino as u8; 32]),
                },
            },
        });
        data.rejections.push(Seen {
            last_seen,
            value: Rejection {
                src: identity(ino),
                src_marker: marker,
                src_offset: 0,
                dst: identity(ino + 10),
                dst_marker: marker,
                dst_offset: 4096,
                len: 4097,
            },
        });
        data.hashes.push(Seen {
            last_seen,
            value: FileHashes {
                identity: identity(ino),
                marker,
                nodatasum: ino == 43,
                hashes: hashes(blocks),
            },
        });
    }
    data
}

fn encoded(data: &Data) -> Vec<u8> {
    let mut bytes = Vec::new();
    encode(data, OWNER, &mut bytes).unwrap();
    bytes
}

/// Also when it takes many buffers, and has more in one piece than fits one.
#[test]
fn a_large_cache_reads_back_as_written() {
    let mut data = example(1);
    let mut hashes = BlockHashes::default();
    for block in 0..BUFFER as u64 {
        hashes.push(block, Checksum::from_stored(&(block as u32).to_le_bytes()));
    }
    data.hashes[0].value.hashes = hashes;
    data.fingerprints = vec![data.fingerprints[0]; 2000];
    let bytes = encoded(&data);
    assert_eq!(bytes.len(), encoded_size(&data));
    assert_eq!(decode(&bytes, OWNER), Ok(data));
}

#[test]
fn a_failed_write_is_an_error() {
    let mut room = [0; HEADER];
    let failed = encode(&example(1), OWNER, &mut &mut room[..]);
    assert_eq!(failed.unwrap_err().kind(), io::ErrorKind::WriteZero);
}

#[test]
fn a_cache_reads_back_as_written() {
    for data in [Data::default(), example(1)] {
        let bytes = encoded(&data);
        assert_eq!(bytes.len(), encoded_size(&data));
        assert_eq!(decode(&bytes, OWNER), Ok(data));
    }
}

#[test]
fn damage_is_noticed() {
    let bytes = encoded(&example(1));
    for len in 0..bytes.len() {
        assert!(decode(&bytes[..len], OWNER).is_err(), "cut to {len}");
    }
    for at in 0..bytes.len() {
        let mut damaged = bytes.clone();
        damaged[at] ^= 1;
        assert!(decode(&damaged, OWNER).is_err(), "byte {at}");
    }
}

/// A file that is whole but lies about its contents can't come from this
/// version; it must still not panic or ask for much memory.
#[test]
fn impossible_counts_are_refused() {
    let bytes = encoded(&example(1));
    for at in (HEADER - 40..HEADER).step_by(8) {
        for count in [0, 1, 3, u64::MAX / 93, u64::MAX] {
            let mut lying = bytes[..bytes.len() - TRAILER].to_vec();
            lying[at..at + 8].copy_from_slice(&count.to_le_bytes());
            lying.extend(*blake3::hash(&lying).as_bytes());
            let _ = decode(&lying, OWNER);
        }
    }
}

#[test]
fn a_cache_for_something_else_is_not_used() {
    let bytes = encoded(&example(1));
    let fsid = [0; 16];
    let other = decode(&bytes, Owner { fsid, ..OWNER });
    assert!(matches!(other, Err(Invalid::Corrupt(_))), "{other:?}");
    let csum_type = 1;
    assert_eq!(
        decode(&bytes, Owner { csum_type, ..OWNER }),
        Err(Invalid::Checksums)
    );
    let mut older = bytes;
    older[16] = 3;
    assert_eq!(decode(&older, OWNER), Err(Invalid::Version(3)));
}

#[test]
fn entries_expire_after_30_days() {
    let mut data = example(MAX_AGE);
    // From a clock that was ahead.
    data.fingerprints[0].last_seen = NOW + 5;
    let report = prepare(&mut data, NOW, MAX_FILE_BYTES);
    assert_eq!((report.expired, report.evicted), (3, 0));
    let mut kept = example(MAX_AGE);
    kept.fingerprints.truncate(1);
    kept.rejections.truncate(1);
    kept.hashes.truncate(1);
    assert_eq!(data, kept);
    let mut data = example(MAX_AGE - 1);
    assert_eq!(prepare(&mut data, NOW, MAX_FILE_BYTES).expired, 0);
}

/// Over the limit, fingerprints go first and rejections last, oldest first.
#[test]
fn the_oldest_entries_make_room() {
    let whole = encoded_size(&example(1));
    let left = |limit| {
        let mut data = example(1);
        let report = prepare(&mut data, NOW, limit);
        assert!(encoded_size(&data) <= limit);
        let counts = [
            data.fingerprints.len(),
            data.hashes.len(),
            data.rejections.len(),
        ];
        assert_eq!(report.evicted, 6 - counts.iter().sum::<usize>());
        counts
    };
    assert_eq!(left(whole), [2, 2, 2]);
    assert_eq!(left(whole - 1), [1, 2, 2]);
    let rejections = 2 * REJECTION;
    let bare = HEADER + TRAILER;
    assert_eq!(left(whole - 2 * FINGERPRINT), [0, 2, 2]);
    assert_eq!(left(whole - 2 * FINGERPRINT - 1), [0, 1, 2]);
    assert_eq!(left(bare + rejections), [0, 0, 2]);
    assert_eq!(left(bare + rejections - 1), [0, 0, 1]);
    // The older of the two went.
    let mut data = example(1);
    let _ = prepare(&mut data, NOW, whole - 1);
    assert_eq!(data.fingerprints[0].last_seen, NOW);
}
