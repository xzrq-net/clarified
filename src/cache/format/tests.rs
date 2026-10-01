use super::*;
use proptest::prelude::*;

const FSID: [u8; 16] = [0x35; 16];
const NOW: u64 = MAX_AGE * 2;

fn example() -> Data {
    let src = Identity {
        subvol: 256,
        ino: 42,
        generation: 13,
    };
    let dst = Identity { ino: 43, ..src };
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
    Data {
        fingerprints: vec![Seen {
            last_seen: NOW,
            value: FileFingerprint {
                identity: src,
                fingerprint: Fingerprint {
                    marker,
                    nodatasum: true,
                    digest: Digest([0xab; 32]),
                },
            },
        }],
        rejections: vec![Seen {
            last_seen: NOW,
            value: Rejection {
                src,
                src_marker: marker,
                src_offset: 0,
                dst,
                dst_marker: marker,
                dst_offset: 4096,
                len: 4097,
            },
        }],
    }
}
fn reseal(bytes: &mut [u8]) {
    let end = bytes.len() - TRAILER;
    let hash = blake3::hash(&bytes[..end]);
    bytes[end..].copy_from_slice(hash.as_bytes());
}
fn change(original: &[u8], offset: usize, value: &[u8]) -> Vec<u8> {
    let mut changed = original.to_vec();
    changed[offset..offset + value.len()].copy_from_slice(value);
    reseal(&mut changed);
    changed
}

#[test]
fn cache_format_roundtrip_and_wire_layout() {
    let data = example();
    let bytes = encode(&data, FSID, NOW).unwrap();
    assert_eq!(bytes.len(), 357);
    assert_eq!(decode(&bytes, FSID), Ok(data));
    assert_eq!(&bytes[..16], b"CLARIFIED-CACHE\0");
    assert_eq!(&bytes[16..24], &[1, 0, 0, 0, 2, 0, 0, 0]);
    assert_eq!(&bytes[24..40], &FSID);
    assert_eq!(&bytes[40..48], &357u64.to_le_bytes());
    // One 93-byte fingerprint: explicit identity and signed timestamp bytes.
    assert_eq!(&bytes[48..56], &[1, 0, 0, 0, 1, 0, 0, 0]);
    assert_eq!(&bytes[56..64], &93u64.to_le_bytes());
    assert_eq!(&bytes[64..72], &1u64.to_le_bytes());
    assert_eq!(&bytes[80..88], &256u64.to_le_bytes());
    assert_eq!(&bytes[96..100], &13u32.to_le_bytes());
    assert_eq!(&bytes[108..116], &(-123i64).to_le_bytes());
    assert_eq!(bytes[132], 1);
    assert_eq!(&bytes[133..165], &[0xab; 32]);
    assert_eq!(&bytes[165..173], &[2, 0, 0, 0, 1, 0, 0, 0]);
    assert_eq!(&bytes[173..181], &136u64.to_le_bytes());
}

#[test]
fn cache_empty_format_and_expiry() {
    let empty = encode(&Data::default(), FSID, NOW).unwrap();
    assert_eq!(empty.len(), 128);
    assert_eq!(decode(&empty, FSID).unwrap(), Data::default());
    let mut data = example();
    let entry = data.fingerprints[0];
    let rejection = data.rejections[0];
    data.fingerprints = [0, NOW - MAX_AGE, NOW - MAX_AGE + 1, NOW, u64::MAX]
        .map(|last_seen| Seen { last_seen, ..entry })
        .to_vec();
    data.rejections = data
        .fingerprints
        .iter()
        .map(|e| Seen {
            last_seen: e.last_seen,
            ..rejection
        })
        .collect();
    let read = decode(&encode(&data, FSID, NOW).unwrap(), FSID).unwrap();
    assert_eq!(
        read.fingerprints
            .iter()
            .map(|e| e.last_seen)
            .collect::<Vec<_>>(),
        [NOW - MAX_AGE + 1, NOW, NOW]
    );
    assert_eq!(
        read.rejections
            .iter()
            .map(|e| e.last_seen)
            .collect::<Vec<_>>(),
        [NOW - MAX_AGE + 1, NOW, NOW]
    );
}

#[test]
fn cache_all_truncations_and_single_bit_corruptions() {
    let bytes = encode(&example(), FSID, NOW).unwrap();
    for end in 0..bytes.len() {
        assert!(decode(&bytes[..end], FSID).is_err(), "cut {end}");
    }
    for at in 0..bytes.len() {
        for bit in 0..8 {
            let mut corrupt = bytes.clone();
            corrupt[at] ^= 1 << bit;
            assert!(decode(&corrupt, FSID).is_err(), "byte {at} bit {bit}");
        }
    }
    let mut extra = bytes.clone();
    extra.push(0);
    assert!(decode(&extra, FSID).is_err());
}

#[test]
fn cache_rejects_resealed_bad_framing_and_values() {
    let bytes = encode(&example(), FSID, NOW).unwrap();
    for (offset, value) in [
        (20, u32::MAX.to_le_bytes().to_vec()),          // section count
        (40, u64::MAX.to_le_bytes().to_vec()),          // file size
        (56, u64::MAX.to_le_bytes().to_vec()),          // payload size
        (64, u64::MAX.to_le_bytes().to_vec()),          // record count
        (116, 1_000_000_000u32.to_le_bytes().to_vec()), // mtime nsec
        (128, u32::MAX.to_le_bytes().to_vec()),         // ctime nsec
        (132, vec![2]),                                 // boolean
        (165, 1u32.to_le_bytes().to_vec()),             // duplicate section
        (317, 0u64.to_le_bytes().to_vec()),             // empty rejection
        (317, u64::MAX.to_le_bytes().to_vec()),         // overflowing rejection
    ] {
        assert!(
            matches!(
                decode(&change(&bytes, offset, &value), FSID),
                Err(Invalid::Corrupt(_))
            ),
            "{offset}"
        );
    }
}

#[test]
fn cache_unknown_versions_sections_and_filesystems() {
    let bytes = encode(&example(), FSID, NOW).unwrap();
    assert_eq!(
        decode(&change(&bytes, 16, &2u32.to_le_bytes()), FSID),
        Err(Invalid::Version(2))
    );
    assert_eq!(
        decode(&change(&bytes, 48, &3u32.to_le_bytes()), FSID),
        Err(Invalid::Section {
            kind: 3,
            version: 1
        })
    );
    assert_eq!(
        decode(&change(&bytes, 52, &2u32.to_le_bytes()), FSID),
        Err(Invalid::Section {
            kind: 1,
            version: 2
        })
    );
    assert_eq!(decode(&bytes, [1; 16]), Err(Invalid::Filesystem));
}

#[test]
fn cache_encode_validates_records_and_budget() {
    let mut data = example();
    data.rejections[0].value.src_offset = u64::MAX;
    assert!(encode(&data, FSID, NOW).is_err());
    data = example();
    data.fingerprints[0].value.fingerprint.marker.ctime.nsec = u32::MAX;
    assert!(encode(&data, FSID, NOW).is_err());
    data = example();
    data.rejections = vec![data.rejections[0]; MAX_FILE_BYTES / REJECTION + 1];
    assert_eq!(encode(&data, FSID, NOW), Err(Invalid::TooLarge));
    let mut oversized = vec![0; MAX_FILE_BYTES + 1];
    oversized[..16].copy_from_slice(MAGIC);
    assert_eq!(decode(&oversized, FSID), Err(Invalid::TooLarge));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]
    #[test]
    fn cache_arbitrary_bytes_are_bounded(bytes in prop::collection::vec(any::<u8>(), 0..8192)) {
        let _ = decode(&bytes, FSID);
        let mut framed = encode(&example(), FSID, NOW).unwrap();
        let count = bytes.len().min(framed.len() - 16 - TRAILER);
        framed[16..16 + count].copy_from_slice(&bytes[..count]);
        reseal(&mut framed);
        let _ = decode(&framed, FSID);
    }
}
