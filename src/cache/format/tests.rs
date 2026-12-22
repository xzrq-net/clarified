use super::*;
use crate::csum::Checksum;
use proptest::prelude::*;

const FSID: Owner = Owner {
    fsid: [0x35; 16],
    csum_type: 0,
    sector_size: 4096,
};
const NOW: u64 = MAX_AGE * 2;
/// Encoded bytes of [`example`].
const EXAMPLE: usize = 469;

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
        sampling: Some(SamplingPolicy::new(8).unwrap()),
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
        hashes: Vec::new(),
        dropped_derived: false,
    }
}

fn encoded(data: &Data) -> Vec<u8> {
    let mut data = data.clone();
    let _ = prepare(&mut data, NOW, MAX_FILE_BYTES);
    encode(&data, FSID)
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
    let bytes = encoded(&data);
    assert_eq!(bytes.len(), EXAMPLE);
    assert_eq!(decode(&bytes, FSID), Ok(data));
    assert_eq!(&bytes[..16], b"CLARIFIED-CACHE\0");
    assert_eq!(&bytes[16..24], &[3, 0, 0, 0, 6, 0, 0, 0]);
    assert_eq!(&bytes[24..40], &FSID.fsid);
    assert_eq!(&bytes[40..48], &(EXAMPLE as u64).to_le_bytes());
    // What the checksum-derived records are in: crc32c, 4 KiB sectors.
    assert_eq!(&bytes[48..52], &0u32.to_le_bytes());
    assert_eq!(&bytes[52..56], &4096u32.to_le_bytes());
    // One 93-byte fingerprint: explicit identity and signed timestamp bytes.
    assert_eq!(&bytes[56..64], &[1, 0, 0, 0, 1, 0, 0, 0]);
    assert_eq!(&bytes[64..72], &93u64.to_le_bytes());
    assert_eq!(&bytes[72..80], &1u64.to_le_bytes());
    assert_eq!(&bytes[88..96], &256u64.to_le_bytes());
    assert_eq!(&bytes[104..108], &13u32.to_le_bytes());
    assert_eq!(&bytes[116..124], &(-123i64).to_le_bytes());
    assert_eq!(bytes[140], 1);
    assert_eq!(&bytes[141..173], &[0xab; 32]);
    assert_eq!(&bytes[173..181], &[2, 0, 0, 0, 1, 0, 0, 0]);
    assert_eq!(&bytes[181..189], &136u64.to_le_bytes());
    // The pinned policy.
    assert_eq!(&bytes[333..341], &[3, 0, 0, 0, 1, 0, 0, 0]);
    assert_eq!(&bytes[341..349], &8u64.to_le_bytes());
    assert_eq!(&bytes[349..357], &1u64.to_le_bytes());
    assert_eq!(&bytes[357..365], &8u64.to_le_bytes());
    // No block hashes.
    for (at, kind) in [(365, 4u8), (389, 5), (413, 6)] {
        assert_eq!(&bytes[at..at + 8], &[kind, 0, 0, 0, 1, 0, 0, 0]);
        assert_eq!(&bytes[at + 8..at + 24], &[0; 16]);
    }
}

/// `data` with block hashes of two files: one span of two blocks, and two
/// spans.
fn with_hashes(mut data: Data) -> Data {
    let fingerprint = data.fingerprints[0].value;
    for (ino, blocks) in [(42u64, &[5u64, 6][..]), (44, &[0, 2, 3][..])] {
        let mut hashes = BlockHashes::default();
        for &block in blocks {
            hashes.push(block, Checksum::from_stored(&[block as u8 + 1; 4]));
        }
        data.hashes.push(Seen {
            last_seen: NOW,
            value: FileHashes {
                identity: Identity {
                    ino,
                    ..fingerprint.identity
                },
                marker: fingerprint.fingerprint.marker,
                nodatasum: ino == 44,
                hashes,
            },
        });
    }
    data
}

#[test]
fn cache_block_hashes_roundtrip_are_checked_and_evicted_by_size() {
    let data = with_hashes(example());
    let bytes = encoded(&data);
    // Two entries, three spans, five csums.
    assert_eq!(bytes.len(), EXAMPLE + 2 * HASHES + 3 * SPAN + 5 * 4);
    assert_eq!(decode(&bytes, FSID), Ok(data.clone()));
    // The first entry: identity, marker, nodatasum, width, spans, blocks.
    assert_eq!(&bytes[373..381], &(2 * HASHES as u64).to_le_bytes());
    let entry = 389;
    assert_eq!(&bytes[entry + 8..entry + 16], &256u64.to_le_bytes());
    assert_eq!(&bytes[entry + 16..entry + 24], &42u64.to_le_bytes());
    assert_eq!(&bytes[entry + 60..entry + 62], &[0, 4]);
    assert_eq!(&bytes[entry + 62..entry + 70], &1u64.to_le_bytes());
    assert_eq!(&bytes[entry + 70..entry + 78], &2u64.to_le_bytes());
    let second = entry + HASHES;
    for (offset, value) in [
        (second + 60, 2u8), // nodatasum boolean
        (second + 61, 5),   // unsupported width
        (second + 62, 3),   // more spans than held
        (second + 70, 9),   // more blocks than held
    ] {
        assert!(
            matches!(
                decode(&change(&bytes, offset, &[value]), FSID),
                Err(Invalid::Corrupt(_))
            ),
            "{offset}"
        );
    }
    // Spans: overlapping or empty ones are corrupt.
    // Section 4's entries, then section 5's header.
    let first_span = entry + 2 * HASHES + SECTION;
    assert_eq!(
        &bytes[first_span..first_span + 16],
        &[5, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0]
    );
    let overlapping = change(&bytes, first_span + 2 * SPAN, &0u64.to_le_bytes());
    assert!(matches!(
        decode(&overlapping, FSID),
        Err(Invalid::Corrupt(_))
    ));
    // Evicted oldest first, whole: entry, spans and csums.
    let mut data = data;
    data.hashes[0].last_seen = NOW - 1;
    let full = encoded_size(&data) as usize;
    let report = prepare(&mut data, NOW, full - 1);
    assert_eq!(report.evicted, 1);
    assert_eq!(data.hashes.len(), 1);
    assert_eq!(data.hashes[0].value.identity.ino, 44);
    assert_eq!(encode(&data, FSID).len(), full - (HASHES + SPAN + 2 * 4));
}

#[test]
fn cache_empty_format_and_expiry() {
    let empty_data = Data {
        fingerprints: Vec::new(),
        rejections: Vec::new(),
        ..example()
    };
    let empty = encoded(&empty_data);
    assert_eq!(empty.len(), 240);
    assert_eq!(decode(&empty, FSID).unwrap(), empty_data);
    let unpinned = Data {
        sampling: None,
        ..empty_data
    };
    let bare = encoded(&unpinned);
    assert_eq!(bare.len(), 232);
    assert_eq!(decode(&bare, FSID).unwrap(), unpinned);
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
    let read = decode(&encoded(&data), FSID).unwrap();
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
    let bytes = encoded(&example());
    for end in 0..bytes.len() {
        let result = decode(&bytes[..end], FSID);
        if end < 16 {
            assert_eq!(result, Err(Invalid::WrongMagic));
        } else {
            assert!(matches!(result, Err(Invalid::Corrupt(_))), "cut {end}");
        }
    }
    for at in 0..bytes.len() {
        for bit in 0..8 {
            let mut corrupt = bytes.clone();
            corrupt[at] ^= 1 << bit;
            let result = decode(&corrupt, FSID);
            match at {
                0..16 => assert_eq!(result, Err(Invalid::WrongMagic)),
                16..20 => assert!(matches!(result, Err(Invalid::Older(_) | Invalid::Newer(_)))),
                _ => assert!(
                    matches!(result, Err(Invalid::Corrupt(_))),
                    "byte {at} bit {bit}: {result:?}"
                ),
            }
        }
    }
    let mut extra = bytes.clone();
    extra.push(0);
    assert!(matches!(
        decode(&extra, FSID),
        Err(Invalid::Corrupt("file length"))
    ));
}

#[test]
fn cache_rejects_resealed_bad_framing_and_values() {
    let bytes = encoded(&example());
    for (offset, value) in [
        (20, u32::MAX.to_le_bytes().to_vec()),          // section count
        (40, u64::MAX.to_le_bytes().to_vec()),          // file size
        (64, u64::MAX.to_le_bytes().to_vec()),          // payload size
        (72, u64::MAX.to_le_bytes().to_vec()),          // record count
        (124, 1_000_000_000u32.to_le_bytes().to_vec()), // mtime nsec
        (136, u32::MAX.to_le_bytes().to_vec()),         // ctime nsec
        (140, vec![2]),                                 // boolean
        (173, 1u32.to_le_bytes().to_vec()),             // duplicate section
        (325, 0u64.to_le_bytes().to_vec()),             // empty rejection
        (325, u64::MAX.to_le_bytes().to_vec()),         // overflowing rejection
        (349, 2u64.to_le_bytes().to_vec()),             // two policies
        (357, 6u64.to_le_bytes().to_vec()),             // modulus not a power of 2
        (357, 0u64.to_le_bytes().to_vec()),             // modulus zero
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
    let bytes = encoded(&example());
    // An older file is started over; a newer one is left alone.
    for (v, invalid) in [
        (VERSION - 1, Invalid::Older(VERSION - 1)),
        (VERSION + 1, Invalid::Newer(VERSION + 1)),
    ] {
        let other = decode(&change(&bytes, 16, &v.to_le_bytes()), FSID);
        assert_eq!(invalid.replaceable(), v < VERSION);
        assert_eq!(other, Err(invalid));
    }
    let older = change(&bytes, 16, &(VERSION - 1).to_le_bytes());
    let elsewhere = Owner {
        fsid: [1; 16],
        ..FSID
    };
    assert_eq!(decode(&older, elsewhere), Err(Invalid::Filesystem));
    assert_eq!(
        decode(&change(&bytes, 56, &8u32.to_le_bytes()), FSID),
        Err(Invalid::Section {
            kind: 8,
            version: 1
        })
    );
    let other = Owner {
        fsid: [1; 16],
        ..FSID
    };
    assert_eq!(decode(&bytes, other), Err(Invalid::Filesystem));
    // Another checksum algorithm or sector size (`btrfstune --csum` keeps
    // the uuid): the checksum-derived records go, the rest stay.
    let full = with_hashes(example());
    let bytes = encoded(&full);
    for owner in [
        Owner {
            csum_type: 2,
            ..FSID
        },
        Owner {
            sector_size: 16384,
            ..FSID
        },
    ] {
        let read = decode(&bytes, owner).unwrap();
        assert!(read.dropped_derived);
        assert!(read.fingerprints.is_empty());
        assert!(read.hashes.is_empty());
        assert_eq!(
            (read.rejections, read.sampling),
            (full.rejections.clone(), full.sampling)
        );
    }
}

#[test]
fn cache_save_drops_invalid_records_and_counts_them() {
    let mut data = example();
    let mut bad_file = data.fingerprints[0];
    bad_file.value.fingerprint.marker.ctime.nsec = u32::MAX;
    data.fingerprints.push(bad_file);
    let valid = data.rejections[0];
    for bad in [
        Rejection {
            src_offset: u64::MAX,
            ..valid.value
        },
        Rejection {
            len: 0,
            ..valid.value
        },
        Rejection {
            dst_marker: bad_file.value.fingerprint.marker,
            ..valid.value
        },
    ] {
        data.rejections.push(Seen {
            value: bad,
            ..valid
        });
    }
    let report = prepare(&mut data, NOW, MAX_FILE_BYTES);
    assert_eq!(
        report,
        SaveReport {
            invalid: 4,
            ..SaveReport::default()
        }
    );
    assert_eq!(data, example());
    assert_eq!(decode(&encode(&data, FSID), FSID), Ok(data));
}

#[test]
fn cache_capacity_evicts_block_hashes_then_oldest_hints_then_rejections() {
    assert_eq!(MAX_FILE_BYTES, 1 << 30);
    // Block hashes are newest, rejections oldest: priority, not age, decides
    // between kinds.
    let mut data = with_hashes(example());
    let file = data.fingerprints[0];
    let rejection = data.rejections[0];
    data.fingerprints = [NOW - 4, NOW - 2, NOW]
        .map(|last_seen| Seen { last_seen, ..file })
        .to_vec();
    data.rejections = [NOW - 5, NOW - 3, NOW - 1]
        .map(|last_seen| Seen {
            last_seen,
            ..rejection
        })
        .to_vec();
    let one_fingerprint = OVERHEAD + SAMPLING + FINGERPRINT + 3 * REJECTION;
    let report = prepare(&mut data, NOW, one_fingerprint);
    assert_eq!(
        report,
        SaveReport {
            evicted: 4,
            ..SaveReport::default()
        }
    );
    assert!(data.hashes.is_empty());
    assert_eq!(data.fingerprints.len(), 1);
    assert_eq!(data.fingerprints[0].last_seen, NOW);
    assert_eq!(data.rejections.len(), 3);
    assert_eq!(encode(&data, FSID).len(), one_fingerprint);
    assert_eq!(
        prepare(&mut data, NOW, one_fingerprint),
        SaveReport::default()
    );
    // Rejections go last, oldest first.
    assert_eq!(
        prepare(&mut data, NOW, OVERHEAD + SAMPLING + 2 * REJECTION).evicted,
        2
    );
    assert!(data.fingerprints.is_empty());
    assert_eq!(data.rejections[0].last_seen, NOW - 3);
    assert_eq!(prepare(&mut data, NOW, OVERHEAD + SAMPLING).evicted, 2);
    assert!(data.rejections.is_empty());
}

#[test]
fn cache_capacity_ties_and_invalid_expired_records() {
    let mut data = example();
    let expired = Seen {
        last_seen: NOW - MAX_AGE,
        ..data.fingerprints[0]
    };
    data.fingerprints.push(expired);
    let mut invalid = data.rejections[0];
    invalid.value.len = 0;
    data.rejections.push(invalid);
    let report = prepare(&mut data, NOW, OVERHEAD + SAMPLING + REJECTION);
    assert_eq!(
        report,
        SaveReport {
            expired: 1,
            invalid: 1,
            evicted: 1
        }
    );
    assert!(data.fingerprints.is_empty());
    assert_eq!(data.rejections.len(), 1);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]
    #[test]
    fn cache_arbitrary_bytes_are_bounded(bytes in prop::collection::vec(any::<u8>(), 0..8192)) {
        let _ = decode(&bytes, FSID);
        let mut framed = encoded(&example());
        let count = bytes.len().min(framed.len() - 16 - TRAILER);
        framed[16..16 + count].copy_from_slice(&bytes[..count]);
        reseal(&mut framed);
        let _ = decode(&framed, FSID);
    }
}
