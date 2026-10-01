use super::*;
use crate::csum::Checksum;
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
        confirm_key: ConfirmKey([0x42; 32]),
        sampling: Some(SamplingPolicy::new(8).unwrap()),
        superseded_policy: None,
        fingerprints: vec![Seen {
            last_seen: NOW,
            value: FileFingerprint {
                identity: src,
                fingerprint: Fingerprint {
                    marker,
                    nodatasum: true,
                    digest: Digest([0xab; 32]),
                },
                confirmed: Some(Digest([0xcd; 32])),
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
        ranges: Vec::new(),
        hashes: Vec::new(),
    }
}

/// [`example`] with one range digest.
fn with_range() -> Data {
    let mut data = example();
    let fingerprint = data.fingerprints[0].value;
    data.ranges.push(Seen {
        last_seen: NOW,
        value: RangeDigest {
            identity: fingerprint.identity,
            marker: fingerprint.fingerprint.marker,
            offset: 4096,
            len: 4097,
            digest: Digest([0xef; 32]),
        },
    });
    data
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
    assert_eq!(bytes.len(), 566);
    assert_eq!(decode(&bytes, FSID), Ok(data));
    assert_eq!(&bytes[..16], b"CLARIFIED-CACHE\0");
    assert_eq!(&bytes[16..24], &[4, 0, 0, 0, 7, 0, 0, 0]);
    assert_eq!(&bytes[24..40], &FSID);
    assert_eq!(&bytes[40..48], &566u64.to_le_bytes());
    assert_eq!(&bytes[48..80], &[0x42; 32]);
    // One 126-byte fingerprint: explicit identity and signed timestamp bytes.
    assert_eq!(&bytes[80..88], &[1, 0, 0, 0, 1, 0, 0, 0]);
    assert_eq!(&bytes[88..96], &126u64.to_le_bytes());
    assert_eq!(&bytes[96..104], &1u64.to_le_bytes());
    assert_eq!(&bytes[112..120], &256u64.to_le_bytes());
    assert_eq!(&bytes[128..132], &13u32.to_le_bytes());
    assert_eq!(&bytes[140..148], &(-123i64).to_le_bytes());
    assert_eq!(bytes[164], 1);
    assert_eq!(&bytes[165..197], &[0xab; 32]);
    assert_eq!(bytes[197], 1);
    assert_eq!(&bytes[198..230], &[0xcd; 32]);
    assert_eq!(&bytes[230..238], &[2, 0, 0, 0, 1, 0, 0, 0]);
    assert_eq!(&bytes[238..246], &136u64.to_le_bytes());
    // The pinned policy: version, modulus and the caps it was pinned with.
    assert_eq!(&bytes[390..398], &[3, 0, 0, 0, 1, 0, 0, 0]);
    assert_eq!(&bytes[398..406], &24u64.to_le_bytes());
    assert_eq!(&bytes[406..414], &1u64.to_le_bytes());
    assert_eq!(&bytes[414..418], &5u32.to_le_bytes());
    assert_eq!(&bytes[418..426], &8u64.to_le_bytes());
    assert_eq!(&bytes[426..430], &4096u32.to_le_bytes());
    assert_eq!(&bytes[430..434], &8u32.to_le_bytes());
    assert_eq!(&bytes[434..438], &16u32.to_le_bytes());
    // No range digests.
    for (at, kind) in [(438, 4u8), (462, 5), (486, 6), (510, 7)] {
        assert_eq!(&bytes[at..at + 8], &[kind, 0, 0, 0, 1, 0, 0, 0]);
        assert_eq!(&bytes[at + 8..at + 24], &[0; 16]);
    }
}

#[test]
fn cache_range_digests_roundtrip_and_are_checked() {
    let data = with_range();
    let bytes = encoded(&data);
    assert_eq!(bytes.len(), 566 + RANGE);
    assert_eq!(decode(&bytes, FSID), Ok(data));
    assert_eq!(&bytes[470..478], &108u64.to_le_bytes());
    assert_eq!(&bytes[478..486], &1u64.to_le_bytes());
    assert_eq!(&bytes[546..554], &4096u64.to_le_bytes());
    assert_eq!(&bytes[554..562], &4097u64.to_le_bytes());
    assert_eq!(&bytes[562..594], &[0xef; 32]);
    for (offset, value) in [
        (554, 0u64),     // empty
        (546, u64::MAX), // overflowing
        (546, 8192),     // past the marker's size
    ] {
        assert!(
            matches!(
                decode(&change(&bytes, offset, &value.to_le_bytes()), FSID),
                Err(Invalid::Corrupt(_))
            ),
            "{offset}"
        );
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
    assert_eq!(bytes.len(), 566 + 2 * HASHES + 3 * SPAN + 5 * 4);
    assert_eq!(decode(&bytes, FSID), Ok(data.clone()));
    // The first entry: identity, marker, nodatasum, width, spans, blocks.
    assert_eq!(&bytes[446..454], &(2 * HASHES as u64).to_le_bytes());
    let entry = 462;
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
    // Section 4's entries, section 5's header, section 6's header.
    let first_span = 462 + 2 * HASHES + SECTION + SECTION;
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

/// An older version: the same records, without the sections it didn't
/// have (1: policy and range digests; 2: range digests), resealed.
fn downgrade(v4: &[u8], version: u32) -> Vec<u8> {
    let keep = sections_of(version).unwrap();
    let mut old = v4[..HEADER].to_vec();
    let mut at = HEADER;
    while at < v4.len() - TRAILER {
        let kind = u32::from_le_bytes(v4[at..at + 4].try_into().unwrap());
        let len = u64::from_le_bytes(v4[at + 8..at + 16].try_into().unwrap()) as usize;
        if keep.contains(&kind) {
            old.extend(&v4[at..at + SECTION + len]);
        }
        at += SECTION + len;
    }
    old[16..20].copy_from_slice(&version.to_le_bytes());
    old[20..24].copy_from_slice(&(keep.len() as u32).to_le_bytes());
    let len = (old.len() + TRAILER) as u64;
    old[40..48].copy_from_slice(&len.to_le_bytes());
    old.extend([0; TRAILER]);
    reseal(&mut old);
    old
}

#[test]
fn cache_version_1_is_migrated_with_no_policy_pinned() {
    let data = Data {
        sampling: None,
        ..example()
    };
    let v1 = downgrade(&encoded(&data), 1);
    assert_eq!(v1.len(), 422);
    assert_eq!(inspect(&v1, FSID).unwrap().0, 1);
    let read = decode(&v1, FSID).unwrap();
    assert_eq!(read, data);
    // Saved again, it is version 4 (with whatever policy the run pinned).
    let pinned = Data {
        sampling: Some(SamplingPolicy::new(1).unwrap()),
        ..read
    };
    let v4 = encoded(&pinned);
    assert_eq!(&v4[16..20], &4u32.to_le_bytes());
    assert_eq!(decode(&v4, FSID), Ok(pinned));
    // Version 2: the policy, no range digests; version 3: those, no block
    // hashes.
    let full = with_hashes(with_range());
    let v2 = downgrade(&encoded(&full), 2);
    assert_eq!(v2.len(), 470);
    assert_eq!(decode(&v2, FSID), Ok(example()));
    let v3 = downgrade(&encoded(&full), 3);
    assert_eq!(v3.len(), 494 + RANGE);
    assert_eq!(decode(&v3, FSID), Ok(with_range()));
    // Version 1 never had section 3: one there is unknown, not a policy.
    let mut with_policy = encoded(&example());
    with_policy[16..24].copy_from_slice(&[1, 0, 0, 0, 4, 0, 0, 0]);
    reseal(&mut with_policy);
    assert_eq!(
        decode(&with_policy, FSID),
        Err(Invalid::Section {
            kind: 3,
            version: 1
        })
    );
}

#[test]
fn cache_unconfirmed_fingerprints_have_a_zero_digest() {
    let mut data = example();
    data.fingerprints[0].value.confirmed = None;
    let bytes = encoded(&data);
    assert_eq!(bytes[197], 0);
    assert_eq!(&bytes[198..230], &[0; 32]);
    assert_eq!(decode(&bytes, FSID), Ok(data));
    // A digest without the flag is not canonical.
    assert!(matches!(
        decode(&change(&bytes, 198, &[1]), FSID),
        Err(Invalid::Corrupt(_))
    ));
}

#[test]
fn cache_empty_format_and_expiry() {
    let empty_data = Data {
        fingerprints: Vec::new(),
        rejections: Vec::new(),
        ..example()
    };
    let empty = encoded(&empty_data);
    assert_eq!(empty.len(), 304);
    assert_eq!(decode(&empty, FSID).unwrap(), empty_data);
    let unpinned = Data {
        sampling: None,
        ..empty_data
    };
    let bare = encoded(&unpinned);
    assert_eq!(bare.len(), 280);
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
                // 3 with one bit flipped may be 1 or 2, which this build
                // reads: then the trailer catches it.
                16..20 => assert!(matches!(
                    result,
                    Err(Invalid::Version(_) | Invalid::Corrupt(_))
                )),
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
        (88, u64::MAX.to_le_bytes().to_vec()),          // payload size
        (96, u64::MAX.to_le_bytes().to_vec()),          // record count
        (148, 1_000_000_000u32.to_le_bytes().to_vec()), // mtime nsec
        (160, u32::MAX.to_le_bytes().to_vec()),         // ctime nsec
        (164, vec![2]),                                 // boolean
        (197, vec![2]),                                 // confirmed boolean
        (230, 1u32.to_le_bytes().to_vec()),             // duplicate section
        (382, 0u64.to_le_bytes().to_vec()),             // empty rejection
        (382, u64::MAX.to_le_bytes().to_vec()),         // overflowing rejection
        (406, 2u64.to_le_bytes().to_vec()),             // two policies
        (418, 6u64.to_le_bytes().to_vec()),             // modulus not a power of 2
        (418, 0u64.to_le_bytes().to_vec()),             // modulus zero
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
    assert_eq!(
        decode(&change(&bytes, 16, &5u32.to_le_bytes()), FSID),
        Err(Invalid::Version(5))
    );
    assert_eq!(
        decode(&change(&bytes, 80, &8u32.to_le_bytes()), FSID),
        Err(Invalid::Section {
            kind: 8,
            version: 1
        })
    );
    // A newer policy is preserved, not reinterpreted; an older one (or
    // this version with other caps, which a build that forgot to bump the
    // version wrote) is superseded: the run chooses again.
    assert_eq!(
        decode(&change(&bytes, 414, &6u32.to_le_bytes()), FSID),
        Err(Invalid::Policy { version: 6 })
    );
    let older = decode(&change(&bytes, 414, &3u32.to_le_bytes()), FSID).unwrap();
    assert_eq!((older.sampling, older.superseded_policy), (None, Some(3)));
    assert_eq!(older.fingerprints, example().fingerprints, "records kept");
    for cap in [426, 430, 434] {
        let other = decode(&change(&bytes, cap, &1u32.to_le_bytes()), FSID).unwrap();
        assert_eq!((other.sampling, other.superseded_policy), (None, Some(5)));
    }
    assert_eq!(decode(&bytes, [1; 16]), Err(Invalid::Filesystem));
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
fn cache_capacity_evicts_oldest_across_record_types() {
    assert_eq!(MAX_FILE_BYTES, 1 << 30);
    let mut data = example();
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
    let exact_two_records = OVERHEAD + SAMPLING + FINGERPRINT + REJECTION;
    let report = prepare(&mut data, NOW, exact_two_records);
    assert_eq!(
        report,
        SaveReport {
            evicted: 4,
            ..SaveReport::default()
        }
    );
    assert_eq!(data.fingerprints[0].last_seen, NOW);
    assert_eq!(data.rejections[0].last_seen, NOW - 1);
    assert_eq!(encode(&data, FSID).len(), exact_two_records);
    assert_eq!(
        prepare(&mut data, NOW, exact_two_records),
        SaveReport::default()
    );
    assert_eq!(prepare(&mut data, NOW, OVERHEAD + SAMPLING).evicted, 2);
    assert!(data.fingerprints.is_empty() && data.rejections.is_empty());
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
