//! Wire format v5. All integers are little endian, with no implicit padding.
//!
//! Header (88 bytes): magic[16], version:u32, section_count:u32, fsid[16],
//! total_file_bytes:u64, confirm_key[32], csum_type:u32, sector_size:u32
//! (the filesystem's, when the file was written: what the checksum-derived
//! records, fingerprints, range digests and block hashes, are made of; see
//! [`Owner`]). Exactly seven sections follow, in
//! order. Each has kind:u32, revision:u32, payload_bytes:u64,
//! record_count:u64 (24 bytes). Section 1 rev 1: fingerprints, 126
//! bytes/record. Section 2 rev 1: rejections, 136 bytes/record. Section 3
//! rev 1: the pinned sampling policy, zero or one 24-byte record. Section 4
//! rev 1: per-file block hash entries, 78 bytes/record. Section 5 rev 1:
//! range confirmation digests, 108 bytes/record. Section 6 rev 1: block
//! hash spans, 16 bytes/record. Section 7 rev 1: block hash csums, one byte
//! per record. Trailer: BLAKE3 of every preceding byte.
//!
//! Identity: subvol:u64, ino:u64, generation:u32. Marker: size:u64,
//! mtime:(sec:i64,nsec:u32), ctime:(sec:i64,nsec:u32). Fingerprint record:
//! last_seen:u64, identity, marker, nodatasum:u8 (0/1), digest[32],
//! confirmed:u8 (0/1), confirm_digest[32] (all zero unless confirmed).
//! Rejection: last_seen:u64, src identity, src marker, src_offset:u64, dst
//! identity, dst marker, dst_offset:u64, len:u64. Digest is scan's v1
//! sequence digest; confirm_digest is scan's keyed confirmation digest
//! under confirm_key. Sampling policy: policy_version:u32, modulus:u64,
//! bucket_cap:u32, per_file_cap:u32, lookups_per_block:u32 (the extent
//! matcher's [`SamplingPolicy`] and the caps it was pinned with). It never
//! expires and is never evicted: P5 rests on it. Range digest: last_seen:u64,
//! identity, marker, offset:u64, len:u64, digest[32]: scan's confirmation
//! digest of that range (keyed under confirm_key on a weak csum, of its
//! native block hashes on a strong one; the header's csum_type fixes which).
//! Block hash entry: last_seen:u64, identity, marker, nodatasum:u8 (0/1),
//! width:u8 (csum bytes: 4, 8 or 32), span_count:u64, block_count:u64.
//! Its spans (first_block:u64, count:u64; sorted, disjoint, nonempty) and
//! then its csums (width bytes per block, in span order) follow those of
//! the entries before it in sections 6 and 7, which hold exactly all of
//! them: [`crate::scan::BlockHashes`], the native csums of the blocks scan
//! could only hash by reading.
//!
//! Older versions are read explicitly. Version 1 is version 2 without
//! section 3, version 2 version 3 without section 5, version 3 version 4
//! without sections 4, 6 and 7: no policy pinned yet, no range digests, no
//! block hashes. Version 4 is version 5 without csum_type and sector_size
//! (an 80-byte header). Every save writes version 5; that is the migration.
//!
//! The fsid survives `btrfstune --csum`, the checksum algorithm doesn't. So
//! checksum-derived records are kept only if the header's csum_type and
//! sector_size are the filesystem's now: from an older version (which
//! doesn't say) or another algorithm they are dropped on load
//! ([`Data::dropped_derived`]), costing one re-read; rejections, the pinned
//! policy and the confirm key stay.
//!
//! Over the size limit, block hashes are evicted first (bulky, and cheap to
//! learn again), then fingerprints and range digests oldest first,
//! rejections last (each saves a failed kernel compare).
//! Changing a field/domain/expiry semantics, or changing scan's
//! fingerprint, confirmation or block hash domain, requires a file-version
//! bump.
//!
//! A pinned policy of an older algorithm version (or of this version with
//! other caps, which a build that forgot to bump the version wrote) is read
//! as superseded ([`Data::superseded_policy`]): the run chooses again and
//! the save replaces it. One of a newer version, like unknown file or
//! section versions, is ignored AND write-protected: no reader may silently
//! drop or replace what a newer build wrote.
//!
//! There are no on-disk Rust layouts, usize values or variable-sized records.
//! Validate the byte budget and exact section lengths before allocating.

use super::{
    Data, Dropped, FileFingerprint, FileHashes, Invalid, MAX_AGE, MAX_FILE_BYTES, RangeDigest,
    SaveReport, Seen,
};
use crate::apply::Rejection;
use crate::extent::{self, SamplingPolicy};
use crate::scan::{BlockHashes, ConfirmKey, ContentMarker, Digest, Fingerprint};
use crate::sys::{CsumType, FsInfo, Timestamp};
use crate::walk::Identity;

pub(super) const MAGIC: &[u8; 16] = b"CLARIFIED-CACHE\0";
const VERSION: u32 = 5;
/// The header of version 5; versions 1 to 4 end it after the confirm key
/// ([`OLD_HEADER`]).
const HEADER: usize = 88;
const OLD_HEADER: usize = 80;
const SECTION: usize = 24;
const TRAILER: usize = 32;
const FINGERPRINT: usize = 126;
const REJECTION: usize = 136;
const SAMPLING: usize = 24;
const RANGE: usize = 108;
const HASHES: usize = 78;
const SPAN: usize = 16;
const OVERHEAD: usize = HEADER + 7 * SECTION + TRAILER;

/// The section kinds of each version this build reads, in order.
fn sections_of(version: u32) -> Option<&'static [u32]> {
    match version {
        1 => Some(&[1, 2]),
        2 => Some(&[1, 2, 3]),
        3 => Some(&[1, 2, 3, 5]),
        4 | 5 => Some(&[1, 2, 3, 4, 5, 6, 7]),
        _ => None,
    }
}

/// The caps a policy is pinned with: those of this build's matcher. Another
/// set means another algorithm, whatever the policy version says.
fn current_caps() -> [u32; 3] {
    [
        extent::BUCKET_CAP as u32,
        extent::PER_FILE_CAP as u32,
        extent::LOOKUPS_PER_BLOCK as u32,
    ]
}

fn corrupt(problem: &'static str) -> Invalid {
    Invalid::Corrupt(problem)
}

/// Validate the header/checksum and all section framing without allocating
/// records, and that a pinned sampling policy is not a newer build's.
/// Replacement only needs to distinguish corruption (and older versions,
/// which are migrated) from a format whose semantics this writer does not
/// own.
/// Returns the version and the sections.
pub(super) fn inspect(bytes: &[u8], owner: Owner) -> Result<Inspected<'_>, Invalid> {
    if !bytes.starts_with(MAGIC) {
        return Err(Invalid::WrongMagic);
    }
    if bytes.len() > MAX_FILE_BYTES {
        return Err(Invalid::TooLarge);
    }
    let mut r = Reader(&bytes[16..]);
    let version = r.u32()?;
    let Some(kinds) = sections_of(version) else {
        return Err(Invalid::Version(version));
    };
    let sections = r.u32()?;
    let stored_fsid = r.array::<16>()?;
    if r.u64()? != bytes.len() as u64 {
        return Err(corrupt("file length"));
    }
    let header = if version >= 5 { HEADER } else { OLD_HEADER };
    if bytes.len() < header + kinds.len() * SECTION + TRAILER {
        return Err(corrupt("truncated file"));
    }
    let (body, trailer) = bytes.split_at(bytes.len() - TRAILER);
    if blake3::hash(body).as_bytes() != trailer {
        return Err(corrupt("BLAKE3 mismatch"));
    }
    if stored_fsid != owner.fsid {
        return Err(Invalid::Filesystem);
    }
    // Versions 1 to 4 didn't record what their checksum-derived records
    // were made with.
    let made_for = (version >= 5).then(|| {
        let mut r = Reader(&bytes[OLD_HEADER..HEADER]);
        Owner {
            fsid: stored_fsid,
            csum_type: r.u32().unwrap_or(u32::MAX),
            sector_size: r.u32().unwrap_or(0),
        }
    });
    // A future section must not be dropped even if the writer forgot to bump
    // the enclosing version. Check every framed section before interpretation.
    let mut sections_reader = Reader(&body[header..]);
    if sections as usize > sections_reader.0.len() / SECTION {
        return Err(corrupt("section count"));
    }
    let mut policy = None;
    for _ in 0..sections {
        let kind = sections_reader.u32()?;
        let revision = sections_reader.u32()?;
        let len = sections_reader.u64()?;
        sections_reader.u64()?;
        let payload = sections_reader.take_usize(len)?;
        if revision != 1 || !kinds.contains(&kind) {
            return Err(Invalid::Section {
                kind,
                version: revision,
            });
        }
        if kind == 3 && payload.len() == SAMPLING {
            policy = Some(payload);
        }
    }
    if sections as usize != kinds.len() || !sections_reader.0.is_empty() {
        return Err(corrupt("section framing"));
    }
    if let Some(record) = policy {
        let mut r = Reader(record);
        let policy_version = r.u32()?;
        if policy_version > SamplingPolicy::VERSION {
            return Err(Invalid::Policy {
                version: policy_version,
            });
        }
    }
    Ok(Inspected {
        version,
        made_for,
        sections: &body[header..],
    })
}

/// A cache file's framing, checked.
pub(super) struct Inspected<'a> {
    pub version: u32,
    /// What its checksum-derived records were made for (version 5 on).
    pub made_for: Option<Owner>,
    pub sections: &'a [u8],
}

/// What a cache file belongs to: the filesystem, and the checksum algorithm
/// and sector size its checksum-derived records (fingerprints, range
/// digests, block hashes) are in. `btrfstune --csum` changes the algorithm
/// under the same filesystem uuid, without touching any file's marker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Owner {
    pub fsid: [u8; 16],
    /// The kernel's `BTRFS_CSUM_TYPE_*`.
    pub csum_type: u32,
    pub sector_size: u32,
}

impl Owner {
    pub fn of(fs: &FsInfo) -> Owner {
        let csum_type = match fs.csum_type {
            CsumType::Crc32c => 0,
            CsumType::XxHash64 => 1,
            CsumType::Sha256 => 2,
            CsumType::Blake2b => 3,
            CsumType::Other(id) => u32::from(id),
        };
        Owner {
            fsid: fs.fsid,
            csum_type,
            sector_size: fs.sectorsize,
        }
    }
}

pub(super) fn decode(bytes: &[u8], owner: Owner) -> Result<Data, Invalid> {
    let Inspected {
        version,
        made_for,
        sections,
    } = inspect(bytes, owner)?;
    let mut r = Reader(sections);
    let confirm_key = ConfirmKey(bytes[OLD_HEADER - 32..OLD_HEADER].try_into().unwrap());
    let (mut files, count) = r.section(1, FINGERPRINT)?;
    let mut fingerprints = Vec::with_capacity(count);
    for _ in 0..count {
        let last_seen = files.u64()?;
        let identity = files.identity()?;
        let marker = files.marker()?;
        let nodatasum = match files.array::<1>()?[0] {
            0 => false,
            1 => true,
            _ => return Err(corrupt("nodatasum boolean")),
        };
        let digest = Digest(files.array()?);
        let confirmed = match (files.array::<1>()?[0], Digest(files.array()?)) {
            (0, digest) if digest == Digest([0; 32]) => None,
            (1, digest) => Some(digest),
            _ => return Err(corrupt("confirm digest")),
        };
        fingerprints.push(Seen {
            last_seen,
            value: FileFingerprint {
                identity,
                fingerprint: Fingerprint {
                    marker,
                    nodatasum,
                    digest,
                },
                confirmed,
            },
        });
    }
    let (mut rejected, count) = r.section(2, REJECTION)?;
    let mut rejections = Vec::with_capacity(count);
    for _ in 0..count {
        let last_seen = rejected.u64()?;
        let value = Rejection {
            src: rejected.identity()?,
            src_marker: rejected.marker()?,
            src_offset: rejected.u64()?,
            dst: rejected.identity()?,
            dst_marker: rejected.marker()?,
            dst_offset: rejected.u64()?,
            len: rejected.u64()?,
        };
        check_rejection(&value)?;
        rejections.push(Seen { last_seen, value });
    }
    // Version 1 had no policy section: none is pinned yet.
    let (mut sampling, mut superseded_policy) = (None, None);
    if version >= 2 {
        let (mut record, count) = r.section(3, SAMPLING)?;
        match count {
            0 => {}
            1 => {
                let policy_version = record.u32()?;
                let modulus = record.u64()?;
                let caps = [record.u32()?, record.u32()?, record.u32()?];
                let policy =
                    SamplingPolicy::new(modulus).map_err(|_| corrupt("sampling modulus"))?;
                // Newer versions were refused by `inspect`.
                if policy_version == SamplingPolicy::VERSION && caps == current_caps() {
                    sampling = Some(policy);
                } else {
                    superseded_policy = Some(policy_version);
                }
            }
            _ => return Err(corrupt("sampling policy count")),
        }
    }
    // Versions 1 to 3 had no block hashes: read their entries now, their
    // spans and csums after the range digests.
    let mut entries = Vec::new();
    if version >= 4 {
        let (mut records, count) = r.section(4, HASHES)?;
        entries.reserve_exact(count);
        for _ in 0..count {
            let last_seen = records.u64()?;
            let identity = records.identity()?;
            let marker = records.marker()?;
            let nodatasum = match records.array::<1>()?[0] {
                0 => false,
                1 => true,
                _ => return Err(corrupt("nodatasum boolean")),
            };
            let width = records.array::<1>()?[0];
            let spans = records.u64()?;
            let blocks = records.u64()?;
            if !valid_marker(marker) {
                return Err(corrupt("block hashes marker"));
            }
            entries.push((last_seen, identity, marker, nodatasum, width, spans, blocks));
        }
    }
    // Versions 1 and 2 had no range digests.
    let mut ranges = Vec::new();
    if version >= 3 {
        let (mut records, count) = r.section(5, RANGE)?;
        ranges.reserve_exact(count);
        for _ in 0..count {
            let last_seen = records.u64()?;
            let value = RangeDigest {
                identity: records.identity()?,
                marker: records.marker()?,
                offset: records.u64()?,
                len: records.u64()?,
                digest: Digest(records.array()?),
            };
            check_range(&value)?;
            ranges.push(Seen { last_seen, value });
        }
    }
    let mut hashes = Vec::new();
    if version >= 4 {
        let (mut spans, span_count) = r.section(6, SPAN)?;
        let (mut csums, csum_bytes) = r.section(7, 1)?;
        let (mut spans_left, mut bytes_left) = (span_count as u64, csum_bytes as u64);
        hashes.reserve_exact(entries.len());
        for (last_seen, identity, marker, nodatasum, width, span_n, blocks) in entries {
            let bytes = blocks
                .checked_mul(u64::from(width))
                .filter(|&b| b <= bytes_left && span_n <= spans_left)
                .ok_or_else(|| corrupt("block hashes length"))?;
            (spans_left, bytes_left) = (spans_left - span_n, bytes_left - bytes);
            let mut list = Vec::with_capacity(span_n as usize);
            for _ in 0..span_n {
                list.push((spans.u64()?, spans.u64()?));
            }
            let blob = csums.take_usize(bytes)?.to_vec();
            let value = BlockHashes::from_parts(list, blob, width)
                .filter(|h| !h.is_empty())
                .ok_or_else(|| corrupt("block hashes spans"))?;
            hashes.push(Seen {
                last_seen,
                value: FileHashes {
                    identity,
                    marker,
                    nodatasum,
                    hashes: value,
                },
            });
        }
        if spans_left != 0 || bytes_left != 0 {
            return Err(corrupt("block hashes length"));
        }
    }
    if !r.0.is_empty() {
        return Err(corrupt("trailing data"));
    }
    // Checksum-derived records are kept only where the file says they are
    // in this filesystem's checksum algorithm and sector size; the rest
    // (rejections, the policy, the key) don't depend on them.
    let dropped_derived = match made_for {
        Some(made) if made == owner => None,
        Some(_) => Some(Dropped::OtherChecksum),
        None => Some(Dropped::OlderFormat),
    };
    if dropped_derived.is_some() {
        fingerprints.clear();
        ranges.clear();
        hashes.clear();
    }
    Ok(Data {
        confirm_key,
        sampling,
        superseded_policy,
        dropped_derived,
        fingerprints,
        rejections,
        ranges,
        hashes,
    })
}

/// Normalize in place, then evict until the file fits: block hashes first,
/// oldest first (they are the bulk, and the cheapest to derive again);
/// then fingerprints and range digests, oldest first across both; and
/// rejections last, since a lost one would let a rejected pairing be
/// planned again (P5). Sorting only occurs on overflow and uses no
/// proportional scratch allocation.
pub(super) fn prepare(data: &mut Data, now: u64, limit: usize) -> SaveReport {
    assert!((OVERHEAD + SAMPLING..=MAX_FILE_BYTES).contains(&limit));
    let mut report = SaveReport::default();
    prune(&mut data.fingerprints, now, &mut report, |f| {
        valid_marker(f.fingerprint.marker)
    });
    prune(&mut data.rejections, now, &mut report, |r| {
        check_rejection(r).is_ok()
    });
    prune(&mut data.ranges, now, &mut report, |r| {
        check_range(r).is_ok()
    });
    prune(&mut data.hashes, now, &mut report, |h| {
        valid_marker(h.marker) && !h.hashes.is_empty()
    });
    let mut size = encoded_size(data);
    if size <= limit as u128 {
        return report;
    }
    data.hashes.sort_unstable_by_key(|v| v.last_seen);
    let mut nh = 0;
    while size > limit as u128 && nh < data.hashes.len() {
        size -= hashes_size(&data.hashes[nh].value);
        nh += 1;
    }
    data.hashes.drain(..nh);
    data.fingerprints.sort_unstable_by_key(|v| v.last_seen);
    data.ranges.sort_unstable_by_key(|v| v.last_seen);
    let (mut nf, mut ng) = (0, 0);
    while size > limit as u128 && (nf < data.fingerprints.len() || ng < data.ranges.len()) {
        let age = |seen: Option<u64>| seen.unwrap_or(u64::MAX);
        let f = age(data.fingerprints.get(nf).map(|v| v.last_seen));
        let g = age(data.ranges.get(ng).map(|v| v.last_seen));
        if nf < data.fingerprints.len() && f <= g {
            nf += 1;
            size -= FINGERPRINT as u128;
        } else {
            ng += 1;
            size -= RANGE as u128;
        }
    }
    data.fingerprints.drain(..nf);
    data.ranges.drain(..ng);
    data.rejections.sort_unstable_by_key(|v| v.last_seen);
    let mut nr = 0;
    while size > limit as u128 && nr < data.rejections.len() {
        nr += 1;
        size -= REJECTION as u128;
    }
    data.rejections.drain(..nr);
    report.evicted = nh + nf + ng + nr;
    report
}

/// Encoded bytes of one file's block hashes: its entry, spans and csums.
fn hashes_size(h: &FileHashes) -> u128 {
    (HASHES + h.hashes.spans().len() * SPAN + h.hashes.csums().len()) as u128
}

fn prune<T>(
    entries: &mut Vec<Seen<T>>,
    now: u64,
    report: &mut SaveReport,
    valid: impl Fn(&T) -> bool,
) {
    entries.retain_mut(|v| {
        if !valid(&v.value) {
            report.invalid += 1;
            return false;
        }
        if now.saturating_sub(v.last_seen) >= MAX_AGE {
            report.expired += 1;
            return false;
        }
        v.last_seen = v.last_seen.min(now);
        true
    });
}

fn encoded_size(data: &Data) -> u128 {
    OVERHEAD as u128
        + data.sampling.map_or(0, |_| SAMPLING as u128)
        + data.fingerprints.len() as u128 * FINGERPRINT as u128
        + data.rejections.len() as u128 * REJECTION as u128
        + data.ranges.len() as u128 * RANGE as u128
        + data
            .hashes
            .iter()
            .map(|h| hashes_size(&h.value))
            .sum::<u128>()
}

/// Only called on the data just returned by prepare, under an exclusive borrow.
pub(super) fn encode(data: &Data, owner: Owner) -> Vec<u8> {
    let size = encoded_size(data);
    assert!(size <= MAX_FILE_BYTES as u128);
    let size = size as usize;
    let mut w = Writer(Vec::with_capacity(size));
    w.0.extend(MAGIC);
    w.u32(VERSION);
    w.u32(7);
    w.0.extend(owner.fsid);
    w.u64(size as u64);
    w.0.extend(data.confirm_key.0);
    w.u32(owner.csum_type);
    w.u32(owner.sector_size);
    w.section(1, data.fingerprints.len(), FINGERPRINT);
    for entry in &data.fingerprints {
        let FileFingerprint {
            identity,
            fingerprint,
            confirmed,
        } = entry.value;
        w.u64(entry.last_seen);
        w.identity(identity);
        w.marker(fingerprint.marker);
        w.0.push(u8::from(fingerprint.nodatasum));
        w.0.extend(fingerprint.digest.0);
        w.0.push(u8::from(confirmed.is_some()));
        w.0.extend(confirmed.unwrap_or(Digest([0; 32])).0);
    }
    w.section(2, data.rejections.len(), REJECTION);
    for entry in &data.rejections {
        let v = entry.value;
        w.u64(entry.last_seen);
        w.identity(v.src);
        w.marker(v.src_marker);
        w.u64(v.src_offset);
        w.identity(v.dst);
        w.marker(v.dst_marker);
        w.u64(v.dst_offset);
        w.u64(v.len);
    }
    w.section(3, usize::from(data.sampling.is_some()), SAMPLING);
    if let Some(policy) = data.sampling {
        w.u32(SamplingPolicy::VERSION);
        w.u64(policy.modulus());
        for cap in current_caps() {
            w.u32(cap);
        }
    }
    w.section(4, data.hashes.len(), HASHES);
    for entry in &data.hashes {
        let v = &entry.value;
        w.u64(entry.last_seen);
        w.identity(v.identity);
        w.marker(v.marker);
        w.0.push(u8::from(v.nodatasum));
        w.0.push(v.hashes.width());
        w.u64(v.hashes.spans().len() as u64);
        let width = u64::from(v.hashes.width());
        w.u64(v.hashes.csums().len() as u64 / width.max(1));
    }
    w.section(5, data.ranges.len(), RANGE);
    for entry in &data.ranges {
        let v = entry.value;
        w.u64(entry.last_seen);
        w.identity(v.identity);
        w.marker(v.marker);
        w.u64(v.offset);
        w.u64(v.len);
        w.0.extend(v.digest.0);
    }
    let spans: usize = data
        .hashes
        .iter()
        .map(|h| h.value.hashes.spans().len())
        .sum();
    w.section(6, spans, SPAN);
    for entry in &data.hashes {
        for &(start, count) in entry.value.hashes.spans() {
            w.u64(start);
            w.u64(count);
        }
    }
    let csums: usize = data
        .hashes
        .iter()
        .map(|h| h.value.hashes.csums().len())
        .sum();
    w.section(7, csums, 1);
    for entry in &data.hashes {
        w.0.extend(entry.value.hashes.csums());
    }
    w.0.extend(*blake3::hash(&w.0).as_bytes());
    debug_assert_eq!(w.0.len(), size);
    w.0
}

fn valid_marker(v: ContentMarker) -> bool {
    v.mtime.nsec < 1_000_000_000 && v.ctime.nsec < 1_000_000_000
}

fn check_range(r: &RangeDigest) -> Result<(), Invalid> {
    let within = r
        .offset
        .checked_add(r.len)
        .is_some_and(|end| end <= r.marker.size);
    if !valid_marker(r.marker) || r.len == 0 || !within {
        return Err(corrupt("range digest range"));
    }
    Ok(())
}

fn check_rejection(r: &Rejection) -> Result<(), Invalid> {
    if !valid_marker(r.src_marker)
        || !valid_marker(r.dst_marker)
        || r.len == 0
        || r.src_offset
            .checked_add(r.len)
            .is_none_or(|end| end > r.src_marker.size)
        || r.dst_offset
            .checked_add(r.len)
            .is_none_or(|end| end > r.dst_marker.size)
    {
        return Err(corrupt("rejection range"));
    }
    Ok(())
}

struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Invalid> {
        let (head, tail) = self
            .0
            .split_at_checked(n)
            .ok_or_else(|| corrupt("truncated field"))?;
        self.0 = tail;
        Ok(head)
    }
    fn take_usize(&mut self, n: u64) -> Result<&'a [u8], Invalid> {
        self.take(usize::try_from(n).map_err(|_| corrupt("length overflow"))?)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], Invalid> {
        Ok(self.take(N)?.try_into().unwrap())
    }
    fn u32(&mut self) -> Result<u32, Invalid> {
        Ok(u32::from_le_bytes(self.array()?))
    }
    fn u64(&mut self) -> Result<u64, Invalid> {
        Ok(u64::from_le_bytes(self.array()?))
    }
    fn identity(&mut self) -> Result<Identity, Invalid> {
        Ok(Identity {
            subvol: self.u64()?,
            ino: self.u64()?,
            generation: self.u32()?,
        })
    }
    fn timestamp(&mut self) -> Result<Timestamp, Invalid> {
        let sec = i64::from_le_bytes(self.array()?);
        let nsec = self.u32()?;
        if nsec >= 1_000_000_000 {
            return Err(corrupt("timestamp nanoseconds"));
        }
        Ok(Timestamp { sec, nsec })
    }
    fn marker(&mut self) -> Result<ContentMarker, Invalid> {
        Ok(ContentMarker {
            size: self.u64()?,
            mtime: self.timestamp()?,
            ctime: self.timestamp()?,
        })
    }
    fn section(&mut self, expected: u32, width: usize) -> Result<(Reader<'a>, usize), Invalid> {
        if self.u32()? != expected || self.u32()? != 1 {
            return Err(corrupt("section order"));
        }
        let len = self.u64()?;
        let count = self.u64()?;
        let bytes = self.take_usize(len)?;
        if len % width as u64 != 0 || count != len / width as u64 {
            return Err(corrupt("record count"));
        }
        Ok((Reader(bytes), bytes.len() / width))
    }
}
struct Writer(Vec<u8>);
impl Writer {
    fn u32(&mut self, v: u32) {
        self.0.extend(v.to_le_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend(v.to_le_bytes());
    }
    fn identity(&mut self, v: Identity) {
        self.u64(v.subvol);
        self.u64(v.ino);
        self.u32(v.generation);
    }
    fn marker(&mut self, v: ContentMarker) {
        debug_assert!(valid_marker(v));
        self.u64(v.size);
        for t in [v.mtime, v.ctime] {
            self.0.extend(t.sec.to_le_bytes());
            self.u32(t.nsec);
        }
    }
    fn section(&mut self, kind: u32, count: usize, width: usize) {
        self.u32(kind);
        self.u32(1);
        self.u64((count * width) as u64);
        self.u64(count as u64);
    }
}

#[cfg(test)]
mod tests;
